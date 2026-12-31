# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Page 1 of a SQLite database (sqlite_master's root page, b-tree header at
byte 100) in Crush's freeblock, unallocated-space and rollback-journal
results: the remains of dropped tables kept there are listed.
Fixture: sqlite_page1_freespace.tar.gz (see its README)."""
from __future__ import annotations

import tarfile
from pathlib import Path

import pytest

from crush.core.issues import ParseIssue
from crush.core.sqlite_freeblocks import scan_database_freeblocks
from crush.core.sqlite_journal import extract_journal_rows, parse_rollback_journal
from crush.core.sqlite_unallocated import scan_database_unallocated

FIXTURE = Path(__file__).parent / "fixtures" / "sqlite_page1_freespace.tar.gz"


@pytest.fixture
def evidence(tmp_path: Path) -> Path:
    with tarfile.open(FIXTURE) as tar:
        tar.extractall(tmp_path, filter="data")
    return tmp_path


def test_dropped_tables_on_page1_in_freeblocks_and_unallocated_space(evidence: Path) -> None:
    db = evidence / "schema" / "dropped.db"
    problems: list[ParseIssue] = []
    (fb,) = [e for e in scan_database_freeblocks(db, 4096, None, problems) if e["page"] == 1]
    (gap,) = [e for e in scan_database_unallocated(db, 4096, None, problems) if e["page"] == 1]
    assert problems == []
    assert b"CREATE TABLE dropped_middle" in fb["data"]
    assert b"CREATE TABLE dropped_tail" in gap["data"]
    data = db.read_bytes()
    assert data[fb["offset"] + 4:fb["offset"] + fb["size"]] == fb["data"]
    assert data[gap["offset"]:gap["offset"] + gap["size"]] == gap["data"]


def test_dropped_tables_on_page1_in_the_rollback_journal(evidence: Path) -> None:
    journal = (evidence / "journal" / "crash.db-journal").read_bytes()
    problems: list[ParseIssue] = []
    rows = [r for r in extract_journal_rows(parse_rollback_journal(journal), problems) if r.page_num == 1]
    assert problems == []
    by_kind = {r.kind: r for r in rows if r.raw is not None}
    assert b"CREATE TABLE dropped_middle" in (by_kind["Freeblock (deleted)"].raw or b"")
    assert b"CREATE TABLE dropped_tail" in (by_kind["Unallocated slack"].raw or b"")
