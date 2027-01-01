# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Crush's facade over crush.formats.sqlite's rollback journal (see its
README.md): the journal's segments and page records, the pages a rollback
restores, the database image after the rollback (in memory, for
sqlite3.Connection.deserialize()), and the cells, freeblocks and
unallocated space of the journal's page images.

JournalParseResult is the Crush form (crush.core.sqlite_wal) with *error*
as a ParseIssue; statuses in *problems* become ParseIssues too."""
from __future__ import annotations

from typing import cast

from crush.core.issues import ParseIssue
from crush.core.sqlite_wal import JournalParseResult, _deliver, _local, to_issues
from crush.formats import sqlite as _sq
from crush.formats.sqlite import (
    JOURNAL_MAGIC,
    JournalHeader,
    JournalPageRecord,
    JournalRow,
    JournalSegment,
    read_db_header_page_size,
)

__all__ = [
    "JOURNAL_MAGIC",
    "JournalHeader",
    "JournalPageRecord",
    "JournalParseResult",
    "JournalRow",
    "JournalSegment",
    "build_journal_page_overlay",
    "extract_journal_rows",
    "parse_rollback_journal",
    "read_db_header_page_size",
    "reconstruct_post_rollback_image",
]


def _pkg_result(result: JournalParseResult) -> _sq.JournalParseResult:
    # The package reads segments, page_size and mergeable, never *error*.
    return cast(_sq.JournalParseResult, result)


def parse_rollback_journal(data: bytes) -> JournalParseResult:
    """crush.formats.sqlite.parse_rollback_journal()."""
    return cast(JournalParseResult, to_issues(_sq.parse_rollback_journal(data)))


def build_journal_page_overlay(result: JournalParseResult) -> dict[int, bytes]:
    """crush.formats.sqlite.build_journal_page_overlay()."""
    return _sq.build_journal_page_overlay(_pkg_result(result))


def reconstruct_post_rollback_image(
    base_data: bytes,
    page_size: int,
    result: JournalParseResult,
    wal_overlay: dict[int, bytes] | None = None,
) -> bytes | None:
    """crush.formats.sqlite.reconstruct_post_rollback_image()."""
    return _sq.reconstruct_post_rollback_image(base_data, page_size, _pkg_result(result), wal_overlay)


def extract_journal_rows(
    result: JournalParseResult, problems: list[ParseIssue] | None = None,
) -> list[JournalRow]:
    """crush.formats.sqlite.extract_journal_rows()."""
    local = _local(problems)
    try:
        return _sq.extract_journal_rows(_pkg_result(result), local)
    finally:
        _deliver(problems, local)
