# SPDX-License-Identifier: Apache-2.0
"""Opt-in check of the ESE parser against a corpus of real-world ESE databases.

Skipped unless a corpus is set: CRUSH_TEST_CORPUS at a corpus root with an
``ese/`` folder, or CRUSH_ESE_CORPUS at that folder (see crush/tests/corpus.py,
which reads the manifest and loads the files). The format is the one at
https://github.com/Gear-I/Public-Test-Data/tree/main/ese; each entry's
reference data::

    "reference": {"tool": "dissect.database 1.1",
                  "tables": {"MSysObjects": 241, ...}}         # live records per table

For each listed database that is present: the file must match its SHA-256
(of the decompressed bytes), every table must have the same number of live
(not deleted-flagged) records as the reference tool found, and the full
parser must open it without a parse warning. Entries whose file is missing
or that have no reference counts are skipped, with the reason.

    $env:CRUSH_TEST_CORPUS = "C:\\path\\to\\Public-Test-Data"
    python -m pytest crush/tests/test_ese_corpus.py -v
"""
from __future__ import annotations

import io
from pathlib import Path
from typing import Any

import pytest

from crush.core.vfs import BytesVFS
from crush.parsers import ese_reader
from crush.parsers.ese_parser import SCHEMA_TABLE, EseParser
from crush.tests.corpus import corpus

CORPUS = corpus("ese")
pytestmark = CORPUS.mark


def _reference(entry: dict[str, Any]) -> dict[str, int]:
    ref = entry.get("reference")
    if not ref or not ref.get("tables"):
        pytest.skip(f"{entry['id']}: no reference row counts in the manifest")
    return ref["tables"]


@CORPUS.each_entry
def test_live_records_per_table_match_reference(entry: dict[str, Any]) -> None:
    expected = _reference(entry)
    data = CORPUS.load(entry)
    db = ese_reader.EseDatabase(io.BytesIO(data), len(data))
    problems: list[Any] = list(db.catalog_problems)
    got: dict[str, int] = {}
    for table in db.tables:
        got[table.name] = sum(1 for r in db.iter_records(table, problems) if not r.deleted)
    diff = {
        name: {"reference": expected.get(name), "crush": got.get(name)}
        for name in sorted(set(expected) | set(got))
        if expected.get(name) != got.get(name)
    }
    tool = entry["reference"].get("tool", "the reference tool")
    assert not diff, f"{entry['id']}: row counts differ from {tool}: {diff}; problems: {problems}"


@CORPUS.each_entry
def test_parser_opens_without_warning(entry: dict[str, Any]) -> None:
    expected = _reference(entry)
    data = CORPUS.load(entry)
    vfs = BytesVFS(data, name=Path(entry["file"]["path"]).name.removesuffix(".gz"))
    result = EseParser().parse(vfs.root(), vfs)
    assert result.viewer_type == "table"
    meta = result.metadata
    assert "Parse warning" not in meta, f"{entry['id']}: {meta['Parse warning']}"
    assert meta["Tables"] == str(len(expected))
    tables = {k for k in result.data if k != SCHEMA_TABLE and not k.startswith("__")}
    assert tables == set(expected)
    # "Records" counts deleted-flagged records too; the reference counts only live ones.
    live = sum(expected.values())
    deleted = meta["Deleted"].params["count"] if "Deleted" in meta else 0
    assert meta["Records"] == f"{live + deleted:,}", (
        f"{entry['id']}: parser shows {meta['Records']} records, expected {live:,} live "
        f"+ {deleted:,} deleted"
    )
