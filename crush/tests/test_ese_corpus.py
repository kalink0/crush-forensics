# SPDX-License-Identifier: Apache-2.0
"""Opt-in check of the ESE parser against a corpus of real-world ESE databases.

Skipped unless the environment variable CRUSH_ESE_CORPUS points at a corpus
folder: a ``manifest.json`` plus the database files it lists, kept outside
this repository (third-party files whose terms may not allow redistribution).
The expected format is the one at
https://github.com/Gear-I/Public-Test-Data/tree/ese-corpus/ese::

    {"manifest_version": 1, "databases": [{
        "id": "go-ese-srudb",
        "file": {"path": "files/local/go-ese-srudb/SRUDB.dat",   # relative to the manifest
                 "sha256": "...", "size": 3276800,
                 "compressed_as": "gzip"},                         # optional
        "reference": {"tool": "dissect.database 1.1",
                      "tables": {"MSysObjects": 241, ...}}         # live records per table
    }, ...]}

For each listed database that is present: the file must match its SHA-256
(of the decompressed bytes), every table must have the same number of live
(not deleted-flagged) records as the reference tool found, and the full
parser must open it without a parse warning. Entries whose file is missing
or that have no reference counts are skipped, with the reason.

    $env:CRUSH_ESE_CORPUS = "C:\\path\\to\\Public-Test-Data\\ese"
    python -m pytest crush/tests/test_ese_corpus.py -v
"""
from __future__ import annotations

import gzip
import hashlib
import io
import json
import os
from pathlib import Path
from typing import Any

import pytest

from crush.core.vfs import BytesVFS
from crush.parsers import ese_reader
from crush.parsers.ese_parser import SCHEMA_TABLE, EseParser

ENV_VAR = "CRUSH_ESE_CORPUS"


def _corpus() -> tuple[Path | None, list[dict[str, Any]], str | None]:
    """(corpus folder, manifest entries, why the whole module is skipped)."""
    value = os.environ.get(ENV_VAR)
    if not value:
        return None, [], f"{ENV_VAR} not set (opt-in ESE corpus test)"
    root = Path(value)
    manifest = root / "manifest.json"
    if not manifest.is_file():
        # Set but wrong: fail loudly rather than skip, so a typo is noticed.
        raise pytest.UsageError(f"{ENV_VAR}={value}: no manifest.json there")
    data = json.loads(manifest.read_text(encoding="utf-8"))
    if data.get("manifest_version") != 1:
        raise pytest.UsageError(f"{manifest}: unsupported manifest_version")
    return root, data["databases"], None


ROOT, ENTRIES, SKIP_REASON = _corpus()
pytestmark = pytest.mark.skipif(SKIP_REASON is not None, reason=SKIP_REASON or "")


def _load(entry: dict[str, Any]) -> bytes:
    assert ROOT is not None
    path = ROOT / entry["file"]["path"]
    if not path.is_file():
        pytest.skip(f"{entry['file']['path']} not present (local-only file not downloaded?)")
    data = gzip.decompress(path.read_bytes()) if entry["file"].get("compressed_as") == "gzip" \
        else path.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    assert digest == entry["file"]["sha256"], (
        f"{entry['id']}: SHA-256 {digest} does not match the manifest -- wrong or changed file"
    )
    return data


def _reference(entry: dict[str, Any]) -> dict[str, int]:
    ref = entry.get("reference")
    if not ref or not ref.get("tables"):
        pytest.skip(f"{entry['id']}: no reference row counts in the manifest")
    return ref["tables"]


@pytest.mark.parametrize("entry", ENTRIES or [None], ids=[e["id"] for e in ENTRIES] or ["corpus"])
def test_live_records_per_table_match_reference(entry: dict[str, Any]) -> None:
    expected = _reference(entry)
    data = _load(entry)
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


@pytest.mark.parametrize("entry", ENTRIES or [None], ids=[e["id"] for e in ENTRIES] or ["corpus"])
def test_parser_opens_without_warning(entry: dict[str, Any]) -> None:
    expected = _reference(entry)
    data = _load(entry)
    vfs = BytesVFS(data, name=Path(entry["file"]["path"]).name.removesuffix(".gz"))
    result = EseParser().parse(vfs.root(), vfs)
    assert result.viewer_type == "table"
    meta = result.metadata
    assert "Parse warning" not in meta, f"{entry['id']}: {meta['Parse warning']}"
    assert meta["Tables"] == str(len(expected))
    assert set(result.data) - {SCHEMA_TABLE, "__db_path"} == set(expected)
    # "Records" counts deleted-flagged records too; the reference counts only live ones.
    live = sum(expected.values())
    deleted = meta["Deleted"].params["count"] if "Deleted" in meta else 0
    assert meta["Records"] == f"{live + deleted:,}", (
        f"{entry['id']}: parser shows {meta['Records']} records, expected {live:,} live "
        f"+ {deleted:,} deleted"
    )
