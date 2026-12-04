# SPDX-License-Identifier: Apache-2.0
"""Opt-in check of the ABX parser against a corpus of real-world ABX files.

Skipped unless a corpus is set: CRUSH_TEST_CORPUS at a corpus root with an
``abx/`` folder, or CRUSH_ABX_CORPUS at that folder (see crush/tests/corpus.py,
which reads the manifest and loads the files). The format is the one at
https://github.com/Gear-I/Public-Test-Data/tree/main/abx; each entry's
reference data::

    "scan": {"tokens": {"START_TAG": 4586, "ATTRIBUTE": 14165, ...}},
    "reference": {"tool": "abx2xml (Android 17 ...)",
                  "elements": 4586, "attributes": 14165,
                  "top_level_elements": 1}             # counts optional

For each listed file that is present: it must match its SHA-256; the
decoder must find as many elements, attributes and top-level elements as
Android's own abx2xml (or, for an entry without reference counts, the
manifest's token scan); and the parser must show a tree whose Show Hex
ranges (abx_parser._byte_ranges) cover every element, lie inside the file,
are rows of that tree, and put each attribute row on an ATTRIBUTE token.

    $env:CRUSH_TEST_CORPUS = "C:\\path\\to\\Public-Test-Data"
    python -m pytest crush/tests/test_abx_corpus.py -v
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from crush.core.vfs import BytesVFS
from crush.parsers.abx_decoder import ATTRIBUTE, decode_abx
from crush.parsers.abx_parser import AbxParser
from crush.tests.corpus import corpus

CORPUS = corpus("abx")
pytestmark = CORPUS.mark


def _expected(entry: dict[str, Any]) -> dict[str, int]:
    """Element, attribute and top-level counts: abx2xml's, else the scan's."""
    ref = entry.get("reference") or {}
    if ref.get("elements") is not None:
        return {k: ref[k] for k in ("elements", "attributes", "top_level_elements")}
    tokens = (entry.get("scan") or {}).get("tokens") or {}
    if "START_TAG" not in tokens:
        pytest.skip(f"{entry['id']}: no reference or scan counts in the manifest")
    return {"elements": tokens["START_TAG"], "attributes": tokens.get("ATTRIBUTE", 0)}


@CORPUS.each_entry
def test_decoder_counts_match_reference(entry: dict[str, Any]) -> None:
    expected = _expected(entry)
    decoded = decode_abx(CORPUS.load(entry))
    elements = [n for n in decoded.nodes if n.kind == "element"]
    roots = next(
        (w.params["count"] for w in decoded.warnings if w.code == "abx.multiple_roots"), 1,
    )
    got = {
        "elements": len(elements),
        "attributes": sum(len(n.attrs) for n in elements),
        "top_level_elements": roots,
    }
    diff = {k: {"reference": v, "crush": got[k]} for k, v in expected.items() if got[k] != v}
    assert not diff, f"{entry['id']}: counts differ: {diff}; warnings: {decoded.warnings}"
    assert not any(w.code == "abx.truncated" for w in decoded.warnings), decoded.warnings


def _paths(obj: Any, path: tuple[str, ...] = ()) -> set[tuple[str, ...]]:
    out = {path} if path else set()
    if isinstance(obj, dict):
        for k, v in obj.items():
            out |= _paths(v, path + (str(k),))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            out |= _paths(v, path + (str(i),))
    return out


@CORPUS.each_entry
def test_tree_has_show_hex_ranges(entry: dict[str, Any]) -> None:
    raw = CORPUS.load(entry)
    vfs = BytesVFS(raw, name=Path(entry["file"]["path"]).name)
    result = AbxParser().parse(vfs.root(), vfs)
    assert result.viewer_type == "abx"
    tree, ranges = result.data["tree"], result.data["ranges"]
    assert "error" not in tree, f"{entry['id']}: {tree['error']}"
    assert ranges, f"{entry['id']}: {result.metadata.get('Hex offsets')}"
    assert "Hex offsets" not in result.metadata, result.metadata["Hex offsets"]
    rows = _paths(tree)
    bad = []
    for path, meta in ranges.items():
        start, end = meta["byte_range"]
        if path not in rows or not 0 <= start < end <= len(raw):
            bad.append(path)
        elif len(path) >= 2 and path[-2] == "@attribs" and raw[start] & 0x0F != ATTRIBUTE:
            bad.append(path)
    assert not bad, f"{entry['id']}: {len(bad)} wrong ranges, first {bad[:5]}"
