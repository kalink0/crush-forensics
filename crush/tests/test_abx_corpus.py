# SPDX-License-Identifier: Apache-2.0
"""Opt-in check of the ABX parser against a corpus of real-world ABX files.

Skipped unless the environment variable CRUSH_ABX_CORPUS points at a corpus
folder: a ``manifest.json`` plus the files it lists, kept outside this
repository (some third-party files may not allow redistribution). The
expected format is the one at
https://github.com/Gear-I/Public-Test-Data/tree/main/abx::

    {"manifest_version": 1, "files": [{
        "id": "emu-api37-system-packages",
        "file": {"path": "files/redist/.../packages.xml",   # relative to the manifest
                 "sha256": "...", "size": 438617},
        "scan": {"tokens": {"START_TAG": 4586, "ATTRIBUTE": 14165, ...}},
        "reference": {"tool": "abx2xml (Android 17 ...)",
                      "elements": 4586, "attributes": 14165,
                      "top_level_elements": 1}             # counts optional
    }, ...]}

For each listed file that is present: it must match its SHA-256; the
decoder must find as many elements, attributes and top-level elements as
Android's own abx2xml (or, for an entry without reference counts, the
manifest's token scan); and the parser must show a tree whose Show Hex
ranges (abx_parser._byte_ranges) cover every element, lie inside the file,
are rows of that tree, and put each attribute row on an ATTRIBUTE token.

    $env:CRUSH_ABX_CORPUS = "C:\\path\\to\\Public-Test-Data\\abx"
    python -m pytest crush/tests/test_abx_corpus.py -v
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any

import pytest

from crush.core.vfs import BytesVFS
from crush.parsers.abx_decoder import ATTRIBUTE, decode_abx
from crush.parsers.abx_parser import AbxParser

ENV_VAR = "CRUSH_ABX_CORPUS"


def _corpus() -> tuple[Path | None, list[dict[str, Any]], str | None]:
    """(corpus folder, manifest entries, why the whole module is skipped)."""
    value = os.environ.get(ENV_VAR)
    if not value:
        return None, [], f"{ENV_VAR} not set (opt-in ABX corpus test)"
    root = Path(value)
    manifest = root / "manifest.json"
    if not manifest.is_file():
        # Set but wrong: fail loudly rather than skip, so a typo is noticed.
        raise pytest.UsageError(f"{ENV_VAR}={value}: no manifest.json there")
    data = json.loads(manifest.read_text(encoding="utf-8"))
    if data.get("manifest_version") != 1:
        raise pytest.UsageError(f"{manifest}: unsupported manifest_version")
    return root, data["files"], None


ROOT, ENTRIES, SKIP_REASON = _corpus()
pytestmark = pytest.mark.skipif(SKIP_REASON is not None, reason=SKIP_REASON or "")
_IDS = [e["id"] for e in ENTRIES] or ["corpus"]


def _load(entry: dict[str, Any]) -> bytes:
    assert ROOT is not None
    path = ROOT / entry["file"]["path"]
    if not path.is_file():
        pytest.skip(f"{entry['file']['path']} not present (local-only file not downloaded?)")
    data = path.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    assert digest == entry["file"]["sha256"], (
        f"{entry['id']}: SHA-256 {digest} does not match the manifest -- wrong or changed file"
    )
    return data


def _expected(entry: dict[str, Any]) -> dict[str, int]:
    """Element, attribute and top-level counts: abx2xml's, else the scan's."""
    ref = entry.get("reference") or {}
    if ref.get("elements") is not None:
        return {k: ref[k] for k in ("elements", "attributes", "top_level_elements")}
    tokens = (entry.get("scan") or {}).get("tokens") or {}
    if "START_TAG" not in tokens:
        pytest.skip(f"{entry['id']}: no reference or scan counts in the manifest")
    return {"elements": tokens["START_TAG"], "attributes": tokens.get("ATTRIBUTE", 0)}


@pytest.mark.parametrize("entry", ENTRIES or [None], ids=_IDS)
def test_decoder_counts_match_reference(entry: dict[str, Any]) -> None:
    expected = _expected(entry)
    decoded = decode_abx(_load(entry))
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


@pytest.mark.parametrize("entry", ENTRIES or [None], ids=_IDS)
def test_tree_has_show_hex_ranges(entry: dict[str, Any]) -> None:
    raw = _load(entry)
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
