# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""The IndexedDB decoders (crush/formats/indexeddb/), without Qt.

Expected values come from what the generator page described before writing
(crush/tests/fixtures/indexeddb/*.expected.json, see the README there for the
coverage matrix), never from these decoders. The LevelDB records are read
with Crush's LevelDB parser, the input the decoders get in the app.
"""
from __future__ import annotations

import ast
import json
import sys
from pathlib import Path
from typing import Any

import pytest

from crush.core.vfs import TarVFS, find_node
from crush.formats.indexeddb import blink, chromium_keys, dates, v8
from crush.formats.indexeddb.model import IndexedDBSource
from crush.parsers.leveldb_parser import LeveldbParser
from crush.tests import indexeddb_expected as ie

FIX = Path(__file__).parent / "fixtures" / "indexeddb"
LEVELDB_FIXTURE = FIX / "chromium156_leveldb.tar.gz"
LEVELDB_PATH = "/Default/IndexedDB/http_127.0.0.1_8765.indexeddb.leveldb"
PACKAGE = Path(__file__).resolve().parents[1] / "formats"


def _parse_leveldb() -> dict[str, Any]:
    vfs = TarVFS(str(LEVELDB_FIXTURE))
    node = find_node(vfs, LEVELDB_PATH)
    assert node is not None
    return LeveldbParser().parse(node, vfs).data


@pytest.fixture(scope="module")
def chromium() -> tuple[IndexedDBSource, Any, dict[str, Any]]:
    data = _parse_leveldb()
    expected = json.loads((FIX / "chromium156_leveldb.expected.json").read_text(encoding="utf-8"))
    return data["__indexeddb"], data["__indexeddb_blob_store"], expected


def _records(source: IndexedDBSource, db: str, store: str, key: Any = None) -> list[Any]:
    out = [r for r in source.records if r.database == db and r.store == store]
    if key is not None:
        out = [r for r in out if r.key is not None and ie.key_id(r.key.to_json()) == ie.key_id(key)]
    return sorted(out, key=lambda r: r.source.get("seq") or 0)


# -- Chromium LevelDB fixture ---------------------------------------------------------


@pytest.mark.forensic(
    category="Known-output Verification",
    subject="IndexedDB",
    desc="Every value and key Chromium 156 wrote must decode to what the page described, with no status",
)
def test_chromium_leveldb_known_output(chromium: Any) -> None:
    source, store, expected = chromium
    current: dict[tuple[Any, Any, str], Any] = {}
    for r in source.records:
        if r.state == "current" and r.key is not None:
            current[(r.database, r.store, ie.key_id(r.key.to_json()))] = r
    want = ie.final_state(expected)
    assert len(want) == 188
    assert set(want) <= set(current)
    bulk = [k for k in current if k not in want]
    assert {k[:2] for k in bulk} == {("crush_bulk", "bulk")} and len(bulk) == 160

    def read_blob(node: dict[str, Any]) -> bytes | None:
        return store.read(node["path"]) if node.get("path") else None

    diffs = {}
    for k, op in want.items():
        rec = current[k]
        assert rec.value is not None, op["label"]
        found = ie.compare(op["value"], rec.value.root.to_json(decoder_facts=False), read_blob)
        found += [f"status {s.code}" for s in [*rec.value.statuses, *rec.statuses]]
        if found:
            diffs[op["label"]] = found
    assert diffs == {}


def test_compare_reports_a_changed_value(chromium: Any) -> None:
    """The comparison itself: a changed number, a reference to the wrong
    object and an unknown extra field are all reported."""
    assert ie.compare({"t": "number", "v": "1"}, {"t": "number", "v": "2"})
    e = {"id": 0, "t": "Object", "props": [["a", {"id": 1, "t": "Object", "props": []}], ["b", {"t": "ref", "id": 1}]]}
    d = {"id": 0, "t": "Object", "props": [["a", {"id": 1, "t": "Object", "props": []}], ["b", {"t": "ref", "id": 0}]]}
    assert ie.compare(e, d)
    assert ie.compare({"t": "RegExp", "source": "a", "flags": ""},
                      {"t": "RegExp", "source": "a", "flags": "", "flagBits": 0, "other": 1})


def test_chromium_leveldb_record_history(chromium: Any) -> None:
    source, _, expected = chromium
    puts = [op["value"] for op in expected["operations"]
            if op.get("store") == "live" and op.get("op") == "put" and op["key"] == {"t": "string", "v": "overwritten"}]
    versions = _records(source, "crush_states", "live", {"t": "string", "v": "overwritten"})
    assert [r.state for r in versions] == ["superseded"] * (len(puts) - 1) + ["current"]
    for want, rec in zip(puts, versions):
        assert ie.compare(want, rec.value.root.to_json(decoder_facts=False)) == []

    deleted = _records(source, "crush_states", "live", {"t": "string", "v": "deleted"})
    assert deleted[-1].state == "deletion_marker" and deleted[-1].value is None
    assert [r.state for r in deleted[:-1]] == ["superseded"] * (len(deleted) - 1) and deleted[:-1]

    # clear() then one put: the cleared values stay as superseded versions
    # behind a deletion marker each.
    for n, text in ((1, "c1"), (2, "c2")):
        versions = _records(source, "crush_states", "cleared", {"t": "number", "v": str(n)})
        assert [r.state for r in versions] == ["superseded", "deletion_marker"]
        assert versions[0].value.root.value == text
    after = _records(source, "crush_states", "cleared", {"t": "number", "v": "3"})
    assert [r.state for r in after] == ["current"]


def test_chromium_leveldb_schema_changes(chromium: Any) -> None:
    source, _, _ = chromium
    dbs = {d.name: d for d in source.databases}
    assert dbs["crush_deleted"].state == "deleted"
    states = dbs["crush_states"]
    assert states.version == 3
    stores = {s.name: s for s in states.stores}
    assert stores["doomed"].state == "deleted"
    assert stores["renamed_after"].former_names == ["renamed_before"]
    assert [i.name for i in stores["added_v3"].indexes] == ["idx"]
    assert "added_index" in [i.name for i in stores["live"].indexes]
    inline = {s.name: s for s in dbs["crush_types"].stores}["inline"]
    idx = {i.name: i for i in inline.indexes}
    assert idx["by_email"].unique and not idx["by_email"].multi_entry
    assert idx["by_tag"].multi_entry
    assert idx["by_ab"].key_path.to_json() == ["a", "b"]
    assert idx["by_nested"].key_path.to_json() == "meta.score"
    auto = {s.name: s for s in dbs["crush_types"].stores}
    assert auto["auto"].auto_increment and auto["auto"].key_path.kind == "none"
    assert auto["auto_inline"].auto_increment and auto["auto_inline"].key_path.to_json() == "id"
    assert auto["compound"].key_path.to_json() == ["a", "b"]


def test_chromium_leveldb_index_entries(chromium: Any) -> None:
    source, _, expected = chromium
    entries = [e for e in source.index_entries if e.store == "index_keys" and e.state == "current"]
    by_primary = {ie.key_id(e.primary_key.to_json()): e for e in entries}
    for op in expected["operations"]:
        if op.get("store") == "index_keys" and op.get("op") == "put":
            value = dict(op["value"]["props"])
            entry = by_primary[ie.key_id(op["key"])]
            assert entry.record_state == "present"
            assert ie.key_id(entry.key.to_json()) == ie.key_id(_value_as_key(value["v"]))
    indexed = [e for e in source.index_entries if e.store == "indexed" and e.state == "current"]
    assert "stale" in {e.record_state for e in indexed}
    assert "present" in {e.record_state for e in indexed}


def _value_as_key(v: dict[str, Any]) -> dict[str, Any]:
    """An index value of the page (a JS value) as the key it becomes."""
    t = v["t"]
    if t == "Date":
        return {"t": "date", "v": v["v"]}
    if t == "ArrayBuffer":
        return {"t": "binary", "hex": v["hex"]}
    if t == "Array":
        return {"t": "array", "items": [_value_as_key(x) for _, x in v["items"]]}
    return {"t": t, "v": v["v"]}


def test_chromium_leveldb_external_objects(chromium: Any) -> None:
    source, store, _ = chromium
    assert source.facts["blob_folder"]["status"] == "blob_folder_found"
    current = [e for e in source.external_objects if e.state == "current"]
    handles = [e for e in current if e.object_type == "FileSystemAccessHandle"]
    assert len(handles) == 2
    assert {e.file_status for e in handles} == {"no_blob_file"} and all(e.token for e in handles)
    current = [e for e in current if e not in handles]
    assert current and {e.file_status for e in current} == {"found"}
    for e in current:
        assert e.file_size == e.size or e.object_type == "Blob" and e.mime_type == (
            "application/vnd.blink-idb-value-wrapper")
        assert store.read(e.path) is not None
    referenced = {e.path for e in source.external_objects}
    assert {f["path"] for f in source.other_blob_files}.isdisjoint(referenced)


def test_chromium_leveldb_compressed_and_wrapped_values(chromium: Any) -> None:
    source, _, _ = chromium
    large = {r.key.value: r for r in _records(source, "crush_types", "large") if r.state == "current"}
    snappy = large["compressible_string"].value
    assert snappy.decompressed and len(snappy.decompressed) > len(large["compressible_string"].raw_value)
    wrapped = large["incompressible_buffer"]
    assert wrapped.value.statuses == [] and wrapped.external
    assert wrapped.external[0].mime_type == "application/vnd.blink-idb-value-wrapper"
    # RAW stays the stored bytes: version varint + the wrapper, not the blob
    # file's content.
    assert wrapped.raw_value[1:4] == b"\xff\x11\x01"


@pytest.mark.forensic(
    category="Reproducibility",
    subject="IndexedDB",
    desc="Decoding the same IndexedDB LevelDB twice must give identical databases, records and statuses",
)
def test_chromium_leveldb_reproducible() -> None:
    def dump(source: IndexedDBSource) -> str:
        return json.dumps([
            [(d.name, d.state, d.version, [(s.name, s.state) for s in d.stores]) for d in source.databases],
            [(r.raw_key.hex(), r.state, r.source.get("seq"),
              r.value.root.to_json(decoder_facts=True) if r.value and r.value.root else None,
              [s.to_json() for s in r.statuses]) for r in source.records],
            [(e.raw_key.hex(), e.state, e.record_state) for e in source.index_entries],
        ], default=str, sort_keys=True)

    assert dump(_parse_leveldb()["__indexeddb"]) == dump(_parse_leveldb()["__indexeddb"])


# -- decoders on bytes -----------------------------------------------------------------


def _v8(body: bytes, version: int = 15) -> v8.V8Result:
    data = bytes([0xFF, version]) + body
    return v8.V8Decoder(data).decode()


def _codes(statuses: list[Any]) -> list[str]:
    return [s.code for s in statuses]


def test_v8_hole_is_an_absent_index() -> None:
    res = _v8(b"A\x03I\x02-I\x06$\x00\x03")
    assert res.statuses == []
    arr = res.value
    assert arr.attrs["length"] == 3 and arr.attrs["holes"] == 1
    assert [(i, x.value) for i, x in arr.items] == [(0, 1), (2, 3)]


@pytest.mark.parametrize(("bitfield", "expected"), [(0x10, 2**63), (0x11, -(2**63))])
def test_v8_bigint_sign_is_a_separate_bit(bitfield: int, expected: int) -> None:
    res = _v8(bytes([ord("Z"), bitfield]) + b"\x00" * 7 + b"\x80")
    assert res.statuses == [] and res.value.value == expected


def test_v8_regexp_flags_as_letters() -> None:
    # flags d g i m s u y = bits 7, 0, 1, 2, 5, 4, 3
    bits = (1 << 7) | 1 | 2 | 4 | 32 | 16 | 8
    res = _v8(b'R"\x01a' + bytes([bits | 0x80, bits >> 7]))
    assert res.statuses == [] and res.value.attrs["flags"] == "dgimsuy"


def test_v8_truncated_value_keeps_what_was_read() -> None:
    res = _v8(b'o"\x01a')
    assert _codes(res.statuses) == ["decode.truncated"]
    assert res.value.kind == "Object"
    assert res.value.status is not None and res.value.status.code == "decode.stopped_inside"
    assert res.value.stopped is not None and res.value.stopped.kind == "undecoded"


def test_v8_unknown_and_transfer_only_tags_are_named() -> None:
    assert _codes(_v8(b"\x01").statuses) == ["decode.unknown_tag"]
    shared = _v8(b"u\x00").statuses
    assert _codes(shared) == ["decode.unsupported_tag"] and shared[0].params["reason"] == "transfer_only"


def test_v8_deep_nesting_is_a_status_not_a_crash() -> None:
    depth = sys.getrecursionlimit() * 2
    res = _v8(b"A\x01" * depth)
    assert "decode.nesting_too_deep" in _codes(res.statuses)


def test_v8_version_above_supported() -> None:
    assert _codes(_v8(b"_", version=17).statuses) == ["decode.version_unsupported"]


def test_blink_version_above_supported() -> None:
    res = blink.decode_ssv(b"\xff\x16\xff\x0f_")
    assert "decode.version_unsupported" in _codes(res.statuses)


def test_blink_wrapped_value_without_its_blob_names_the_external_object() -> None:
    res = blink.decode_ssv(b"\xff\x11\x01\x90\x4e\x00")
    assert res.value is None
    assert res.external == (0, 10000)  # (index, size)


def test_blink_snappy_without_decompressor_is_a_status() -> None:
    res = blink.decode_ssv(b"\xff\x11\x02\x01\x00_")
    assert res.value is None and res.statuses and res.statuses[0].code.startswith("compression.")


def test_chromium_key_lone_surrogate_kept() -> None:
    key, status, end = chromium_keys.decode_key_bytes(b"\x01\x01\xd8\x00")
    assert status is None and end == 4
    assert key is not None and key.kind == "string" and key.value == "\ud800"


def test_chromium_key_truncated_is_a_status() -> None:
    key, status, _ = chromium_keys.decode_key_bytes(b"\x01\x05\x00")
    assert key is None and status is not None and status.code == "decode.truncated"


def test_dates_keep_invalid_and_out_of_range_as_status() -> None:
    assert dates.js_ms_to_iso(0.0) == ("1970-01-01T00:00:00Z", None)
    iso, status = dates.js_ms_to_iso(float("nan"))
    assert iso is None and status is not None and status.code == "value.invalid_date"
    iso, status = dates.js_ms_to_iso(8.64e15)
    assert iso is None and status is not None and status.code == "value.date_out_of_range"
    assert dates.js_ms_to_iso(-8.64e15)[0] is None


# -- package boundary ------------------------------------------------------------------


def test_formats_package_imports_no_crush_internals_and_no_qt() -> None:
    """crush/formats/ stands alone: standard library and crush.formats only."""
    allowed_prefixes = ("crush.formats",)
    bad = []
    for path in sorted(PACKAGE.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            names: list[str] = []
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom):
                if node.level:
                    continue
                names = [node.module or ""]
            for name in names:
                top = name.split(".")[0]
                if name.startswith(allowed_prefixes):
                    continue
                if top in sys.stdlib_module_names and top != "crush":
                    continue
                bad.append(f"{path.relative_to(PACKAGE)}: {name}")
    assert bad == []
