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
import io
import json
import sqlite3
import sys
import tarfile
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


# -- Chromium SQLite fixture ------------------------------------------------------------

SQLITE_FIXTURE = FIX / "chromium156_sqlite.tar.gz"
SQLITE_FOLDER = "/Default/IndexedDB/http_127.0.0.1_8765"


def _parse_sqlite() -> dict[str, IndexedDBSource]:
    """Every IndexedDB SQLite file of the fixture through Crush's SQLite
    parser (the input the decoders get in the app), by database name."""
    from crush.parsers.sqlite_parser import SQLiteParser

    vfs = TarVFS(str(SQLITE_FIXTURE))
    folder = find_node(vfs, SQLITE_FOLDER)
    assert folder is not None
    out = {}
    for node in folder.children:
        if node.name.endswith(("-wal", "-shm")):
            continue
        source = SQLiteParser().parse(node, vfs).data["__indexeddb"]
        out[str(source.databases[0].name)] = source
    return out


@pytest.fixture(scope="module")
def chromium_sqlite() -> tuple[dict[str, IndexedDBSource], dict[str, Any]]:
    expected = json.loads((FIX / "chromium156_sqlite.expected.json").read_text(encoding="utf-8"))
    return _parse_sqlite(), expected


def _sqlite_records(sources: dict[str, IndexedDBSource], db: str, store: str, key: Any = None) -> list[Any]:
    out = [r for r in sources[db].records if r.store == store]
    if key is not None:
        out = [r for r in out if r.key is not None and ie.key_id(r.key.to_json()) == ie.key_id(key)]
    return out


@pytest.mark.forensic(
    category="Known-output Verification",
    subject="IndexedDB",
    desc="Every value and key Chromium 156 wrote to its SQLite backend must decode to what the page described, "
         "with no status",
)
def test_chromium_sqlite_known_output(chromium_sqlite: Any) -> None:
    sources, expected = chromium_sqlite
    _check_chromium_sqlite_known(sources, expected)


def _check_chromium_sqlite_known(sources: dict[str, IndexedDBSource], expected: dict[str, Any]) -> None:
    # crush_deleted is gone: Chromium deletes a deleted database's file.
    assert sorted(sources) == ["crush_bulk", "crush_freed", "crush_states", "crush_types"]
    current: dict[tuple[Any, Any, str], Any] = {}
    blobs: dict[tuple[str, int | None], bytes] = {}
    for name, source in sources.items():
        for e in source.external_objects:
            if e.content is not None:
                blobs[(name, e.blob_number)] = e.content
        for r in source.records:
            if r.state == "current" and r.key is not None:
                current[(r.database, r.store, ie.key_id(r.key.to_json()))] = r
    want = ie.final_state(expected)
    assert len(want) == 188
    assert set(want) <= set(current)
    counted = [k for k in current if k not in want]
    assert {k[:2] for k in counted} == {("crush_bulk", "bulk"), ("crush_freed", "freed")}
    assert len(counted) == 160 + 200

    diffs = {}
    for k, op in want.items():
        rec = current[k]
        assert rec.value is not None and rec.value.root is not None, op["label"]

        def read_blob(node: dict[str, Any], db: str = k[0]) -> bytes | None:
            return blobs.get((db, node.get("blobNumber")))

        found = ie.compare(op["value"], rec.value.root.to_json(decoder_facts=False), read_blob)
        found += [f"status {s.code}" for s in [*rec.value.statuses, *rec.statuses]]
        if found:
            diffs[op["label"]] = found
    assert diffs == {}


def test_chromium_sqlite_record_history(chromium_sqlite: Any) -> None:
    """Older record versions come from WAL frames (records are immutable
    rows: a put deletes the old row and inserts a new one)."""
    sources, expected = chromium_sqlite
    puts = [op["value"] for op in expected["operations"]
            if op.get("store") == "live" and op.get("op") == "put" and op["key"] == {"t": "string", "v": "overwritten"}]
    versions = _sqlite_records(sources, "crush_states", "live", {"t": "string", "v": "overwritten"})
    current = [r for r in versions if r.state == "current"]
    older = [r for r in versions if r.state != "current"]
    assert len(current) == 1 and {r.state for r in older} == {"wal_superseded"}
    assert ie.compare(puts[-1], current[0].value.root.to_json(decoder_facts=False)) == []
    older_values = [r.value.root.to_json(decoder_facts=False) for r in older]
    for want in puts[:-1]:
        assert any(ie.compare(want, got) == [] for got in older_values)
    assert all(r.source["wal_frames"] for r in older)

    deleted = _sqlite_records(sources, "crush_states", "live", {"t": "string", "v": "deleted"})
    assert [r.state for r in deleted] == ["wal_superseded"]
    assert deleted[0].value.root.value == "will be deleted"
    for n, text in ((1, "c1"), (2, "c2")):
        versions = _sqlite_records(sources, "crush_states", "cleared", {"t": "number", "v": str(n)})
        assert [(r.state, r.value.root.value) for r in versions] == [("wal_superseded", text)]
    # A record of the store deleted in the version upgrade.
    doomed = _sqlite_records(sources, "crush_states", "doomed")
    assert [(r.state, r.value.root.value) for r in doomed] == [("wal_superseded", "in a store that is deleted")]


@pytest.mark.forensic(
    category="Completeness",
    subject="IndexedDB",
    desc="Records deleted from an SQLite IndexedDB whose pages are on the freelist now must be listed from the "
         "WAL frames that still hold them",
)
def test_chromium_sqlite_deleted_records_on_freed_pages(chromium_sqlite: Any) -> None:
    sources, expected = chromium_sqlite
    assert {"op": "delete_range", "range": "[100, 500)"}.items() <= next(
        op for op in expected["operations"] if op.get("label") == "freed_delete").items()
    source = sources["crush_freed"]
    assert source.facts["freelist"]["pages"] == 25
    older = [r for r in source.records if r.state != "current"]
    assert sorted(float(r.key.value) for r in older) == [float(n) for n in range(100, 500)]
    assert {r.state for r in older} == {"wal_superseded"}
    assert all(r.value.root.kind == "ArrayBuffer" and len(r.value.root.value) == 200 for r in older)
    current = [r for r in source.records if r.state == "current"]
    assert sorted(float(r.key.value) for r in current) == [float(n) for n in [*range(100), *range(500, 600)]]


def test_chromium_sqlite_schema(chromium_sqlite: Any) -> None:
    sources, _ = chromium_sqlite
    states = sources["crush_states"].databases[0]
    assert states.version == 3 and states.facts["schema"] == "schema 1"
    stores = {s.name: s for s in states.stores}
    assert stores["doomed"].state == "deleted"
    assert stores["renamed_after"].former_names == ["renamed_before"]
    assert [i.name for i in stores["added_v3"].indexes] == ["idx"]
    assert "added_index" in [i.name for i in stores["live"].indexes]
    types = {s.name: s for s in sources["crush_types"].databases[0].stores}
    idx = {i.name: i for i in types["inline"].indexes}
    assert idx["by_email"].unique and not idx["by_email"].multi_entry
    assert idx["by_tag"].multi_entry
    assert idx["by_ab"].key_path.to_json() == ["a", "b"]
    assert idx["by_nested"].key_path.to_json() == "meta.score"
    assert types["auto"].auto_increment and types["auto"].key_path.kind == "none"
    assert types["auto_inline"].auto_increment and types["auto_inline"].key_path.to_json() == "id"
    assert types["auto_inline"].key_generator_current_number == 102
    assert types["compound"].key_path.to_json() == ["a", "b"]
    facts = sources["crush_types"].databases[0].facts
    assert facts["v8_data_version"]["v8"] == 16 and facts["v8_data_version"]["blink"] == 21


def test_chromium_sqlite_index_entries(chromium_sqlite: Any) -> None:
    sources, expected = chromium_sqlite
    entries = [e for e in sources["crush_types"].index_entries if e.store == "index_keys"]
    by_primary = {ie.key_id(e.primary_key.to_json()): e for e in entries}
    for op in expected["operations"]:
        if op.get("db") == "crush_types" and op.get("store") == "index_keys" and op.get("op") == "put":
            value = dict(op["value"]["props"])
            entry = by_primary[ie.key_id(op["key"])]
            assert entry.record_state == "present"
            assert ie.key_id(entry.key.to_json()) == ie.key_id(_value_as_key(value["v"]))
    # The SQLite backend deletes an index entry with its record (trigger):
    # the old "draft" entry of record 1 is gone from the current state,
    # unlike on LevelDB; older index_references rows are in the WAL history.
    indexed = [e for e in sources["crush_states"].index_entries if e.store == "indexed"]
    current = [(e.key.value, e.primary_key.value) for e in indexed if e.state == "current"]
    assert current == [("sent", 1.0)]
    history = sorted((e.key.value, e.primary_key.value, e.state, e.record_state) for e in indexed
                     if e.state != "current")
    # record 1 has a newer version ("sent", written as a new row); record 2 is deleted
    assert history == [("draft", 1.0, "wal_superseded", "stale"), ("draft", 2.0, "wal_superseded", "absent")]
    # The fixture has no -shm: only the notice that earlier states aren't verified.
    assert [s.params["issue"]["code"] for s in sources["crush_states"].statuses
            if s.code.startswith("sqlite.history")] == ["sqlite_wal.states_unverified"]


def test_chromium_sqlite_external_objects(chromium_sqlite: Any) -> None:
    sources, _ = chromium_sqlite
    source = sources["crush_types"]
    assert source.facts["blob_folder"]["status"] in ("blob_folder_not_found", "blob_folder_not_available")
    current = [e for e in source.external_objects if e.state == "current"]
    handles = [e for e in current if e.object_type == "FileSystemAccessHandle"]
    assert len(handles) == 2 and {e.file_status for e in handles} == {"no_blob_file"} and all(e.token for e in handles)
    files = [e for e in current if e not in handles]
    assert files and {e.file_status for e in files} == {"in_database"}
    assert all(e.content is not None and len(e.content) == e.size for e in files)
    # References an open page held when the browser was killed.
    assert {e.state for e in source.external_objects} == {"current", "active"}


@pytest.mark.forensic(
    category="Reproducibility",
    subject="IndexedDB",
    desc="Decoding the same Chromium SQLite IndexedDB twice must give identical databases, records and statuses",
)
def test_chromium_sqlite_reproducible() -> None:
    def dump(sources: dict[str, IndexedDBSource]) -> str:
        return json.dumps({name: s.to_json() for name, s in sorted(sources.items())}, default=str, sort_keys=True)

    assert dump(_parse_sqlite()) == dump(_parse_sqlite())


FIREFOX_FIXTURE = FIX / "firefox153esr.tar.gz"
FIREFOX_FOLDER = "/storage/default/http+++127.0.0.1+8765/idb"


def _parse_firefox() -> tuple[dict[str, IndexedDBSource], dict[str, Any]]:
    """Every Firefox IndexedDB file of the fixture through Crush's SQLite
    parser, by database name, with its files-folder store."""
    from crush.parsers.sqlite_parser import SQLiteParser

    vfs = TarVFS(str(FIREFOX_FIXTURE))
    folder = find_node(vfs, FIREFOX_FOLDER)
    assert folder is not None
    sources, stores = {}, {}
    for node in folder.children:
        if node.is_dir or not node.name.endswith(".sqlite"):
            continue
        data = SQLiteParser().parse(node, vfs).data
        source = data["__indexeddb"]
        sources[str(source.databases[0].name)] = source
        stores[str(source.databases[0].name)] = data["__indexeddb_blob_store"]
    return sources, stores


@pytest.fixture(scope="module")
def firefox() -> tuple[dict[str, IndexedDBSource], dict[str, Any], dict[str, Any]]:
    expected = json.loads((FIX / "firefox153esr.expected.json").read_text(encoding="utf-8"))
    sources, stores = _parse_firefox()
    return sources, stores, expected


@pytest.mark.forensic(
    category="Known-output Verification",
    subject="IndexedDB",
    desc="Every value and key Firefox 153 ESR wrote must decode to what the page described, with no status",
)
def test_firefox_known_output(firefox: Any) -> None:
    sources, stores, expected = firefox
    _check_firefox_known(sources, stores, expected)


def _check_firefox_known(sources: dict[str, IndexedDBSource], stores: dict[str, Any],
                         expected: dict[str, Any]) -> None:
    # crush_deleted is gone: Firefox removes a deleted database's file.
    assert sorted(sources) == ["crush_bulk", "crush_freed", "crush_states", "crush_types"]
    current: dict[tuple[Any, Any, str], Any] = {}
    for source in sources.values():
        for r in source.records:
            if r.state == "current" and r.key is not None:
                current[(r.database, r.store, ie.key_id(r.key.to_json()))] = r
    want = ie.final_state(expected)
    assert set(want) <= set(current)
    assert {k[:2] for k in current if k not in want} == {("crush_bulk", "bulk"), ("crush_freed", "freed")}

    diffs = {}
    for k, op in want.items():
        rec = current[k]
        assert rec.value is not None and rec.value.root is not None, op["label"]

        def read_blob(node: dict[str, Any], db: str = k[0]) -> bytes | None:
            path = node.get("path")
            return stores[db].read(path) if stores[db] is not None and path else None

        decoded = rec.value.root.to_json(decoder_facts=False)
        store = next(s for s in sources[k[0]].databases[0].stores if s.name == k[1])
        if store.auto_increment and store.key_path is not None and store.key_path.kind == "string":
            # Firefox writes a generated key into the stored value
            # (IDBObjectStore.cpp, offsetToKeyProp); the page wrote it without.
            written = {name for name, _ in op["value"].get("props", [])}
            if store.key_path.value not in written:
                added = [p for p in decoded["props"] if p[0] == store.key_path.value]
                assert added == [[store.key_path.value, rec.key.to_json() | {"t": "number"}]], op["label"]
                decoded["props"] = [p for p in decoded["props"] if p[0] != store.key_path.value]
        found = ie.compare(op["value"], decoded, read_blob)
        found += [f"status {s.code}" for s in [*rec.value.statuses, *rec.statuses]]
        if found:
            diffs[op["label"]] = found
    assert diffs == {}


def test_firefox_schema(firefox: Any) -> None:
    sources, _, expected = firefox
    types = sources["crush_types"].databases[0]
    assert types.origin == expected["origin"]  # stored in the database table
    assert types.facts["schema"].endswith("(user_version 26.0)")  # Firefox 153 ESR
    assert types.facts["lastVacuumTime"] in (0, None) or "usSince1970" in types.facts["lastVacuumTime"]
    states = sources["crush_states"].databases[0]
    assert states.version == 3
    stores = {s.name: s for s in states.stores}
    assert "doomed" not in stores and "renamed_after" in stores  # Firefox rewrites the tables
    assert [i.name for i in stores["added_v3"].indexes] == ["idx"]
    tstores = {s.name: s for s in types.stores}
    idx = {i.name: i for i in tstores["inline"].indexes}
    assert idx["by_email"].unique and not idx["by_email"].multi_entry
    assert idx["by_tag"].multi_entry
    assert idx["by_ab"].key_path.to_json() == ["a", "b"]
    assert idx["by_nested"].key_path.to_json() == "meta.score"
    assert tstores["auto"].auto_increment and tstores["auto"].key_path.kind == "none"
    assert tstores["auto_inline"].key_path.to_json() == "id"
    assert tstores["auto_inline"].key_generator_current_number == 102
    assert tstores["compound"].key_path.to_json() == ["a", "b"]


def test_firefox_index_entries_and_index_data_values(firefox: Any) -> None:
    """index_data / unique_index_data rows are index entries pointing at
    their record; each record's index_data_values lists the same entries
    as stored."""
    sources, _, expected = firefox
    source = sources["crush_types"]
    entries = [e for e in source.index_entries if e.store == "index_keys"]
    by_primary = {ie.key_id(e.primary_key.to_json()): e for e in entries}
    for op in expected["operations"]:
        if op.get("db") == "crush_types" and op.get("store") == "index_keys" and op.get("op") == "put":
            entry = by_primary[ie.key_id(op["key"])]
            assert entry.record_state == "present" and entry.statuses == []
            assert ie.key_id(entry.key.to_json()) == ie.key_id(_value_as_key(dict(op["value"]["props"])["v"]))
    assert {e.source["table"] for e in source.index_entries} == {"index_data", "unique_index_data"}
    rec = next(r for r in source.records if r.store == "index_keys")
    values = rec.source["indexDataValues"]
    mine = [e for e in entries if e.raw_value == rec.raw_key]
    assert sorted(v["keyRaw"] for v in values) == sorted(e.raw_key.hex() for e in mine)
    assert all(v["sortKeyRaw"] is None and "status" not in v for v in values)


def test_firefox_external_objects(firefox: Any) -> None:
    sources, stores, _ = firefox
    source = sources["crush_types"]
    assert source.facts["blob_folder"]["status"] == "blob_folder_found"
    files = [e for e in source.external_objects if e.object_type in ("Blob", "File")]
    assert files and {e.file_status for e in files} == {"found"}
    assert all(e.source["refcount"] and stores["crush_types"].read(e.path) is not None for e in files)
    named = {e.path for e in source.external_objects}
    assert all(f["path"] not in named for f in source.other_blob_files)


def test_firefox_wal_history(firefox: Any) -> None:
    """The transactions written right before the kill are in the -wal: the
    overwritten and the deleted record come back as wal_superseded versions
    with the values the page wrote."""
    sources, _, expected = firefox
    ops = {op["label"]: op for op in expected["operations"] if op.get("label", "").startswith("wal_tail")}
    history = [r for r in sources["crush_states"].records if r.state != "current"]
    by_key = {r.key.value: r for r in history}
    assert set(by_key) == {"wal_tail", "wal_deleted"}
    for key, label in (("wal_tail", "wal_tail_v1"), ("wal_deleted", "wal_tail_to_delete")):
        rec = by_key[key]
        assert rec.state == "wal_superseded" and rec.source["wal_frames"]
        assert ie.compare(ops[label]["value"], rec.value.root.to_json(decoder_facts=False)) == []
    assert sources["crush_states"].facts["walCopiesOfCurrent"]["object_data"] > 0


def test_firefox_values_stored_in_files(firefox: Any) -> None:
    """Values above dom.indexedDB.dataThreshold are files in <name>.files,
    framed Snappy; object_data.data names them by their file_ids index."""
    sources, _, _ = firefox
    large = {r.key.value: r for r in sources["crush_types"].records if r.store == "large"}
    for key in ("compressible_string", "incompressible_buffer"):
        rec = large[key]
        fact = rec.value.facts["valueInFile"]
        assert fact["flags"] == 1 and rec.raw_value is None
        ext = next(e for e in rec.external if e.position == fact["index"])
        assert ext.object_type == "StructuredClone" and ext.file_status == "found" and fact["path"] == ext.path
        assert rec.value.root is not None and rec.value.statuses == []
        assert rec.value.facts["compression"] == "snappy (framed)"


def test_firefox_freelist_candidates_and_freeblocks(firefox: Any) -> None:
    """Firefox doesn't zero freed space: the deleted crush_freed records are
    carved from the freelist (index b-tree cells, read as every WITHOUT ROWID
    table with as many fields); freeblocks lie in IndexedDB table pages."""
    sources, _, _ = firefox
    source = sources["crush_freed"]
    assert source.facts["freelist"]["carved"] > 0
    as_records = [c for c in source.carved if c.table == "object_data" and c.value is not None]
    assert as_records and all(c.value.root is not None and c.value.statuses == [] for c in as_records)
    keys = {c.key.value for c in as_records}
    current = {r.key.value for r in source.records}
    deleted = {float(n) for n in range(100, 500)}
    # deleted records, and older copies of records the b-tree moved when it shrank
    assert keys & deleted and keys - deleted <= current
    assert all(c.value.root.kind == "ArrayBuffer" for c in as_records)
    others = [c for c in source.carved if c.carved_id in {a.carved_id for a in as_records} and c.table != "object_data"]
    assert others and all(any(s.code == "sqlite.candidate_types" for s in c.statuses) for c in others)
    assert all(c.to_json()["heuristic"] for c in source.carved)
    assert source.freeblocks and {f.role for f in source.freeblocks} <= {"records", "index", "metadata", "blobs"}


WEBKIT_FIXTURE = FIX / "webkitgtk254.tar.gz"
WEBKIT_ORIGIN_FOLDER = ("/storage/Cjkqi-OLcagPoMdVm1XlFK2pcqO4fUtpn_tWG3xzwC4"
                        "/Cjkqi-OLcagPoMdVm1XlFK2pcqO4fUtpn_tWG3xzwC4")
WEBKIT_FOLDER = f"{WEBKIT_ORIGIN_FOLDER}/IndexedDB"


def _parse_webkit() -> tuple[dict[str, IndexedDBSource], dict[str, Any]]:
    """Every WebKit IndexedDB.sqlite3 of the fixture through Crush's SQLite
    parser, by database name, with its folder store."""
    from crush.parsers.sqlite_parser import SQLiteParser

    vfs = TarVFS(str(WEBKIT_FIXTURE))
    folder = find_node(vfs, WEBKIT_FOLDER)
    assert folder is not None
    sources, stores = {}, {}
    for db_folder in folder.children:
        node = next(c for c in db_folder.children if c.name == "IndexedDB.sqlite3")
        data = SQLiteParser().parse(node, vfs).data
        source = data["__indexeddb"]
        sources[str(source.databases[0].name)] = source
        stores[str(source.databases[0].name)] = data["__indexeddb_blob_store"]
    return sources, stores


@pytest.fixture(scope="module")
def webkit() -> tuple[dict[str, IndexedDBSource], dict[str, Any], dict[str, Any]]:
    expected = json.loads((FIX / "webkitgtk254.expected.json").read_text(encoding="utf-8"))
    sources, stores = _parse_webkit()
    return sources, stores, expected


def _webkit_export(exported: dict[str, Any], key: dict[str, Any]) -> list[str]:
    """WebKit stores a secret key and an EC private key as export() returns
    them (raw / PKCS#8); an EC public key as the raw point, an OKP key as its
    raw bytes and an RSA key as its components -- each of those lies inside
    the SPKI / PKCS#8 export (SerializedScriptValue.cpp, CryptoKeyClassSubtag)."""
    want = bytes.fromhex(exported["hex"])
    stored = key.get("keyData") if "keyData" in key else key.get("modulus")
    if stored is None:
        return ["no stored key material"]
    data = bytes.fromhex(stored)
    same_form = exported["format"] == "raw" or key.get("keyDataFormat") == exported["format"]
    if same_form:
        return [] if data == want else [f"{data.hex()} != {want.hex()}"]
    return [] if data in want else [f"stored {data.hex()} not inside the {exported['format']} export"]


def _webkit_normalized(value: Any) -> Any:
    """What a WebKit value stores differently from the page's description:
    a File stores no size (readFile: path, URL, type, name, date; the blob
    file's content, compared by digest, carries it); CryptoKey usages are
    stored in bit order, the page lists them in the order JS returns them
    (compared as sets)."""
    if isinstance(value, dict):
        out = {k: _webkit_normalized(v) for k, v in value.items() if not (value.get("t") == "File" and k == "size")}
        if value.get("t") == "CryptoKey" and isinstance(out.get("usages"), list):
            out["usages"] = sorted(out["usages"])
        return out
    if isinstance(value, list):
        return [_webkit_normalized(v) for v in value]
    return value


@pytest.mark.forensic(
    category="Known-output Verification",
    subject="IndexedDB",
    desc="Every value and key WebKitGTK 2.54 wrote must decode to what the page described, with no status",
)
def test_webkit_known_output(webkit: Any) -> None:
    sources, stores, expected = webkit
    _check_webkit_known(sources, stores, expected)


def _check_webkit_known(sources: dict[str, IndexedDBSource], stores: dict[str, Any],
                        expected: dict[str, Any]) -> None:
    # crush_deleted is gone: WebKit removes a deleted database's folder.
    assert sorted(sources) == ["crush_bulk", "crush_freed", "crush_states", "crush_types"]
    current: dict[tuple[Any, Any, str], Any] = {}
    for source in sources.values():
        for r in source.records:
            if r.state == "current" and r.key is not None:
                current[(r.database, r.store, ie.key_id(r.key.to_json()))] = r
    want = ie.final_state(expected)
    assert set(want) <= set(current)
    assert {k[:2] for k in current if k not in want} == {("crush_bulk", "bulk"), ("crush_freed", "freed")}

    diffs = {}
    for k, op in want.items():
        rec = current[k]
        assert rec.value is not None and rec.value.root is not None, op["label"]

        def read_blob(node: dict[str, Any], db: str = k[0]) -> bytes | None:
            path = node.get("path")
            return stores[db].read(path) if stores[db] is not None and path else None

        decoded = _webkit_normalized(rec.value.root.to_json(decoder_facts=False))
        expect = _webkit_normalized(op["value"])
        if op["label"] == "error_cause":
            # the writer stores an Error's cause as its string conversion
            # (CloneSerializer: ErrorInformation.cause is a String)
            assert decoded["cause"] == {"t": "string", "v": "[object Object]"}
            expect = {k2: v for k2, v in expect.items() if k2 != "cause"}
            decoded.pop("cause")
        if op["label"] == "map_with_props":
            # generate.js sets m.extra = "prop"; the page describes a Map
            # without properties (structured clone copies none), WebKit
            # writes them after NonMapPropertiesTag
            assert decoded.pop("props") == [["extra", {"t": "string", "v": "prop"}]]
        found = ie.compare(expect, decoded, read_blob, _webkit_export)
        found += [f"status {s.code}" for s in [*rec.value.statuses, *rec.statuses]]
        if found:
            diffs[op["label"]] = found
    assert diffs == {}


def test_webkit_schema(webkit: Any) -> None:
    sources, _, _ = webkit
    types = sources["crush_types"].databases[0]
    assert types.facts["metadataVersion"] == 2 and types.version == 1
    assert types.facts["schema"] == "ObjectStoreInfo v2, Records v3, FileSystemHandleRecords"
    states = sources["crush_states"].databases[0]
    assert states.version == 3
    stores = {s.name: s for s in states.stores}
    assert "doomed" not in stores and "renamed_after" in stores
    assert [i.name for i in stores["added_v3"].indexes] == ["idx"]
    tstores = {s.name: s for s in types.stores}
    idx = {i.name: i for i in tstores["inline"].indexes}
    assert idx["by_email"].unique and not idx["by_email"].multi_entry
    assert idx["by_tag"].multi_entry
    assert idx["by_ab"].key_path.to_json() == ["a", "b"]
    assert idx["by_nested"].key_path.to_json() == "meta.score"
    assert tstores["auto"].auto_increment and tstores["auto"].key_path.kind == "none"
    assert tstores["auto_inline"].key_path.to_json() == "id"
    # KeyGenerators holds the last generated key (101); the next one is 102
    assert tstores["auto_inline"].facts["keyGeneratorsCurrentKey"] == 101
    assert tstores["auto_inline"].key_generator_current_number == 102
    assert tstores["compound"].key_path.to_json() == ["a", "b"]
    assert {s.facts["keyPathEncoding"] for s in types.stores} == {"GVariant"}


def test_webkit_index_entries(webkit: Any) -> None:
    sources, _, expected = webkit
    source = sources["crush_types"]
    entries = [e for e in source.index_entries if e.store == "index_keys"]
    by_primary = {ie.key_id(e.primary_key.to_json()): e for e in entries}
    for op in expected["operations"]:
        if op.get("db") == "crush_types" and op.get("store") == "index_keys" and op.get("op") == "put":
            entry = by_primary[ie.key_id(op["key"])]
            assert entry.record_state == "present" and entry.statuses == []
            assert ie.key_id(entry.key.to_json()) == ie.key_id(_value_as_key(dict(op["value"]["props"])["v"]))
    records = {r.source["recordID"] for r in source.records}
    assert all(e.source["objectStoreRecordID"] in records for e in source.index_entries)


def test_webkit_external_objects(webkit: Any) -> None:
    """Blob and File values name their blob by URL: BlobRecords (by the
    record's row id) and BlobFiles lead to "<n>.blob" next to the database."""
    sources, stores, _ = webkit
    source = sources["crush_types"]
    assert source.facts["blob_folder"]["status"] == "blob_folder_found"
    files = source.external_objects
    assert len(files) == 8 and {e.file_status for e in files} == {"found"}
    assert {e.object_type for e in files} == {"Blob", "File"}
    assert all(stores["crush_types"].read(e.path) is not None for e in files)
    assert source.other_blob_files == []


def test_webkit_wal_history(webkit: Any) -> None:
    """The transactions written right before the kill are in the -wal: the
    overwritten and the deleted record come back as wal_superseded versions
    with the values the page wrote; rows equal to the current ones are only
    counted."""
    sources, _, expected = webkit
    ops = {op["label"]: op for op in expected["operations"] if op.get("label", "").startswith("wal_tail")}
    history = [r for r in sources["crush_states"].records if r.state != "current"]
    by_key = {r.key.value: r for r in history}
    assert set(by_key) == {"wal_tail", "wal_deleted"}
    for key, label in (("wal_tail", "wal_tail_v1"), ("wal_deleted", "wal_tail_to_delete")):
        rec = by_key[key]
        assert rec.state == "wal_superseded" and rec.source["wal_frames"] and rec.statuses == []
        assert ie.compare(ops[label]["value"], rec.value.root.to_json(decoder_facts=False)) == []
    assert sources["crush_states"].facts["walCopiesOfCurrent"]["Records"] > 0
    assert all(s.state == "current" for s in sources["crush_states"].databases[0].stores)


@pytest.mark.forensic(
    category="Completeness",
    subject="IndexedDB",
    desc="Records deleted from a WebKit IndexedDB whose pages are on the freelist now must be listed from the "
         "WAL frames that still hold them",
)
def test_webkit_deleted_records_on_freed_pages(webkit: Any) -> None:
    """crush_freed: 400 records deleted in one transaction. The WAL still
    holds them; the freed pages themselves are zeroed (WebKitGTK uses the
    system SQLite, built with SQLITE_SECURE_DELETE), so the freelist yields
    no rows -- the counts say so."""
    sources, _, _ = webkit
    source = sources["crush_freed"]
    older = [r for r in source.records if r.state != "current"]
    assert sorted(float(r.key.value) for r in older) == [float(n) for n in range(100, 500)]
    assert {r.state for r in older} == {"wal_superseded"}
    assert all(r.value.root.kind == "ArrayBuffer" and len(r.value.root.value) == 200 for r in older)
    current = [r for r in source.records if r.state == "current"]
    assert sorted(float(r.key.value) for r in current) == [float(n) for n in [*range(100), *range(500, 600)]]
    freelist = source.facts["freelist"]
    assert freelist["pages"] > 0 and freelist["carved"] == 0 and freelist["not_leaf"] == freelist["pages"]
    assert source.carved == []
    assert {f.role for f in source.freeblocks} <= {"records", "index", "metadata", "blobs"}


def test_webkit_origin_file(webkit: Any) -> None:
    """Every database's origin comes from the origin file two folders above
    its own folder (the page ran on http://127.0.0.1:8765, not in a frame)."""
    sources, _, _ = webkit
    for source in sources.values():
        db = source.databases[0]
        assert db.origin == "http://127.0.0.1:8765" and db.facts["topOrigin"] == "http://127.0.0.1:8765"
        assert db.facts["originFile"]["status"] == "found"
        assert db.facts["originFile"]["path"] == f"{WEBKIT_ORIGIN_FOLDER}/origin"
        assert db.facts["originFile"]["clientOrigin"] == {"protocol": "http", "host": "127.0.0.1", "port": 8765}
        assert db.statuses == []


def _origin_string(text: str | None, eight_bit: bool = True) -> bytes:
    import struct as _struct

    if text is None:
        return b"\xff\xff\xff\xff"
    if eight_bit:
        return _struct.pack("<I", len(text)) + b"\x01" + text.encode("latin-1")
    return _struct.pack("<I", len(text)) + b"\x00" + text.encode("utf-16-le")


def test_webkit_origin_file_encoding() -> None:
    """A partitioned origin (a frame of b.example inside a.example), a host
    in 16-bit characters, no port; bad and short files are statuses."""
    from crush.formats.indexeddb.webkit_sqlite import parse_origin_file

    data = (_origin_string("https") + _origin_string("a.example") + b"\x00"
            + _origin_string("https") + _origin_string("bü.example", eight_bit=False) + b"\x01\xbb\x01")
    parsed, statuses = parse_origin_file(data)
    assert statuses == [] and parsed is not None
    assert parsed["topOrigin"]["text"] == "https://a.example"
    assert parsed["clientOrigin"]["text"] == "https://bü.example:443"
    assert parse_origin_file(data[:-1])[1][0].code == "decode.truncated"
    assert parse_origin_file(data + b"\x00")[1][0].code == "decode.trailing_bytes"
    assert parse_origin_file(_origin_string("file") + _origin_string("") + b"\x00" * 2)[0] is None
    file_origin = _origin_string("file") + _origin_string("") + b"\x00"
    assert parse_origin_file(file_origin * 2)[0]["clientOrigin"]["text"] == "file://"


def _wk_info(metadata_version: str, name_raw: bytes, storage: str) -> list[Any]:
    from crush.formats.indexeddb.chromium_sqlite import SQLiteRow

    def info(key: str, value: Any, raw: bytes, stored: str) -> SQLiteRow:
        return SQLiteRow("IDBDatabaseInfo", {"key": key, "value": value, "raw": raw, "storage": stored})

    return [info("MetadataVersion", metadata_version, metadata_version.encode(), "text"),
            info("DatabaseName", name_raw.decode("latin-1") if storage == "text" else name_raw, name_raw, storage),
            info("DatabaseVersion", "1", b"1", "text"), info("MaxObjectStoreID", "1", b"1", "text")]


@pytest.mark.parametrize(("version", "raw", "storage", "name", "codes"), [
    ("1", b"db", "text", "db", []),
    ("2", "db".encode("utf-16-le"), "blob", "db", []),
    # MetadataVersion 2 with the name still in the version 1 form
    # (SQLiteIDBBackingStore.cpp, rdar://163219457): shown as stored, with a
    # status -- read as UTF-16 it would be another name
    ("2", b"test", "text", "test", ["webkit.database_name_form"]),
    ("1", "db".encode("utf-16-le"), "blob", "db", ["webkit.database_name_form"]),
])
def test_webkit_database_name_form(version: str, raw: bytes, storage: str, name: str, codes: list[str]) -> None:
    from crush.formats.indexeddb.webkit_sqlite import build_source

    db = build_source(_wk_info(version, raw, storage), "test").databases[0]
    assert db.name == name and _codes(db.statuses) == codes


@pytest.mark.parametrize(("origin", "code"), [
    ({"status": "not_found", "path": "/o/origin"}, "webkit.origin_file_not_found"),
    ({"status": "not_available", "path": "/o/origin"}, "webkit.origin_file_not_available"),
    ({"status": "unreadable", "path": "/o/origin", "detail": "I/O error"}, "webkit.origin_file_unreadable"),
    ({"status": "found", "path": "/o/origin", "data": b"\x05\x00"}, "decode.truncated"),
])
def test_webkit_origin_file_missing_is_a_status(origin: dict[str, Any], code: str) -> None:
    from crush.formats.indexeddb.webkit_sqlite import build_source

    db = build_source(_wk_info("2", "db".encode("utf-16-le"), "blob"), "test", origin=origin).databases[0]
    assert db.origin is None and _codes(db.statuses) == [code]


@pytest.mark.parametrize(("data", "expected"), [
    (b"\x00\x20" + bytes.fromhex("000000000000f03f"), {"t": "number", "v": "1"}),
    (b"\x00\x60\x01\x00\x00\x00\x61\x00", {"t": "string", "v": "a"}),
    (b"\x00\x60\x01\x00\x00\x00\x00\xd8", {"t": "string", "v": "\ud800"}),  # lone surrogate kept
    (b"\x00\x80\x02\x00\x00\x00\x00\x00\x00\x00\x00\xff", {"t": "binary", "hex": "00ff"}),
    (b"\x00\xa0\x01\x00\x00\x00\x00\x00\x00\x00\x40" + bytes(8), {"t": "array", "items": [
        {"t": "date", "v": "0", "iso": "1970-01-01T00:00:00Z"}]}),
])
def test_webkit_key_decodes(data: bytes, expected: dict[str, Any]) -> None:
    from crush.formats.indexeddb.webkit_keys import decode_webkit_key

    key, st, encoding = decode_webkit_key(data)
    assert st is None and encoding == "current" and key is not None and key.to_json() == expected


def test_webkit_key_statuses() -> None:
    from crush.formats.indexeddb.webkit_keys import decode_webkit_key

    assert decode_webkit_key(b"\x00\x21")[1].code == "decode.unknown_tag"
    assert decode_webkit_key(b"\x00\x20\x00")[1].code == "decode.truncated"
    # the reader refuses a key that leaves bytes over
    assert decode_webkit_key(b"\x00\x00\x00")[1].code == "decode.trailing_bytes"
    assert decode_webkit_key(b"\x07")[1].code == "decode.version_unsupported"
    assert decode_webkit_key(b"")[1].code == "decode.invalid"


def test_webkit_legacy_key_property_list() -> None:
    """An older key (Apple): a binary property list read through the
    KeyedDecoder fields (IDBKeyData::decode)."""
    import plistlib

    from crush.formats.indexeddb.webkit_keys import decode_webkit_key

    data = plistlib.dumps({"null": False, "type": 1, "array": [
        {"null": False, "type": 3, "string": "a"}, {"null": False, "type": 5, "number": 2.0}]},
        fmt=plistlib.FMT_BINARY)
    key, st, encoding = decode_webkit_key(data)
    assert st is None and encoding == "legacy (property list)"
    assert key is not None and key.to_json() == {"t": "array", "items": [{"t": "string", "v": "a"},
                                                                         {"t": "number", "v": "2"}]}


def test_webkit_gvariant_normal_form_only() -> None:
    from crush.formats.indexeddb.webkit_keys import GVariantError, parse_gvariant

    # {"type": <int64 1>} -- the GLib key path / legacy key encoding
    data = b"type\x00" + bytes(3) + (1).to_bytes(8, "little") + b"\x00x" + b"\x05\x13"
    assert parse_gvariant("a{sv}", data) == [["type", ("x", 1)]]
    with pytest.raises(GVariantError):  # non-zero padding is not normal form
        parse_gvariant("a{sv}", b"type\x00\x01" + data[6:])


def _wk(body: bytes, major: int = 15, minor: int = 0) -> Any:
    import struct as _struct

    from crush.formats.indexeddb.webkit import decode_ssv

    return decode_ssv(_struct.pack("<I", major | minor << 24) + body)


def test_webkit_ssv_versions_and_retry() -> None:
    assert _codes(_wk(b"\x04", major=18).statuses) == ["decode.version_unsupported"]
    assert _codes(_wk(b"\x04", major=13, minor=1).statuses) == ["decode.version_unsupported"]
    # {"a": <[] with property p = "q">} in the 12.1 array layout, stored as
    # 12.0: read as 12.0 the array ends at its first terminator and the
    # object's next name length is 0xFFFFFFFD -- it fails; the retry as 12.1
    # reads it (shouldRetryWithVersionUpgrade)
    value = (b"\x02" + b"\x01\x00\x00\x80a" + b"\x01" + bytes(4) + b"\xff\xff\xff\xff" + b"\xfd\xff\xff\xff"
             + b"\x01\x00\x00\x80p" + b"\x10\x01\x00\x00\x80q" + b"\xff\xff\xff\xff" + b"\xff\xff\xff\xff")
    res = _wk(value, major=12)
    assert res.statuses == [] and res.facts["versionRetry"] == {"stored": "12", "readAs": "12.1"}
    inner = dict(res.value.props)["a"]
    assert inner.kind == "Array" and inner.props[0][0] == "p" and inner.props[0][1].value == "q"
    assert _wk(value, major=12, minor=1).facts.get("versionRetry") is None


def test_webkit_ssv_bool_width_and_pools() -> None:
    # version 13: a boolean (here: ErrorInstance's "message is null") is 4 bytes
    err = b"\x37\x00" + b"\x01\x00\x00\x00" + bytes(8) + b"\x01\x00\x00\x00" * 3
    res = _wk(err, major=13)
    assert res.statuses == [] and res.value.kind == "Error" and "message" not in res.value.attrs
    # {"a": "x", "b": <string pool 0 = "a">, "c": <object 0>}
    obj = (b"\x02" + b"\x01\x00\x00\x80a" + b"\x10\x01\x00\x00\x80x"
           + b"\x01\x00\x00\x80b" + b"\x10\xfe\xff\xff\xff\x00"
           + b"\x01\x00\x00\x80c" + b"\x13\x00" + b"\xff\xff\xff\xff")
    res = _wk(obj)
    assert res.statuses == []
    props = dict(res.value.props)
    assert props["b"].value == "a" and props["c"].kind == "ref" and props["c"].target is res.value


def test_webkit_ssv_unsupported_and_truncated_keep_what_was_read() -> None:
    res = _wk(b"\x02\x01\x00\x00\x80a\x22")  # {"a": SharedArrayBuffer}
    assert _codes(res.statuses) == ["decode.unsupported_tag"]
    assert res.statuses[0].params["reason"] == "same_process_only"
    assert res.value.kind == "Object" and res.value.status.code == "decode.stopped_inside"
    assert _codes(_wk(b"\x14\x00").statuses) == ["decode.unsupported_tag"]  # MessagePort: transfer only
    assert _codes(_wk(b"\x13\x00").statuses) == ["decode.invalid_reference"]
    assert _codes(_wk(b"\x46").statuses) == ["decode.unknown_tag"]


def test_webkit_apple_wrapped_crypto_key_is_a_status() -> None:
    import plistlib
    import struct as _struct

    wrapped = plistlib.dumps({"version": 1, "wrappedKEK": b"k" * 40, "encryptedKey": b"e" * 20, "tag": b"t" * 16},
                             fmt=plistlib.FMT_BINARY)
    res = _wk(b"\x21" + _struct.pack("<I", len(wrapped)) + wrapped)
    assert res.statuses == [] and res.value.kind == "CryptoKey"
    assert res.value.status.code == "webkit.crypto_key_wrapped"
    assert res.value.attrs["wrappedFields"]["encryptedKey"] == b"e" * 20


@pytest.mark.parametrize(("data", "expected"), [
    (b"\x10\xbf\xf0", {"t": "number", "v": "1"}),  # trailing zero bytes cut off the stored key
    (b"\x30\x62", {"t": "string", "v": "a"}),  # last terminator cut off
    (b"\x60\xbf\xf0\x00\x00\x00\x00\x00\x00\x30\x62\x00", {"t": "array", "items": [{"t": "number", "v": "1"},
                                                                                    {"t": "string", "v": "a"}]}),
    (b"\xf0\x10\xbf\xf0", {"t": "array", "items": [{"t": "array", "items": [{"t": "array", "items": [
        {"t": "number", "v": "1"}]}]}]}),  # three arrays collapse into one byte
    (b"\x50", {"t": "array", "items": []}),
    (b"\x40\x01\x80\x00", {"t": "binary", "hex": "007f"}),  # 2-byte form; its 0 byte is no terminator
])
def test_gecko_key_decodes(data: bytes, expected: dict[str, Any]) -> None:
    from crush.formats.indexeddb.gecko_keys import decode_gecko_key

    key, st = decode_gecko_key(data)
    assert st is None and key is not None and key.to_json() == expected


def test_gecko_key_unknown_type_and_empty_are_statuses() -> None:
    from crush.formats.indexeddb.gecko_keys import decode_gecko_key

    assert decode_gecko_key(b"\x05")[1].code == "decode.unknown_tag"
    assert decode_gecko_key(b"")[1].code == "decode.invalid"


def _sm(*words: int) -> bytes:
    import struct as _struct

    return b"".join(_struct.pack("<Q", w) for w in words)


def _pair(tag: int, data: int = 0) -> int:
    return (tag << 32) | data


def test_spidermonkey_version_and_shared_memory_are_statuses() -> None:
    from crush.formats.indexeddb.spidermonkey import SCTAG_HEADER, T_SAB, decode_clone

    res = decode_clone(_sm(_pair(SCTAG_HEADER, 10 << 16)))
    assert _codes(res.statuses) == ["decode.version_unsupported"]
    res = decode_clone(_sm(_pair(SCTAG_HEADER, 9 << 16), _pair(T_SAB)))
    assert _codes(res.statuses) == ["decode.unsupported_tag"]
    assert res.statuses[0].params["reason"] == "same_process_only"


def test_spidermonkey_bad_reference_and_truncation_keep_what_was_read() -> None:
    from crush.formats.indexeddb.spidermonkey import SCTAG_HEADER, T_BACKREF, T_INT32, T_OBJECT, T_STRING, decode_clone

    # {"a": 1, "b": <reference to object 5>}
    res = decode_clone(_sm(_pair(SCTAG_HEADER, 9 << 16), _pair(T_OBJECT), _pair(T_STRING, (1 << 31) | 1),
                           ord("a"), _pair(T_INT32, 1), _pair(T_STRING, (1 << 31) | 1), ord("b"),
                           _pair(T_BACKREF, 5)))
    assert _codes(res.statuses) == ["decode.invalid_reference"]
    assert res.value.kind == "Object" and res.value.props[0][0] == "a"
    assert res.value.status.code == "decode.stopped_inside"
    res = decode_clone(_sm(_pair(SCTAG_HEADER, 9 << 16), _pair(T_OBJECT)))
    assert _codes(res.statuses) == ["decode.truncated"]


def test_spidermonkey_int32_is_signed_and_date_must_be_time_clipped() -> None:
    import struct as _struct

    from crush.formats.indexeddb.spidermonkey import SCTAG_HEADER, T_DATE, T_INT32, decode_clone

    assert decode_clone(_sm(_pair(SCTAG_HEADER, 9 << 16), _pair(T_INT32, 0xFFFFFFFF))).value.value == -1.0
    half = _struct.unpack("<Q", _struct.pack("<d", 0.5))[0]
    date = decode_clone(_sm(_pair(SCTAG_HEADER, 9 << 16), _pair(T_DATE), half)).value
    assert date.kind == "Date" and date.status.code == "value.date_not_time_clipped"


def test_carved_row_is_read_as_every_fitting_table(chromium_sqlite: Any) -> None:
    """A freelist row gets one reading per IndexedDB table its column count
    fits (records and object_stores both have 5); none is chosen."""
    from crush.formats.indexeddb.chromium_sqlite import CarvedRow, carved_candidates

    sources, _ = chromium_sqlite
    rec = next(r for r in sources["crush_states"].records if r.state == "current" and r.store == "live")
    columns = {
        "records": ["row_id", "object_store_id", "compression_type", "key", "value"],
        "object_stores": ["id", "name", "key_path", "auto_increment", "key_generator_current_number"],
        "meta": ["key", "value"],
    }
    row = CarvedRow(1, 7, [None, rec.store_id, 0, rec.raw_key, rec.raw_value], {"page": 9})
    cands = carved_candidates([row], columns)
    assert [c.table for c in cands] == ["object_stores", "records"]
    as_records = cands[1]
    assert as_records.statuses == [] and as_records.value is not None and as_records.value.statuses == []
    assert ie.key_id(as_records.key.to_json()) == ie.key_id(rec.key.to_json())
    assert as_records.fields["row_id"] == 7
    as_store = cands[0]
    assert as_store.statuses  # an int where a UTF-16 name BLOB is
    assert all(c.to_json()["heuristic"] for c in cands)
    none = carved_candidates([CarvedRow(2, 1, [1, 2, 3], {})], columns)
    assert [s.code for s in none[0].statuses] == ["sqlite.no_candidate_table"]


def test_carved_index_cell_is_read_as_without_rowid_tables_and_indexes(chromium_sqlite: Any) -> None:
    """An index b-tree cell is read as every WITHOUT ROWID table and every
    ordinary index with as many fields (an index entry is marked as such);
    a table-leaf cell never as either."""
    from crush.formats.indexeddb.chromium_sqlite import CarvedRow, carved_candidates

    sources, _ = chromium_sqlite
    entry = next(e for e in sources["crush_states"].index_entries if e.state == "current")
    columns = {
        "index_references": ["record_row_id", "index_id", "key", "object_store_id", "record_key"],
        "records": ["row_id", "object_store_id", "compression_type", "key", "value"],
    }
    record_columns = {"index_references": columns["index_references"]}  # PRIMARY KEY columns lead
    index_fields = {"index_references_by_key": ("index_references",
                                                ["object_store_id", "index_id", "key", "record_key", "record_row_id"])}
    cell = [5, entry.index_id, entry.raw_key, entry.store_id, entry.raw_value]
    cands = carved_candidates([CarvedRow(1, None, cell, {"page": 3}, "index")], columns,
                              record_columns=record_columns, index_fields=index_fields)
    assert [c.table for c in cands] == ["index_references", "index_references_by_key"]
    as_table, as_index = cands
    assert as_table.statuses == [] and as_table.fields["record_row_id"] == 5
    assert ie.key_id(as_table.key.to_json()) == ie.key_id(entry.key.to_json())
    assert as_table.decoded["primaryKey"] == entry.primary_key.to_json()
    assert [s.code for s in as_index.statuses] == ["sqlite.candidate_index_entry"]
    assert as_index.fields["object_store_id"] == 5 and as_index.source["indexOf"] == "index_references"
    as_leaf = carved_candidates([CarvedRow(2, 9, cell, {}, "table")], columns,
                                record_columns=record_columns, index_fields=index_fields)
    assert [c.table for c in as_leaf] == ["records"]


def _utf16(text: str) -> bytes:
    return text.encode("utf-16-le")


def test_sqlite_index_history_by_primary_key() -> None:
    """Older indexes rows (WITHOUT ROWID: identified by their PRIMARY KEY):
    a copy of the current row is only counted, another name of a current
    index is a former name, an index no longer current is deleted."""
    from crush.formats.indexeddb.chromium_sqlite import SQLiteRow, build_source

    def index_row(index_id: int, name: str, state: str = "current", frames: list[int] | None = None) -> SQLiteRow:
        values = {"object_store_id": 1, "id": index_id, "name": _utf16(name), "key_path": None,
                  "is_unique": 0, "multi_entry": 0}
        return SQLiteRow("indexes", values, None, state, {"wal_frames": frames or []}, (1, index_id))

    rows = [
        SQLiteRow("object_stores", {"id": 1, "name": _utf16("s"), "key_path": None, "auto_increment": 0,
                                    "key_generator_current_number": None}, 1),
        index_row(1, "by_a"),
        index_row(1, "by_a", "wal_superseded", [3]),
        index_row(1, "old_name", "wal_superseded", [2]),
        index_row(2, "gone", "wal_superseded", [4]),
        index_row(3, "pending", "wal_uncommitted", [5]),
    ]
    source = build_source(rows, "schema 1")
    store = source.databases[0].stores[0]
    by_id = {i.id: i for i in store.indexes}
    assert by_id[1].state == "current" and by_id[1].former_names == ["old_name"]
    assert by_id[2].state == "deleted" and by_id[2].facts["wal"] == {"state": "wal_superseded", "frames": [4]}
    assert by_id[3].state == "wal_uncommitted"
    assert source.facts["walCopiesOfCurrent"] == {"indexes": 1}


# -- decoders on bytes -----------------------------------------------------------------


@pytest.mark.parametrize(("data", "expected"), [
    (b"\x10\xbf\xf0\x00\x00\x00\x00\x00\x00", {"t": "number", "v": "1"}),
    (b"\x10\x40\x0f\xff\xff\xff\xff\xff\xff", {"t": "number", "v": "-1"}),
    (b"\x10\x80\x00\x00\x00\x00\x00\x00\x00", {"t": "number", "v": "0"}),
    (b"\x30\x62\x00", {"t": "string", "v": "a"}),
    (b"\x30\x80\xfc\x00", {"t": "string", "v": "ü"}),  # two-byte form
    (b"\x30\xff\xd8\x3d\xff\xde\x00\x00", {"t": "string", "v": "\U0001f600"}),  # surrogate pair, three-byte form
    (b"\x40\x00", {"t": "binary", "hex": ""}),
    (b"\x40\x09\x01\x02\x00\x00\x00\x00\x00\x00\x02", {"t": "binary", "hex": "0102"}),
    (b"\x50\x10\xbf\xf0\x00\x00\x00\x00\x00\x00\x50\x00\x00", {"t": "array", "items": [
        {"t": "number", "v": "1"}, {"t": "array", "items": []}]}),
])
def test_sortable_key_decodes(data: bytes, expected: dict[str, Any]) -> None:
    key, status = chromium_keys.decode_sortable_key(data)
    assert status is None and key is not None and key.to_json() == expected


@pytest.mark.parametrize(("data", "code"), [
    (b"\x10\x7f\xff\xff\xff\xff\xff\xff\xff", "decode.invalid"),  # -0 (the writer stores +0)
    (b"\x30\x80\x41\x00", "decode.invalid"),  # a two-byte char that fits one byte
    (b"\x40\x09\x01\x02\x00\x00\x00\x00\x00\x01\x02", "decode.invalid"),  # padding not zero
    (b"\x30\x62\x00\x00", "decode.trailing_bytes"),
    (b"\x50\x10\xbf\xf0\x00\x00\x00\x00\x00\x00", "decode.invalid"),  # array without its end
    (b"\x60", "decode.unknown_tag"),
    (b"\x10\x80", "decode.truncated"),
    (b"", "decode.invalid"),
])
def test_sortable_key_rejects_what_the_writer_never_writes(data: bytes, code: str) -> None:
    key, status = chromium_keys.decode_sortable_key(data)
    assert key is None and status is not None and status.code == code


def test_sqlite_key_path() -> None:
    assert chromium_keys.decode_sqlite_key_path(None)[0].kind == "none"
    assert chromium_keys.decode_sqlite_key_path(b"")[0].to_json() == ""
    assert chromium_keys.decode_sqlite_key_path("id".encode("utf-16-le"))[0].to_json() == "id"
    assert chromium_keys.decode_sqlite_key_path("a b".encode("utf-16-le"))[0].to_json() == ["a", "b"]
    assert chromium_keys.decode_sqlite_key_path(b"\x00")[1].code == "decode.invalid"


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


# -- read_sqlite: the package reads an SQLite IndexedDB file itself ----------------------
#
# Only crush.formats.indexeddb reads the files here; the decompressors are the
# vendored ones an embedding tool would pass the same way.


def _snappy(data: bytes) -> bytes:
    from crush.third_party.ccl_simplesnappy import ccl_simplesnappy

    return ccl_simplesnappy.decompress(io.BytesIO(data))


def _framed_snappy(data: bytes) -> bytes:
    from crush.third_party.ccl_simplesnappy import ccl_simplesnappy

    out = io.BytesIO()
    ccl_simplesnappy.decompress_framed(io.BytesIO(data), out, mozilla_mode=True)
    return out.getvalue()


def _zstd(data: bytes) -> bytes:
    try:
        from compression import zstd  # type: ignore[import-not-found]
    except ImportError:
        from backports import zstd
    return bytes(zstd.decompress(data))


@pytest.fixture(scope="module")
def unpacked(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """The three SQLite fixtures unpacked under a path with a space."""
    root = tmp_path_factory.mktemp("read_sqlite") / "evidence folder"
    for name in ("chromium156_sqlite", "firefox153esr", "webkitgtk254"):
        with tarfile.open(FIX / f"{name}.tar.gz") as tar:
            tar.extractall(root / name, filter="data")
    return root


def _idb_files(unpacked: Path, backend: str) -> list[Path]:
    if backend == "chromium":
        folder = unpacked / "chromium156_sqlite" / SQLITE_FOLDER.lstrip("/")
        return sorted(p for p in folder.iterdir() if not p.name.endswith(("-wal", "-shm")))
    if backend == "firefox":
        return sorted((unpacked / "firefox153esr" / FIREFOX_FOLDER.lstrip("/")).glob("*.sqlite"))
    return sorted((unpacked / "webkitgtk254").rglob("IndexedDB.sqlite3"))


_DECOMPRESSORS: dict[str, dict[str, Any]] = {
    "chromium": {"snappy": _snappy, "zstd": _zstd},
    "firefox": {"snappy": _snappy, "framed_snappy": _framed_snappy},
    "webkit": {},
}
_EXPECTED = {"chromium": "chromium156_sqlite", "firefox": "firefox153esr", "webkit": "webkitgtk254"}


def _by_path(unpacked: Path, backend: str, **kwargs: Any) -> dict[str, Any]:
    from crush.formats.indexeddb import read_sqlite

    reads = [read_sqlite(p, **{**_DECOMPRESSORS[backend], **kwargs}) for p in _idb_files(unpacked, backend)]
    assert all(r.source is not None for r in reads), [r.status for r in reads]
    return {str(r.source.databases[0].name): r for r in reads}


def _copy_with_wal(path: Path, dest: Path) -> sqlite3.Connection:
    """The file and its -wal copied into *dest* (same name), opened read-only."""
    import shutil

    dest.mkdir(parents=True)
    shutil.copyfile(path, dest / path.name)
    wal = Path(f"{path}-wal")
    if wal.is_file():
        shutil.copyfile(wal, dest / wal.name)
    return sqlite3.connect(f"{(dest / path.name).absolute().as_uri()}?mode=ro", uri=True)


def _known(backend: str, reads: dict[str, Any], expected: dict[str, Any]) -> None:
    sources = {name: r.source for name, r in reads.items()}
    stores = {name: r.files for name, r in reads.items()}
    if backend == "chromium":
        _check_chromium_sqlite_known(sources, expected)
    elif backend == "firefox":
        _check_firefox_known(sources, stores, expected)
    else:
        _check_webkit_known(sources, stores, expected)


@pytest.mark.forensic(
    category="Known-output Verification",
    subject="IndexedDB",
    desc="read_sqlite on its own (by path and by connection) must decode every value and key the browser wrote "
         "to its SQLite IndexedDB to what the page described, with no status",
)
@pytest.mark.parametrize("backend", ["chromium", "firefox", "webkit"])
def test_read_sqlite_known_output(unpacked: Path, tmp_path: Path, backend: str) -> None:
    from crush.formats.indexeddb import DirectoryStore, read_sqlite
    from crush.formats.indexeddb.sqlite_file import files_folder_name, legacy_blob_folder_name

    expected = json.loads((FIX / f"{_EXPECTED[backend]}.expected.json").read_text(encoding="utf-8"))
    by_path = _by_path(unpacked, backend)
    assert {r.opened for r in by_path.values()} == {"copy"}
    assert {r.status.code for r in by_path.values()} == {"detected"}
    _known(backend, by_path, expected)

    by_connection = {}
    for i, path in enumerate(_idb_files(unpacked, backend)):
        conn = _copy_with_wal(path, tmp_path / str(i))
        try:
            if backend == "webkit":
                origin = (path.parent.parent.parent / "origin").read_bytes()
                read = read_sqlite(conn, files=DirectoryStore(path.parent, recursive=False), origin=origin)
            else:
                name = files_folder_name(path.name) if backend == "firefox" else legacy_blob_folder_name(path.name)
                folder = path.parent / str(name)
                read = read_sqlite(conn, files=DirectoryStore(folder) if folder.is_dir() else None,
                                   **_DECOMPRESSORS[backend])
        finally:
            conn.close()
        assert read.opened == "connection" and read.wal_size is None
        by_connection[str(read.source.databases[0].name)] = read
    _known(backend, by_connection, expected)

    # The same model either way; only where the folder and the origin file
    # are known to be differs (passed in: no path).
    for name, read in by_path.items():
        a, b = read.source.to_json(), by_connection[name].source.to_json()
        for model in (a, b):
            model["facts"].pop("blob_folder")
            for db in model["databases"]:
                db["facts"].get("originFile", {}).pop("path", None)
        assert a == b, name


@pytest.mark.forensic(
    category="Source Immutability",
    subject="IndexedDB",
    desc="read_sqlite must read a path from a temporary copy with its -wal applied and write nothing next to the "
         "file",
)
def test_read_sqlite_reads_a_copy_with_the_wal_applied(unpacked: Path) -> None:
    from crush.formats.indexeddb import read_sqlite

    folder = unpacked / "chromium156_sqlite" / SQLITE_FOLDER.lstrip("/")
    before = sorted((p.name, p.stat().st_size, p.stat().st_mtime_ns) for p in folder.iterdir())
    reads = _by_path(unpacked, "chromium")
    assert sorted((p.name, p.stat().st_size, p.stat().st_mtime_ns) for p in folder.iterdir()) == before
    for path in _idb_files(unpacked, "chromium"):
        assert any(r.wal_size == Path(f"{path}-wal").stat().st_size for r in reads.values())
        # The main file alone holds no IndexedDB schema yet (Chromium was
        # killed before a checkpoint): only the -wal makes it a database.
        conn = sqlite3.connect(f"{path.absolute().as_uri()}?mode=ro&immutable=1", uri=True)
        try:
            alone = read_sqlite(conn)
        finally:
            conn.close()
        assert alone.source is None and alone.status.code == "detect.none"
    assert sorted((p.name, p.stat().st_size, p.stat().st_mtime_ns) for p in folder.iterdir()) == before


def test_read_sqlite_without_snappy_keeps_values_raw(unpacked: Path) -> None:
    """Firefox stores every value Snappy-compressed: without a decompressor
    each one stays undecoded with compression.unavailable, raw bytes kept."""
    reads = _by_path(unpacked, "firefox", snappy=None, framed_snappy=None)
    records = [r for r in reads["crush_types"].source.records if r.state == "current"]
    in_db = [r for r in records if r.raw_value is not None]
    assert in_db and all(r.value is not None and r.value.root is None for r in in_db)
    assert all([s.to_json() for s in r.value.statuses] == [{"code": "compression.unavailable",
                                                           "params": {"method": "snappy"}}] for r in in_db)
    in_files = [r for r in records if r.store == "large" and r.raw_value is None]
    assert len(in_files) == 2 and all(r.value.root is None for r in in_files)
    assert all(any(s.code == "compression.unavailable" for s in r.value.statuses) for r in in_files)


def test_read_sqlite_folder_status(unpacked: Path) -> None:
    """The files folder next to the file is found; without one, its files
    are not_found; a connection without a folder makes them not_available."""
    from crush.formats.indexeddb import read_sqlite

    reads = _by_path(unpacked, "firefox")
    types = reads["crush_types"]
    folder = unpacked / "firefox153esr" / FIREFOX_FOLDER.lstrip("/") / "50264798csreupsyht_.files"
    assert types.source.facts["blob_folder"] == {"status": "blob_folder_found_on_disk", "path": str(folder)}
    files = [e for e in types.source.external_objects if e.object_type in ("Blob", "File")]
    assert files and {e.file_status for e in files} == {"found"}
    assert all(types.files.read(e.path) is not None for e in files)
    assert reads["crush_states"].source.facts["blob_folder"]["status"] == "blob_folder_not_on_disk"
    chromium = _by_path(unpacked, "chromium")["crush_types"]
    assert chromium.source.facts["blob_folder"]["status"] == "blob_folder_not_on_disk"

    conn = sqlite3.connect(f"{(folder.parent / '50264798csreupsyht_.sqlite').absolute().as_uri()}"
                           "?mode=ro&immutable=1", uri=True)  # its -wal is empty
    try:
        read = read_sqlite(conn, snappy=_snappy, framed_snappy=_framed_snappy)
    finally:
        conn.close()
    assert read.source.facts["blob_folder"] == {"status": "blob_folder_not_available", "path": ""}
    assert read.files is None
    assert {e.file_status for e in read.source.external_objects} == {"not_available"}
    in_files = [r for r in read.source.records if r.store == "large" and r.raw_value is None]
    assert len(in_files) == 2
    assert all(r.value.root is None and any(s.code == "external.unavailable" for s in r.value.statuses)
               for r in in_files)


def test_read_sqlite_webkit_origin(unpacked: Path, tmp_path: Path) -> None:
    """A path's origin file is read from disk; a connection without the
    origin bytes says the origin file isn't available."""
    from crush.formats.indexeddb import read_sqlite

    for read in _by_path(unpacked, "webkit").values():
        assert read.source.databases[0].origin == "http://127.0.0.1:8765"
    path = _idb_files(unpacked, "webkit")[0]
    conn = _copy_with_wal(path, tmp_path / "db")
    try:
        read = read_sqlite(conn)
    finally:
        conn.close()
    db = read.source.databases[0]
    assert db.origin is None
    assert [s.to_json() for s in db.statuses] == [{"code": "webkit.origin_file_not_available", "params": {"path": ""}}]


def test_read_sqlite_not_indexeddb_and_not_sqlite() -> None:
    from crush.formats.indexeddb import read_sqlite

    other = read_sqlite(FIX.parent / "minimal.sqlite")
    assert other.source is None and other.status.code == "detect.none"
    text = read_sqlite(FIX / "README.md")
    assert text.source is None and text.status.code == "sqlite.unreadable" and text.status.params["detail"]
    missing = read_sqlite(FIX / "no such file.sqlite")
    assert missing.source is None and missing.status.code == "sqlite.unreadable"


# -- package boundary ------------------------------------------------------------------


def test_formats_package_imports_no_crush_internals_and_no_qt() -> None:
    """crush/formats/indexeddb/ stands alone: standard library and its own
    package only (test_formats_boundary.py checks every package's boundary)."""
    allowed_prefixes = ("crush.formats.indexeddb",)
    stdlib = set(sys.stdlib_module_names) | {"compression"}  # compression: standard library from Python 3.14
    bad = []
    for path in sorted((PACKAGE / "indexeddb").rglob("*.py")):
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
                if top in stdlib and top != "crush":
                    continue
                bad.append(f"{path.relative_to(PACKAGE)}: {name}")
    assert bad == []
