#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Dev-only: compare Crush's IndexedDB decoders with dfindexeddb and CCL.

Not used by Crush or its tests, and neither library is a dependency of
Crush. They're installed from pinned commits into a folder of their own:

    python scripts/compare_indexeddb_decoders.py --print-install DIR
    (run the printed pip command)
    python scripts/compare_indexeddb_decoders.py --refs DIR FIXTURE_OR_FOLDER

FIXTURE_OR_FOLDER: a fixture archive from crush/tests/fixtures/indexeddb/
(*.tar.gz, extracted to a temporary folder), a Chromium IndexedDB LevelDB
folder (*.indexeddb.leveldb, with its .blob folder next to it), a folder
holding Chromium SQLite or Firefox IndexedDB files (with their -wal
files), or a folder with WebKit IndexedDB.sqlite3 files anywhere below it.
A folder is copied to a temporary folder first (with a LevelDB folder's
.blob folder) and only the copy is opened, by Crush and the references.

LevelDB: every record version (LevelDB user key + sequence number) Crush
decodes is looked up in each reference. SQLite: every current record (file +
records.row_id; dfindexeddb reads no WAL history). The values are compared
after reducing them to plain Python values. Per record: same / differs (first differing
path) / the reference raised / the reference doesn't list it. Host objects
(Blob, CryptoKey, DOM types ...) are only checked for "decoded at all".
The differences are expected ones where the coverage matrix in
crush/tests/fixtures/indexeddb/README.md lists the reference as F or U.

Backends: Chromium LevelDB (dfindexeddb and CCL), Chromium SQLite,
Firefox and WebKit (dfindexeddb; every current record by file, object
store and raw key).
"""
from __future__ import annotations

import argparse
import contextlib
import dataclasses
import datetime
import enum
import io
import math
import re
import shutil
import struct
import sys
import tarfile
import tempfile
from collections import Counter
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]

# The one place the reference versions are pinned.
REFERENCES = {
    "dfindexeddb": "https://codeload.github.com/google/dfindexeddb/tar.gz/b65ff9bd6dedb61e7b288e1bdadf68ef6b1f56bb",
    "ccl_chromium_reader": (
        "https://codeload.github.com/cclgroupltd/ccl_chromium_reader/tar.gz/ba41fda2cb9332bf4d94fd96294b3e4b34f2d9ec"),
    "ccl_simplesnappy": (
        "https://codeload.github.com/cclgroupltd/ccl_simplesnappy/tar.gz/3d085230baa8c46cf2090ebba29bf6e8eab31087"),
    "python-snappy": "python-snappy==0.7.3",
    "cramjam": "cramjam==2.11.0",
    "zstd": "zstd==1.5.7.2",  # dfindexeddb imports it for every LevelDB table
}

RecordId = tuple[bytes, int | None]  # LevelDB user key, sequence number
EPOCH = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)
SHOW = 160  # characters of a differing value printed in the report (marked with …)


class _Mark(str):
    """A marker value no decoded value can equal by accident."""


UNDEFINED = _Mark("<undefined>")
HOLE = _Mark("<hole>")
CYCLE = _Mark("<cycle>")


@dataclasses.dataclass(frozen=True)
class DateMs:
    ms: float


@dataclasses.dataclass(frozen=True)
class SetOf:
    items: tuple[str, ...]


@dataclasses.dataclass(frozen=True)
class Host:
    kind: str


# Typed arrays are compared by their elements: struct format per Crush kind
# and per V8 ArrayBufferViewTag (value-serializer.cc).
KIND_FORMAT = {
    "Int8Array": "b", "Uint8Array": "B", "Uint8ClampedArray": "B", "Int16Array": "h", "Uint16Array": "H",
    "Int32Array": "i", "Uint32Array": "I", "Float16Array": "e", "Float32Array": "f", "Float64Array": "d",
    "BigInt64Array": "q", "BigUint64Array": "Q",
}
V8_VIEW_FORMAT = {
    "b": "b", "B": "B", "C": "B", "w": "h", "W": "H", "d": "i", "D": "I", "h": "e", "f": "f", "F": "d",
    "q": "q", "Q": "Q",
}
# WebKit ArrayBufferViewSubtag (StructuredCloneTags.h); 0 is DataView
WEBKIT_VIEW_FORMAT = {1: "b", 2: "B", 3: "B", 4: "h", 5: "H", 6: "i", 7: "I", 8: "f", 9: "d", 10: "q", 11: "Q",
                      12: "e"}


def elements(data: bytes, fmt: str) -> list[Any]:
    size = struct.calcsize(fmt)
    return [struct.unpack_from("<" + fmt, data, i)[0] for i in range(0, len(data) - len(data) % size, size)]


# -- Crush ------------------------------------------------------------------------------


def crush_records(folder: Path) -> tuple[Any, dict[RecordId, Any]]:
    sys.path.insert(0, str(ROOT))
    from crush.core.vfs import DirectoryVFS
    from crush.parsers.leveldb_parser import LeveldbParser

    vfs = DirectoryVFS(folder.parent)
    node = next(c for c in vfs.root().children if c.name == folder.name)
    source = LeveldbParser().parse(node, vfs).data.get("__indexeddb")
    if source is None:
        raise SystemExit(f"{folder}: Crush doesn't read it as IndexedDB")
    return source, {(r.raw_key, r.source.get("seq")): r for r in source.records}


def crush_plain(node: Any, stack: frozenset[int] = frozenset()) -> Any:
    from crush.formats.indexeddb.jsvalue import TYPED_ARRAY_KINDS

    if node.kind == "ref":
        node = node.target
        if node is None:
            return CYCLE
    if id(node) in stack:
        return CYCLE
    stack = stack | {id(node)}
    k = node.kind
    if k == "undefined":
        return UNDEFINED
    if k == "null":
        return None
    if k in ("boolean", "Boolean", "string", "String", "bigint", "BigInt"):
        return node.value
    if k in ("number", "Number"):
        return float(node.value)
    if k == "Date":
        return DateMs(float(node.value))
    if k == "RegExp":
        return ("RegExp", node.attrs.get("source"), node.attrs.get("flags"))
    if k == "Array":
        out: list[Any] = [HOLE] * int(node.attrs.get("length", 0))
        for i, v in node.items or []:
            if i < len(out):
                out[i] = crush_plain(v, stack)
        return out
    if k == "Object":
        return {key: crush_plain(v, stack) for key, v in node.props or []}
    if k == "Map":
        pairs = [(crush_plain(a, stack), crush_plain(b, stack)) for a, b in node.entries or []]
        try:
            return dict(pairs)
        except TypeError:
            return pairs
    if k == "Set":
        return SetOf(tuple(sorted(repr(crush_plain(v, stack)) for v in node.elements or [])))
    if k == "ArrayBuffer":
        return bytes(node.value or b"")
    if k in TYPED_ARRAY_KINDS or k == "DataView":
        buf = node.buffer.resolved().value if node.buffer is not None else b""
        start = int(node.attrs.get("byteOffset", 0))
        view = bytes((buf or b"")[start:start + int(node.attrs.get("byteLength", 0))])
        return elements(view, KIND_FORMAT[k]) if k in KIND_FORMAT else view
    if k == "Error":
        return ("Error", node.attrs.get("name"), node.attrs.get("message"))
    return Host(k)


# -- reference values ---------------------------------------------------------------------


def ref_plain(v: Any, stack: frozenset[int] = frozenset()) -> Any:
    name = type(v).__name__
    if v is None or name == "Null":
        return None
    if name in ("Undefined", "_Undefined"):
        return UNDEFINED
    if isinstance(v, (bool, int, float, str)):
        return v
    if isinstance(v, (bytes, bytearray, memoryview)):
        return bytes(v)
    if isinstance(v, datetime.datetime):
        aware = v if v.tzinfo else v.replace(tzinfo=datetime.timezone.utc)
        return DateMs((aware - EPOCH) / datetime.timedelta(milliseconds=1))
    if isinstance(v, enum.Enum):
        return v.name
    if isinstance(v, re.Pattern):
        return ("RegExp", v.pattern, str(v.flags))
    if id(v) in stack:
        return CYCLE
    stack = stack | {id(v)}
    if name == "ArrayBufferView" and hasattr(v, "array_buffer_view_subtag"):  # dfindexeddb, WebKit
        subtag = int(v.array_buffer_view_subtag)
        buf = bytes(ref_plain(v.buffer, stack) if not isinstance(v.buffer, (bytes, bytearray)) else v.buffer)
        view = buf[v.offset:v.offset + v.length]
        return elements(view, WEBKIT_VIEW_FORMAT[subtag]) if subtag in WEBKIT_VIEW_FORMAT else view
    if name == "ResizableArrayBuffer":  # dfindexeddb, WebKit
        return bytes(v.buffer)
    if name == "ArrayBufferView":  # dfindexeddb
        tag = v.tag.value if isinstance(v.tag, enum.Enum) else v.tag
        tag = chr(tag) if isinstance(tag, int) else str(tag)
        view = bytes(v.buffer[v.offset:v.offset + v.length])
        return elements(view, V8_VIEW_FORMAT[tag]) if tag in V8_VIEW_FORMAT else view
    if name == "JSArray":
        return [ref_plain(x, stack) for x in v.values]
    if isinstance(v, tuple) and v and all(isinstance(x, bytes) and len(x) == 1 for x in v):
        return b"".join(v)  # CCL: a DataView as a tuple of single bytes (an Array stays a list)
    if name == "JSSet" or isinstance(v, (set, frozenset)):
        items = v.values if name == "JSSet" else v
        return SetOf(tuple(sorted(repr(ref_plain(x, stack)) for x in items)))
    if name == "RegExp":
        return ("RegExp", v.pattern, v.flags)
    if isinstance(v, dict):
        out = {}
        for key, x in v.items():
            pk = ref_plain(key, stack)
            out[pk if isinstance(pk, (str, int, float, bool, type(None))) else repr(pk)] = ref_plain(x, stack)
        return out
    if isinstance(v, (list, tuple)):
        return [ref_plain(x, stack) for x in v]
    return ("object", name)


def compare(a: Any, b: Any, path: str = "$") -> str | None:
    """The first difference between Crush's plain value *a* and a
    reference's *b*, or None."""
    if isinstance(a, Host):
        # host objects: only "decoded at all" (their fields have no shared form)
        return None if b is not None else f"{path}: host object {a.kind} vs None"
    if isinstance(a, float) and isinstance(b, (int, float)) and not isinstance(b, bool):
        if math.isnan(a) and isinstance(b, float) and math.isnan(b):
            return None
        if a == b and math.copysign(1, a) == math.copysign(1, float(b)):
            return None
        return f"{path}: {a!r} vs {b!r}"
    if isinstance(a, DateMs) and isinstance(b, DateMs):
        same = a.ms == b.ms or (math.isnan(a.ms) and math.isnan(b.ms)) or abs(a.ms - b.ms) < 1
        return None if same else f"{path}: Date {a.ms!r} vs {b.ms!r}"
    if isinstance(a, list) and isinstance(b, list):
        if len(a) != len(b):
            return f"{path}: length {len(a)} vs {len(b)}"
        for i, (x, y) in enumerate(zip(a, b)):
            if (d := compare(x, y, f"{path}[{i}]")) is not None:
                return d
        return None
    if isinstance(a, dict) and isinstance(b, dict):
        ka, kb = [str(k) for k in a], [str(k) for k in b]
        if sorted(ka) != sorted(kb):
            return f"{path}: keys {ka} vs {kb}"
        bs = {str(k): v for k, v in b.items()}
        for key, x in a.items():
            if (d := compare(x, bs[str(key)], f"{path}.{key}")) is not None:
                return d
        return None
    if type(a) is not type(b) and not (isinstance(a, str) and isinstance(b, str)):
        return f"{path}: {type(a).__name__} {_show(a)} vs {type(b).__name__} {_show(b)}"
    return None if a == b else f"{path}: {_show(a)} vs {_show(b)}"


def _show(v: Any) -> str:
    text = repr(v)
    return text if len(text) <= SHOW else text[:SHOW] + "…"


# -- dfindexeddb ----------------------------------------------------------------------------


def dfindexeddb_values(folder: Path) -> RefResult:
    from dfindexeddb.indexeddb.chromium import record as idb_record  # type: ignore[import-not-found]
    from dfindexeddb.leveldb import record as ldb_record  # type: ignore[import-not-found]

    blob = folder.with_name(folder.name[: -len(".leveldb")] + ".blob")
    reader = idb_record.BlobFolderReader(blob) if blob.is_dir() else None
    out: dict[RecordId, tuple[str, Any]] = {}
    quiet = io.StringIO()  # dfindexeddb prints progress and errors; the report has them
    with contextlib.redirect_stderr(quiet), contextlib.redirect_stdout(quiet):
        leveldb_records = list(ldb_record.FolderReader(folder).GetRecords())
    for rec in leveldb_records:
        key = rec.record.key
        seq = getattr(rec.record, "sequence_number", None)
        try:
            with contextlib.redirect_stderr(quiet), contextlib.redirect_stdout(quiet):
                parsed = idb_record.ChromiumIndexedDBRecord.FromLevelDBRecord(rec, blob_folder_reader=reader)
        except Exception as exc:  # noqa: BLE001 -- every reference failure is a result
            out[(key, seq)] = ("raised", f"{type(exc).__name__}: {exc}")
            continue
        value = parsed.value
        if type(value).__name__ == "ObjectStoreDataValue":
            if value.value is None and value.blob_size is not None:
                out[(key, seq)] = ("raised", f"wrapped value not decoded (blob size {value.blob_size})")
                continue
            value = value.value
        out[(key, seq)] = ("value", value)
    return RefResult(out)


def _is_sqlite(path: Path) -> bool:
    with path.open("rb") as fh:
        return fh.read(16) == b"SQLite format 3\x00"


def crush_sqlite_records(folder: Path) -> dict[Any, Any]:
    """Every current record of every Chromium SQLite IndexedDB file in
    *folder*, by (file name, row id)."""
    sys.path.insert(0, str(ROOT))
    from crush.core.vfs import DirectoryVFS
    from crush.parsers.sqlite_parser import SQLiteParser

    vfs = DirectoryVFS(folder)
    out: dict[Any, Any] = {}
    for node in vfs.root().children:
        if node.is_dir or not _is_sqlite(folder / node.name):
            continue
        source = SQLiteParser().parse(node, vfs).data.get("__indexeddb")
        if source is None or source.backend != "chromium_sqlite":
            continue
        for r in source.records:
            if r.state == "current":
                out[(node.name, r.source.get("rowid"))] = r
    return out


def dfindexeddb_sqlite_values(folder: Path) -> RefResult:
    import sqlite3

    from dfindexeddb.indexeddb.chromium import definitions  # type: ignore[import-not-found]
    from dfindexeddb.indexeddb.chromium import sqlite as idb_sqlite  # type: ignore[import-not-found]

    res = RefResult()
    for path in sorted(folder.iterdir()):
        if not path.is_file() or not _is_sqlite(path):
            continue
        reader = idb_sqlite.DatabaseReader(str(path))
        with sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True) as conn:
            conn.row_factory = sqlite3.Row
            try:
                rows = conn.execute(definitions.SQL_RECORDS_QUERY).fetchall()
            except sqlite3.Error as exc:
                res.notes.append(f"{path.name}: {exc}")
                continue
        for row in rows:  # one row at a time: a failure stays that record's
            try:
                rec = next(reader._EnumerateCursor([row]))
            except Exception as exc:  # noqa: BLE001 -- every reference failure is a result
                res.values[(path.name, row[0])] = ("raised", f"{type(exc).__name__}: {exc}")
                continue
            value = rec.value
            if rec.has_blobs and isinstance(value, list):
                value = [b.blob_data for b in value]
            res.values[(path.name, row[0])] = ("value", value)
    return res


def _is_firefox(path: Path) -> bool:
    import sqlite3

    with sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True) as conn:
        names = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    return {"object_data", "object_store_index", "unique_index_data"} <= names


def crush_firefox_records(folder: Path) -> dict[Any, Any]:
    """Every current record of every Firefox IndexedDB file in *folder*, by
    (file name, object store id, raw key)."""
    sys.path.insert(0, str(ROOT))
    from crush.core.vfs import DirectoryVFS
    from crush.parsers.sqlite_parser import SQLiteParser

    vfs = DirectoryVFS(folder)
    out: dict[Any, Any] = {}
    for node in vfs.root().children:
        if node.is_dir or not _is_sqlite(folder / node.name):
            continue
        source = SQLiteParser().parse(node, vfs).data.get("__indexeddb")
        if source is None or source.backend != "firefox":
            continue
        for r in source.records:
            if r.state == "current":
                out[((node.name, r.store_id), r.raw_key)] = r
    return out


def dfindexeddb_firefox_values(folder: Path) -> RefResult:
    import sqlite3

    from dfindexeddb.indexeddb.firefox import record as ff_record  # type: ignore[import-not-found]

    res = RefResult()
    for path in sorted(folder.iterdir()):
        if not path.is_file() or not _is_sqlite(path) or not _is_firefox(path):
            continue
        reader = ff_record.FileReader(str(path))
        with sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True) as conn:
            # dfindexeddb's FileReader calls .decode() on the store name, which
            # Firefox stores as TEXT: its own query raises AttributeError on
            # every record; the name is passed as bytes so its decoders run.
            rows = conn.execute(
                "SELECT od.key, od.data, od.object_store_id, od.file_ids, CAST(os.name AS BLOB) "
                "FROM object_data od JOIN object_store os ON od.object_store_id = os.id").fetchall()
        for row in rows:  # one row at a time: a failure stays that record's
            err = io.StringIO()
            try:
                with contextlib.redirect_stderr(err):
                    rec = next(reader._EnumerateCursor([row], load_blobs=True))
            except Exception as exc:  # noqa: BLE001 -- every reference failure is a result
                res.values[((path.name, row[2]), row[0])] = ("raised", f"{type(exc).__name__}: {exc}")
                continue
            if isinstance(row[1], bytes) and rec.value == row[1]:
                # _ParseValue returns the stored bytes when its decoder fails;
                # its notes on Blob files (not clones) are no value error
                last = [ln for ln in err.getvalue().splitlines()
                        if ln.strip() and not ln.startswith("Failed to parse blob")]
                res.values[((path.name, row[2]), row[0])] = ("raised", last[-1] if last else "returned raw bytes")
                continue
            value = rec.value
            if isinstance(row[1], int):
                # object_data.data as an integer: the value is the file of the
                # file_ids entry it names
                index = row[1] & 0xFFFFFFFF
                blobs = rec.blobs or []
                if index >= len(blobs) or blobs[index].blob_data is None:
                    res.values[((path.name, row[2]), row[0])] = ("raised", f"value file {index} not read")
                    continue
                value = blobs[index].blob_data
            res.values[((path.name, row[2]), row[0])] = ("value", value)
    return res


def _is_webkit(path: Path) -> bool:
    import sqlite3

    # with the -wal (not immutable): a database whose schema is only in the
    # WAL yet is WebKit's too. *path* is in the working copy (main()).
    with sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True) as conn:
        names = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    return {"IDBDatabaseInfo", "ObjectStoreInfo", "Records"} <= names


def _webkit_files(root: Path) -> list[Path]:
    return sorted(p for p in root.rglob("*") if p.is_file() and _is_sqlite(p) and _is_webkit(p))


def crush_webkit_records(root: Path) -> dict[Any, Any]:
    """Every current record of every WebKit IndexedDB.sqlite3 below *root*,
    by (file path, object store id, raw key)."""
    sys.path.insert(0, str(ROOT))
    from crush.core.vfs import DirectoryVFS, find_node
    from crush.parsers.sqlite_parser import SQLiteParser

    vfs = DirectoryVFS(root)
    out: dict[Any, Any] = {}
    for path in _webkit_files(root):
        rel = path.relative_to(root).as_posix()
        node = find_node(vfs, f"{vfs.root().path.rstrip('/')}/{rel}")
        if node is None:
            continue
        source = SQLiteParser().parse(node, vfs).data.get("__indexeddb")
        if source is None or source.backend != "webkit":
            continue
        for r in source.records:
            if r.state == "current":
                out[((rel, r.store_id), r.raw_key)] = r
    return out


def dfindexeddb_webkit_values(root: Path) -> RefResult:
    import sqlite3

    from dfindexeddb.indexeddb.safari import record as wk_record  # type: ignore[import-not-found]

    res = RefResult()
    for path in _webkit_files(root):
        rel = path.relative_to(root).as_posix()
        reader = wk_record.FileReader(str(path))
        with sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True) as conn:
            conn.text_factory = bytes
            rows = conn.execute(
                "SELECT r.key, r.value, r.objectStoreID, o.name, typeof(o.name), r.recordID "
                "FROM Records r JOIN ObjectStoreInfo o ON r.objectStoreID == o.id").fetchall()
        for row in rows:  # one row at a time: a failure stays that record's
            err = io.StringIO()
            try:
                with contextlib.redirect_stderr(err):
                    recs = list(reader._EnumerateCursor([row], load_blobs=False))
            except Exception as exc:  # noqa: BLE001 -- every reference failure is a result
                res.values[((rel, row[2]), row[0])] = ("raised", f"{type(exc).__name__}: {exc}")
                continue
            if not recs:
                # _EnumerateCursor prints the error and skips the record
                first = [ln for ln in err.getvalue().splitlines() if ln.startswith("Error parsing")]
                res.values[((rel, row[2]), row[0])] = ("raised", first[0] if first else "record skipped")
                continue
            res.values[((rel, row[2]), row[0])] = ("value", recs[0].value)
    return res


# -- CCL ------------------------------------------------------------------------------------


@dataclasses.dataclass
class RefResult:
    values: dict[RecordId, tuple[str, Any]] = dataclasses.field(default_factory=dict)
    # keys the reference reported as undecodable without a sequence number
    failed_keys: dict[bytes, str] = dataclasses.field(default_factory=dict)
    notes: list[str] = dataclasses.field(default_factory=list)


def ccl_values(folder: Path) -> RefResult:
    from ccl_chromium_reader import ccl_chromium_indexeddb as ccl  # type: ignore[import-not-found]

    blob = folder.with_name(folder.name[: -len(".leveldb")] + ".blob")
    db = ccl.IndexedDb(folder, blob if blob.is_dir() else None)
    res = RefResult()
    for db_id in db.global_metadata.db_ids:
        max_store = db.get_database_metadata(db_id.dbid_no, ccl.DatabaseMetadataType.MaximumObjectStoreId) or 0
        for store in range(1, max_store + 1):
            prefix = ccl.IndexedDb.make_prefix(db_id.dbid_no, store, 1)

            def failed(key: Any, _value: bytes, prefix: bytes = prefix) -> None:
                res.failed_keys[prefix + key.raw_key] = "its deserializer failed (bad_deserializer_data_handler)"

            try:
                for rec in db.iterate_records(db_id.dbid_no, store, live_only=False,
                                              bad_deserializer_data_handler=failed):
                    res.values[(prefix + rec.key.raw_key, rec.ldb_seq_no)] = ("value", rec.value)
            except Exception as exc:  # noqa: BLE001 -- every reference failure is a result
                res.notes.append(f"stopped reading store {db_id.dbid_no}/{store} ({db_id.name}): "
                                 f"{type(exc).__name__}: {exc}")
    return res


# -- report ---------------------------------------------------------------------------------


def _label(rec: Any) -> str:
    key = rec.key.text() if rec.key is not None else "?"
    if "seq" in rec.source:
        where = f"seq {rec.source.get('seq')}"
    else:
        where = f"row {rec.source.get('rowid', rec.source.get('recordID'))}"
    return f"{rec.database}/{rec.store} {key} [{rec.state}, {where}]"


def report(name: str, crush: dict[Any, Any], ref: RefResult) -> None:
    counts: Counter[str] = Counter()
    lines: list[str] = []
    for (key, seq), rec in sorted(crush.items(), key=lambda kv: (kv[1].database or "", kv[1].store or "",
                                                                 str(kv[0]))):
        if rec.value is None:  # a deletion marker: nothing to compare
            continue
        hit = ref.values.get((key, seq))
        if hit is None and key in ref.failed_keys:
            hit = ("raised", ref.failed_keys[key])
        if hit is None:
            counts["not listed by the reference"] += 1
            lines.append(f"  not listed  {_label(rec)}")
            continue
        kind, value = hit
        if kind == "raised":
            counts["reference raised"] += 1
            lines.append(f"  raised      {_label(rec)}: {_show(value)}")
            continue
        if rec.value.root is None:
            counts["Crush: no value (status)"] += 1
            lines.append(f"  crush-only  {_label(rec)}: {[s.code for s in rec.value.statuses]}")
            continue
        diff = compare(crush_plain(rec.value.root), ref_plain(value))
        if diff is None:
            counts["same"] += 1
        else:
            counts["differs"] += 1
            lines.append(f"  differs     {_label(rec)}: {diff}")
    print(f"\n## {name}\n")
    for k, n in counts.most_common():
        print(f"- {k}: {n}")
    for note in ref.notes:
        print(f"- note: {note}")
    if lines:
        print()
        print("\n".join(lines))


def _working_copy(source: Path, tmp: Path) -> Path:
    """A copy of the folder *source* below *tmp*, which every reader opens
    instead of the source: opening an SQLite database in WAL mode creates
    -wal/-shm files, and closing the last connection checkpoints the WAL
    into the database and deletes it -- that would change the source. The
    whole folder is copied (databases with -wal/-shm, Firefox's .files and
    Chromium's legacy blob folders, WebKit's .blob and origin files below
    it), and a LevelDB folder's .blob folder next to it. Symlinks are copied
    as links, never followed."""
    dest = tmp / "source"
    dest.mkdir()
    target = dest / source.name
    shutil.copytree(source, target, symlinks=True)
    if source.name.endswith(".leveldb"):
        blob = source.with_name(source.name[: -len(".leveldb")] + ".blob")
        if blob.is_dir():
            shutil.copytree(blob, dest / blob.name, symlinks=True)
    return target


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--print-install", metavar="DIR", type=Path)
    ap.add_argument("--refs", metavar="DIR", type=Path, help="folder the references were installed into")
    ap.add_argument("source", nargs="?", type=Path)
    args = ap.parse_args()
    # Keys and values may hold lone surrogates (valid in JS strings).
    sys.stdout.reconfigure(errors="backslashreplace")  # type: ignore[union-attr]
    if args.print_install:
        print(f"{sys.executable} -m pip install --target {args.print_install} --no-deps "
              + " ".join(REFERENCES.values()))
        return 0
    if args.refs is None or args.source is None:
        ap.error("--refs DIR and a source are needed")
    sys.path.insert(0, str(args.refs.resolve()))
    with tempfile.TemporaryDirectory() as tmp:
        folder = args.source
        if folder.suffixes[-2:] == [".tar", ".gz"]:
            root = Path(tmp)
            with tarfile.open(folder) as tar:
                tar.extractall(tmp, filter="data")
        else:
            folder = root = _working_copy(folder, Path(tmp))
        if root.is_dir() and _webkit_files(root):
            wk_crush = crush_webkit_records(root.resolve())
            print(f"# {args.source.name}: Crush decodes {len(wk_crush)} current records (WebKit)")
            report("dfindexeddb", wk_crush, dfindexeddb_webkit_values(root.resolve()))
            return 0
        if folder.suffixes[-2:] == [".tar", ".gz"]:
            leveldb = next(Path(tmp).rglob("*.indexeddb.leveldb"), None)
            folder = leveldb if leveldb is not None else next(
                p.parent for p in Path(tmp).rglob("*") if p.is_file() and _is_sqlite(p))
        if not folder.name.endswith(".leveldb") and any(
                p.is_file() and _is_sqlite(p) and _is_firefox(p) for p in folder.iterdir()):
            ff_crush = crush_firefox_records(folder.resolve())
            print(f"# {args.source.name}: Crush decodes {len(ff_crush)} current records (Firefox)")
            report("dfindexeddb", ff_crush, dfindexeddb_firefox_values(folder.resolve()))
            return 0
        if not folder.name.endswith(".leveldb"):
            sqlite_crush = crush_sqlite_records(folder.resolve())
            print(f"# {args.source.name}: Crush decodes {len(sqlite_crush)} current records (Chromium SQLite)")
            report("dfindexeddb", sqlite_crush, dfindexeddb_sqlite_values(folder.resolve()))
            return 0
        source, crush = crush_records(folder.resolve())
        print(f"# {args.source.name}: Crush decodes {len(crush)} record versions "
              f"({sum(1 for r in crush.values() if r.value is None)} deletion markers)")
        report("dfindexeddb", crush, dfindexeddb_values(folder.resolve()))
        report("CCL (ccl_chromium_reader)", crush, ccl_values(folder.resolve()))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
