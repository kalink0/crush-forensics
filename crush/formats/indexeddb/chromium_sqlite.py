# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Chromium IndexedDB on SQLite: one database per SQLite file, read into the
backend-neutral model from the rows the caller passes in.

Sources (chromium/chromium at commit 233df1df13641b359455682a695d477d97c282ee,
2026-12-27):
    content/browser/indexed_db/instance/sqlite/database_connection.{h,cc}:
        CreateSchema (tables and columns), kCurrentSchemaVersion = 2
        (version 1: name and version in table indexed_db_metadata; version
        2: in the meta table as "idb_name" -- the UTF-16 code units' bytes --
        and "idb_version"), meta keys "v8_data_version" (V8 version << 32 |
        Blink version), "created_time" (microseconds since 1601-01-01),
        "has_legacy_blobs"; CompressionType (0 none, 1 zstd, 2 Snappy);
        PutRecord (INSERT OR REPLACE: a changed record is a new row);
        AddExternalObjectMetadataToValue (a record's external objects: its
        Blobs and Files by blobs.row_id, then its file system access handles
        by blobs.row_id -- the value refers to the first list by index
        (Blob/File/FileList tags) and to the second by index (handle tags));
        blobs.object_type (0 Blob, 1 File, 2 file system access handle),
        blobs.bytes (NULL for a "legacy" blob kept as a file named
        <row_id in hex> in the folder "<database file>_", the bytes of a
        larger blob continued in overflow_blob_chunks by chunk_index from 1),
        blobs.last_modified (base::Time: microseconds since 1601-01-01);
        blob_references.record_row_id (NULL: a reference an open page held,
        removed when the database is next opened); ColumnKeyPath.
    content/browser/indexed_db/indexed_db_leveldb_coding.cc:
        EncodeSortableIDBKey (chromium_keys.decode_sortable_key).

Input: SQLiteRow -- one row of one table as stored, with its state:
"current" (the database state SQLite reads) or the WAL status of the frames
a row version that differs from the current one is in ("wal_superseded",
"wal_uncommitted", "wal_invalid", "wal_slack"). The caller reads SQLite; this
module never does.

A row is identified by its row id, a row of a WITHOUT ROWID table (indexes,
index_references) by its PRIMARY KEY values (SQLiteRow.primary_key, from the
declared schema the caller reads).

WAL history: identical copies of a row (same table, identity and column
values) are one version; its source lists every frame. A copy equal to the
current row is no version of its own and is only counted (facts
"walCopiesOfCurrent"). Records of older versions are not paired with
external objects: a records row id can be reused once the row is gone, so
which blob references belonged to it is not definite (Blob/File nodes get
external.not_paired). Older versions of indexes rows are indexes no longer
current (deleted, or of an uncommitted/invalid/slack frame) or former names;
older index_references rows are index entries in their WAL state.

Freelist rows (CarvedRow): a table-leaf cell gets a reading for every
IndexedDB rowid table whose column count fits; an index b-tree cell for
every WITHOUT ROWID table whose record holds as many fields, and for every
ordinary index on an IndexedDB table with as many fields (an index entry,
not table data: status sqlite.candidate_index_entry). Every reading is its
own CarvedCandidate; none is chosen.
"""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Any, Protocol

from crush.formats.indexeddb.blink import decode_ssv
from crush.formats.indexeddb.chromium_keys import decode_sortable_key, decode_sqlite_key_path
from crush.formats.indexeddb.dates import windows_us_to_iso
from crush.formats.indexeddb.jsvalue import JSValue, walk
from crush.formats.indexeddb.model import (
    CarvedCandidate,
    Database,
    DecodedValue,
    ExternalObject,
    Freeblock,
    IDBKey,
    Index,
    IndexedDBSource,
    IndexEntry,
    ObjectStore,
    Record,
)
from crush.formats.indexeddb.status import Status

FORMAT = "Chromium IndexedDB (SQLite)"
COMPRESSION = {0: "none", 1: "zstd", 2: "snappy"}
OBJECT_TYPES = {0: "Blob", 1: "File", 2: "FileSystemAccessHandle"}
FSA_HANDLE = 2

# What each table holds for IndexedDB (the Freeblocks / Freelist views).
TABLE_ROLES = {
    "records": "records",
    "index_references": "index",
    "object_stores": "metadata",
    "indexes": "metadata",
    "meta": "metadata",
    "indexed_db_metadata": "metadata",
    "blobs": "blobs",
    "overflow_blob_chunks": "blobs",
    "blob_references": "blobs",
}
# The INTEGER PRIMARY KEY column of each rowid table (stored as NULL in the
# record; the row id is its value).
ROWID_ALIAS = {
    "records": "row_id", "object_stores": "id", "blobs": "row_id",
    "overflow_blob_chunks": "row_id", "blob_references": "row_id",
}

Decompressor = Callable[[bytes], bytes]
_WAL_STATES = ("wal_superseded", "wal_uncommitted", "wal_invalid", "wal_slack")
# Source key of a history row: those of its WAL frames ("wal_frames") whose
# table is the one their page has in the current state, because the state the
# frame belongs to was overwritten in the database file by a checkpoint (the
# caller that attributes the frames says which).
TABLE_FROM_CURRENT = "wal_frames_table_current"


class FileStore(Protocol):
    """The legacy blob folder as the caller can reach it (in the evidence
    source only): files() every file as (relative path, size); read() its
    bytes or None."""

    def files(self) -> list[tuple[str, int]]: ...

    def read(self, relpath: str) -> bytes | None: ...


@dataclass
class SQLiteRow:
    table: str
    values: dict[str, Any]  # column -> value as stored
    rowid: int | None = None
    state: str = "current"
    source: dict[str, Any] = field(default_factory=dict)
    # A WITHOUT ROWID table's row: its PRIMARY KEY values, in PRIMARY KEY order.
    primary_key: tuple[Any, ...] | None = None


@dataclass
class CarvedRow:
    """A cell carved from a freelist page: its values in record order (for
    a table-leaf cell the row id alias column as stored, usually NULL), its
    row id (None for an index b-tree cell), where it is. *btree*: "table"
    (a table-leaf page) or "index" (an index b-tree page)."""

    carved_id: int
    rowid: int | None
    values: list[Any]
    source: dict[str, Any] = field(default_factory=dict)
    btree: str = "table"


def _utf16(value: Any, what: str) -> tuple[str | None, Status | None]:
    """A name stored as UTF-16 code units (little-endian bytes)."""
    if isinstance(value, str):  # bound as text by an older writer
        return value, None
    if not isinstance(value, (bytes, bytearray)) or len(value) % 2:
        return None, Status("decode.invalid", {"format": FORMAT, "what": what, "offset": 0})
    return bytes(value).decode("utf-16-le", errors="surrogatepass"), None


def _int(value: Any) -> int | None:
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    if isinstance(value, (bytes, bytearray, str)):
        try:
            return int(bytes(value).decode("ascii") if not isinstance(value, str) else value)
        except (ValueError, UnicodeDecodeError):
            return None
    return None


def _unrecoverable(value: Any) -> bool:
    """A column the WAL/freelist page reader couldn't recover (its overflow
    chain wasn't readable): the reader's placeholder text, not stored data."""
    return isinstance(value, str) and value in ("<OVERFLOW>", "<TRUNCATED>")


def wal_origin(row: SQLiteRow) -> dict[str, Any]:
    """A history row's WAL origin as facts: its state, its frames, and the
    frames whose table comes from the current state (TABLE_FROM_CURRENT)."""
    out: dict[str, Any] = {"state": row.state, "frames": row.source.get("wal_frames", [])}
    if row.source.get(TABLE_FROM_CURRENT):
        out["framesTableFromCurrentState"] = list(row.source[TABLE_FROM_CURRENT])
    return out


def _identity(row: SQLiteRow) -> tuple[Any, ...] | None:
    """Which row of its table *row* is a version of: the row id, or a
    WITHOUT ROWID table's PRIMARY KEY values; None if neither is known."""
    if row.rowid is not None:
        return (row.table, "rowid", row.rowid)
    if row.primary_key is not None:
        return (row.table, "pk", row.primary_key)
    return None


def _dedupe_key(row: SQLiteRow) -> tuple[Any, ...]:
    return (_identity(row), row.table, row.state, tuple(sorted(row.values.items(), key=lambda kv: kv[0])))


def _content(row: SQLiteRow) -> tuple[Any, ...]:
    return tuple(sorted(row.values.items(), key=lambda kv: kv[0]))


def split_history(rows: Iterable[SQLiteRow]) -> tuple[
        dict[str, list[SQLiteRow]], dict[str, list[SQLiteRow]], dict[str, int]]:
    """(current rows, history rows, copies of current rows) by table. A
    history row equal to the current row of the same identity is only
    counted; identical history rows are one version listing every frame."""
    current: dict[str, list[SQLiteRow]] = defaultdict(list)
    history: dict[str, list[SQLiteRow]] = defaultdict(list)
    current_content: dict[tuple[Any, ...], tuple[Any, ...]] = {}
    pending: list[SQLiteRow] = []
    for row in rows:
        if row.state == "current":
            current[row.table].append(row)
            identity = _identity(row)
            if identity is not None:
                current_content[identity] = _content(row)
        else:
            pending.append(row)
    copies: dict[str, int] = defaultdict(int)
    merged: dict[tuple[Any, ...], SQLiteRow] = {}
    for row in pending:
        identity = _identity(row)
        if identity is not None and current_content.get(identity) == _content(row):
            copies[row.table] += 1
            continue
        key = _dedupe_key(row)
        seen = merged.get(key)
        if seen is None:
            merged[key] = SQLiteRow(row.table, row.values, row.rowid, row.state, dict(row.source),
                                    row.primary_key)
            merged[key].source["wal_frames"] = list(row.source.get("wal_frames", []))
            if row.source.get(TABLE_FROM_CURRENT):
                merged[key].source[TABLE_FROM_CURRENT] = list(row.source[TABLE_FROM_CURRENT])
        else:
            for field_name in ("wal_frames", TABLE_FROM_CURRENT):
                frames = row.source.get(field_name) or []
                if frames:
                    known = seen.source.setdefault(field_name, [])
                    known += [f for f in frames if f not in known]
    for row in merged.values():
        history[row.table].append(row)
    return current, history, dict(copies)


class _Builder:
    def __init__(self, rows: Iterable[SQLiteRow], layout: str, legacy: FileStore | None,
                 legacy_status: dict[str, Any] | None, zstd: Decompressor | None,
                 snappy: Decompressor | None) -> None:
        self.layout = layout
        self.legacy = legacy
        self.legacy_files: dict[str, int] | None = dict(legacy.files()) if legacy is not None else None
        self.zstd = zstd
        self.snappy = snappy
        self.src = IndexedDBSource("chromium_sqlite")
        if legacy_status:
            self.src.facts["blob_folder"] = legacy_status
        self.current: dict[str, list[SQLiteRow]] = defaultdict(list)
        self.history: dict[str, list[SQLiteRow]] = defaultdict(list)
        self._split(rows)
        self._blob_rows: dict[int, SQLiteRow] = {}
        for row in self.current.get("blobs", []):
            rid = _int(row.values.get("row_id"))
            if rid is not None:
                self._blob_rows[rid] = row

    # -- input ------------------------------------------------------------------

    def _split(self, rows: Iterable[SQLiteRow]) -> None:
        current, history, copies = split_history(rows)
        self.current.update(current)
        self.history.update(history)
        if copies:
            self.src.facts["walCopiesOfCurrent"] = dict(sorted(copies.items()))

    # -- build ------------------------------------------------------------------

    def build(self) -> IndexedDBSource:
        db = self._database()
        self.src.databases.append(db)
        blobs = self._blobs()
        self._records(db, blobs)
        self._index_entries(db)
        self._external(db, blobs)
        self._other_files()
        return self.src

    def _meta(self) -> dict[str, Any]:
        """meta rows: key -> value as stored ("raw": the bytes SQLite holds
        for it, when the caller passed them)."""
        out: dict[str, Any] = {}
        for row in self.current.get("meta", []):
            key = row.values.get("key")
            if isinstance(key, (bytes, bytearray)):
                key = bytes(key).decode("utf-8", errors="replace")
            out[str(key)] = row.values
        return out

    def _database(self) -> Database:
        meta = self._meta()
        db = Database(0, None)
        facts: dict[str, Any] = {"schema": self.layout}
        for key, values in meta.items():
            value = values.get("value")
            if key == "idb_name":
                continue
            if key == "v8_data_version":
                n = _int(value)
                facts[key] = {"v8": n >> 32, "blink": n & 0xFFFFFFFF, "raw": n} if n is not None else value
            elif key == "created_time":
                n = _int(value)
                iso = windows_us_to_iso(n)[0] if n is not None else None
                facts[key] = {"us_since_1601": n, "iso": iso} if n is not None else value
            elif key == "idb_version":
                db.version = _int(value)
            else:
                facts[key] = value.hex() if isinstance(value, (bytes, bytearray)) else value
        if "idb_name" in meta:  # schema 2
            raw = meta["idb_name"].get("raw", meta["idb_name"].get("value"))
            db.name, st = _utf16(raw, "database_name")
            if st is not None:
                db.statuses.append(st)
        for row in self.current.get("indexed_db_metadata", []):  # schema 1
            name, st = _utf16(row.values.get("name"), "database_name")
            if db.name is None:
                db.name = name
            if st is not None:
                db.statuses.append(st)
            db.version = _int(row.values.get("version"))
        db.facts = facts
        for row in self.current.get("object_stores", []):
            db.stores.append(self._store(row, "current"))
        names_by_id = {s.id: s for s in db.stores}
        for row in self.history.get("object_stores", []):
            store_id = _int(row.values.get("id"))
            name, _ = _utf16(row.values.get("name"), "object_store_name")
            known = names_by_id.get(store_id) if store_id is not None else None
            if known is None:
                store = self._store(row, "deleted" if row.state == "wal_superseded" else row.state)
                store.facts["wal"] = wal_origin(row)
                db.stores.append(store)
                if store_id is not None:
                    names_by_id[store_id] = store
            elif name is not None and name != known.name and name not in known.former_names:
                if row.state == "wal_superseded":
                    known.former_names.append(name)
                else:
                    known.facts.setdefault("walNames", []).append({"name": name, "state": row.state})
        indexes: dict[tuple[int | None, int | None], Index] = {}

        def owner_of(store_id: int | None) -> ObjectStore:
            owner = names_by_id.get(store_id) if store_id is not None else None
            if owner is None:
                owner = ObjectStore(store_id if store_id is not None else -1, None, state="deleted")
                db.stores.append(owner)
                names_by_id[owner.id] = owner
            return owner

        for row in self.current.get("indexes", []):
            store_id = _int(row.values.get("object_store_id"))
            idx = self._index(row)
            owner_of(store_id).indexes.append(idx)
            indexes[(store_id, _int(row.values.get("id")))] = idx
        for row in self.history.get("indexes", []):
            store_id = _int(row.values.get("object_store_id"))
            index_key = (store_id, _int(row.values.get("id")))
            name, _ = _utf16(row.values.get("name"), "index_name")
            known_index = indexes.get(index_key)
            if known_index is None:
                idx = self._index(row)
                idx.state = "deleted" if row.state == "wal_superseded" else row.state
                idx.facts["wal"] = wal_origin(row)
                owner_of(store_id).indexes.append(idx)
                indexes[index_key] = idx
            elif name is not None and name != known_index.name and name not in known_index.former_names:
                if row.state == "wal_superseded":
                    known_index.former_names.append(name)
                else:
                    known_index.facts.setdefault("walNames", []).append({"name": name, "state": row.state})
        for store in db.stores:
            store.indexes.sort(key=lambda i: i.id)
        db.stores.sort(key=lambda s: s.id)
        return db

    def _store(self, row: SQLiteRow, state: str) -> ObjectStore:
        v = row.values
        store = ObjectStore(_int(v.get("id")) or 0, None, state=state)
        store.name, st = _utf16(v.get("name"), "object_store_name")
        if st is not None:
            store.facts.setdefault("statuses", []).append(st.to_json())
        kp = v.get("key_path")
        store.key_path, st = decode_sqlite_key_path(bytes(kp) if isinstance(kp, (bytes, bytearray)) else
                                                    (kp.encode("utf-16-le") if isinstance(kp, str) else None))
        if st is not None:
            store.facts.setdefault("statuses", []).append(st.to_json())
        auto = _int(v.get("auto_increment"))
        store.auto_increment = None if auto is None else auto != 0
        store.key_generator_current_number = _int(v.get("key_generator_current_number"))
        return store

    def _index(self, row: SQLiteRow) -> Index:
        v = row.values
        idx = Index(_int(v.get("id")) or 0, None)
        idx.name, _ = _utf16(v.get("name"), "index_name")
        kp = v.get("key_path")
        idx.key_path, _ = decode_sqlite_key_path(bytes(kp) if isinstance(kp, (bytes, bytearray)) else
                                                 (kp.encode("utf-16-le") if isinstance(kp, str) else None))
        unique = _int(v.get("is_unique"))
        multi = _int(v.get("multi_entry"))
        idx.unique = None if unique is None else unique != 0
        idx.multi_entry = None if multi is None else multi != 0
        return idx

    # -- blobs --------------------------------------------------------------------

    def _blobs(self) -> dict[int, SQLiteRow]:
        """The current blobs rows by row id."""
        return self._blob_rows

    def _chunks(self, blob_row_id: int) -> tuple[list[bytes], list[Status]]:
        chunks = sorted(
            (r for r in self.current.get("overflow_blob_chunks", [])
             if _int(r.values.get("blob_row_id")) == blob_row_id),
            key=lambda r: _int(r.values.get("chunk_index")) or 0,
        )
        out: list[bytes] = []
        statuses: list[Status] = []
        for expected, r in enumerate(chunks, start=1):
            index = _int(r.values.get("chunk_index"))
            if index != expected:
                statuses.append(Status("sqlite.chunk_missing", {"blob": blob_row_id, "chunk": expected}))
                break
            data = r.values.get("bytes")
            out.append(bytes(data) if isinstance(data, (bytes, bytearray)) else b"")
        return out, statuses

    def _blob_object(self, row: SQLiteRow, record_key: IDBKey | None, position: int, state: str,
                     source: dict[str, Any]) -> ExternalObject:
        v = row.values
        rid = _int(v.get("row_id")) or 0
        otype = _int(v.get("object_type"))
        kind = OBJECT_TYPES.get(otype if otype is not None else -1, f"unknown ({otype})")
        ext = ExternalObject(0, -1, record_key, position, kind, blob_number=rid,
                             mime_type=v.get("mime_type") if isinstance(v.get("mime_type"), str) else None,
                             size=_int(v.get("size_bytes")), state=state, source=dict(source))
        name = v.get("file_name")
        if isinstance(name, (bytes, bytearray)):
            ext.file_name, _ = _utf16(name, "file_name")
        elif isinstance(name, str):
            ext.file_name = name
        ext.last_modified_us = _int(v.get("last_modified"))
        data = v.get("bytes")
        if otype not in OBJECT_TYPES:
            ext.statuses.append(Status("decode.unknown_tag", {
                "format": f"{FORMAT} blobs.object_type", "tag": otype, "offset": 0}))
        if _unrecoverable(data):
            ext.file_status = "no_bytes"
            ext.statuses.append(Status("sqlite.value_unrecoverable", {"column": "bytes"}))
        elif otype == FSA_HANDLE:
            if isinstance(data, (bytes, bytearray)):
                ext.token = bytes(data)
                ext.file_status = "no_blob_file"
            else:
                ext.file_status = "no_bytes"
        elif data is None:
            # A legacy blob: a file in the "<database file>_" folder.
            ext.path = f"{rid:x}"
            if self.legacy_files is None:
                ext.file_status = "not_available"
            elif ext.path in self.legacy_files:
                ext.file_status = "found"
                ext.file_size = self.legacy_files[ext.path]
            else:
                ext.file_status = "not_found"
        else:
            ext.file_status = "in_database"
            content = bytes(data)
            if state == "current":
                chunks, statuses = self._chunks(rid)
                content += b"".join(chunks)
                ext.statuses.extend(statuses)
                ext.source["overflow_chunks"] = len(chunks)
            ext.content = content
            ext.file_size = len(content)
        return ext

    def blob_content(self, ext: ExternalObject) -> tuple[bytes | None, Status | None]:
        """The bytes of a current external object (blobs.bytes and its
        overflow chunks, or the legacy file)."""
        if ext.file_status == "in_database" and ext.blob_number is not None:
            row = self._blobs().get(ext.blob_number)
            data = row.values.get("bytes") if row is not None else None
            if not isinstance(data, (bytes, bytearray)):
                return None, Status("external.unavailable", {"index": ext.position, "reason": "no_bytes"})
            chunks, statuses = self._chunks(ext.blob_number)
            if statuses:
                return None, statuses[0]
            return bytes(data) + b"".join(chunks), None
        if ext.file_status == "found" and self.legacy is not None and ext.path is not None:
            content = self.legacy.read(ext.path)
            if content is None:
                return None, Status("external.unavailable", {"index": ext.position, "reason": "unreadable"})
            return content, None
        return None, Status("external.unavailable", {"index": ext.position, "reason": ext.file_status})

    def _record_external(self, rowid: int, record_key: IDBKey | None, store_id: int,
                         blobs: dict[int, SQLiteRow]) -> list[ExternalObject]:
        ids = {_int(r.values.get("blob_row_id")) for r in self.current.get("blob_references", [])
               if _int(r.values.get("record_row_id")) == rowid}
        refs = sorted(b for b in ids if b is not None)
        items = [blobs[b] for b in refs if b in blobs]
        files = [r for r in items if _int(r.values.get("object_type")) != FSA_HANDLE]
        handles = [r for r in items if _int(r.values.get("object_type")) == FSA_HANDLE]
        out = []
        for pos, r in enumerate(files):
            out.append(self._blob_object(r, record_key, pos, "current",
                                         {"table": "blobs", "rowid": _int(r.values.get("row_id")),
                                          "record_row_id": rowid}))
        for pos, r in enumerate(handles):
            out.append(self._blob_object(r, record_key, pos, "current",
                                         {"table": "blobs", "rowid": _int(r.values.get("row_id")),
                                          "record_row_id": rowid, "list": "file_system_access_handles"}))
        for ext in out:
            ext.store_id = store_id
        missing = [b for b in refs if b not in blobs]
        if missing and out:
            out[-1].statuses.append(Status("sqlite.blob_rows_missing", {"blobs": ", ".join(map(str, missing))}))
        return out

    # -- records --------------------------------------------------------------------

    def _records(self, db: Database, blobs: dict[int, SQLiteRow]) -> None:
        stores = {s.id: s for s in db.stores}
        for row in self.current.get("records", []):
            self.src.records.append(self._record(row, db, stores, blobs))
        for row in sorted(self.history.get("records", []),
                          key=lambda r: (_WAL_STATES.index(r.state) if r.state in _WAL_STATES else 9,
                                         r.rowid or 0)):
            self.src.records.append(self._record(row, db, stores, blobs))

    def _record(self, row: SQLiteRow, db: Database, stores: dict[int, ObjectStore],
                blobs: dict[int, SQLiteRow]) -> Record:
        v = row.values
        store_id = _int(v.get("object_store_id"))
        store = stores.get(store_id) if store_id is not None else None
        raw_key = v.get("key")
        raw_value = v.get("value")
        rec = Record(db.id, store_id if store_id is not None else -1, db.name, store.name if store else None,
                     None, None, row.state,
                     bytes(raw_key) if isinstance(raw_key, (bytes, bytearray)) else b"",
                     bytes(raw_value) if isinstance(raw_value, (bytes, bytearray)) else None,
                     source={"table": "records", "rowid": row.rowid, **row.source})
        if isinstance(raw_key, (bytes, bytearray)):
            rec.key, st = decode_sortable_key(bytes(raw_key))
            if st is not None:
                rec.statuses.append(st)
        else:
            rec.statuses.append(Status("sqlite.value_unrecoverable", {"column": "key"}) if _unrecoverable(raw_key)
                                else Status("decode.invalid", {"format": FORMAT, "what": "key_type", "offset": 0}))
        if row.state == "current" and row.rowid is not None:
            rec.external = self._record_external(row.rowid, rec.key, rec.store_id, blobs)
        compression = _int(v.get("compression_type"))
        if compression is not None:
            rec.source["compression"] = COMPRESSION.get(compression, compression)
        if isinstance(raw_value, (bytes, bytearray)):
            rec.value = self.decode_value(bytes(raw_value), compression, rec)
        else:
            rec.value = DecodedValue(None, statuses=[
                Status("sqlite.value_unrecoverable", {"column": "value"}) if _unrecoverable(raw_value)
                else Status("decode.invalid", {"format": FORMAT, "what": "value_type", "offset": 0})])
        return rec

    def decode_value(self, raw: bytes, compression: int | None, rec: Record) -> DecodedValue:
        bits = raw
        decompressed: bytes | None = None
        facts: dict[str, Any] = {}
        if compression in (1, 2):
            method = COMPRESSION[compression]
            facts["compression"] = method
            fn = self.zstd if compression == 1 else self.snappy
            if fn is None:
                return DecodedValue(None, facts, statuses=[Status("compression.unavailable", {"method": method})])
            try:
                bits = fn(raw)
            except Exception as exc:  # noqa: BLE001 -- reported, never raised
                return DecodedValue(None, facts, statuses=[
                    Status("compression.failed", {"method": method, "detail": str(exc)})])
            decompressed = bits
        elif compression != 0:
            return DecodedValue(None, facts, statuses=[Status("compression.unknown_type", {"type": compression})])
        res = decode_ssv(bits, snappy=self.snappy)
        dv = DecodedValue(res.value, facts={**facts, **res.facts},
                          decompressed=decompressed if decompressed is not None else res.decompressed,
                          statuses=list(res.statuses))
        if res.blink_version is not None:
            dv.facts["blinkVersion"] = res.blink_version
        if res.v8_version is not None:
            dv.facts["v8Version"] = res.v8_version
        if res.external is not None:
            index, size = res.external
            dv.facts["externalValue"] = {"index": index, "size": size}
            self._external_value(dv, rec, index)
        if dv.root is not None:
            self._resolve_external(dv.root, rec)
        return dv

    def _external_value(self, dv: DecodedValue, rec: Record, index: int) -> None:
        """A value Blink stored in a Blob (FF 11 01): read and decode it."""
        files = [e for e in rec.external if e.object_type != "FileSystemAccessHandle"]
        ext = next((e for e in files if e.position == index), None)
        if ext is None:
            dv.statuses.append(Status("external.not_paired" if rec.state != "current" else "external.missing_entry",
                                      {"index": index}))
            return
        content, st = self.blob_content(ext)
        if content is None:
            if st is not None:
                dv.statuses.append(st)
            return
        inner = decode_ssv(content, snappy=self.snappy)
        dv.root = inner.value
        dv.statuses.extend(inner.statuses)
        if inner.decompressed is not None:
            dv.decompressed = inner.decompressed
        dv.facts["externalValue"]["blob"] = ext.blob_number
        for key in ("blink_version", "v8_version"):
            val = getattr(inner, key)
            if val is not None:
                dv.facts["blinkVersion" if key == "blink_version" else "v8Version"] = val
        dv.facts.update({f"external_{k}": v for k, v in inner.facts.items()})

    def _resolve_external(self, root: JSValue, rec: Record) -> None:
        files = [e for e in rec.external if e.object_type != "FileSystemAccessHandle"]
        handles = [e for e in rec.external if e.object_type == "FileSystemAccessHandle"]
        for node in walk(root):
            if node.kind in ("Blob", "File") and "externalIndex" in node.attrs:
                index = node.attrs["externalIndex"]
                ext = next((e for e in files if e.position == index), None)
                if ext is None:
                    code = "external.not_paired" if rec.state != "current" else "external.missing_entry"
                    node.status = Status(code, {"index": index})
                    continue
                node.attrs.update({"type": ext.mime_type, "size": ext.size, "blobNumber": ext.blob_number,
                                   "fileStatus": ext.file_status})
                if ext.path is not None:
                    node.attrs["path"] = ext.path
                if ext.object_type == "File":
                    node.attrs["name"] = ext.file_name
                    if ext.last_modified_us is not None:
                        node.attrs["lastModifiedUs"] = ext.last_modified_us
                        node.attrs["lastModifiedIso"] = windows_us_to_iso(ext.last_modified_us)[0]
            elif node.kind in ("FileSystemFileHandle", "FileSystemDirectoryHandle") and "tokenIndex" in node.attrs:
                index = node.attrs["tokenIndex"]
                ext = next((e for e in handles if e.position == index), None)
                if ext is None:
                    code = "external.not_paired" if rec.state != "current" else "external.missing_entry"
                    node.status = Status(code, {"index": index})
                    continue
                node.attrs["blobNumber"] = ext.blob_number
                if ext.token is not None:
                    node.attrs["token"] = ext.token

    # -- index entries ----------------------------------------------------------------

    def _index_entries(self, db: Database) -> None:
        index_names = {(s.id, i.id): i.name for s in db.stores for i in s.indexes}
        store_names = {s.id: s.name for s in db.stores}
        # record_state: "present" -- the current records row of record_row_id
        # holds this record key; "stale" -- it doesn't, but a current record
        # of the store has the key (PutRecord's INSERT OR REPLACE writes a
        # changed record as a new row: the entry is of an older version);
        # "absent" -- neither.
        def _bytes(value: Any) -> bytes | None:
            return bytes(value) if isinstance(value, (bytes, bytearray)) else None

        by_row_id = {r.rowid: (_int(r.values.get("object_store_id")), _bytes(r.values.get("key")))
                     for r in self.current.get("records", [])}
        current_keys = set(by_row_id.values())

        def record_state(store_id: int | None, record_row_id: int | None, record_key: bytes | None) -> str:
            if by_row_id.get(record_row_id) == (store_id, record_key):
                return "present"
            return "stale" if (store_id, record_key) in current_keys else "absent"

        for row in [*self.current.get("index_references", []), *self.history.get("index_references", [])]:
            v = row.values
            store_id = _int(v.get("object_store_id"))
            index_id = _int(v.get("index_id"))
            record_row_id = _int(v.get("record_row_id"))
            raw_key = v.get("key")
            raw_pk = v.get("record_key")
            key, st_key = (decode_sortable_key(bytes(raw_key)) if isinstance(raw_key, (bytes, bytearray))
                           else (None, Status("decode.invalid", {"format": FORMAT, "what": "key_type", "offset": 0})))
            pk, st_pk = (decode_sortable_key(bytes(raw_pk)) if isinstance(raw_pk, (bytes, bytearray))
                         else (None, Status("decode.invalid", {"format": FORMAT, "what": "key_type", "offset": 0})))
            entry = IndexEntry(
                db.id, store_id if store_id is not None else -1, index_id if index_id is not None else -1,
                db.name, store_names.get(store_id) if store_id is not None else None,
                index_names.get((store_id, index_id)) if store_id is not None and index_id is not None else None,
                key, pk, record_state(store_id, record_row_id, _bytes(raw_pk)), row.state,
                bytes(raw_key) if isinstance(raw_key, (bytes, bytearray)) else b"",
                bytes(raw_pk) if isinstance(raw_pk, (bytes, bytearray)) else None,
                source={"table": "index_references", "record_row_id": record_row_id, **row.source},
            )
            entry.statuses.extend(s for s in (st_key, st_pk) if s is not None)
            self.src.index_entries.append(entry)

    # -- external objects ----------------------------------------------------------------

    def _external(self, db: Database, blobs: dict[int, SQLiteRow]) -> None:
        keys = {r.rowid: r.values.get("key") for r in self.current.get("records", [])}
        stores = {r.rowid: _int(r.values.get("object_store_id")) for r in self.current.get("records", [])}
        referenced: set[int] = set()
        # every current reference, in the order the browser reads a record's list
        by_record: dict[int | None, list[SQLiteRow]] = defaultdict(list)
        for ref in self.current.get("blob_references", []):
            by_record[_int(ref.values.get("record_row_id"))].append(ref)
        for record_row_id, refs in sorted(by_record.items(), key=lambda kv: (kv[0] is None, kv[0] or 0)):
            raw = keys.get(record_row_id) if record_row_id is not None else None
            key = decode_sortable_key(bytes(raw))[0] if isinstance(raw, (bytes, bytearray)) else None
            rows = sorted(refs, key=lambda r: _int(r.values.get("blob_row_id")) or 0)
            counters = {"files": 0, "handles": 0}
            for ref in rows:
                blob_id = _int(ref.values.get("blob_row_id"))
                blob = blobs.get(blob_id) if blob_id is not None else None
                state = "current" if record_row_id is not None else "active"
                source = {"table": "blob_references", "rowid": ref.rowid, "record_row_id": record_row_id,
                          "blob_row_id": blob_id}
                if blob is None:
                    ext = ExternalObject(db.id, -1, key, -1, "unknown", blob_number=blob_id, state=state,
                                         file_status="no_bytes", source=source)
                    ext.statuses.append(Status("sqlite.blob_rows_missing", {"blobs": str(blob_id)}))
                    self.src.external_objects.append(ext)
                    continue
                handle = _int(blob.values.get("object_type")) == FSA_HANDLE
                counter = "handles" if handle else "files"
                position = counters[counter] if record_row_id is not None else -1
                counters[counter] += 1
                ext = self._blob_object(blob, key, position, state, source)
                ext.store_id = (stores.get(record_row_id) or -1) if record_row_id is not None else -1
                self.src.external_objects.append(ext)
                if blob_id is not None:
                    referenced.add(blob_id)
        # blob rows no reference names (removed by a trigger when the last
        # reference goes; present while a transaction was in progress)
        for blob_id, blob in sorted(blobs.items()):
            if blob_id in referenced:
                continue
            ext = self._blob_object(blob, None, -1, "current", {"table": "blobs", "rowid": blob_id})
            ext.statuses.append(Status("sqlite.blob_unreferenced", {"blob": blob_id}))
            self.src.external_objects.append(ext)
        # WAL history of blobs rows that differ from the current ones
        for blob in sorted(self.history.get("blobs", []), key=lambda r: r.rowid or 0):
            ext = self._blob_object(blob, None, -1, blob.state, {"table": "blobs", "rowid": blob.rowid,
                                                                  **blob.source})
            self.src.external_objects.append(ext)

    def _other_files(self) -> None:
        if self.legacy_files is None:
            return
        named = {e.path for e in self.src.external_objects if e.path and e.state == "current"}
        older = {e.path for e in self.src.external_objects if e.path and e.state != "current"}
        for path, size in sorted(self.legacy_files.items()):
            if path in named:
                continue
            self.src.other_blob_files.append({
                "path": path, "size": size,
                "referenced_by": "superseded_entry" if path in older else "none",
            })


def build_source(rows: Iterable[SQLiteRow], layout: str, legacy: FileStore | None = None,
                 legacy_status: dict[str, Any] | None = None, zstd: Decompressor | None = None,
                 snappy: Decompressor | None = None) -> IndexedDBSource:
    """The IndexedDB model of one Chromium SQLite IndexedDB database.

    *rows*: every row of its tables (current state and WAL history).
    *legacy*: the "<database file>_" folder when the source holds it.
    *legacy_status*: what the caller found about that folder ({status, path}).
    *zstd*, *snappy*: decompressors (bytes -> bytes) for compressed values."""
    builder = _Builder(rows, layout, legacy, legacy_status, zstd, snappy)
    source = builder.build()
    return source


def _named(names: list[str], values: list[Any]) -> dict[str, Any]:
    """*values* by *names*; a name that repeats (an index on the same
    expression twice) gets its field position, so no value is lost."""
    out: dict[str, Any] = {}
    for i, (name, value) in enumerate(zip(names, values)):
        out[name if names.count(name) == 1 else f"{name} ({i + 1})"] = value
    return out


def carved_candidates(carved: Iterable[CarvedRow], table_columns: dict[str, list[str]],
                      zstd: Decompressor | None = None, snappy: Decompressor | None = None,
                      *, record_columns: dict[str, list[str]] | None = None,
                      index_fields: dict[str, tuple[str, list[str]]] | None = None,
                      ) -> list[CarvedCandidate]:
    """Every reading of every carved cell (a freed page doesn't say which
    table it belonged to -- heuristic, all candidates kept).

    *table_columns*: each IndexedDB table's declared columns.
    *record_columns*: each WITHOUT ROWID table's columns in record order
    (PRIMARY KEY first). *index_fields*: each ordinary index on an IndexedDB
    table -> (table, its entry's fields in record order). A table-leaf cell
    is read as each rowid table with as many columns; an index b-tree cell
    as each WITHOUT ROWID table and each ordinary index with as many fields."""
    record_columns = record_columns or {}
    index_fields = index_fields or {}
    out: list[CarvedCandidate] = []
    helper = _Builder([], "", None, None, zstd, snappy)
    for row in carved:
        n = len(row.values)
        source = {"rowid": row.rowid, **row.source}
        readings: list[CarvedCandidate] = []
        if row.btree == "index":
            for table, order in sorted(record_columns.items()):
                if table in table_columns and len(order) == n:
                    stored = dict(zip(order, row.values))
                    readings.append(CarvedCandidate(
                        row.carved_id, table, TABLE_ROLES.get(table, ""),
                        {c: stored.get(c) for c in table_columns[table]}, source=dict(source)))
            for index, (table, fields) in sorted(index_fields.items()):
                if len(fields) == n:
                    readings.append(CarvedCandidate(
                        row.carved_id, index, "", _named(fields, row.values), source={**source, "indexOf": table},
                        statuses=[Status("sqlite.candidate_index_entry", {"index": index, "table": table})]))
        else:
            for table, cols in sorted(table_columns.items()):
                if table in record_columns or not (table in ROWID_ALIAS or table in ("meta", "indexed_db_metadata")):
                    continue
                if len(cols) == n:
                    values = dict(zip(cols, row.values))
                    alias = ROWID_ALIAS.get(table)
                    if alias is not None and values.get(alias) is None:
                        values[alias] = row.rowid
                    readings.append(CarvedCandidate(row.carved_id, table, TABLE_ROLES.get(table, ""), values,
                                                    source=dict(source)))
        if not readings:
            out.append(CarvedCandidate(row.carved_id, "", "", {f"column {i + 1}": v for i, v in enumerate(row.values)},
                                       source=source,
                                       statuses=[Status("sqlite.no_candidate_table", {"columns": n})]))
            continue
        for cand in readings:
            _read_candidate(cand, helper)
            out.append(cand)
    return out


def _read_candidate(cand: CarvedCandidate, helper: _Builder) -> None:
    v = cand.fields
    if any(_unrecoverable(x) for x in v.values()):
        cand.statuses.append(Status("sqlite.value_unrecoverable", {
            "column": ", ".join(k for k, x in v.items() if _unrecoverable(x))}))
    if cand.table == "records":
        raw_key, raw_value = v.get("key"), v.get("value")
        if not isinstance(raw_key, (bytes, bytearray)) or not isinstance(raw_value, (bytes, bytearray)):
            cand.statuses.append(Status("sqlite.candidate_types", {"table": cand.table}))
            return
        cand.key, st = decode_sortable_key(bytes(raw_key))
        if st is not None:
            cand.statuses.append(st)
        rec = Record(0, _int(v.get("object_store_id")) or -1, None, None, cand.key, None, "carved",
                     bytes(raw_key), bytes(raw_value))
        cand.value = helper.decode_value(bytes(raw_value), _int(v.get("compression_type")), rec)
        return
    if cand.table == "object_stores":
        name, st = _utf16(v.get("name"), "object_store_name")
        if st is not None:
            cand.statuses.append(st)
        kp = v.get("key_path")
        key_path, st2 = decode_sqlite_key_path(bytes(kp) if isinstance(kp, (bytes, bytearray)) else None) \
            if kp is None or isinstance(kp, (bytes, bytearray)) else (None, Status(
                "sqlite.candidate_types", {"table": cand.table}))
        if st2 is not None:
            cand.statuses.append(st2)
        cand.decoded = {"name": name, "keyPath": key_path.to_json() if key_path else None}
        return
    if cand.table == "indexes":
        name, st = _utf16(v.get("name"), "index_name")
        if st is not None:
            cand.statuses.append(st)
        kp = v.get("key_path")
        key_path, st2 = decode_sqlite_key_path(bytes(kp) if isinstance(kp, (bytes, bytearray)) else None) \
            if kp is None or isinstance(kp, (bytes, bytearray)) else (None, Status(
                "sqlite.candidate_types", {"table": cand.table}))
        if st2 is not None:
            cand.statuses.append(st2)
        cand.decoded = {"name": name, "keyPath": key_path.to_json() if key_path else None}
        return
    if cand.table == "index_references":
        raw_key, raw_pk = v.get("key"), v.get("record_key")
        if not isinstance(raw_key, (bytes, bytearray)) or not isinstance(raw_pk, (bytes, bytearray)):
            cand.statuses.append(Status("sqlite.candidate_types", {"table": cand.table}))
            return
        cand.key, st = decode_sortable_key(bytes(raw_key))
        if st is not None:
            cand.statuses.append(st)
        primary_key, st = decode_sortable_key(bytes(raw_pk))
        if st is not None:
            cand.statuses.append(st)
        cand.decoded = {"primaryKey": primary_key.to_json() if primary_key else None}
        return
    if cand.table == "indexed_db_metadata":
        name, st = _utf16(v.get("name"), "database_name")
        if st is not None:
            cand.statuses.append(st)
        cand.decoded = {"name": name}
        return
    if cand.table == "blobs":
        name = v.get("file_name")
        if isinstance(name, (bytes, bytearray)):
            cand.decoded["fileName"], _ = _utf16(name, "file_name")
        lm = _int(v.get("last_modified"))
        if lm is not None:
            cand.decoded["lastModified"] = windows_us_to_iso(lm)[0]
        otype = _int(v.get("object_type"))
        if otype is not None:
            cand.decoded["objectType"] = OBJECT_TYPES.get(otype, f"unknown ({otype})")


def freeblock(table: str, page: int, offset: int, size: int, raw: bytes,
              source: dict[str, Any] | None = None) -> Freeblock:
    """A freeblock in a page of *table*, with the table's IndexedDB role."""
    return Freeblock(table, TABLE_ROLES.get(table, ""), page, offset, size, raw, dict(source or {}))
