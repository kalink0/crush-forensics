# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""WebKit IndexedDB on SQLite (Safari, WKWebView, WebKitGTK, WPE): one
database per IndexedDB.sqlite3, read into the backend-neutral model from
the rows the caller passes in.

Format described by (WebKit/WebKit at commit
3cf0e887a3fa676050bea0d98b87242b424dfe96; used as the description of the
format, not ported):
    Source/WebCore/Modules/indexeddb/server/SQLiteIDBBackingStore.cpp:
        IDBDatabaseInfo (key, value): MetadataVersion (1, 2), DatabaseName
        (metadata version 1: bound as text; 2: bound as a BLOB of the
        name's UTF-16 code units, read with columnBlobAsString),
        DatabaseVersion (the version as decimal text), MaxObjectStoreID
        (written once, 1); ObjectStoreInfo (id, name, keyPath, autoInc[,
        maxIndexID]); KeyGenerators (objectStoreID, currentKey): the last
        key the generator handed out -- the next one is currentKey + 1
        (generateKeyNumber); IndexInfo (id, name, objectStoreID, keyPath,
        isUnique, multiEntry); Records (objectStoreID, key, value[,
        recordID]): key the serialized key (bound as text: CAST(? AS
        TEXT)), value the SerializedScriptValue bytes; IndexRecords
        (indexID, objectStoreID, key, value[, objectStoreRecordID]): the
        index key and the record's primary key; BlobRecords
        (objectStoreRow, blobURL): objectStoreRow is the record's row id;
        BlobFiles (blobURL, fileName): the file "<n>.blob" in the database's
        own folder (next to IndexedDB.sqlite3); FileSystemHandleRecords
        (objectStoreRow, globalIdentifier, kind, path, name). Every table is
        a rowid table; Records and IndexRecords have ordinary indexes
        (RecordsIndex, IndexRecordsIndex, IndexRecordsRecordIndex).
        migrateIDBDatabaseInfoTableIfNecessary: a database can hold
        MetadataVersion 2 with the name still in the version 1 form (the
        source's workaround for rdar://163219457 compares the name read both
        ways with the name being opened and migrates again).
    Source/WebKit/NetworkProcess/storage/NetworkStorageManager.cpp,
    OriginStorageManager.cpp: the origin folder <root>/<top origin>/<origin>
        holds the file "origin" and the folder IndexedDB/<database>/ -- the
        origin file is two folders above a database's own folder.
    Source/WebCore/storage/StorageUtilities.cpp (writeOriginToFile),
    Source/WebCore/platform/WebCorePersistentCoders.cpp (ClientOrigin,
    SecurityOriginData), Source/WTF/wtf/persistence/PersistentCoders.cpp,
    PersistentDecoder.cpp, PersistentCoders.h: the origin file is a
    WTF::Persistence ClientOrigin -- topOrigin, then clientOrigin, each a
    SecurityOriginData (protocol String, host String, port optional<u16>);
    a String is u32 length (0xFFFFFFFF: null), a bool is8Bit, then the
    Latin-1 bytes or UTF-16 code units; numbers in the writer's byte order
    (little-endian on every platform WebKit ships on); no checksum.
    Source/WebCore/page/SecurityOriginData.cpp (toString): how an origin
    reads ("file://"; scheme://host[:port]).

Keys and key paths: webkit_keys; values: webkit (SerializedScriptValue).
A Blob or File in a value names its blob by URL; the URL leads to BlobFiles'
file name (SerializedScriptValue.cpp blobFilePathForBlobURL; a blob URL is
one blob's, so the pairing holds for older record versions too).

Input: SQLiteRow (chromium_sqlite) -- one row of one table as stored, with
its state: "current" or the WAL status of the frames a differing version is
in (identity: the row id; copies of the current row are only counted, see
chromium_sqlite.split_history). Records.key, IndexRecords.key and
IndexRecords.value as their stored bytes (text the caller read as text is
taken as its UTF-8 bytes); IDBDatabaseInfo rows with the value's stored
bytes as values["raw"] and its storage class ("text", "blob") as
values["storage"]. The caller reads SQLite, the folder and the origin file;
this module never does.

History: an older Records row is a record version (its Blob/File nodes are
paired by URL); an older IndexRecords row an index entry in its WAL state;
ObjectStoreInfo / IndexInfo rows no longer current are deleted stores /
indexes, other names of current ones former names; older IDBDatabaseInfo
and KeyGenerators rows are listed in the database / store facts; older
BlobFiles rows are external objects of their WAL state; older BlobRecords
and FileSystemHandleRecords rows are counted (walRowsNotListed: they name a
record by row id, which SQLite reuses).

Freelist rows (CarvedRow, carved_candidates()): a table-leaf cell is read as
each WebKit table with as many columns, an index b-tree cell as each
ordinary index on a WebKit table with as many fields; every reading is its
own CarvedCandidate, none is chosen.
"""
from __future__ import annotations

import struct
from collections.abc import Iterable
from typing import Any

from crush.formats.indexeddb.chromium_sqlite import CarvedRow, FileStore, SQLiteRow, split_history
from crush.formats.indexeddb.jsvalue import JSValue, walk
from crush.formats.indexeddb.model import (
    CarvedCandidate,
    Database,
    DecodedValue,
    ExternalObject,
    Freeblock,
    Index,
    IndexedDBSource,
    IndexEntry,
    ObjectStore,
    Record,
)
from crush.formats.indexeddb.status import Status
from crush.formats.indexeddb.webkit import decode_ssv
from crush.formats.indexeddb.webkit_keys import ENCODING_CURRENT, decode_webkit_key, decode_webkit_key_path

FORMAT = "WebKit IndexedDB (SQLite)"
ORIGIN_FORMAT = "WebKit origin file"
# The INTEGER PRIMARY KEY column of each rowid table.
ROWID_ALIAS = {"ObjectStoreInfo": "id", "Records": "recordID"}
# Columns bound as text that hold bytes (read as their stored bytes).
BYTE_COLUMNS = {"Records": ("key",), "IndexRecords": ("key", "value")}
TABLE_ROLES = {
    "Records": "records", "IndexRecords": "index", "IDBDatabaseInfo": "metadata", "ObjectStoreInfo": "metadata",
    "IndexInfo": "metadata", "KeyGenerators": "metadata", "BlobRecords": "blobs", "BlobFiles": "blobs",
    "FileSystemHandleRecords": "blobs",
}
INFO_KEYS = ("MetadataVersion", "DatabaseName", "DatabaseVersion", "MaxObjectStoreID")
FILE_SYSTEM_HANDLE_KINDS = ("file", "directory")
_WAL_STATES = ("wal_superseded", "wal_uncommitted", "wal_invalid", "wal_slack")
# The form each metadata version stores DatabaseName in.
_NAME_FORM = {1: "text", 2: "blob"}


def _int(value: Any) -> int | None:
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    if isinstance(value, (str, bytes, bytearray)):
        try:
            return int(value if isinstance(value, str) else bytes(value).decode("ascii"))
        except (ValueError, UnicodeDecodeError):
            return None
    return None


def _unrecoverable(value: Any) -> bool:
    """A column the WAL/freelist page reader couldn't recover (its overflow
    chain wasn't readable): the reader's placeholder text, not stored data."""
    return isinstance(value, str) and value in ("<OVERFLOW>", "<TRUNCATED>")


def _text(value: Any) -> str | None:
    if _unrecoverable(value):
        return None
    if isinstance(value, str):
        return value
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("utf-8", errors="replace")
    return None


def _bytes(value: Any) -> bytes | None:
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    if isinstance(value, str) and not _unrecoverable(value):
        # text read as text: its stored bytes are its UTF-8
        return value.encode("utf-8", errors="surrogatepass")
    return None


def _missing(value: Any, column: str) -> Status:
    if _unrecoverable(value):
        return Status("sqlite.value_unrecoverable", {"column": column})
    return Status("decode.invalid", {"format": FORMAT, "what": f"{column}_type", "offset": 0})


def database_name(raw: Any, storage: Any, metadata_version: int | None) -> tuple[str | None, list[Status]]:
    """IDBDatabaseInfo DatabaseName from its stored bytes, in the form its
    storage class says: text (the metadata version 1 form) as text, a BLOB
    (the version 2 form) as UTF-16 code units (little-endian, as every
    WebKit platform writes). A form that isn't the metadata version's gets
    webkit.database_name_form; the name is still shown as stored."""
    data = _bytes(raw)
    if data is None:
        return None, [_missing(raw, "DatabaseName")]
    if storage == "text":
        name: str | None = data.decode("utf-8", errors="replace")
    elif storage == "blob":
        if len(data) % 2:
            return None, [Status("decode.invalid", {"format": FORMAT, "what": "DatabaseName", "offset": 0})]
        name = data.decode("utf-16-le", errors="surrogatepass")
    else:
        return None, [Status("decode.invalid", {"format": FORMAT, "what": "DatabaseName_type", "offset": 0})]
    statuses: list[Status] = []
    expected = _NAME_FORM.get(metadata_version) if metadata_version is not None else None
    if expected is not None and storage != expected:
        statuses.append(Status("webkit.database_name_form", {"metadataVersion": metadata_version, "stored": storage}))
    return name, statuses


# -- origin file ----------------------------------------------------------------------


class _OriginReader:
    def __init__(self, data: bytes) -> None:
        self.data = data
        self.pos = 0

    def take(self, n: int, what: str) -> bytes:
        if self.pos + n > len(self.data):
            raise _OriginError(Status("decode.truncated", {"offset": self.pos, "need": n}))
        out = self.data[self.pos:self.pos + n]
        self.pos += n
        return out

    def boolean(self, what: str) -> bool:
        off = self.pos
        b = self.take(1, what)[0]
        if b > 1:
            raise _OriginError(Status("decode.invalid", {"format": ORIGIN_FORMAT, "what": what, "offset": off}))
        return b == 1

    def string(self, what: str) -> str | None:
        (length,) = struct.unpack("<I", self.take(4, what))
        if length == 0xFFFFFFFF:
            return None  # the null string
        if self.boolean(f"{what}_is8bit"):
            return self.take(length, what).decode("latin-1")
        return self.take(2 * length, what).decode("utf-16-le", errors="surrogatepass")

    def origin(self, what: str) -> dict[str, Any]:
        protocol = self.string(f"{what}_protocol")
        host = self.string(f"{what}_host")
        port = struct.unpack("<H", self.take(2, f"{what}_port"))[0] if self.boolean(f"{what}_port_set") else None
        return {"protocol": protocol, "host": host, "port": port, "text": origin_text(protocol, host, port)}


class _OriginError(Exception):
    def __init__(self, status: Status) -> None:
        super().__init__(status.code)
        self.status = status


def origin_text(protocol: str | None, host: str | None, port: int | None) -> str:
    """How WebKit writes an origin (SecurityOriginData::toString)."""
    if protocol == "file":
        return "file://"
    if not protocol and not host:
        return ""
    return f"{protocol or ''}://{host or ''}" + (f":{port}" if port is not None else "")


def parse_origin_file(data: bytes) -> tuple[dict[str, Any] | None, list[Status]]:
    """The origin file's ClientOrigin: {"topOrigin": ..., "clientOrigin":
    ...}, each {protocol, host, port, text}; statuses where it breaks the
    encoding or has bytes after it."""
    reader = _OriginReader(data)
    try:
        top = reader.origin("topOrigin")
        client = reader.origin("clientOrigin")
    except _OriginError as exc:
        return None, [exc.status]
    statuses: list[Status] = []
    if reader.pos < len(data):
        statuses.append(Status("decode.trailing_bytes", {"offset": reader.pos, "count": len(data) - reader.pos}))
    return {"topOrigin": top, "clientOrigin": client}, statuses


# -- the database -------------------------------------------------------------------


class _Builder:
    def __init__(self, rows: Iterable[SQLiteRow], layout: str, files: FileStore | None,
                 files_status: dict[str, Any] | None, own_files: set[str],
                 origin: dict[str, Any] | None) -> None:
        self.layout = layout
        self.files = files
        self.file_list: dict[str, int] | None = dict(files.files()) if files is not None else None
        self.own_files = own_files
        self.origin = origin
        self.src = IndexedDBSource("webkit")
        if files_status:
            self.src.facts["blob_folder"] = files_status
        self.current, self.history, copies = split_history(rows)
        if copies:
            self.src.facts["walCopiesOfCurrent"] = dict(sorted(copies.items()))
        not_listed = {t: len(self.history.get(t, [])) for t in ("BlobRecords", "FileSystemHandleRecords")
                      if self.history.get(t)}
        if not_listed:
            self.src.facts["walRowsNotListed"] = not_listed
        self.blob_files: dict[str, str] = {}
        for r in self.current.get("BlobFiles", []):
            url, name = _text(r.values.get("blobURL")), _text(r.values.get("fileName"))
            if url is not None and name is not None:
                self.blob_files[url] = name
        # older BlobFiles rows: url -> (file name, row)
        self.old_blob_files: dict[str, tuple[str | None, SQLiteRow]] = {}
        for r in sorted(self.history.get("BlobFiles", []), key=lambda r: min(r.source.get("wal_frames") or [0])):
            url = _text(r.values.get("blobURL"))
            if url is not None and url not in self.old_blob_files:
                self.old_blob_files[url] = (_text(r.values.get("fileName")), r)
        self.old_urls_used: set[str] = set()
        self.blob_records: dict[int, list[SQLiteRow]] = {}
        for r in sorted(self.current.get("BlobRecords", []), key=lambda r: r.rowid or 0):
            row_id = _int(r.values.get("objectStoreRow"))
            if row_id is not None:
                self.blob_records.setdefault(row_id, []).append(r)
        self.handles: dict[int, list[SQLiteRow]] = {}
        for r in sorted(self.current.get("FileSystemHandleRecords", []), key=lambda r: r.rowid or 0):
            row_id = _int(r.values.get("objectStoreRow"))
            if row_id is not None:
                self.handles.setdefault(row_id, []).append(r)

    def build(self) -> IndexedDBSource:
        db = self._database()
        self.src.databases.append(db)
        self._records(db)
        self._old_blob_files(db)
        self._index_entries(db)
        self._other_files()
        return self.src

    # -- metadata -----------------------------------------------------------------

    def _info(self, rows: Iterable[SQLiteRow]) -> dict[str, SQLiteRow]:
        info: dict[str, SQLiteRow] = {}
        for r in rows:
            key = _text(r.values.get("key"))
            if key is not None:
                info[key] = r
        return info

    def _origin(self, db: Database) -> None:
        origin = self.origin
        if origin is None:
            return
        found = origin.get("status")
        path = origin.get("path")
        db.facts["originFile"] = {"status": found, "path": path}
        if found != "found":
            code = {"not_found": "webkit.origin_file_not_found", "unreadable": "webkit.origin_file_unreadable"}.get(
                str(found), "webkit.origin_file_not_available")
            params: dict[str, Any] = {"path": path}
            if found == "unreadable":
                params["detail"] = origin.get("detail") or ""
            db.statuses.append(Status(code, params))
            return
        data = origin.get("data")
        parsed, statuses = parse_origin_file(bytes(data) if isinstance(data, (bytes, bytearray)) else b"")
        db.statuses.extend(statuses)
        if parsed is None:
            return
        client, top = parsed["clientOrigin"], parsed["topOrigin"]
        db.origin = client["text"]
        db.facts["topOrigin"] = top["text"]
        db.facts["originFile"].update({"topOrigin": {k: top[k] for k in ("protocol", "host", "port")},
                                       "clientOrigin": {k: client[k] for k in ("protocol", "host", "port")}})

    def _database(self) -> Database:
        db = Database(0, None)
        db.facts["schema"] = self.layout
        info = self._info(self.current.get("IDBDatabaseInfo", []))
        metadata_version = _int(info["MetadataVersion"].values.get("value")) if "MetadataVersion" in info else None
        db.facts["metadataVersion"] = metadata_version
        if "DatabaseName" in info:
            v = info["DatabaseName"].values
            db.name, sts = database_name(v.get("raw", v.get("value")), v.get("storage"), metadata_version)
            db.statuses.extend(sts)
        if "DatabaseVersion" in info:
            db.version = _int(info["DatabaseVersion"].values.get("value"))
        if "MaxObjectStoreID" in info:
            db.facts["maxObjectStoreID"] = _int(info["MaxObjectStoreID"].values.get("value"))
        missing = [k for k in INFO_KEYS if k not in info]
        if missing:
            db.statuses.append(Status("webkit.database_info_missing", {"keys": ", ".join(missing)}))
        other = {k: _text(r.values.get("value")) for k, r in info.items() if k not in INFO_KEYS}
        if other:
            db.facts["otherDatabaseInfo"] = other
        older = self._older_info(metadata_version)
        if older:
            db.facts["walVersions"] = older
        self._origin(db)
        generators = {_int(r.values.get("objectStoreID")): _int(r.values.get("currentKey"))
                      for r in self.current.get("KeyGenerators", [])}
        stores: dict[int, ObjectStore] = {}
        for row in self.current.get("ObjectStoreInfo", []):
            store = self._store(row, generators, "current")
            stores[store.id] = store
            db.stores.append(store)
        for row in self.history.get("ObjectStoreInfo", []):
            sid = _int(row.values.get("id"))
            name = _text(row.values.get("name"))
            known = stores.get(sid) if sid is not None else None
            if known is None:
                store = self._store(row, {}, "deleted" if row.state == "wal_superseded" else row.state)
                store.facts["wal"] = {"state": row.state, "frames": row.source.get("wal_frames", [])}
                stores[store.id] = store
                db.stores.append(store)
            elif name is not None and name != known.name and name not in known.former_names:
                if row.state == "wal_superseded":
                    known.former_names.append(name)
                else:
                    known.facts.setdefault("walNames", []).append({"name": name, "state": row.state})

        def owner_of(store_id: int | None) -> ObjectStore:
            owner = stores.get(store_id) if store_id is not None else None
            if owner is None:
                owner = ObjectStore(store_id if store_id is not None else -1, None, state="deleted")
                stores[owner.id] = owner
                db.stores.append(owner)
            return owner

        for row in self.history.get("KeyGenerators", []):
            owner_of(_int(row.values.get("objectStoreID"))).facts.setdefault("walKeyGenerators", []).append({
                "currentKey": _int(row.values.get("currentKey")), "state": row.state,
                "frames": row.source.get("wal_frames", [])})
        indexes: dict[int, Index] = {}
        for row in self.current.get("IndexInfo", []):
            idx = self._index(row)
            owner_of(_int(row.values.get("objectStoreID"))).indexes.append(idx)
            indexes[idx.id] = idx
        for row in self.history.get("IndexInfo", []):
            iid = _int(row.values.get("id"))
            name = _text(row.values.get("name"))
            known_index = indexes.get(iid) if iid is not None else None
            if known_index is None:
                idx = self._index(row)
                idx.state = "deleted" if row.state == "wal_superseded" else row.state
                idx.facts["wal"] = {"state": row.state, "frames": row.source.get("wal_frames", [])}
                owner_of(_int(row.values.get("objectStoreID"))).indexes.append(idx)
                indexes[idx.id] = idx
            elif name is not None and name != known_index.name and name not in known_index.former_names:
                if row.state == "wal_superseded":
                    known_index.former_names.append(name)
                else:
                    known_index.facts.setdefault("walNames", []).append({"name": name, "state": row.state})
        for store in db.stores:
            store.indexes.sort(key=lambda i: i.id)
        db.stores.sort(key=lambda s: s.id)
        return db

    def _older_info(self, metadata_version: int | None) -> list[dict[str, Any]]:
        """Older IDBDatabaseInfo rows, each as the key it holds and its value
        (DatabaseName read in the form its storage class says)."""
        out: list[dict[str, Any]] = []
        for r in sorted(self.history.get("IDBDatabaseInfo", []),
                        key=lambda r: min(r.source.get("wal_frames") or [0])):
            key = _text(r.values.get("key"))
            entry: dict[str, Any] = {"key": key, "state": r.state, "frames": r.source.get("wal_frames", [])}
            if key == "DatabaseName":
                name, sts = database_name(r.values.get("raw", r.values.get("value")), r.values.get("storage"),
                                          metadata_version)
                entry["value"] = name
                if sts:
                    entry["statuses"] = [s.to_json() for s in sts]
            else:
                entry["value"] = _text(r.values.get("value")) if not isinstance(r.values.get("value"), int) \
                    else r.values.get("value")
            out.append(entry)
        return out

    def _store(self, row: SQLiteRow, generators: dict[int | None, int | None], state: str) -> ObjectStore:
        v = row.values
        store = ObjectStore(_int(v.get("id")) or 0, _text(v.get("name")), state=state)
        store.key_path, st, encoding = decode_webkit_key_path(v.get("keyPath"))
        if st is not None:
            store.facts["statuses"] = [st.to_json()]
        if encoding is not None:
            store.facts["keyPathEncoding"] = encoding
        auto = _int(v.get("autoInc"))
        store.auto_increment = None if auto is None else auto != 0
        if "maxIndexID" in v:
            store.max_index_id = _int(v.get("maxIndexID"))
        if store.id in generators:
            current_key = generators[store.id]
            store.facts["keyGeneratorsCurrentKey"] = current_key
            if store.auto_increment and current_key is not None:
                # the model's number is the next key (as the other backends
                # store it); WebKit stores the last one handed out
                store.key_generator_current_number = current_key + 1
        return store

    def _index(self, row: SQLiteRow) -> Index:
        v = row.values
        idx = Index(_int(v.get("id")) or 0, _text(v.get("name")))
        idx.key_path, st, encoding = decode_webkit_key_path(v.get("keyPath"))
        if st is not None:
            idx.facts["statuses"] = [st.to_json()]
        if encoding is not None:
            idx.facts["keyPathEncoding"] = encoding
        unique, multi = _int(v.get("isUnique")), _int(v.get("multiEntry"))
        idx.unique = None if unique is None else unique != 0
        idx.multi_entry = None if multi is None else multi != 0
        return idx

    # -- records ------------------------------------------------------------------

    def _records(self, db: Database) -> None:
        stores = {s.id: s for s in db.stores}
        for row in self.current.get("Records", []):
            self.src.records.append(self._record(row, db, stores))
        for row in sorted(self.history.get("Records", []),
                          key=lambda r: (_WAL_STATES.index(r.state) if r.state in _WAL_STATES else 9,
                                         min(r.source.get("wal_frames") or [0]))):
            self.src.records.append(self._record(row, db, stores))

    def _record(self, row: SQLiteRow, db: Database, stores: dict[int, ObjectStore]) -> Record:
        v = row.values
        store_id = _int(v.get("objectStoreID"))
        store = stores.get(store_id) if store_id is not None else None
        raw_key = _bytes(v.get("key"))
        data = v.get("value")
        record_id = _int(v.get("recordID")) if "recordID" in v else row.rowid
        rec = Record(db.id, store_id if store_id is not None else -1, db.name, store.name if store else None,
                     None, None, row.state, raw_key or b"",
                     bytes(data) if isinstance(data, (bytes, bytearray)) else None,
                     source={"table": "Records", "recordID": record_id, **row.source})
        if raw_key is not None:
            rec.key, st, encoding = decode_webkit_key(raw_key)
            if encoding is not None and encoding != ENCODING_CURRENT:
                rec.source["keyEncoding"] = encoding
            if st is not None:
                rec.statuses.append(st)
        else:
            rec.statuses.append(_missing(v.get("key"), "key"))
        if row.state == "current" and record_id is not None:
            rec.external = self._external(record_id, rec)
        if isinstance(data, (bytes, bytearray)):
            rec.value = self.decode_value(bytes(data), rec)
        else:
            rec.value = DecodedValue(None, statuses=[_missing(data, "value")])
        return rec

    def decode_value(self, raw: bytes, rec: Record) -> DecodedValue:
        res = decode_ssv(raw)
        facts: dict[str, Any] = dict(res.facts)
        dv = DecodedValue(res.value, facts, statuses=list(res.statuses))
        if res.value is not None:
            if rec.state == "current":
                self._resolve_external(res.value, rec)
            elif rec.state != "carved":
                self._resolve_older(res.value, rec)
        return dv

    def _file_object(self, ext: ExternalObject, name: str | None) -> None:
        if name is None:
            ext.file_status = "not_found" if self.file_list is not None else "not_available"
            return
        ext.source["fileName"] = name
        ext.path = name
        if self.file_list is None:
            ext.file_status = "not_available"
        elif name in self.file_list:
            ext.file_status = "found"
            ext.file_size = self.file_list[name]
        else:
            ext.file_status = "not_found"

    def _external(self, record_id: int, rec: Record) -> list[ExternalObject]:
        out: list[ExternalObject] = []
        for pos, row in enumerate(self.blob_records.get(record_id, [])):
            url = _text(row.values.get("blobURL"))
            ext = ExternalObject(rec.database_id, rec.store_id, rec.key, pos, "Blob", state=rec.state,
                                 source={"table": "BlobRecords", "blobURL": url})
            name = self.blob_files.get(url) if url is not None else None
            if name is None:
                ext.statuses.append(Status("webkit.blob_file_row_missing", {"url": url}))
            self._file_object(ext, name)
            out.append(ext)
            self.src.external_objects.append(ext)
        for pos, row in enumerate(self.handles.get(record_id, []), start=len(out)):
            v = row.values
            kind = _int(v.get("kind"))
            ext = ExternalObject(rec.database_id, rec.store_id, rec.key, pos, "FileSystemHandle",
                                 file_name=_text(v.get("name")), file_status="no_blob_file", state=rec.state,
                                 token=_bytes(v.get("globalIdentifier")),
                                 source={"table": "FileSystemHandleRecords", "path": _text(v.get("path")),
                                         "kind": FILE_SYSTEM_HANDLE_KINDS[kind]
                                         if kind is not None and 0 <= kind < 2 else kind})
            out.append(ext)
            self.src.external_objects.append(ext)
        return out

    @staticmethod
    def _describe(node: JSValue, ext: ExternalObject) -> None:
        ext.mime_type = node.attrs.get("type")
        if node.kind == "Blob":
            ext.size = node.attrs.get("size")
        else:
            ext.object_type = "File"
            ext.file_name = node.attrs.get("name")
        node.attrs["fileStatus"] = ext.file_status
        if ext.path is not None:
            node.attrs["path"] = ext.path

    def _resolve_external(self, root: JSValue, rec: Record) -> None:
        by_url = {e.source.get("blobURL"): e for e in rec.external if e.object_type in ("Blob", "File")}
        for node in walk(root):
            if node.kind not in ("Blob", "File") or "url" not in node.attrs:
                continue
            ext = by_url.get(node.attrs["url"])
            if ext is None:
                node.status = Status("external.missing_entry", {"index": node.attrs["url"]})
                continue
            self._describe(node, ext)

    def _resolve_older(self, root: JSValue, rec: Record) -> None:
        """An older record version: each Blob/File node's file by its URL
        (BlobFiles, current or older rows), as an external object of the
        version's state."""
        for node in walk(root):
            if node.kind not in ("Blob", "File") or "url" not in node.attrs:
                continue
            url = node.attrs["url"]
            source: dict[str, Any] = {"table": "BlobFiles", "blobURL": url}
            name = self.blob_files.get(url)
            if name is None and url in self.old_blob_files:
                name, old = self.old_blob_files[url]
                self.old_urls_used.add(url)
                source.update({"rowState": old.state, "wal_frames": old.source.get("wal_frames", [])})
            ext = ExternalObject(rec.database_id, rec.store_id, rec.key, len(rec.external), "Blob", state=rec.state,
                                 source=source)
            if name is None:
                ext.statuses.append(Status("webkit.blob_file_row_missing", {"url": url}))
            self._file_object(ext, name)
            self._describe(node, ext)
            rec.external.append(ext)
            self.src.external_objects.append(ext)

    def _old_blob_files(self, db: Database) -> None:
        """Older BlobFiles rows no older record version named."""
        for url, (name, row) in self.old_blob_files.items():
            if url in self.old_urls_used or url in self.blob_files:
                continue
            ext = ExternalObject(db.id, -1, None, -1, "Blob", state=row.state,
                                 source={"table": "BlobFiles", "blobURL": url, **row.source})
            self._file_object(ext, name)
            self.src.external_objects.append(ext)

    # -- index entries ------------------------------------------------------------

    def _index_entries(self, db: Database) -> None:
        index_names = {i.id: i.name for s in db.stores for i in s.indexes}
        store_names = {s.id: s.name for s in db.stores}
        by_record_id = {(_int(r.values.get("recordID")) if "recordID" in r.values else r.rowid):
                        (_int(r.values.get("objectStoreID")), _bytes(r.values.get("key")))
                        for r in self.current.get("Records", [])}
        record_keys = set(by_record_id.values())
        for row in [*self.current.get("IndexRecords", []), *self.history.get("IndexRecords", [])]:
            v = row.values
            index_id = _int(v.get("indexID"))
            store_id = _int(v.get("objectStoreID"))
            raw_key, raw_pk = _bytes(v.get("key")), _bytes(v.get("value"))
            statuses: list[Status] = []
            key = pk = None
            if raw_key is not None:
                key, st, _ = decode_webkit_key(raw_key)
                if st is not None:
                    statuses.append(st)
            else:
                statuses.append(_missing(v.get("key"), "key"))
            if raw_pk is not None:
                pk, st, _ = decode_webkit_key(raw_pk)
                if st is not None:
                    statuses.append(st)
            else:
                statuses.append(_missing(v.get("value"), "value"))
            source: dict[str, Any] = {"table": "IndexRecords", **row.source}
            if "objectStoreRecordID" in v:
                record_id = _int(v.get("objectStoreRecordID"))
                source["objectStoreRecordID"] = record_id
                # the row id names the record; SQLite reuses a row id once
                # its row is gone, so the record's key has to match too
                same_row = by_record_id.get(record_id) == (store_id, raw_pk)
            else:  # Records v1/v2: the entry names its record by primary key only
                same_row = (store_id, raw_pk) in record_keys
            # "present": the current record the entry names; "stale": a
            # current record has the key, but the entry is of an older
            # version (or names another row); "absent": no current record.
            if same_row and row.state == "current":
                record_state = "present"
            elif (store_id, raw_pk) in record_keys:
                record_state = "stale"
            else:
                record_state = "absent"
            entry = IndexEntry(
                db.id, store_id if store_id is not None else -1, index_id if index_id is not None else -1,
                db.name, store_names.get(store_id) if store_id is not None else None,
                index_names.get(index_id) if index_id is not None else None,
                key, pk, record_state, row.state, raw_key or b"", raw_pk, source=source,
            )
            entry.statuses.extend(statuses)
            self.src.index_entries.append(entry)

    def _other_files(self) -> None:
        if self.file_list is None:
            return
        named = {e.path for e in self.src.external_objects if e.path and e.state == "current"}
        older = {e.path for e in self.src.external_objects if e.path and e.state != "current"}
        for path, size in sorted(self.file_list.items()):
            if path in self.own_files or path in named:
                continue
            self.src.other_blob_files.append({
                "path": path, "size": size,
                "referenced_by": "superseded_entry" if path in older else "none",
            })


def build_source(rows: Iterable[SQLiteRow], layout: str, files: FileStore | None = None,
                 files_status: dict[str, Any] | None = None, own_files: Iterable[str] = (),
                 origin: dict[str, Any] | None = None) -> IndexedDBSource:
    """The IndexedDB model of one WebKit IndexedDB.sqlite3. *rows*: every row
    of its tables (current state and WAL history); *files*: the database's
    own folder as the caller reaches it (None: not available), where the
    "<n>.blob" files are; *own_files*: the database's own file names in
    that folder (never listed as blob files); *origin*: the origin file as
    the caller found it -- {"status": "found" | "not_found" |
    "not_available" | "unreadable", "path", "data" (found), "detail"
    (unreadable)}; None: not looked for."""
    return _Builder(rows, layout, files, files_status, set(own_files), origin).build()


# -- freelist rows ----------------------------------------------------------------


def _named(names: list[str], values: list[Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for i, (name, value) in enumerate(zip(names, values)):
        out[name if names.count(name) == 1 else f"{name} ({i + 1})"] = value
    return out


def carved_candidates(carved: Iterable[CarvedRow], table_columns: dict[str, list[str]],
                      index_fields: dict[str, tuple[str, list[str]]]) -> list[CarvedCandidate]:
    """Every reading of every carved cell (a freed page doesn't say which
    table it belonged to -- heuristic, all candidates kept): a table-leaf
    cell as each WebKit table with as many columns; an index b-tree cell as
    each ordinary index on a WebKit table with as many fields (*index_fields*:
    index -> (table, its entry's fields in record order); an index entry,
    not table data)."""
    out: list[CarvedCandidate] = []
    helper = _Builder([], "", None, None, set(), None)
    for row in carved:
        n = len(row.values)
        source = {"rowid": row.rowid, **row.source}
        readings: list[CarvedCandidate] = []
        if row.btree == "index":
            for index, (table, fields) in sorted(index_fields.items()):
                if len(fields) == n:
                    readings.append(CarvedCandidate(
                        row.carved_id, index, "", _named(fields, row.values), source={**source, "indexOf": table},
                        statuses=[Status("sqlite.candidate_index_entry", {"index": index, "table": table})]))
        else:
            for table, cols in sorted(table_columns.items()):
                if len(cols) != n:
                    continue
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
    if cand.table == "Records":
        raw_key, data = _bytes(v.get("key")), v.get("value")
        if raw_key is None or not isinstance(data, (bytes, bytearray)):
            cand.statuses.append(Status("sqlite.candidate_types", {"table": cand.table}))
            return
        cand.key, st, _ = decode_webkit_key(raw_key)
        if st is not None:
            cand.statuses.append(st)
        rec = Record(0, _int(v.get("objectStoreID")) or -1, None, None, cand.key, None, "carved",
                     raw_key, bytes(data))
        cand.value = helper.decode_value(bytes(data), rec)
        return
    if cand.table == "IndexRecords":
        raw_key, raw_pk = _bytes(v.get("key")), _bytes(v.get("value"))
        if raw_key is None or raw_pk is None:
            cand.statuses.append(Status("sqlite.candidate_types", {"table": cand.table}))
            return
        cand.key, st, _ = decode_webkit_key(raw_key)
        if st is not None:
            cand.statuses.append(st)
        primary_key, st, _ = decode_webkit_key(raw_pk)
        if st is not None:
            cand.statuses.append(st)
        cand.decoded = {"primaryKey": primary_key.to_json() if primary_key else None}
        return
    if cand.table in ("ObjectStoreInfo", "IndexInfo"):
        name = v.get("name")
        if name is not None and not isinstance(name, str):
            cand.statuses.append(Status("sqlite.candidate_types", {"table": cand.table}))
            return
        key_path, st, _ = decode_webkit_key_path(v.get("keyPath"))
        if st is not None:
            cand.statuses.append(st)
        cand.decoded = {"name": name, "keyPath": key_path.to_json() if key_path else None}


def freeblock(table: str, page: int, offset: int, size: int, raw: bytes,
              source: dict[str, Any] | None = None) -> Freeblock:
    """A freeblock in a page of *table*, with the table's IndexedDB role."""
    return Freeblock(table, TABLE_ROLES.get(table, ""), page, offset, size, raw, dict(source or {}))
