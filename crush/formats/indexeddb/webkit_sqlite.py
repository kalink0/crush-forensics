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
        (metadata version 1: text; 2: a BLOB of the name's UTF-16 code
        units, columnBlobAsString), DatabaseVersion (the version as decimal
        text), MaxObjectStoreID (written once, 1);
        ObjectStoreInfo (id, name, keyPath, autoInc[, maxIndexID]);
        KeyGenerators (objectStoreID, currentKey): the last key the
        generator handed out -- the next one is currentKey + 1
        (generateKeyNumber); IndexInfo (id, name, objectStoreID, keyPath,
        isUnique, multiEntry); Records (objectStoreID, key, value[,
        recordID]): key the serialized key (bound as text: CAST(? AS
        TEXT)), value the SerializedScriptValue bytes; IndexRecords
        (indexID, objectStoreID, key, value[, objectStoreRecordID]): the
        index key and the record's primary key; BlobRecords
        (objectStoreRow, blobURL): objectStoreRow is the record's row id;
        BlobFiles (blobURL, fileName): the file "<n>.blob" in the database's
        own folder (next to IndexedDB.sqlite3); FileSystemHandleRecords
        (objectStoreRow, globalIdentifier, kind, path, name).

Keys and key paths: webkit_keys; values: webkit (SerializedScriptValue).
A Blob or File in a value names its blob by URL; the URL leads to the
record's BlobRecords row and from there to BlobFiles' file name
(SerializedScriptValue.cpp blobFilePathForBlobURL).

Input: SQLiteRow (chromium_sqlite) -- one row of one table as stored, with
its state; Records.key, IndexRecords.key and IndexRecords.value as their
stored bytes; IDBDatabaseInfo rows with the value's stored bytes as
values["raw"]. The caller reads SQLite and the folder; this module never
does.
"""
from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from crush.formats.indexeddb.chromium_sqlite import FileStore, SQLiteRow, split_history
from crush.formats.indexeddb.jsvalue import JSValue, walk
from crush.formats.indexeddb.model import (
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


def _text(value: Any) -> str | None:
    if isinstance(value, str):
        return value
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("utf-8", errors="replace")
    return None


def _bytes(value: Any) -> bytes | None:
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    if isinstance(value, str):  # a text value read as text (the caller casts; kept for safety)
        return value.encode("utf-8", errors="surrogatepass")
    return None


def database_name(raw: Any, text: Any, metadata_version: int | None) -> tuple[str | None, Status | None]:
    """IDBDatabaseInfo DatabaseName: text (metadata version 1) or the UTF-16
    code units' bytes (2, little-endian as every WebKit platform writes)."""
    if metadata_version == 1:
        return _text(text), None
    data = _bytes(raw)
    if data is None or len(data) % 2:
        return None, Status("decode.invalid", {"format": FORMAT, "what": "DatabaseName", "offset": 0})
    return data.decode("utf-16-le", errors="surrogatepass"), None


class _Builder:
    def __init__(self, rows: Iterable[SQLiteRow], layout: str, files: FileStore | None,
                 files_status: dict[str, Any] | None, own_files: set[str]) -> None:
        self.layout = layout
        self.files = files
        self.file_list: dict[str, int] | None = dict(files.files()) if files is not None else None
        self.own_files = own_files
        self.src = IndexedDBSource("webkit")
        if files_status:
            self.src.facts["blob_folder"] = files_status
        self.current, self.history, copies = split_history(rows)
        if copies:
            self.src.facts["walCopiesOfCurrent"] = dict(sorted(copies.items()))
        self.blob_files: dict[str, str] = {}
        for r in self.current.get("BlobFiles", []):
            url, name = _text(r.values.get("blobURL")), _text(r.values.get("fileName"))
            if url is not None and name is not None:
                self.blob_files[url] = name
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
        self._index_entries(db)
        self._other_files()
        return self.src

    # -- metadata -----------------------------------------------------------------

    def _database(self) -> Database:
        db = Database(0, None)
        db.facts["schema"] = self.layout
        info: dict[str, SQLiteRow] = {}
        for r in self.current.get("IDBDatabaseInfo", []):
            key = _text(r.values.get("key"))
            if key is not None:
                info[key] = r
        metadata_version = _int(info["MetadataVersion"].values.get("value")) if "MetadataVersion" in info else None
        db.facts["metadataVersion"] = metadata_version
        if "DatabaseName" in info:
            v = info["DatabaseName"].values
            db.name, st = database_name(v.get("raw", v.get("value")), v.get("value"), metadata_version)
            if st is not None:
                db.statuses.append(st)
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
        generators = {_int(r.values.get("objectStoreID")): _int(r.values.get("currentKey"))
                      for r in self.current.get("KeyGenerators", [])}
        stores: dict[int, ObjectStore] = {}
        for row in self.current.get("ObjectStoreInfo", []):
            store = self._store(row, generators)
            stores[store.id] = store
            db.stores.append(store)

        def owner_of(store_id: int | None) -> ObjectStore:
            owner = stores.get(store_id) if store_id is not None else None
            if owner is None:
                owner = ObjectStore(store_id if store_id is not None else -1, None, state="deleted")
                stores[owner.id] = owner
                db.stores.append(owner)
            return owner

        for row in self.current.get("IndexInfo", []):
            idx = self._index(row)
            owner_of(_int(row.values.get("objectStoreID"))).indexes.append(idx)
        for store in db.stores:
            store.indexes.sort(key=lambda i: i.id)
        db.stores.sort(key=lambda s: s.id)
        return db

    def _store(self, row: SQLiteRow, generators: dict[int | None, int | None]) -> ObjectStore:
        v = row.values
        store = ObjectStore(_int(v.get("id")) or 0, _text(v.get("name")))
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
            rec.statuses.append(Status("decode.invalid", {"format": FORMAT, "what": "key_type", "offset": 0}))
        if row.state == "current" and record_id is not None:
            rec.external = self._external(record_id, rec)
        if isinstance(data, (bytes, bytearray)):
            rec.value = self.decode_value(bytes(data), rec)
        else:
            rec.value = DecodedValue(None, statuses=[
                Status("decode.invalid", {"format": FORMAT, "what": "value_type", "offset": 0})])
        return rec

    def decode_value(self, raw: bytes, rec: Record) -> DecodedValue:
        res = decode_ssv(raw)
        facts: dict[str, Any] = dict(res.facts)
        dv = DecodedValue(res.value, facts, statuses=list(res.statuses))
        self._resolve_external(res.value, rec)
        return dv

    def _external(self, record_id: int, rec: Record) -> list[ExternalObject]:
        out: list[ExternalObject] = []
        for pos, row in enumerate(self.blob_records.get(record_id, [])):
            url = _text(row.values.get("blobURL"))
            ext = ExternalObject(rec.database_id, rec.store_id, rec.key, pos, "Blob", state=rec.state,
                                 source={"table": "BlobRecords", "blobURL": url})
            name = self.blob_files.get(url) if url is not None else None
            if name is None:
                ext.statuses.append(Status("webkit.blob_file_row_missing", {"url": url}))
                ext.file_status = "not_found" if self.file_list is not None else "not_available"
            else:
                ext.source["fileName"] = name
                ext.path = name
                if self.file_list is None:
                    ext.file_status = "not_available"
                elif name in self.file_list:
                    ext.file_status = "found"
                    ext.file_size = self.file_list[name]
                else:
                    ext.file_status = "not_found"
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

    def _resolve_external(self, root: JSValue, rec: Record) -> None:
        by_url = {e.source.get("blobURL"): e for e in rec.external if e.object_type in ("Blob", "File")}
        for node in walk(root):
            if node.kind not in ("Blob", "File") or "url" not in node.attrs:
                continue
            ext = by_url.get(node.attrs["url"])
            if ext is None:
                if rec.state == "current":
                    node.status = Status("external.missing_entry", {"index": node.attrs["url"]})
                continue
            ext.mime_type = node.attrs.get("type")
            if node.kind == "Blob":
                ext.size = node.attrs.get("size")
            else:
                ext.object_type = "File"
                ext.file_name = node.attrs.get("name")
            node.attrs["fileStatus"] = ext.file_status
            if ext.path is not None:
                node.attrs["path"] = ext.path

    # -- index entries ------------------------------------------------------------

    def _index_entries(self, db: Database) -> None:
        index_names = {i.id: i.name for s in db.stores for i in s.indexes}
        store_names = {s.id: s.name for s in db.stores}
        record_ids = {(_int(r.values.get("recordID")) if "recordID" in r.values else r.rowid)
                      for r in self.current.get("Records", [])}
        record_keys = {(_int(r.values.get("objectStoreID")), _bytes(r.values.get("key")))
                       for r in self.current.get("Records", [])}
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
            if raw_pk is not None:
                pk, st, _ = decode_webkit_key(raw_pk)
                if st is not None:
                    statuses.append(st)
            source: dict[str, Any] = {"table": "IndexRecords", **row.source}
            if "objectStoreRecordID" in v:
                record_id = _int(v.get("objectStoreRecordID"))
                source["objectStoreRecordID"] = record_id
                exists = record_id in record_ids
            else:  # Records v1/v2: the entry names its record by primary key only
                exists = (store_id, raw_pk) in record_keys
            record_state = ("present" if row.state == "current" else "stale") if exists else "absent"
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
        for path, size in sorted(self.file_list.items()):
            if path in self.own_files or path in named:
                continue
            self.src.other_blob_files.append({"path": path, "size": size, "referenced_by": "none"})


def build_source(rows: Iterable[SQLiteRow], layout: str, files: FileStore | None = None,
                 files_status: dict[str, Any] | None = None, own_files: Iterable[str] = ()) -> IndexedDBSource:
    """The IndexedDB model of one WebKit IndexedDB.sqlite3. *rows*: every row
    of its tables; *files*: the database's own folder as the caller reaches
    it (None: not available), where the "<n>.blob" files are; *own_files*:
    the database's own file names in that folder (never listed as blob
    files)."""
    return _Builder(rows, layout, files, files_status, set(own_files)).build()


def freeblock(table: str, page: int, offset: int, size: int, raw: bytes,
              source: dict[str, Any] | None = None) -> Freeblock:
    """A freeblock in a page of *table*, with the table's IndexedDB role."""
    return Freeblock(table, TABLE_ROLES.get(table, ""), page, offset, size, raw, dict(source or {}))
