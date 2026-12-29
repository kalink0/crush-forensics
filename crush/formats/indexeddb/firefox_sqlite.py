# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Firefox IndexedDB on SQLite: one database per SQLite file, read into the
backend-neutral model from the rows the caller passes in.

Format described by (mozilla-firefox/firefox at commit
75dd3802a34c6708624dc36b508ed5899d22d790, 2026-12-27; used as the
description of the format, not ported):
    dom/indexedDB/DBSchema.cpp CreateTables: database (name, origin,
        version, last_vacuum_time, last_analyze_time, last_vacuum_size),
        object_store (id, auto_increment, name, key_path),
        object_store_index (id, object_store_id, name, key_path,
        unique_index, multientry, locale, is_auto_locale), object_data
        (object_store_id, key, index_data_values, file_ids, data),
        index_data / unique_index_data (index_id, value, object_data_key,
        object_store_id, value_locale), file (id, refcount).
    dom/indexedDB/ActorsParent.cpp: object_data.data is the structured
        clone compressed as one raw Snappy block, or -- when the clone is
        above dom.indexedDB.dataThreshold -- an integer (flags << 32 |
        index into file_ids) naming a file that holds it; auto_increment is
        0 without a key generator, else the next key number; last_vacuum_
        time is PR_Now() (microseconds since 1970).
    dom/indexedDB/ActorsParentCommon.cpp: file_ids is a space-separated
        list; a token's first character gives the type ('-' mutable file,
        '.' structured clone, '/' wasm bytecode, '\\' wasm compiled, else a
        Blob/File and the token is the id); the file is "<id>" in the
        database's "<name>.files" folder. index_data_values: per entry a
        compressed number (index id * 2 | unique), key buffer length, key,
        sort key buffer length, sort key (compressed number: 7 bits per
        byte, low first, high bit = more).
    dom/indexedDB/KeyPath.cpp SerializeToString: a string key path as is,
        an array as each item preceded by ",".

Keys: gecko_keys; values: spidermonkey. value_locale and the sort keys of
index_data_values are ICU collation keys of a locale-aware index: shown raw
(status firefox.locale_sort_key).

Input: SQLiteRow (chromium_sqlite) -- one row of one table as stored, with
its state: "current" or the WAL status of the frames a differing version is
in (identity: the row id, or a WITHOUT ROWID table's PRIMARY KEY; copies of
the current row are only counted, see chromium_sqlite.split_history). The
caller reads SQLite and the files folder; this module never does.

History: an older object_data row is a record version with its own
file_ids (the pairing with its files is definite, unlike Chromium's); an
older index entry of a record that is still there is "stale" (a put keeps
the record's primary key), of one that is gone "absent"; object_store and
object_store_index rows no longer current are deleted stores / indexes,
other names of current ones former names; older database rows are listed in
the database facts (walVersions).

Freelist rows (CarvedRow, carved_candidates()): a table-leaf cell is read as
each rowid table with as many columns, an index b-tree cell as each WITHOUT
ROWID table and each ordinary index with as many fields; every reading is
its own CarvedCandidate, none is chosen.
"""
from __future__ import annotations

from collections.abc import Callable, Iterable
from typing import Any

from crush.formats.indexeddb.chromium_sqlite import CarvedRow, FileStore, SQLiteRow, split_history
from crush.formats.indexeddb.dates import unix_us_to_iso
from crush.formats.indexeddb.gecko_keys import decode_gecko_key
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
    KeyPath,
    ObjectStore,
    Record,
)
from crush.formats.indexeddb.spidermonkey import decode_clone
from crush.formats.indexeddb.status import Status

FORMAT = "Firefox IndexedDB (SQLite)"
Decompressor = Callable[[bytes], bytes]
FILE_TYPES = {"-": "MutableFile", ".": "StructuredClone", "/": "WasmBytecode", "\\": "WasmCompiled"}
# The INTEGER PRIMARY KEY column of each rowid table (DBSchema.cpp).
ROWID_ALIAS = {"object_store": "id", "object_store_index": "id", "file": "id"}
_WAL_STATES = ("wal_superseded", "wal_uncommitted", "wal_invalid", "wal_slack")
# What each table holds for IndexedDB (the Freeblocks / Freelist views).
TABLE_ROLES = {
    "object_data": "records", "index_data": "index", "unique_index_data": "index",
    "object_store": "metadata", "object_store_index": "metadata", "database": "metadata",
    "file": "blobs",
}


def _int(value: Any) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _text(value: Any) -> str | None:
    if isinstance(value, str):
        return value
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("utf-8", errors="replace")
    return None


def key_path_from_text(value: Any) -> KeyPath:
    """KeyPath::DeserializeFromString: NULL = none, leading "," = array."""
    text = _text(value)
    if text is None:
        return KeyPath("none")
    if text.startswith(","):
        return KeyPath("array", text[1:].split(","))
    return KeyPath("string", text)


def _compressed_number(data: bytes, pos: int) -> tuple[int, int]:
    """ReadCompressedNumber: 7 bits per byte, low bits first."""
    value = 0
    shift = 0
    while True:
        if pos >= len(data):
            raise ValueError(f"compressed number runs past the end at {pos}")
        b = data[pos]
        pos += 1
        value |= (b & 0x7F) << shift
        shift += 7
        if not b & 0x80:
            return value, pos


def decode_index_data_values(data: bytes) -> tuple[list[dict[str, Any]], Status | None]:
    """object_data.index_data_values as stored: every entry with its index
    id, unique flag, key (decoded and raw) and sort key (raw)."""
    out: list[dict[str, Any]] = []
    pos = 0
    try:
        while pos < len(data):
            entry_off = pos
            index_word, pos = _compressed_number(data, pos)
            key_len, pos = _compressed_number(data, pos)
            if pos + key_len > len(data):
                raise ValueError(f"key buffer runs past the end at {pos}")
            raw_key = data[pos:pos + key_len]
            pos += key_len
            sort_len, pos = _compressed_number(data, pos)
            if pos + sort_len > len(data):
                raise ValueError(f"sort key buffer runs past the end at {pos}")
            sort_key = data[pos:pos + sort_len] if sort_len else None
            pos += sort_len
            key, st = decode_gecko_key(raw_key)
            entry: dict[str, Any] = {
                "offset": entry_off, "indexId": index_word >> 1, "unique": bool(index_word & 1),
                "key": key.to_json() if key else None, "keyRaw": raw_key.hex(),
                "sortKeyRaw": sort_key.hex() if sort_key is not None else None,
            }
            if st is not None:
                entry["status"] = st.to_json()
            out.append(entry)
    except ValueError as exc:
        return out, Status("decode.invalid", {"format": f"{FORMAT} index_data_values", "what": str(exc),
                                              "offset": pos})
    return out, None


def parse_file_ids(value: Any) -> list[tuple[str, int | None, str]]:
    """file_ids tokens as (type, id, token); id None when the token's number
    doesn't read as one."""
    text = _text(value)
    if not text:
        return []
    out = []
    for token in text.split(" "):
        if not token:
            continue
        ftype = FILE_TYPES.get(token[0], "Blob")
        number = token[1:] if token[0] in FILE_TYPES else token
        try:
            fid: int | None = int(number)
        except ValueError:
            fid = None
        out.append((ftype, fid, token))
    return out


class _Builder:
    def __init__(self, rows: Iterable[SQLiteRow], layout: str, files: FileStore | None,
                 files_status: dict[str, Any] | None, snappy: Decompressor | None,
                 framed_snappy: Decompressor | None) -> None:
        self.layout = layout
        self.files = files
        self.file_list: dict[str, int] | None = dict(files.files()) if files is not None else None
        self.snappy = snappy
        self.framed_snappy = framed_snappy
        self.src = IndexedDBSource("firefox")
        if files_status:
            self.src.facts["blob_folder"] = files_status
        self.current, self.history, copies = split_history(rows)
        if copies:
            self.src.facts["walCopiesOfCurrent"] = dict(sorted(copies.items()))
        self.refcounts = {_int(r.values.get("id")): _int(r.values.get("refcount"))
                          for r in self.current.get("file", [])}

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
        rows = self.current.get("database", [])
        if len(rows) != 1:
            db.statuses.append(Status("firefox.database_rows", {"rows": len(rows)}))
        if rows:
            v = rows[0].values
            db.name = _text(v.get("name"))
            db.origin = _text(v.get("origin"))
            db.version = _int(v.get("version"))
            db.facts.update(_database_facts(v))
        older = [{"state": r.state, "frames": r.source.get("wal_frames", []), "name": _text(r.values.get("name")),
                  "version": _int(r.values.get("version")), **_database_facts(r.values)}
                 for r in self.history.get("database", [])]
        if older:
            db.facts["walVersions"] = older
        stores: dict[int, ObjectStore] = {}
        for row in self.current.get("object_store", []):
            store = self._store(row, "current")
            stores[store.id] = store
            db.stores.append(store)
        for row in self.history.get("object_store", []):
            sid = _int(row.values.get("id"))
            name = _text(row.values.get("name"))
            known = stores.get(sid) if sid is not None else None
            if known is None:
                store = self._store(row, "deleted" if row.state == "wal_superseded" else row.state)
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

        indexes: dict[int, Index] = {}
        for row in self.current.get("object_store_index", []):
            idx = self._index(row)
            owner_of(_int(row.values.get("object_store_id"))).indexes.append(idx)
            indexes[idx.id] = idx
        for row in self.history.get("object_store_index", []):
            iid = _int(row.values.get("id"))
            name = _text(row.values.get("name"))
            known_index = indexes.get(iid) if iid is not None else None
            if known_index is None:
                idx = self._index(row)
                idx.state = "deleted" if row.state == "wal_superseded" else row.state
                idx.facts["wal"] = {"state": row.state, "frames": row.source.get("wal_frames", [])}
                owner_of(_int(row.values.get("object_store_id"))).indexes.append(idx)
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

    def _store(self, row: SQLiteRow, state: str) -> ObjectStore:
        v = row.values
        store = ObjectStore(_int(v.get("id")) or 0, _text(v.get("name")), state=state)
        store.key_path = key_path_from_text(v.get("key_path"))
        auto = _int(v.get("auto_increment"))
        store.auto_increment = None if auto is None else auto != 0
        store.key_generator_current_number = auto if auto else None
        store.facts["autoIncrementColumn"] = v.get("auto_increment")
        return store

    def _index(self, row: SQLiteRow) -> Index:
        v = row.values
        idx = Index(_int(v.get("id")) or 0, _text(v.get("name")))
        idx.key_path = key_path_from_text(v.get("key_path"))
        unique, multi = _int(v.get("unique_index")), _int(v.get("multientry"))
        idx.unique = None if unique is None else unique != 0
        idx.multi_entry = None if multi is None else multi != 0
        if v.get("locale") is not None:
            idx.facts["locale"] = _text(v.get("locale"))
        if v.get("is_auto_locale") is not None:
            idx.facts["isAutoLocale"] = bool(v.get("is_auto_locale"))
        return idx

    # -- records ------------------------------------------------------------------

    def _records(self, db: Database) -> None:
        stores = {s.id: s for s in db.stores}
        for row in self.current.get("object_data", []):
            self.src.records.append(self._record(row, db, stores))
        for row in sorted(self.history.get("object_data", []),
                          key=lambda r: (_WAL_STATES.index(r.state) if r.state in _WAL_STATES else 9,
                                         min(r.source.get("wal_frames") or [0]))):
            self.src.records.append(self._record(row, db, stores))

    def _record(self, row: SQLiteRow, db: Database, stores: dict[int, ObjectStore]) -> Record:
        v = row.values
        store_id = _int(v.get("object_store_id"))
        store = stores.get(store_id) if store_id is not None else None
        raw_key = v.get("key")
        data = v.get("data")
        rec = Record(db.id, store_id if store_id is not None else -1, db.name, store.name if store else None,
                     None, None, row.state,
                     bytes(raw_key) if isinstance(raw_key, (bytes, bytearray)) else b"",
                     bytes(data) if isinstance(data, (bytes, bytearray)) else None,
                     source={"table": "object_data", **row.source})
        if isinstance(raw_key, (bytes, bytearray)):
            rec.key, st = decode_gecko_key(bytes(raw_key))
            if st is not None:
                rec.statuses.append(st)
        else:
            rec.statuses.append(_unreadable_or_invalid(raw_key, "key"))
        idv = v.get("index_data_values")
        if isinstance(idv, (bytes, bytearray)):
            entries, st = decode_index_data_values(bytes(idv))
            rec.source["indexDataValues"] = entries
            if st is not None:
                rec.statuses.append(st)
        elif _unrecoverable(idv):
            rec.statuses.append(Status("sqlite.value_unrecoverable", {"column": "index_data_values"}))
        rec.external = self._external(v.get("file_ids"), rec)
        if isinstance(data, (bytes, bytearray)):
            rec.value = self.decode_value(bytes(data), rec)
        elif isinstance(data, int) and not isinstance(data, bool):
            rec.value = self._value_in_file(data, rec)
        else:
            rec.value = DecodedValue(None, statuses=[_unreadable_or_invalid(data, "data")])
        return rec

    def decode_value(self, raw: bytes, rec: Record) -> DecodedValue:
        facts: dict[str, Any] = {"compression": "snappy"}
        if self.snappy is None:
            return DecodedValue(None, facts, statuses=[Status("compression.unavailable", {"method": "snappy"})])
        try:
            clone = self.snappy(raw)
        except Exception as exc:  # noqa: BLE001 -- reported, never raised
            return DecodedValue(None, facts, statuses=[Status("compression.failed", {"method": "snappy",
                                                                                     "detail": str(exc)})])
        return self._clone(clone, facts, rec)

    def _clone(self, clone: bytes, facts: dict[str, Any], rec: Record) -> DecodedValue:
        res = decode_clone(clone)
        facts["cloneVersion"] = res.version
        if res.scope is not None:
            facts["cloneScope"] = res.scope
        facts.update(res.facts)
        dv = DecodedValue(res.value, facts, decompressed=clone, statuses=list(res.statuses))
        self._resolve_external(res.value, rec)
        return dv

    def _value_in_file(self, data: int, rec: Record) -> DecodedValue:
        """object_data.data as an integer: flags << 32 | index of the
        file_ids entry whose file holds the clone as framed Snappy
        (ActorsParentCommon.cpp GetStructuredCloneReadInfoFromExternalBlob)."""
        raw = data & (2**64 - 1)
        flags, index = raw >> 32, raw & 0xFFFFFFFF
        facts: dict[str, Any] = {"valueInFile": {"flags": flags, "index": index}, "compression": "snappy (framed)"}
        ext = next((e for e in rec.external if e.position == index), None)
        if ext is None:
            return DecodedValue(None, facts, statuses=[Status("external.missing_entry", {"index": index})])
        facts["valueInFile"].update({"fileId": ext.blob_number, "path": ext.path})
        if ext.object_type != "StructuredClone":
            return DecodedValue(None, facts, statuses=[Status("decode.invalid", {
                "format": f"{FORMAT} file_ids", "what": f"value_file_type:{ext.object_type}", "offset": 0})])
        if ext.file_status != "found" or self.files is None or ext.path is None:
            return DecodedValue(None, facts, statuses=[Status("external.unavailable", {
                "index": index, "reason": ext.file_status})])
        content = self.files.read(ext.path)
        if content is None:
            return DecodedValue(None, facts, statuses=[Status("external.unavailable", {
                "index": index, "reason": "unreadable"})])
        if self.framed_snappy is None:
            return DecodedValue(None, facts, statuses=[Status("compression.unavailable", {
                "method": "snappy (framed)"})])
        try:
            clone = self.framed_snappy(content)
        except Exception as exc:  # noqa: BLE001 -- reported, never raised
            return DecodedValue(None, facts, statuses=[Status("compression.failed", {
                "method": "snappy (framed)", "detail": str(exc)})])
        return self._clone(clone, facts, rec)

    def _external(self, file_ids: Any, rec: Record) -> list[ExternalObject]:
        out = []
        for pos, (ftype, fid, token) in enumerate(parse_file_ids(file_ids)):
            ext = ExternalObject(rec.database_id, rec.store_id, rec.key, pos, ftype, blob_number=fid,
                                 state=rec.state, source={"table": "object_data", "file_ids": token,
                                                          "refcount": self.refcounts.get(fid)})
            if fid is None:
                ext.statuses.append(Status("decode.invalid", {"format": f"{FORMAT} file_ids", "what": token,
                                                              "offset": 0}))
            else:
                ext.path = str(fid)
                if self.file_list is None:
                    ext.file_status = "not_available"
                elif ext.path in self.file_list:
                    ext.file_status = "found"
                    ext.file_size = self.file_list[ext.path]
                else:
                    ext.file_status = "not_found"
            out.append(ext)
            self.src.external_objects.append(ext)
        return out

    def _resolve_external(self, root: JSValue, rec: Record) -> None:
        for node in walk(root):
            if node.kind in ("Blob", "File", "IDBMutableFile") and "externalIndex" in node.attrs:
                index = node.attrs["externalIndex"]
                ext = next((e for e in rec.external if e.position == index), None)
                if ext is None:
                    node.status = Status("external.missing_entry", {"index": index})
                    continue
                if node.kind in ("Blob", "File"):
                    ext.mime_type = node.attrs.get("type")
                    ext.size = node.attrs.get("size")
                    if node.kind == "File":
                        ext.object_type = "File"
                        ext.file_name = node.attrs.get("name")
                node.attrs.update({"blobNumber": ext.blob_number, "fileStatus": ext.file_status})
                if ext.path is not None:
                    node.attrs["path"] = ext.path
            elif node.kind == "WebAssembly.Module":
                for attr in ("bytecodeIndex", "compiledIndex"):
                    if not any(e.position == node.attrs.get(attr) for e in rec.external):
                        node.status = Status("external.missing_entry", {"index": node.attrs.get(attr)})

    # -- index entries ------------------------------------------------------------

    def _index_entries(self, db: Database) -> None:
        index_names = {i.id: i.name for s in db.stores for i in s.indexes}
        store_names = {s.id: s.name for s in db.stores}
        records = {(_int(r.values.get("object_store_id")), bytes(r.values["key"]))
                   for r in self.current.get("object_data", []) if isinstance(r.values.get("key"), (bytes, bytearray))}
        for table in ("index_data", "unique_index_data"):
            for row in [*self.current.get(table, []), *self.history.get(table, [])]:
                v = row.values
                index_id = _int(v.get("index_id"))
                store_id = _int(v.get("object_store_id"))
                raw_key = v.get("value")
                raw_pk = v.get("object_data_key")
                key, st_key = (decode_gecko_key(bytes(raw_key)) if isinstance(raw_key, (bytes, bytearray))
                               else (None, _unreadable_or_invalid(raw_key, "value")))
                pk, st_pk = (decode_gecko_key(bytes(raw_pk)) if isinstance(raw_pk, (bytes, bytearray))
                             else (None, _unreadable_or_invalid(raw_pk, "object_data_key")))
                exists = isinstance(raw_pk, (bytes, bytearray)) and (store_id, bytes(raw_pk)) in records
                # An older entry of a record that is still there: the record
                # has another version (a put keeps the record's primary key).
                record_state = ("present" if row.state == "current" else "stale") if exists else "absent"
                entry = IndexEntry(
                    db.id, store_id if store_id is not None else -1, index_id if index_id is not None else -1,
                    db.name, store_names.get(store_id) if store_id is not None else None,
                    index_names.get(index_id) if index_id is not None else None,
                    key, pk, record_state, row.state,
                    bytes(raw_key) if isinstance(raw_key, (bytes, bytearray)) else b"",
                    bytes(raw_pk) if isinstance(raw_pk, (bytes, bytearray)) else None,
                    source={"table": table, **row.source},
                )
                entry.statuses.extend(s for s in (st_key, st_pk) if s is not None)
                locale = v.get("value_locale")
                if isinstance(locale, (bytes, bytearray)):
                    entry.source["valueLocaleRaw"] = bytes(locale).hex()
                    entry.statuses.append(Status("firefox.locale_sort_key"))
                self.src.index_entries.append(entry)

    def _other_files(self) -> None:
        if self.file_list is None:
            return
        named = {e.path for e in self.src.external_objects if e.path and e.state == "current"}
        older = {e.path for e in self.src.external_objects if e.path and e.state != "current"}
        for path, size in sorted(self.file_list.items()):
            if path not in named:
                self.src.other_blob_files.append({
                    "path": path, "size": size,
                    "referenced_by": "superseded_entry" if path in older else "none",
                })


def _database_facts(v: dict[str, Any]) -> dict[str, Any]:
    facts: dict[str, Any] = {}
    for column, fact in (("last_vacuum_time", "lastVacuumTime"), ("last_analyze_time", "lastAnalyzeTime")):
        us = _int(v.get(column))
        if us is not None:
            iso, st = unix_us_to_iso(us)
            facts[fact] = {"usSince1970": us, "iso": iso if iso is not None else st.to_json() if st else None}
        else:
            facts[fact] = v.get(column)
    facts["lastVacuumSize"] = v.get("last_vacuum_size")
    return facts


def _unrecoverable(value: Any) -> bool:
    return isinstance(value, str) and value.startswith("<OVERFLOW")


def _unreadable_or_invalid(value: Any, column: str) -> Status:
    if _unrecoverable(value):
        return Status("sqlite.value_unrecoverable", {"column": column})
    return Status("decode.invalid", {"format": FORMAT, "what": f"{column}_type", "offset": 0})


def build_source(rows: Iterable[SQLiteRow], layout: str, files: FileStore | None = None,
                 files_status: dict[str, Any] | None = None, snappy: Decompressor | None = None,
                 framed_snappy: Decompressor | None = None) -> IndexedDBSource:
    """The IndexedDB model of one Firefox IndexedDB file. *rows*: every row of
    its tables (current state and WAL history); *files*: its "<name>.files"
    folder as the caller reaches it (None: not available); *snappy*: raw
    Snappy; *framed_snappy*: Mozilla's framed Snappy (values in files)."""
    return _Builder(rows, layout, files, files_status, snappy, framed_snappy).build()


# -- freelist rows ----------------------------------------------------------------


def carved_candidates(carved: Iterable[CarvedRow], table_columns: dict[str, list[str]],
                      record_columns: dict[str, list[str]], index_fields: dict[str, tuple[str, list[str]]],
                      snappy: Decompressor | None = None) -> list[CarvedCandidate]:
    """Every reading of every carved cell (heuristic, all candidates kept):
    a table-leaf cell as each rowid table with as many columns (object_store,
    object_store_index, file); an index b-tree cell as each WITHOUT ROWID
    table (record order in *record_columns*) and each ordinary index on a
    Firefox table with as many fields (an index entry, not table data)."""
    out: list[CarvedCandidate] = []
    helper = _Builder([], "", None, None, snappy, None)
    for row in carved:
        n = len(row.values)
        source = {"rowid": row.rowid, **row.source}
        readings: list[CarvedCandidate] = []
        if row.btree == "index":
            for table, order in sorted(record_columns.items()):
                if table in table_columns and len(order) == n:
                    stored = dict(zip(order, row.values))
                    readings.append(CarvedCandidate(row.carved_id, table, TABLE_ROLES.get(table, ""),
                                                    {c: stored.get(c) for c in table_columns[table]},
                                                    source=dict(source)))
            for index, (table, fields) in sorted(index_fields.items()):
                if len(fields) == n:
                    readings.append(CarvedCandidate(
                        row.carved_id, index, "", _named(fields, row.values), source={**source, "indexOf": table},
                        statuses=[Status("sqlite.candidate_index_entry", {"index": index, "table": table})]))
        else:
            for table, cols in sorted(table_columns.items()):
                if table in record_columns or len(cols) != n:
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


def _named(names: list[str], values: list[Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for i, (name, value) in enumerate(zip(names, values)):
        out[name if names.count(name) == 1 else f"{name} ({i + 1})"] = value
    return out


def _read_candidate(cand: CarvedCandidate, helper: _Builder) -> None:
    v = cand.fields
    if any(_unrecoverable(x) for x in v.values()):
        cand.statuses.append(Status("sqlite.value_unrecoverable", {
            "column": ", ".join(k for k, x in v.items() if _unrecoverable(x))}))
    if cand.table == "object_data":
        raw_key, data = v.get("key"), v.get("data")
        if not isinstance(raw_key, (bytes, bytearray)):
            cand.statuses.append(Status("sqlite.candidate_types", {"table": cand.table}))
            return
        cand.key, st = decode_gecko_key(bytes(raw_key))
        if st is not None:
            cand.statuses.append(st)
        rec = Record(0, _int(v.get("object_store_id")) or -1, None, None, cand.key, None, "carved",
                     bytes(raw_key), bytes(data) if isinstance(data, (bytes, bytearray)) else None)
        if isinstance(data, (bytes, bytearray)):
            cand.value = helper.decode_value(bytes(data), rec)
        elif isinstance(data, int) and not isinstance(data, bool):
            cand.decoded["valueInFile"] = {"flags": (data & (2**64 - 1)) >> 32, "index": data & 0xFFFFFFFF}
        else:
            cand.statuses.append(Status("sqlite.candidate_types", {"table": cand.table}))
        return
    if cand.table in ("index_data", "unique_index_data"):
        raw_key, raw_pk = v.get("value"), v.get("object_data_key")
        if not isinstance(raw_key, (bytes, bytearray)) or not isinstance(raw_pk, (bytes, bytearray)):
            cand.statuses.append(Status("sqlite.candidate_types", {"table": cand.table}))
            return
        cand.key, st = decode_gecko_key(bytes(raw_key))
        if st is not None:
            cand.statuses.append(st)
        primary_key, st = decode_gecko_key(bytes(raw_pk))
        if st is not None:
            cand.statuses.append(st)
        cand.decoded = {"primaryKey": primary_key.to_json() if primary_key else None}
        return
    if cand.table in ("object_store", "object_store_index", "database"):
        name = v.get("name")
        if name is not None and not isinstance(name, str):
            cand.statuses.append(Status("sqlite.candidate_types", {"table": cand.table}))
            return
        cand.decoded = {"name": name}
        if "key_path" in v:
            cand.decoded["keyPath"] = key_path_from_text(v.get("key_path")).to_json()


def freeblock(table: str, page: int, offset: int, size: int, raw: bytes,
              source: dict[str, Any] | None = None) -> Freeblock:
    """A freeblock in a page of *table*, with the table's IndexedDB role."""
    return Freeblock(table, TABLE_ROLES.get(table, ""), page, offset, size, raw, dict(source or {}))
