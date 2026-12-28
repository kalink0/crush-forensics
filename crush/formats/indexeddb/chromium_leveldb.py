# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Chromium IndexedDB on LevelDB: keys, metadata values, and the model built
from every LevelDB record (current, superseded and deletion markers).

Sources (chromium/chromium at commit 233df1df13641b359455682a695d477d97c282ee,
2026-12-27):
    content/browser/indexed_db/indexed_db_leveldb_coding.{h,cc}: KeyPrefix
        (first byte: database-id bytes-1 << 5 | object-store-id bytes-1 << 2
        | index-id bytes-1, then the three ids little-endian), the global /
        database / object store / index metadata key types, ObjectStoreDataKey
        (index id 1), ExistsEntryKey (2), BlobEntryKey (3), IndexDataKey
        (index id >= 30: index key, varint sequence number, primary key).
    content/browser/indexed_db/instance/leveldb/backing_store.cc: the value
        encodings (PutInt = DecodeInt over the whole value, PutVarInt,
        PutString = UTF-16BE without length, PutBool, PutIDBKeyPath), object
        store data value = varint record version + SSV, index data value =
        varint version + encoded primary key, exists entry value = varint
        version, EncodeExternalObjects (object type byte; blob/file: varint
        blob number, string-with-length type, varint size; file also
        string-with-length name and varint last modified in microseconds
        since 1601; file system access handle: binary-with-length token).
    content/browser/indexed_db/file_path_util.cc: blob file path
        <database id hex>/<(blob number & 0xff00) >> 8 as %02x>/<blob number hex>.
    content/browser/indexed_db/indexed_db_data_format_version.h: data
        version = V8 version << 32 | Blink version.

Every key type the source defines is recognised. Global metadata type 50
(kScopesPrefixByte, LevelDB scopes undo/cleanup records) is counted and kept
raw, not decoded (status leveldb.scopes_not_decoded). A key that doesn't
match the source's layout keeps its raw bytes with status
leveldb.key_undecodable or leveldb.unknown_key_type.

States: for each user key the record with the highest sequence number is the
current one ("current", or "deletion_marker" when it is a delete); all older
records of that key are "superseded" (an older put) or "deletion_marker".

Index entries: Chromium writes an index entry with the record version it
belongs to and doesn't remove it when the record changes; an entry is
"present" when the record's current exists-entry version equals it, "stale"
when the record exists with another version, "absent" when no current
record has that key.

External objects are paired with a record version only where the pairing is
definite: the blob entry written in the same LevelDB write batch (when the
caller passes a batch id) or, for the current record, the current blob entry.
"""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Any, Protocol

from crush.formats.indexeddb.blink import decode_ssv
from crush.formats.indexeddb.chromium_keys import (
    decode_idb_key,
    decode_int,
    decode_key_path,
    string_with_length,
    utf16be,
)
from crush.formats.indexeddb.dates import windows_us_to_iso
from crush.formats.indexeddb.jsvalue import JSValue, walk
from crush.formats.indexeddb.model import (
    Database,
    DecodedValue,
    ExternalObject,
    IDBKey,
    Index,
    IndexedDBSource,
    IndexEntry,
    KeyPath,
    ObjectStore,
    Record,
)
from crush.formats.indexeddb.reader import Reader
from crush.formats.indexeddb.status import DecodeError, Status

FORMAT = "Chromium IndexedDB (LevelDB)"
COMPARATOR = "idb_cmp1"

GLOBAL_TYPES = {
    0: "schema_version", 1: "max_database_id", 2: "data_version", 3: "recovery_blob_journal",
    4: "active_blob_journal", 5: "earliest_sweep", 6: "earliest_compaction", 50: "scopes",
    100: "database_free_list", 201: "database_name",
}
DATABASE_TYPES = {
    0: "origin_name", 1: "database_name", 2: "user_string_version", 3: "max_object_store_id",
    4: "user_version", 5: "blob_key_generator_current_number", 50: "object_store_metadata",
    100: "index_metadata", 150: "object_store_free_list", 151: "index_free_list",
    200: "object_store_names", 201: "index_names",
}
OBJECT_STORE_META = {
    0: "name", 1: "key_path", 2: "auto_increment", 3: "evictable", 4: "last_version",
    5: "max_index_id", 6: "has_key_path", 7: "key_generator_current_number",
}
INDEX_META = {0: "name", 1: "unique", 2: "key_path", 3: "multi_entry"}
EXTERNAL_TYPES = {0: "Blob", 1: "File", 2: "FileSystemAccessHandle"}

Decompressor = Callable[[bytes], bytes]


class BlobStore(Protocol):
    """The record's blob folder as the caller can reach it (in the evidence
    source only). files(): every file as (relative path, size); read():
    its bytes or None."""

    def files(self) -> list[tuple[str, int]]: ...

    def read(self, relpath: str) -> bytes | None: ...


@dataclass
class LevelDBRecord:
    """One record as the LevelDB reader returns it."""

    user_key: bytes
    value: bytes | None  # None: a deletion record
    seq: int | None
    source: dict[str, Any] = field(default_factory=dict)  # file, offset, state, ...
    batch: Any = None  # a write-batch id when known (same id: same batch)


@dataclass
class ParsedKey:
    kind: str
    database_id: int = 0
    store_id: int = 0
    index_id: int = 0
    meta: str | None = None  # metadata type name
    meta_store: int | None = None
    meta_index: int | None = None
    name: str | None = None
    origin: str | None = None
    user_key: IDBKey | None = None
    user_key_bytes: bytes = b""
    index_key: IDBKey | None = None
    index_seq: int | None = None
    primary_key: IDBKey | None = None
    primary_key_bytes: bytes = b""
    status: Status | None = None


def _key_prefix(r: Reader) -> tuple[int, int, int]:
    first = r.byte()
    db_len = ((first >> 5) & 7) + 1
    os_len = ((first >> 2) & 7) + 1
    ix_len = (first & 3) + 1
    return decode_int(r.take(db_len)), decode_int(r.take(os_len)), decode_int(r.take(ix_len))


def parse_key(data: bytes) -> ParsedKey:
    r = Reader(data)
    try:
        db, os_, ix = _key_prefix(r)
        if db == 0 and os_ == 0 and ix == 0:
            t = r.byte()
            meta = GLOBAL_TYPES.get(t)
            if meta is None:
                return ParsedKey("global_meta", status=Status("leveldb.unknown_key_type", {"type_byte": t}))
            pk = ParsedKey("global_meta", meta=meta)
            if meta == "database_name":
                pk.origin = string_with_length(r)
                pk.name = string_with_length(r)
            elif meta == "database_free_list":
                pk.meta_store = r.varint()
            return pk
        if db > 0 and os_ == 0 and ix == 0:
            t = r.byte()
            meta = DATABASE_TYPES.get(t)
            if meta is None:
                return ParsedKey("database_meta", db, status=Status("leveldb.unknown_key_type", {"type_byte": t}))
            pk = ParsedKey("database_meta", db, meta=meta)
            if meta == "object_store_metadata":
                pk.meta_store = r.varint()
                mt = r.byte()
                pk.kind, pk.meta = "object_store_meta", OBJECT_STORE_META.get(mt, f"unknown_{mt}")
                if mt not in OBJECT_STORE_META:
                    pk.status = Status("leveldb.unknown_key_type", {"type_byte": mt})
            elif meta == "index_metadata":
                pk.meta_store = r.varint()
                pk.meta_index = r.varint()
                mt = r.byte()
                pk.kind, pk.meta = "index_meta", INDEX_META.get(mt, f"unknown_{mt}")
                if mt not in INDEX_META:
                    pk.status = Status("leveldb.unknown_key_type", {"type_byte": mt})
            elif meta == "object_store_free_list":
                pk.meta_store = r.varint()
            elif meta == "index_free_list":
                pk.meta_store = r.varint()
                pk.meta_index = r.varint()
            elif meta == "object_store_names":
                pk.name = string_with_length(r)
            elif meta == "index_names":
                pk.meta_store = r.varint()
                pk.name = string_with_length(r)
            return pk
        if db > 0 and os_ > 0 and ix in (1, 2, 3):
            kind = {1: "object_store_data", 2: "exists_entry", 3: "blob_entry"}[ix]
            start = r.pos
            key = decode_idb_key(r)
            return ParsedKey(kind, db, os_, ix, user_key=key, user_key_bytes=data[start:r.pos])
        if db > 0 and os_ > 0 and ix >= 30:
            pk = ParsedKey("index_data", db, os_, ix)
            pk.index_key = decode_idb_key(r)
            if not r.at_end():
                pk.index_seq = r.varint()
            if not r.at_end():
                start = r.pos
                pk.primary_key = decode_idb_key(r)
                pk.primary_key_bytes = data[start:r.pos]
            return pk
        return ParsedKey("invalid", db, os_, ix, status=Status("leveldb.key_undecodable", {
            "detail": f"key prefix ({db}, {os_}, {ix}) names no key type"}))
    except DecodeError as exc:
        return ParsedKey("invalid", status=Status("leveldb.key_undecodable", {"detail": exc.status.code, **exc.status.params}))


def _string(v: bytes) -> str:
    return utf16be(v)


def _varint(v: bytes) -> int:
    return Reader(v).varint()


def decode_meta_value(pk: ParsedKey, value: bytes) -> tuple[Any, Status | None]:
    """A metadata record's value as stored."""
    try:
        m = pk.meta
        if pk.kind == "global_meta":
            if m in ("schema_version", "max_database_id", "database_name"):
                return decode_int(value), None
            if m == "data_version":
                n = decode_int(value)
                return {"v8": n >> 32, "blink": n & 0xFFFFFFFF, "raw": n}, None
            if m in ("earliest_sweep", "earliest_compaction"):
                n = decode_int(value)
                iso, st = windows_us_to_iso(n)
                return {"us_since_1601": n, "iso": iso}, st
            if m in ("recovery_blob_journal", "active_blob_journal"):
                r = Reader(value)
                out = []
                while not r.at_end():
                    out.append({"database_id": r.varint(), "blob_number": r.varint()})
                return out, None
            return value, None
        if pk.kind == "database_meta":
            if m in ("origin_name", "database_name", "user_string_version"):
                return _string(value), None
            if m == "max_object_store_id":
                return decode_int(value), None
            if m in ("user_version", "blob_key_generator_current_number"):
                return _varint(value), None
            if m in ("object_store_names", "index_names"):
                return decode_int(value), None
            return value, None
        if pk.kind == "object_store_meta":
            if m == "name":
                return _string(value), None
            if m == "key_path":
                kp, st = decode_key_path(value)
                return kp, st
            if m in ("auto_increment", "evictable", "has_key_path"):
                return decode_int(value) != 0, None
            if m in ("last_version", "max_index_id", "key_generator_current_number"):
                return decode_int(value), None
            return value, None
        if pk.kind == "index_meta":
            if m == "name":
                return _string(value), None
            if m == "key_path":
                kp, st = decode_key_path(value)
                return kp, st
            if m in ("unique", "multi_entry"):
                return value[:1] != b"\x00" and bool(value), None
            return value, None
    except DecodeError as exc:
        return value, exc.status
    return value, None


def decode_external_objects(value: bytes) -> tuple[list[dict[str, Any]], Status | None]:
    out: list[dict[str, Any]] = []
    r = Reader(value)
    try:
        while not r.at_end():
            off = r.pos
            t = r.byte()
            kind = EXTERNAL_TYPES.get(t)
            if kind is None:
                return out, Status("decode.unknown_tag", {"format": f"{FORMAT} external object", "tag": t, "offset": off})
            item: dict[str, Any] = {"type": kind}
            if kind in ("Blob", "File"):
                item["blob_number"] = r.varint()
                item["mime_type"] = string_with_length(r)
                item["size"] = r.varint()
                if kind == "File":
                    item["file_name"] = string_with_length(r)
                    item["last_modified_us"] = r.varint()
            else:
                n = r.varint()
                item["token"] = r.take(n)
            out.append(item)
    except DecodeError as exc:
        return out, exc.status
    return out, None


def blob_path(database_id: int, blob_number: int) -> str:
    return f"{database_id:x}/{(blob_number & 0xFF00) >> 8:02x}/{blob_number:x}"


@dataclass
class _Version:
    rec: LevelDBRecord
    key: ParsedKey
    state: str
    copy_status: Status | None = None


def _versions(records: Iterable[LevelDBRecord]) -> dict[bytes, list[_Version]]:
    """Every record of each user key, newest version first. Records with the
    same sequence number are copies of one version (e.g. a table file a
    compaction replaced but didn't delete yet): they share its state and
    carry source["copies"]."""
    groups: dict[bytes, list[LevelDBRecord]] = defaultdict(list)
    for rec in records:
        groups[rec.user_key].append(rec)
    out: dict[bytes, list[_Version]] = {}
    for key, recs in groups.items():
        pk = parse_key(key)
        buckets: dict[Any, list[LevelDBRecord]] = defaultdict(list)
        for i, rec in enumerate(recs):
            buckets[rec.seq if rec.seq is not None else ("no-seq", i)].append(rec)
        ordered = sorted(buckets.items(), key=lambda kv: (isinstance(kv[0], int), kv[0] if isinstance(kv[0], int) else -1),
                         reverse=True)
        versions = []
        for rank, (_, copies) in enumerate(ordered):
            first = copies[0]
            if first.value is None:
                state = "deletion_marker"
            elif rank == 0:
                state = "current"
            else:
                state = "superseded"
            differs = len({c.value for c in copies}) > 1
            for c in copies:
                v = _Version(c, pk, state)
                if len(copies) > 1:
                    c.source["copies"] = len(copies)
                if differs:
                    v.copy_status = Status("leveldb.copies_differ", {"seq": c.seq, "copies": len(copies)})
                versions.append(v)
        out[key] = versions
    return out


def _current(versions: list[_Version]) -> _Version | None:
    return versions[0] if versions and versions[0].state == "current" else None


class _Builder:
    def __init__(self, records: Iterable[LevelDBRecord], blob_store: BlobStore | None,
                 snappy: Decompressor | None) -> None:
        self.groups = _versions(records)
        self.blob_store = blob_store
        self.snappy = snappy
        self.blob_files: dict[str, int] | None = (
            dict(blob_store.files()) if blob_store is not None else None
        )
        self.src = IndexedDBSource("chromium_leveldb")

    # -- metadata -------------------------------------------------------------

    def build(self) -> IndexedDBSource:
        meta: dict[tuple[Any, ...], list[_Version]] = defaultdict(list)
        data: list[list[_Version]] = []
        exists: dict[tuple[int, int, bytes], list[_Version]] = defaultdict(list)
        blobs: dict[tuple[int, int, bytes], list[_Version]] = defaultdict(list)
        index_data: list[list[_Version]] = []
        unknown = 0
        scopes = 0
        for versions in self.groups.values():
            pk = versions[0].key
            if pk.status is not None and pk.kind in ("invalid",):
                unknown += 1
                self.src.statuses.append(pk.status)
                continue
            if pk.kind == "global_meta" and pk.meta == "scopes":
                scopes += 1
                continue
            if pk.kind in ("global_meta", "database_meta", "object_store_meta", "index_meta"):
                if pk.status is not None:
                    unknown += 1
                    self.src.statuses.append(pk.status)
                meta[(pk.kind, pk.database_id, pk.meta, pk.meta_store, pk.meta_index, pk.name, pk.origin)] = versions
            elif pk.kind == "object_store_data":
                data.append(versions)
            elif pk.kind == "exists_entry":
                exists[(pk.database_id, pk.store_id, pk.user_key_bytes)] = versions
            elif pk.kind == "blob_entry":
                blobs[(pk.database_id, pk.store_id, pk.user_key_bytes)] = versions
            elif pk.kind == "index_data":
                index_data.append(versions)
        if scopes:
            self.src.statuses.append(Status("leveldb.scopes_not_decoded", {"count": scopes}))
        self._global(meta)
        self._databases(meta)
        self._records(data, blobs)
        self._index_entries(index_data, exists)
        self._other_files()
        return self.src

    def _value(self, v: _Version) -> tuple[Any, Status | None]:
        return decode_meta_value(v.key, v.rec.value or b"")

    def _global(self, meta: dict[tuple[Any, ...], list[_Version]]) -> None:
        for key, versions in meta.items():
            if key[0] != "global_meta" or key[2] == "database_name":
                continue
            cur = _current(versions)
            if cur is None:
                continue
            value, st = self._value(cur)
            self.src.facts[key[2]] = value if not isinstance(value, bytes) else value.hex()
            if st is not None:
                self.src.statuses.append(st)

    def _databases(self, meta: dict[tuple[Any, ...], list[_Version]]) -> None:
        dbs: dict[int, Database] = {}
        for key, versions in meta.items():
            if key[0] != "global_meta" or key[2] != "database_name":
                continue
            db_id = None
            for v in versions:
                if v.rec.value is not None:
                    db_id, _ = self._value(v)
                    break
            state = "current" if _current(versions) is not None else "deleted"
            if db_id is None:
                db = Database(-1, key[5], origin=key[6], state=state)
                db.statuses.append(Status("leveldb.database_id_unknown", {"name": key[5]}))
                self.src.databases.append(db)
                continue
            known = dbs.get(db_id)
            if known is None or (known.state == "deleted" and state == "current"):
                dbs[db_id] = Database(db_id, key[5], origin=key[6], state=state)
        stores: dict[tuple[int, int], dict[str, Any]] = defaultdict(dict)
        indexes: dict[tuple[int, int, int], dict[str, Any]] = defaultdict(dict)
        for key, versions in meta.items():
            kind, db_id, m, os_id, ix_id = key[0], key[1], key[2], key[3], key[4]
            if kind == "database_meta":
                if db_id not in dbs:
                    dbs[db_id] = Database(db_id, None, state="deleted")
                cur = _current(versions)
                if cur is None:
                    continue
                value, st = self._value(cur)
                db = dbs[db_id]
                if m == "user_version":
                    db.version = value
                elif m in ("max_object_store_id", "blob_key_generator_current_number"):
                    db.facts[m] = value
                elif m == "database_name" and db.name is None:
                    db.name = value
                elif m == "origin_name" and db.origin is None:
                    db.origin = value
                if st is not None:
                    db.statuses.append(st)
            elif kind == "object_store_meta":
                stores[(db_id, os_id)][m] = versions
            elif kind == "index_meta":
                indexes[(db_id, os_id, ix_id)][m] = versions
        for (db_id, os_id), fields_ in sorted(stores.items()):
            db = dbs.setdefault(db_id, Database(db_id, None, state="deleted"))
            store = ObjectStore(os_id, None)
            self._fill(store, fields_, {
                "name": "name", "key_path": "key_path", "auto_increment": "auto_increment",
                "key_generator_current_number": "key_generator_current_number", "max_index_id": "max_index_id",
            }, {"last_version", "evictable", "has_key_path"})
            db.stores.append(store)
        for (db_id, os_id, ix_id), fields_ in sorted(indexes.items()):
            db = dbs.setdefault(db_id, Database(db_id, None, state="deleted"))
            owner = next((s for s in db.stores if s.id == os_id), None)
            if owner is None:
                owner = ObjectStore(os_id, None, state="deleted")
                db.stores.append(owner)
            idx = Index(ix_id, None)
            self._fill(idx, fields_, {"name": "name", "key_path": "key_path", "unique": "unique",
                                      "multi_entry": "multi_entry"}, set())
            owner.indexes.append(idx)
        self.src.databases.extend(sorted(dbs.values(), key=lambda d: d.id))

    def _fill(self, obj: Any, fields_: dict[str, list[_Version]], attrs: dict[str, str], facts: set[str]) -> None:
        name_versions = fields_.get("name", [])
        cur_name = _current(name_versions)
        obj.state = "current" if cur_name is not None else "deleted"
        for m, versions in fields_.items():
            cur = _current(versions)
            chosen = cur
            if chosen is None:  # deleted: the last value it had
                chosen = next((v for v in versions if v.rec.value is not None), None)
            if chosen is None:
                continue
            value, st = self._value(chosen)
            if m in attrs:
                setattr(obj, attrs[m], value)
            elif m in facts and hasattr(obj, "facts"):
                obj.facts[m] = value
            if st is not None and hasattr(obj, "facts"):
                obj.facts.setdefault("statuses", []).append(st.to_json())
        names = []
        for v in name_versions:
            if v.rec.value is not None:
                value, _ = self._value(v)
                if value not in names:
                    names.append(value)
        if names and obj.name in names:
            names.remove(obj.name)
        obj.former_names = names

    # -- records --------------------------------------------------------------

    def _names(self, db_id: int, os_id: int) -> tuple[str | None, str | None]:
        for db in self.src.databases:
            if db.id == db_id:
                store = next((s for s in db.stores if s.id == os_id), None)
                return db.name, store.name if store else None
        return None, None

    def _records(self, data: list[list[_Version]],
                 blobs: dict[tuple[int, int, bytes], list[_Version]]) -> None:
        for versions in data:
            for v in versions:
                pk = v.key
                db_name, store_name = self._names(pk.database_id, pk.store_id)
                rec = Record(pk.database_id, pk.store_id, db_name, store_name, pk.user_key, None, v.state,
                             v.rec.user_key, v.rec.value, source=dict(v.rec.source))
                if v.rec.seq is not None:
                    rec.source["seq"] = v.rec.seq
                if pk.status is not None:
                    rec.statuses.append(pk.status)
                if v.copy_status is not None:
                    rec.statuses.append(v.copy_status)
                if v.rec.value is not None:
                    blob_versions = blobs.get((pk.database_id, pk.store_id, pk.user_key_bytes), [])
                    rec.external = self._external_for(v, blob_versions)
                    rec.value = self._decode_value(v.rec.value, rec)
                self.src.records.append(rec)
        # every blob entry, paired or not, for the External Blobs view
        for (db_id, os_id, _), versions in blobs.items():
            for v in versions:
                if v.rec.value is None:
                    continue
                for ext in self._external_objects(v):
                    self.src.external_objects.append(ext)

    def _external_objects(self, v: _Version) -> list[ExternalObject]:
        items, st = decode_external_objects(v.rec.value or b"")
        out = []
        for pos, item in enumerate(items):
            ext = ExternalObject(v.key.database_id, v.key.store_id, v.key.user_key, pos, item["type"],
                                 blob_number=item.get("blob_number"), mime_type=item.get("mime_type"),
                                 size=item.get("size"), file_name=item.get("file_name"),
                                 last_modified_us=item.get("last_modified_us"), token=item.get("token"),
                                 state=v.state, source=dict(v.rec.source))
            if v.rec.seq is not None:
                ext.source["seq"] = v.rec.seq
            if ext.blob_number is not None:
                ext.path = blob_path(ext.database_id, ext.blob_number)
                if self.blob_files is None:
                    ext.file_status = "not_available"
                elif ext.path in self.blob_files:
                    ext.file_status = "found"
                    ext.file_size = self.blob_files[ext.path]
                else:
                    ext.file_status = "not_found"
            else:
                # A File System Access handle: a token for the browser's own
                # handle store, never a file in the blob folder.
                ext.file_status = "no_blob_file"
            out.append(ext)
        if st is not None and out:
            out[-1].statuses.append(st)
        return out

    def _external_for(self, v: _Version, blob_versions: list[_Version]) -> list[ExternalObject]:
        match: _Version | None = None
        if v.rec.batch is not None:
            match = next((b for b in blob_versions if b.rec.batch == v.rec.batch), None)
        if match is None and v.state == "current":
            cur = _current(blob_versions)
            if cur is not None:
                match = cur
        if match is None or match.rec.value is None:
            return []
        return self._external_objects(match)

    def _decode_value(self, raw: bytes, rec: Record) -> DecodedValue:
        r = Reader(raw)
        try:
            version = r.varint()
        except DecodeError as exc:
            return DecodedValue(None, statuses=[exc.status])
        res = decode_ssv(raw[r.pos:], snappy=self.snappy)
        dv = DecodedValue(res.value, facts={"recordVersion": version, **res.facts}, decompressed=res.decompressed,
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
        """A value Blink stored in a blob (FF 11 01): read and decode it."""
        ext = next((e for e in rec.external if e.position == index), None)
        if ext is None:
            dv.statuses.append(Status("external.missing_entry", {"index": index}))
            return
        if ext.file_status != "found" or self.blob_store is None or ext.path is None:
            dv.statuses.append(Status("external.unavailable", {"index": index, "reason": ext.file_status}))
            return
        content = self.blob_store.read(ext.path)
        if content is None:
            dv.statuses.append(Status("external.unavailable", {"index": index, "reason": "unreadable"}))
            return
        inner = decode_ssv(content, snappy=self.snappy)
        dv.root = inner.value
        dv.statuses.extend(inner.statuses)
        dv.decompressed = inner.decompressed
        dv.facts["externalValue"]["path"] = ext.path
        for key in ("blink_version", "v8_version"):
            val = getattr(inner, key)
            if val is not None:
                dv.facts["blinkVersion" if key == "blink_version" else "v8Version"] = val
        dv.facts.update({f"external_{k}": v for k, v in inner.facts.items()})

    def _resolve_external(self, root: JSValue, rec: Record) -> None:
        """Blob/File nodes carry an index into the record's external objects;
        add what that entry stores (type, size, name, ...)."""
        for node in walk(root):
            if node.kind not in ("Blob", "File") or "externalIndex" not in node.attrs:
                continue
            index = node.attrs["externalIndex"]
            ext = next((e for e in rec.external if e.position == index), None)
            if ext is None:
                # An older record version whose blob entry can't be told
                # apart from the newer ones' (no batch id) isn't paired.
                code = ("external.not_paired" if not rec.external and rec.state != "current"
                        else "external.missing_entry")
                node.status = Status(code, {"index": index})
                continue
            node.attrs.update({"type": ext.mime_type, "size": ext.size, "blobNumber": ext.blob_number,
                               "path": ext.path, "fileStatus": ext.file_status})
            if ext.object_type == "File":
                node.attrs["name"] = ext.file_name
                if ext.last_modified_us is not None:
                    node.attrs["lastModifiedUs"] = ext.last_modified_us
                    iso, _ = windows_us_to_iso(ext.last_modified_us)
                    node.attrs["lastModifiedIso"] = iso

    def _index_entries(self, index_data: list[list[_Version]],
                       exists: dict[tuple[int, int, bytes], list[_Version]]) -> None:
        index_names: dict[tuple[int, int, int], str | None] = {}
        for db in self.src.databases:
            for store in db.stores:
                for idx in store.indexes:
                    index_names[(db.id, store.id, idx.id)] = idx.name
        for versions in index_data:
            for v in versions:
                pk = v.key
                db_name, store_name = self._names(pk.database_id, pk.store_id)
                # A deletion marker, or an entry whose version doesn't
                # decode, holds no version to compare: no record state.
                record_state: str | None = None
                version_status: Status | None = None
                if v.rec.value is not None:
                    try:
                        version: int | None = Reader(v.rec.value).varint()
                    except DecodeError as exc:
                        version, version_status = None, exc.status
                    if version is not None:
                        record_state = "absent"
                        cur = _current(exists.get((pk.database_id, pk.store_id, pk.primary_key_bytes), []))
                        if cur is not None:
                            try:
                                cur_version = Reader(cur.rec.value or b"").varint()
                            except DecodeError as exc:
                                cur_version, version_status, record_state = None, exc.status, None
                            if cur_version is not None:
                                record_state = "present" if cur_version == version else "stale"
                entry = IndexEntry(pk.database_id, pk.store_id, pk.index_id, db_name, store_name,
                                   index_names.get((pk.database_id, pk.store_id, pk.index_id)),
                                   pk.index_key, pk.primary_key, record_state, v.state, v.rec.user_key,
                                   v.rec.value, source=dict(v.rec.source))
                if v.rec.seq is not None:
                    entry.source["seq"] = v.rec.seq
                if pk.index_seq is not None:
                    entry.source["indexSequence"] = pk.index_seq
                if pk.status is not None:
                    entry.statuses.append(pk.status)
                if version_status is not None:
                    entry.statuses.append(version_status)
                self.src.index_entries.append(entry)

    def _other_files(self) -> None:
        if self.blob_files is None:
            return
        current = {e.path for e in self.src.external_objects if e.state == "current" and e.path}
        older = {e.path for e in self.src.external_objects if e.state != "current" and e.path}
        for path, size in sorted(self.blob_files.items()):
            if path in current:
                continue
            self.src.other_blob_files.append({
                "path": path, "size": size,
                "referenced_by": "superseded_entry" if path in older else "none",
            })


def build_source(records: Iterable[LevelDBRecord], blob_store: BlobStore | None = None,
                 snappy: Decompressor | None = None) -> IndexedDBSource:
    """The IndexedDB model of one Chromium LevelDB IndexedDB database."""
    return _Builder(records, blob_store, snappy).build()


def keypath_text(kp: KeyPath | None) -> str:
    return kp.text() if kp is not None else ""
