# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""The backend-neutral IndexedDB model.

Every backend (Chromium LevelDB, Chromium SQLite, Firefox, WebKit) is read
into the same shape:

    IndexedDBSource
        databases: Database -> ObjectStore -> Index
        records: Record (one per stored record version, every state)
        index_entries: IndexEntry
        external_objects: ExternalObject (blobs/files the records refer to)
        other_blob_files: files in the blob folder no record refers to
        carved: CarvedCandidate (SQLite backends: a row carved from a
            freelist page, one entry per candidate table -- heuristic)
        freeblocks: Freeblock (SQLite backends: freed cell space in a page
            of an IndexedDB table, raw)

Each item carries a state, its location in the underlying storage
(`source`, backend-specific plain facts), the raw stored bytes, and statuses
(crush.formats.indexeddb.status). Names that aren't stored (an origin taken
from a folder name) are not produced here; the caller adds them, labelled.

States
    record / index entry / metadata (LevelDB): "current", "superseded" (an
        older version of the same key), "deletion_marker" (a delete
        record, no value)
    record / external object (SQLite): "current", or the status of the WAL
        frames a version that differs from the current state is in:
        "wal_superseded", "wal_uncommitted", "wal_invalid", "wal_slack"
    external object reference without a record (Chromium SQLite): "active"
        (a reference an open page held to the blob)
    database / object store / index: "current", "deleted" (only older
        records name it)
    external object file: "found", "not_found", "not_available" (the source
        holds no blob folder to look in), "not_referenced" (a file in the
        blob folder no current record names), "in_database" (the bytes are
        in the database itself), "no_bytes" (the database holds the entry
        without its bytes)

All of it serialises with to_json().
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from crush.formats.indexeddb.dates import js_ms_to_iso
from crush.formats.indexeddb.jsvalue import JSValue, js_number
from crush.formats.indexeddb.status import Status

BACKENDS = {
    "chromium_leveldb": "Chromium (LevelDB)",
    "chromium_sqlite": "Chromium (SQLite)",
    "firefox": "Firefox",
    "webkit": "WebKit",
}


@dataclass(eq=False)
class IDBKey:
    """An IndexedDB key. kind: number, string, date, binary, array, or
    "min" (Chromium's MinKey, never a stored record key)."""

    kind: str
    value: Any = None  # float / str / float ms / bytes / list[IDBKey]
    status: Status | None = None

    def to_json(self) -> dict[str, Any]:
        k = self.kind
        if k in ("number", "date"):
            out: dict[str, Any] = {"t": k, "v": js_number(float(self.value))}
            if k == "date":
                iso, st = js_ms_to_iso(float(self.value))
                if iso is not None:
                    out["iso"] = iso
                elif st is not None:
                    out["status"] = st.to_json()
            return out
        if k == "string":
            return {"t": "string", "v": self.value}
        if k == "binary":
            return {"t": "binary", "hex": bytes(self.value).hex()}
        if k == "array":
            return {"t": "array", "items": [i.to_json() for i in self.value]}
        return {"t": k}

    def text(self) -> str:
        """How the key reads: numbers as JS writes them, strings as they
        are, dates in ISO, binary as hex, arrays in brackets."""
        k = self.kind
        if k == "number":
            return js_number(float(self.value))
        if k == "string":
            return str(self.value)
        if k == "date":
            iso, _ = js_ms_to_iso(float(self.value))
            return iso or js_number(float(self.value))
        if k == "binary":
            return bytes(self.value).hex(" ")
        if k == "array":
            return "[" + ", ".join(_quoted(i) for i in self.value) + "]"
        return k


def _quoted(key: IDBKey) -> str:
    return repr(key.value) if key.kind == "string" else key.text()


@dataclass
class KeyPath:
    """A key path as stored: kind "none", "string" or "array"."""

    kind: str
    value: str | list[str] | None = None

    def to_json(self) -> Any:
        return None if self.kind == "none" else self.value

    def text(self) -> str:
        if self.kind == "none":
            return ""
        if self.kind == "array":
            return "[" + ", ".join(repr(p) for p in (self.value or [])) + "]"
        return str(self.value)


@dataclass
class DecodedValue:
    """A record's value: the JS value tree (None when it couldn't be read
    at all), envelope facts (serialization versions, wrapping), the bytes
    after decompression when the stored value was compressed, statuses."""

    root: JSValue | None
    facts: dict[str, Any] = field(default_factory=dict)
    decompressed: bytes | None = None
    statuses: list[Status] = field(default_factory=list)

    def to_json(self) -> dict[str, Any]:
        out: dict[str, Any] = {"value": self.root.to_json() if self.root is not None else None}
        if self.facts:
            out["facts"] = self.facts
        if self.decompressed is not None:
            out["decompressedSize"] = len(self.decompressed)
        if self.statuses:
            out["statuses"] = [s.to_json() for s in self.statuses]
        return out


@dataclass
class Index:
    id: int
    name: str | None
    key_path: KeyPath | None = None
    unique: bool | None = None
    multi_entry: bool | None = None
    state: str = "current"
    former_names: list[str] = field(default_factory=list)
    facts: dict[str, Any] = field(default_factory=dict)

    def to_json(self) -> dict[str, Any]:
        return {
            "id": self.id, "name": self.name, "keyPath": self.key_path.to_json() if self.key_path else None,
            "unique": self.unique, "multiEntry": self.multi_entry, "state": self.state,
            **({"formerNames": self.former_names} if self.former_names else {}),
            **({"facts": self.facts} if self.facts else {}),
        }


@dataclass
class ObjectStore:
    id: int
    name: str | None
    key_path: KeyPath | None = None
    auto_increment: bool | None = None
    key_generator_current_number: int | None = None
    max_index_id: int | None = None
    indexes: list[Index] = field(default_factory=list)
    state: str = "current"
    former_names: list[str] = field(default_factory=list)
    facts: dict[str, Any] = field(default_factory=dict)

    def to_json(self) -> dict[str, Any]:
        return {
            "id": self.id, "name": self.name,
            "keyPath": self.key_path.to_json() if self.key_path else None,
            "autoIncrement": self.auto_increment,
            "keyGeneratorCurrentNumber": self.key_generator_current_number,
            "maxIndexId": self.max_index_id, "state": self.state,
            "indexes": [i.to_json() for i in self.indexes],
            **({"formerNames": self.former_names} if self.former_names else {}),
            **({"facts": self.facts} if self.facts else {}),
        }


@dataclass
class Database:
    id: int
    name: str | None
    origin: str | None = None  # only where the backend stores it
    version: int | None = None
    stores: list[ObjectStore] = field(default_factory=list)
    state: str = "current"
    facts: dict[str, Any] = field(default_factory=dict)
    statuses: list[Status] = field(default_factory=list)

    def to_json(self) -> dict[str, Any]:
        return {
            "id": self.id, "name": self.name, "origin": self.origin, "version": self.version,
            "state": self.state, "stores": [s.to_json() for s in self.stores],
            **({"facts": self.facts} if self.facts else {}),
            **({"statuses": [s.to_json() for s in self.statuses]} if self.statuses else {}),
        }


@dataclass
class ExternalObject:
    """One entry of a record's external-object list (a Blob, File or
    file system handle stored outside the value).

    file_status: found / not_found (the blob folder is in the source, the
    file isn't) / not_available (no blob folder to look in) / no_blob_file
    (a file system handle: a token, no file by design)."""

    database_id: int
    store_id: int
    record_key: IDBKey | None
    position: int  # index in the record's list (what the value refers to)
    object_type: str  # "Blob", "File", "FileSystemAccessHandle"
    blob_number: int | None = None
    mime_type: str | None = None
    size: int | None = None
    file_name: str | None = None
    last_modified_us: int | None = None  # since 1601-01-01 (Chromium)
    path: str | None = None  # relative to the blob folder
    file_status: str = "not_available"
    file_size: int | None = None
    token: bytes | None = None
    state: str = "current"
    source: dict[str, Any] = field(default_factory=dict)
    statuses: list[Status] = field(default_factory=list)
    # file_status "in_database": the bytes as the database holds them (all
    # chunks joined); not part of to_json() (fileSize says how many)
    content: bytes | None = field(default=None, repr=False)

    def to_json(self) -> dict[str, Any]:
        return {
            "databaseId": self.database_id, "storeId": self.store_id,
            "recordKey": self.record_key.to_json() if self.record_key else None,
            "position": self.position, "type": self.object_type, "blobNumber": self.blob_number,
            "mimeType": self.mime_type, "size": self.size, "fileName": self.file_name,
            "lastModifiedUs": self.last_modified_us, "path": self.path, "fileStatus": self.file_status,
            "fileSize": self.file_size, "state": self.state,
            **({"token": self.token.hex()} if self.token is not None else {}),
            **({"statuses": [s.to_json() for s in self.statuses]} if self.statuses else {}),
        }


@dataclass
class Record:
    database_id: int
    store_id: int
    database: str | None
    store: str | None
    key: IDBKey | None
    value: DecodedValue | None
    state: str
    raw_key: bytes
    raw_value: bytes | None
    source: dict[str, Any] = field(default_factory=dict)
    external: list[ExternalObject] = field(default_factory=list)
    statuses: list[Status] = field(default_factory=list)

    def to_json(self) -> dict[str, Any]:
        return {
            "databaseId": self.database_id, "storeId": self.store_id,
            "database": self.database, "store": self.store,
            "key": self.key.to_json() if self.key else None,
            "value": self.value.to_json() if self.value else None,
            "state": self.state, "rawKey": self.raw_key.hex(),
            "rawValue": self.raw_value.hex() if self.raw_value is not None else None,
            "source": self.source,
            **({"external": [e.to_json() for e in self.external]} if self.external else {}),
            **({"statuses": [s.to_json() for s in self.statuses]} if self.statuses else {}),
        }


@dataclass
class IndexEntry:
    database_id: int
    store_id: int
    index_id: int
    database: str | None
    store: str | None
    index: str | None
    key: IDBKey | None
    primary_key: IDBKey | None
    # "present", "absent", "stale" (the record has another version); None for
    # a deletion marker or an undecodable version (nothing to compare)
    record_state: str | None
    state: str
    raw_key: bytes
    raw_value: bytes | None
    source: dict[str, Any] = field(default_factory=dict)
    statuses: list[Status] = field(default_factory=list)

    def to_json(self) -> dict[str, Any]:
        return {
            "databaseId": self.database_id, "storeId": self.store_id, "indexId": self.index_id,
            "database": self.database, "store": self.store, "index": self.index,
            "key": self.key.to_json() if self.key else None,
            "primaryKey": self.primary_key.to_json() if self.primary_key else None,
            "recordState": self.record_state, "state": self.state, "rawKey": self.raw_key.hex(),
            "rawValue": self.raw_value.hex() if self.raw_value is not None else None,
            "source": self.source,
            **({"statuses": [s.to_json() for s in self.statuses]} if self.statuses else {}),
        }


@dataclass
class CarvedCandidate:
    """One reading of a row carved from a freelist page: the row read as a
    row of *table*. A freed page no longer says which table it belonged
    to, so every table whose column count fits gets its own reading; all
    of them are kept, none is chosen (heuristic by nature).

    carved_id groups the readings of one carved row. role: what the table
    holds for IndexedDB ("records", "index", "metadata", "blobs").
    fields: the row's columns by the candidate table's column names, as
    stored. key/value: the decoded record key and value when the table is a
    records table. statuses: why a reading failed or is partial."""

    carved_id: int
    table: str
    role: str
    fields: dict[str, Any]
    key: IDBKey | None = None
    value: DecodedValue | None = None
    decoded: dict[str, Any] = field(default_factory=dict)
    source: dict[str, Any] = field(default_factory=dict)
    statuses: list[Status] = field(default_factory=list)

    def to_json(self) -> dict[str, Any]:
        return {
            "carvedId": self.carved_id, "table": self.table, "role": self.role, "heuristic": True,
            "fields": {k: (v.hex() if isinstance(v, (bytes, bytearray)) else v) for k, v in self.fields.items()},
            "key": self.key.to_json() if self.key else None,
            "value": self.value.to_json() if self.value else None,
            **({"decoded": self.decoded} if self.decoded else {}),
            "source": self.source,
            **({"statuses": [s.to_json() for s in self.statuses]} if self.statuses else {}),
        }


@dataclass
class Freeblock:
    """Freed space inside a page of an IndexedDB table (an SQLite
    freeblock): raw bytes, not decoded -- the freeblock's own header
    overwrote the start of the cell that was there."""

    table: str
    role: str
    page: int
    offset: int
    size: int
    raw: bytes
    source: dict[str, Any] = field(default_factory=dict)

    def to_json(self) -> dict[str, Any]:
        return {"table": self.table, "role": self.role, "page": self.page, "offset": self.offset,
                "size": self.size, "raw": self.raw.hex(), "source": self.source}


@dataclass
class IndexedDBSource:
    backend: str  # a BACKENDS key
    databases: list[Database] = field(default_factory=list)
    records: list[Record] = field(default_factory=list)
    index_entries: list[IndexEntry] = field(default_factory=list)
    external_objects: list[ExternalObject] = field(default_factory=list)
    other_blob_files: list[dict[str, Any]] = field(default_factory=list)
    carved: list[CarvedCandidate] = field(default_factory=list)
    freeblocks: list[Freeblock] = field(default_factory=list)
    facts: dict[str, Any] = field(default_factory=dict)
    statuses: list[Status] = field(default_factory=list)

    @property
    def backend_label(self) -> str:
        return BACKENDS.get(self.backend, self.backend)

    def to_json(self) -> dict[str, Any]:
        return {
            "backend": self.backend,
            "facts": self.facts,
            "databases": [d.to_json() for d in self.databases],
            "records": [r.to_json() for r in self.records],
            "indexEntries": [e.to_json() for e in self.index_entries],
            "externalObjects": [e.to_json() for e in self.external_objects],
            "otherBlobFiles": self.other_blob_files,
            **({"carved": [c.to_json() for c in self.carved]} if self.carved else {}),
            **({"freeblocks": [f.to_json() for f in self.freeblocks]} if self.freeblocks else {}),
            "statuses": [s.to_json() for s in self.statuses],
        }
