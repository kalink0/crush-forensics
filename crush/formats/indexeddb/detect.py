# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Content-based detection of the IndexedDB backends.

Never by a file or folder name: Chromium's LevelDB backend by the comparator
its MANIFEST names; the three SQLite backends by their schema -- the tables
and columns each browser's source creates.

Sources:
    Chromium LevelDB: comparator "idb_cmp1"
        (content/browser/indexed_db/indexed_db_leveldb_coding.cc,
        chromium/chromium 233df1df13641b359455682a695d477d97c282ee).
    Chromium SQLite: content/browser/indexed_db/instance/sqlite/
        database_connection.cc (same commit) CreateSchema: object_stores,
        indexes, records, index_references, blobs, overflow_blob_chunks,
        blob_references; sql::MetaTable "meta" (key, value) holds "version"
        (kCurrentSchemaVersion = 2; version 1 also had indexed_db_metadata).
    Firefox: dom/indexedDB/DBSchema.cpp CreateTables (mozilla-firefox/firefox
        75dd3802a34c6708624dc36b508ed5899d22d790): database, object_store,
        object_store_index, object_data, index_data, unique_index_data, file;
        PRAGMA user_version = major << 4 | minor (DBSchema.h,
        kMajorSchemaVersion = 27; 26 -> 27 changed only the structured
        clone format, SchemaUpgrades.cpp).
    WebKit: Source/WebCore/Modules/indexeddb/server/SQLiteIDBBackingStore.cpp
        (WebKit/WebKit 3cf0e887a3fa676050bea0d98b87242b424dfe96):
        IDBDatabaseInfo (key, value; MetadataVersion = 2), ObjectStoreInfo
        (v1 with maxIndexID, v2 without), KeyGenerators, IndexInfo, Records
        (v1/v2 without recordID, v3 with), IndexRecords (v1/v2 without
        objectStoreRecordID, v3 with), BlobRecords, BlobFiles,
        FileSystemHandleRecords (newer stores).

A database is detected when every table of one known layout is there with
exactly its columns. When only part is (at least one of the backend's own
tables), the status names what is missing or extra and no IndexedDB view is
offered.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from crush.formats.indexeddb.status import Status

LEVELDB_COMPARATOR = "idb_cmp1"

# backend -> list of layouts: (layout label, {table: columns})
_CHROMIUM_COMMON = {
    "object_stores": ("id", "name", "key_path", "auto_increment", "key_generator_current_number"),
    "indexes": ("object_store_id", "id", "name", "key_path", "is_unique", "multi_entry"),
    "records": ("row_id", "object_store_id", "compression_type", "key", "value"),
    "index_references": ("record_row_id", "index_id", "key", "object_store_id", "record_key"),
    "blobs": ("row_id", "object_type", "mime_type", "size_bytes", "file_name", "last_modified", "bytes"),
    "overflow_blob_chunks": ("row_id", "blob_row_id", "chunk_index", "bytes"),
    "blob_references": ("row_id", "blob_row_id", "record_row_id"),
    "meta": ("key", "value"),
}
_FIREFOX = {
    "database": ("name", "origin", "version", "last_vacuum_time", "last_analyze_time", "last_vacuum_size"),
    "object_store": ("id", "auto_increment", "name", "key_path"),
    "object_store_index": ("id", "object_store_id", "name", "key_path", "unique_index", "multientry",
                           "locale", "is_auto_locale"),
    "object_data": ("object_store_id", "key", "index_data_values", "file_ids", "data"),
    "index_data": ("index_id", "value", "object_data_key", "object_store_id", "value_locale"),
    "unique_index_data": ("index_id", "value", "object_store_id", "object_data_key", "value_locale"),
    "file": ("id", "refcount"),
}
_WEBKIT_BASE = {
    "IDBDatabaseInfo": ("key", "value"),
    "KeyGenerators": ("objectStoreID", "currentKey"),
    "IndexInfo": ("id", "name", "objectStoreID", "keyPath", "isUnique", "multiEntry"),
    "BlobRecords": ("objectStoreRow", "blobURL"),
    "BlobFiles": ("blobURL", "fileName"),
}
_WEBKIT_OS_V1 = {"ObjectStoreInfo": ("id", "name", "keyPath", "autoInc", "maxIndexID")}
_WEBKIT_OS_V2 = {"ObjectStoreInfo": ("id", "name", "keyPath", "autoInc")}
_WEBKIT_REC_V12 = {
    "Records": ("objectStoreID", "key", "value"),
    "IndexRecords": ("indexID", "objectStoreID", "key", "value"),
}
_WEBKIT_REC_V3 = {
    "Records": ("objectStoreID", "key", "value", "recordID"),
    "IndexRecords": ("indexID", "objectStoreID", "key", "value", "objectStoreRecordID"),
}
_WEBKIT_FSH = {"FileSystemHandleRecords": ("objectStoreRow", "globalIdentifier", "kind", "path", "name")}


def _webkit_layouts() -> list[tuple[str, dict[str, tuple[str, ...]]]]:
    out = []
    for os_label, os_tables in (("ObjectStoreInfo v1", _WEBKIT_OS_V1), ("ObjectStoreInfo v2", _WEBKIT_OS_V2)):
        for rec_label, rec_tables in (("Records v1/v2", _WEBKIT_REC_V12), ("Records v3", _WEBKIT_REC_V3)):
            for fsh in (False, True):
                tables = {**_WEBKIT_BASE, **os_tables, **rec_tables, **(_WEBKIT_FSH if fsh else {})}
                label = f"{os_label}, {rec_label}" + (", FileSystemHandleRecords" if fsh else "")
                out.append((label, tables))
    return out


LAYOUTS: dict[str, list[tuple[str, dict[str, tuple[str, ...]]]]] = {
    "chromium_sqlite": [
        ("schema 2", _CHROMIUM_COMMON),
        ("schema 1", {**_CHROMIUM_COMMON, "indexed_db_metadata": ("name", "version")}),
    ],
    "firefox": [("schema 26-27", _FIREFOX)],
    "webkit": _webkit_layouts(),
}
# Tables only that backend creates: one of them present makes a partial
# match worth reporting.
_OWN_TABLES = {
    "chromium_sqlite": {"index_references", "overflow_blob_chunks", "blob_references"},
    "firefox": {"object_store_index", "object_data", "unique_index_data"},
    "webkit": {"IDBDatabaseInfo", "ObjectStoreInfo", "IndexRecords", "KeyGenerators", "BlobRecords"},
}

# How the caller reads the schema version, per backend (plain SQL).
VERSION_QUERIES = {
    "chromium_sqlite": "SELECT value FROM meta WHERE key = 'version'",
    "firefox": "PRAGMA user_version",
    "webkit": "SELECT value FROM IDBDatabaseInfo WHERE key = 'MetadataVersion'",
}
# Versions whose layout and serialization the decoders know.
KNOWN_VERSIONS = {
    "chromium_sqlite": {1, 2},
    "firefox": {26 << 4, 27 << 4},
    "webkit": {1, 2},
}


@dataclass
class Detection:
    backend: str | None
    layout: str | None = None
    missing: list[str] = field(default_factory=list)
    extra: list[str] = field(default_factory=list)
    partial_backend: str | None = None

    @property
    def detected(self) -> bool:
        return self.backend is not None

    def status(self) -> Status | None:
        if self.detected or self.partial_backend is None:
            return None
        return Status("detect.partial", {
            "backend": self.partial_backend, "missing": ", ".join(self.missing) or "-",
            "extra": ", ".join(self.extra) or "-",
        })

    def to_json(self) -> dict[str, Any]:
        return {"backend": self.backend, "layout": self.layout, "missing": self.missing,
                "extra": self.extra, "partialBackend": self.partial_backend}


def _compare(tables: dict[str, list[str]], layout: dict[str, tuple[str, ...]]) -> tuple[list[str], list[str]]:
    lower = {t.lower(): t for t in tables}
    missing: list[str] = []
    extra: list[str] = []
    for table, cols in layout.items():
        actual = lower.get(table.lower())
        if actual is None:
            missing.append(table)
            continue
        have = {c.lower() for c in tables[actual]}
        want = {c.lower() for c in cols}
        missing += [f"{table}.{c}" for c in cols if c.lower() not in have]
        extra += [f"{table}.{c}" for c in tables[actual] if c.lower() not in want]
    # SQLite's own tables (sqlite_sequence, sqlite_stat1, ...) are no part of
    # a layout; any other table is.
    layout_tables = {t.lower() for t in layout}
    extra += sorted(t for t in tables if t.lower() not in layout_tables and not t.lower().startswith("sqlite_"))
    return missing, extra


def detect_sqlite(tables: dict[str, list[str]]) -> Detection:
    """*tables*: every table of the database with its column names."""
    best: tuple[int, str, list[str], list[str]] | None = None
    lower = {t.lower() for t in tables}
    for backend, layouts in LAYOUTS.items():
        for label, layout in layouts:
            missing, extra = _compare(tables, layout)
            if not missing and not extra:
                return Detection(backend, label)
            own = {t.lower() for t in _OWN_TABLES[backend]} & lower
            if own:
                score = len(missing) + len(extra)
                if best is None or score < best[0]:
                    best = (score, backend, missing, extra)
    if best is not None:
        return Detection(None, missing=best[2], extra=best[3], partial_backend=best[1])
    return Detection(None)


def version_status(backend: str, value: Any) -> Status | None:
    """None when the stored schema version is one the decoders know."""
    try:
        version = int(value)
    except (TypeError, ValueError):
        return Status("detect.version_unreadable", {"backend": backend, "value": repr(value)})
    if version in KNOWN_VERSIONS[backend]:
        return None
    shown: Any = version
    if backend == "firefox":
        shown = f"{version >> 4}.{version & 0xF}"
    return Status("detect.version_unsupported", {"backend": backend, "version": shown})
