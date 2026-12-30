# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""IndexedDB decoders and a backend-neutral IndexedDB model.

Self-contained: stdlib only, nothing from the rest of Crush, no Qt.
read_sqlite() reads an SQLite IndexedDB file's current state itself; for
LevelDB the caller reads the records and passes the bytes in. Decompressors
are passed in as callables (bytes -> bytes), so this package hard-imports
neither Snappy nor zstd. Usage, model and every status code: README.md.

Scope
    Serializations, each decoded from the browser's own source (file and
    commit in each module's docstring):
        v8.py              V8 ValueSerializer (Chromium values, JS part)
        blink.py           Blink SerializedScriptValue envelope, host objects,
                           IndexedDB value wrapping (Snappy / external blob)
        chromium_keys.py   Chromium IndexedDB key and key-path encodings
                           (LevelDB, and the SQLite backend's sortable one)
        spidermonkey.py    SpiderMonkey structured clone (Firefox values,
                           with Gecko's DOM objects)
        gecko_keys.py      Firefox IndexedDB key encoding
        webkit.py          WebKit SerializedScriptValue (WebKit values,
                           with WebCore's DOM objects)
        webkit_keys.py     WebKit IndexedDB key and key-path encodings
                           (current and legacy; binary property list and
                           GVariant)
    Backends:
        chromium_leveldb.py  Chromium's LevelDB backend: every record
                             (current, superseded, deletion markers) into the
                             model, with index-entry validity and external
                             blob files
        chromium_sqlite.py   Chromium's SQLite backend: the rows of its tables
                             (current state and WAL history, as the caller
                             read them) into the model; readings of freelist
                             rows (heuristic, every fitting table)
        firefox_sqlite.py    Firefox's SQLite backend, the same way
        webkit_sqlite.py     WebKit's SQLite backend, the same way, and its
                             origin file
        detect.py            content-based detection of all four backends
                             (Chromium LevelDB by comparator; the SQLite
                             backends by schema)
        sqlite_file.py       reading an SQLite IndexedDB file: detection,
                             the current rows, the companion folders
    Not here: reading LevelDB, an SQLite file's WAL history, freelist and
    freeblocks, the views (Crush keeps those).

API
    read_sqlite(db, files=None, origin=None, snappy=None, framed_snappy=None,
                zstd=None, temp_dir=None) -> SQLiteRead
    sqlite_file.detect_database(conn) -> (detect.Detection | None, Status | None)
    sqlite_file.read_rows(conn, detection) -> sqlite_file.CurrentRows
    sqlite_file.build_from_rows(current, more_rows=(), files=..., ...)
        -> model.IndexedDBSource
    chromium_leveldb.build_source(records, blob_store=None, snappy=None)
        -> model.IndexedDBSource
    blink.decode_ssv(data, snappy=None) -> blink.SSVResult
    chromium_sqlite.build_source(rows, layout, legacy=None, legacy_status=None,
                                 zstd=None, snappy=None) -> model.IndexedDBSource
    chromium_sqlite.carved_candidates(carved, table_columns, zstd=None, snappy=None)
        -> list[model.CarvedCandidate]
    chromium_keys.decode_key_bytes(data) -> (model.IDBKey | None, Status | None, end)
    chromium_keys.decode_sortable_key(data) -> (model.IDBKey | None, Status | None)
    firefox_sqlite.build_source(rows, layout, files=None, files_status=None,
                                snappy=None, framed_snappy=None) -> model.IndexedDBSource
    spidermonkey.decode_clone(data) -> spidermonkey.SMResult
    gecko_keys.decode_gecko_key(data) -> (model.IDBKey | None, Status | None)
    webkit_sqlite.build_source(rows, layout, files=None, files_status=None,
                               own_files=(), origin=None) -> model.IndexedDBSource
    webkit_sqlite.carved_candidates(carved, table_columns, index_fields)
        -> list[model.CarvedCandidate]
    webkit_sqlite.parse_origin_file(data) -> (dict | None, list[Status])
    webkit.decode_ssv(data) -> webkit.WKResult
    webkit_keys.decode_webkit_key(data) -> (model.IDBKey | None, Status | None, encoding)
    detect.detect_sqlite(tables) -> detect.Detection
    Every result has to_json(); values are jsvalue.JSValue trees.

Statuses
    Codes and parameters are listed in README.md. Nothing raises to the
    caller: an undecodable value is a node of kind "undecoded" with a
    status at the offset where decoding stopped, and RAW bytes are always
    kept next to the decoded form.
"""
from __future__ import annotations

from crush.formats.indexeddb.model import IndexedDBSource
from crush.formats.indexeddb.sqlite_file import AbsentStore, DirectoryStore, SQLiteRead, read_sqlite
from crush.formats.indexeddb.status import Status

__all__ = ["AbsentStore", "DirectoryStore", "IndexedDBSource", "SQLiteRead", "Status", "read_sqlite"]
