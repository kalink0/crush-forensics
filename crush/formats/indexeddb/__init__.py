# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""IndexedDB decoders and a backend-neutral IndexedDB model.

Self-contained: stdlib only, nothing from the rest of Crush, no Qt. The
caller reads the storage engine (LevelDB records, SQLite rows) and passes the
bytes in; decompressors are passed in as callables (bytes -> bytes), so this
package hard-imports neither Snappy nor zstd.

Scope
    Serializations, each decoded from the browser's own source (file and
    commit in each module's docstring):
        v8.py              V8 ValueSerializer (Chromium values, JS part)
        blink.py           Blink SerializedScriptValue envelope, host objects,
                           IndexedDB value wrapping (Snappy / external blob)
        chromium_keys.py   Chromium IndexedDB key and key-path encoding (LevelDB)
    Backends:
        chromium_leveldb.py  Chromium's LevelDB backend: every record
                             (current, superseded, deletion markers) into the
                             model, with index-entry validity and external
                             blob files
        detect.py            content-based detection of all four backends
                             (Chromium LevelDB by comparator; the SQLite
                             backends by schema)
    Not here: reading LevelDB or SQLite, the views (Crush keeps those).

API
    chromium_leveldb.build_source(records, blob_store=None, snappy=None)
        -> model.IndexedDBSource
    blink.decode_ssv(data, snappy=None) -> blink.SSVResult
    chromium_keys.decode_key_bytes(data) -> (model.IDBKey | None, Status | None, end)
    detect.detect_sqlite(tables) -> detect.Detection
    Every result has to_json(); values are jsvalue.JSValue trees.

Statuses
    Codes and parameters are listed in status.py. Nothing raises to the
    caller: an undecodable value is a node of kind "undecoded" with a
    status at the offset where decoding stopped, and RAW bytes are always
    kept next to the decoded form.
"""
from __future__ import annotations

from crush.formats.indexeddb.status import Status

__all__ = ["Status"]
