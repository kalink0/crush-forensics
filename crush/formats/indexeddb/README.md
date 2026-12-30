# IndexedDB decoders

Reads the IndexedDB storage of web browsers and web views into one
backend-neutral model: databases, object stores, indexes, records with their
keys and JavaScript values, index entries, and the Blobs and Files records
refer to. Pure Python, standard library only.

| Backend | Storage | Recognised by |
|---|---|---|
| Chromium, LevelDB | `<origin>.indexeddb.leveldb` folder | the comparator `idb_cmp1` its MANIFEST names |
| Chromium, SQLite | one SQLite file per database (behind a feature flag in Chromium) | its schema (tables and columns) |
| Firefox | `idb/<name>.sqlite` | its schema |
| WebKit (Safari, WKWebView, WebKitGTK, WPE) | `IndexedDB/<database>/IndexedDB.sqlite3` | its schema |

Detection is by content only. File and folder names are never used to decide
what a file is. They are used only to find the companion folders a browser
names after the database file (see [Companion folders](#companion-folders)).

## Python example

```python
from crush.formats import indexeddb

read = indexeddb.read_sqlite("IndexedDB.sqlite3")
if read.source is None:
    print("not read:", read.status.code, read.status.params)
else:
    source = read.source
    for db in source.databases:
        print(db.name, db.version, db.origin, [s.name for s in db.stores])
    for rec in source.records:
        print(rec.database, rec.store, rec.state)
        print("  key:", rec.key.text() if rec.key else None, rec.raw_key.hex())
        if rec.value is not None and rec.value.root is not None:
            print("  value:", rec.value.root.to_json())
        print("  raw value:", rec.raw_value.hex() if rec.raw_value is not None else None)
        for status in [*rec.statuses, *(rec.value.statuses if rec.value else [])]:
            print("  status:", status.code, status.params)
```

Values that are compressed need their decompressor (see
[Decompressors](#decompressors)):

```python
def snappy(data: bytes) -> bytes:
    ...  # raw (unframed) Snappy decompression, from a library of your choice

read = indexeddb.read_sqlite(path, snappy=snappy)
```

Everything serialises with `to_json()` (`read.source.to_json()`).

## read_sqlite

```python
read_sqlite(db, *, files=None, origin=None, snappy=None, framed_snappy=None,
            zstd=None, temp_dir=None) -> SQLiteRead
```

- `db`: a path, or an open `sqlite3.Connection`.
  - **A path is never opened in place.** The file and its `-wal` (if there
    is one) are copied into a new temporary folder (in `temp_dir` if given,
    else the system's), and the copy is opened read-only. SQLite then reads
    what it reads for the live database: the file with the committed frames
    of the `-wal` applied. Nothing is written next to the file (no `-shm`,
    no checkpoint). The copy needs as much free space as the file and its
    `-wal`, and it is deleted afterwards.
  - A `-journal` is not applied. If a non-empty one is next to the file,
    `read.statuses` holds `sqlite.journal_not_applied`.
  - **A connection is read as it is.** The caller decides which state it
    shows (e.g. a copy with its `-wal`, or `immutable=1` for the main file
    alone). Its text factory is set for the read and restored afterwards.
- `files`: the blob or files folder as a store (`files()` returns
  `[(relative path, size)]`, `read(relative path)` returns bytes or `None`).
  `DirectoryStore(path, recursive=True)` is one for a folder on disk. If it
  isn't given, a path's folder is looked for next to the file on disk, and a
  connection's folder is `not_available`.
- `origin`: the bytes of WebKit's origin file. If it isn't given, a path's
  origin file is looked for on disk, and a connection's is `not_available`.
- `snappy`, `framed_snappy`, `zstd`: decompressors, `bytes -> bytes`.

`SQLiteRead`:

| Field | Content |
|---|---|
| `source` | the `IndexedDBSource`, or `None` when the file isn't a supported IndexedDB database |
| `status` | `detected` {`backend`, `databases`, `records` (current)}, or why there is no source: `detect.none`, `detect.partial`, `detect.version_unsupported`, `detect.version_unreadable`, `sqlite.unreadable` |
| `detection` | the backend and layout found (`detect.Detection`) |
| `opened` | `copy` (a path) or `connection` |
| `wal_size` | bytes of the `-wal` copied with the file; `None` when there was none or a connection was passed |
| `statuses` | about how the file was read (`sqlite.journal_not_applied`) |
| `files` | the blob or files folder the source refers to (passed, or found next to the file): `read(external_object.path)` gives a file's bytes; `None` without one |

`read_sqlite` doesn't raise because of a file's content. A file that SQLite
can't open or read gives `source` `None` and `sqlite.unreadable`.

### Lower level

For a caller that adds row versions of its own (Crush adds the WAL history)
before the source is built:

- `sqlite_file.detect_database(conn) -> (Detection | None, Status | None)`
- `sqlite_file.read_rows(conn, detection) -> CurrentRows`: the current rows
  (`SQLiteRow`) of the detected layout's tables, plus `tables`,
  `layout_tables`, `layout`, `statuses`
- `sqlite_file.build_from_rows(current, more_rows=(), *, files, files_status,
  origin, own_files, snappy, framed_snappy, zstd) -> IndexedDBSource`
- per backend: `chromium_sqlite.build_source`, `firefox_sqlite.build_source`,
  `webkit_sqlite.build_source` (rows in), `chromium_leveldb.build_source`
  (LevelDB records in), `carved_candidates` (freelist rows in)
- the value and key decoders on their own: `blink.decode_ssv`,
  `spidermonkey.decode_clone`, `webkit.decode_ssv`,
  `chromium_keys.decode_key_bytes` / `decode_sortable_key`,
  `gecko_keys.decode_gecko_key`, `webkit_keys.decode_webkit_key`

Row identity: a rowid table's rows by their row id, a WITHOUT ROWID table's
rows by their PRIMARY KEY values. Which tables are WITHOUT ROWID comes from
SQLite's own parse of the schema (`PRAGMA table_list`, column `wr`, SQLite
3.37 and later), the PRIMARY KEY order from `PRAGMA table_xinfo`, never from
the CREATE TABLE text. With an older SQLite library every table counts as a
rowid table, and `sqlite.without_rowid_unknown` says so.

### Companion folders

These are the browsers' own naming rules. They are not used for detection.

| Backend | Folder | Rule |
|---|---|---|
| Chromium, SQLite | legacy blob folder | `_` before the file name's extension, or at its end when there is none |
| Firefox | files folder | `<name>.files` next to `<name>.sqlite`; another file name gets `files_folder_name_unknown` (no other name is tried) |
| WebKit | blob files | `<n>.blob` directly in the database's own folder |
| WebKit | origin file | `origin`, two folders above the database's own folder |

`source.facts["blob_folder"]` = `{"status", "path"}`. `read_sqlite` sets
`status` to one of these:

| Status | Meaning |
|---|---|
| `blob_folder_found_on_disk` | found next to the file |
| `blob_folder_not_on_disk` | not next to the file: every file in it is `not_found` |
| `blob_folder_given` | the caller passed `files` |
| `blob_folder_not_available` | a connection without `files`: every file is `not_available` |
| `files_folder_name_unknown` | Firefox: the file isn't named `<name>.sqlite` |

A caller of `build_from_rows` passes its own `{"status", "path"}`. Crush also
uses `blob_folder_found` / `blob_folder_not_found`, for a folder looked up
inside an evidence container.

## The model

```
IndexedDBSource           backend, facts, statuses
  databases: Database     name, origin (where stored), version, state, facts, statuses
    stores: ObjectStore   name, key_path, auto_increment, key generator, state, former_names
      indexes: Index      name, key_path, unique, multi_entry, state, former_names
  records: Record         database, store, key (IDBKey), value (DecodedValue), state,
                          raw_key, raw_value, source, external, statuses
  index_entries: IndexEntry   index, key, primary_key, record_state, state, raw_key, raw_value
  external_objects: ExternalObject   Blob / File / file system handle: type, size, MIME type,
                          name, last modified, path, file_status, content (in_database)
  other_blob_files        files in the blob folder no current record names
  carved: CarvedCandidate     readings of freelist rows (heuristic)
  freeblocks: Freeblock       freed space in pages of IndexedDB tables (raw)
```

A value (`DecodedValue.root`) is a `jsvalue.JSValue` tree that keeps
JavaScript semantics. Arrays keep holes. Maps and Sets keep entries whose
keys are equal in Python but distinct in JavaScript. A second reference to an
object is a `ref` node. `to_json()` writes numbers as strings (`"NaN"`,
`"-0"`, ...).

### States

| Item | States |
|---|---|
| record, index entry (LevelDB) | `current`, `superseded` (an older version of the same key), `deletion_marker` |
| record, index entry, external object (SQLite) | `current`, or the WAL state of a differing older version the caller passed: `wal_superseded`, `wal_uncommitted`, `wal_invalid`, `wal_slack` |
| external object reference without a record (Chromium SQLite) | `active` (a reference an open page held) |
| database, object store, index | `current`, `deleted` (only older rows name it) |
| index entry `record_state` | `present`, `absent`, `stale` (the record has another version) |
| external object `file_status` | `found`, `not_found`, `not_available` (no folder to look in), `not_referenced`, `in_database` (the bytes are in the database), `no_bytes`, `no_blob_file` (a file system handle: a token, no file) |

`read_sqlite` passes only the current rows, so its records are `current` (and
Chromium's `active` references).

### Raw, derived, heuristic

- **Raw**: `Record.raw_key` and `raw_value`, and `IndexEntry.raw_key` and
  `raw_value`, are the bytes as stored. A compressed value stays compressed.
  `raw_value` is `None` when the column holds no bytes (e.g. Firefox's
  reference to a value stored in a file). `ExternalObject.content` holds a
  Blob's bytes as the database holds them (all chunks joined).
  `Freeblock.raw` holds freed bytes, not decoded.
- **Derived**: `DecodedValue.decompressed` holds the bytes after
  decompression. `DecodedValue.root` is the decoded value. `IDBKey` is the
  decoded key, and `facts` hold readings of stored fields (dates, versions).
- **Heuristic**: `CarvedCandidate` (from freelist rows). A freed page no
  longer says which table it belonged to, so every table whose column count
  fits gets its own reading, and none is chosen. In JSON every candidate
  carries `"heuristic": true`. `read_sqlite` produces none. A caller passes
  carved rows to `carved_candidates`.

## Decompressors

| Values | Needs |
|---|---|
| Chromium values with Blink's Snappy wrapping (LevelDB and SQLite), Chromium SQLite `compression_type` 2 | `snappy` (raw Snappy) |
| Chromium SQLite `compression_type` 1 | `zstd` (a standalone zstd frame) |
| Firefox values in the database (`object_data.data`) | `snappy` (raw Snappy) |
| Firefox values stored in a file of the `.files` folder | `framed_snappy` (Mozilla's framed Snappy) |
| WebKit | none |

Without `zstd`, `read_sqlite` uses the standard library's `compression.zstd`
where the running Python has it (3.14 and later). The standard library has
no Snappy. A value that needs a decompressor that wasn't passed stays
undecoded with `compression.unavailable` {`method`}, and its raw bytes are
kept.

## Limits

- **LevelDB**: the package doesn't read LevelDB. The caller passes the
  records of a LevelDB reader to `chromium_leveldb.build_source`, as
  `LevelDBRecord(user_key, value, seq, source, batch)`: the user key bytes,
  the value bytes (`None` for a deletion record), the sequence number,
  plain facts about where the record is (`source`), and a write-batch id
  when the reader knows it (records of one batch share it). Crush uses the
  vendored `ccl_leveldb`.
- **WAL history, freelist candidates, freeblocks**: these come from Crush's
  own SQLite modules (page-level readers of the `-wal` and the database
  file) and are not part of `read_sqlite`. It gives the current state only.
  The model and the backends' `build_source` and `carved_candidates` take
  such rows when a caller has them.
- **Decompressors**: see above. Without them the values that need them stay
  undecoded.
- **Rollback journal**: not applied. With a hot `-journal` next to the file,
  the database file may hold pages of the interrupted transaction, so
  `read_sqlite` reads a state SQLite itself would roll back first;
  `SQLiteRead.statuses` then holds `sqlite.journal_not_applied`.

## Statuses

Every status is a `Status` (`status.py`) with a `code` and `params` (plain
JSON values). Codes are stable, and the package never returns text meant for
display. A decoder never returns an empty value without a status.

### Reading an SQLite file (read_sqlite)

| Code | Params | Meaning |
|---|---|---|
| `detected` | `backend`, `databases`, `records` | read; `records` counts current records |
| `detect.none` | | no table of any IndexedDB backend |
| `sqlite.unreadable` | `detail` | SQLite can't open or read the file |
| `sqlite.journal_not_applied` | `size` | a non-empty `-journal` is next to the file; the state read is without it |
| `sqlite.without_rowid_unknown` | `detail` | the SQLite library has no `PRAGMA table_list` (before 3.37): every table read as a rowid table |

### Detecting a SQLite backend

| Code | Params | Meaning |
|---|---|---|
| `detect.partial` | `backend`, `missing`, `extra` | tables of a backend's layout, but not all of them |
| `detect.version_unsupported` | `backend`, `version` | a schema version the decoders don't know |
| `detect.version_unreadable` | `backend`, `value` | the schema version can't be read |

### Decoding a value

| Code | Params | Meaning |
|---|---|---|
| `decode.truncated` | `offset`, `need` | the bytes end inside a field |
| `decode.unknown_tag` | `format`, `tag`, `offset` | a tag the format's source doesn't define (decoding of the value stops here) |
| `decode.unsupported_tag` | `format`, `tag`, `name`, `offset`, `reason` | a tag the source defines but this decoder doesn't decode. `reason`: `transfer_only` (the writer produces it only for postMessage, never for storage), `same_process_only` (shared memory), `not_stored` (Gecko never writes it to disk) |
| `decode.version_unsupported` | `format`, `version`, `supported` | |
| `decode.invalid` | `format`, `what`, `offset` | the bytes break a rule of the format (e.g. a count that doesn't match) |
| `decode.invalid_reference` | `format`, `id`, `offset` | a back-reference to an object that wasn't read (yet) |
| `decode.stopped_inside` | | set on every container that holds the value where decoding stopped |
| `decode.trailing_bytes` | `offset`, `count` | bytes left after the value |
| `decode.nesting_too_deep` | `format`, `offset` | the value nests deeper than the decoder can follow (decoding stops here) |
| `decode.exception` | `detail` | an unexpected error in the decoder |

### Compression and external data

| Code | Params | Meaning |
|---|---|---|
| `compression.unavailable` | `method` | no decompressor was passed in |
| `compression.failed` | `method`, `detail` | |
| `compression.unknown_type` | `type` | a compression type the source doesn't define (Chromium SQLite `records.compression_type`) |
| `external.unavailable` | `index`, `reason` | the value or Blob is stored outside the database and wasn't readable. `reason`: an `ExternalObject.file_status` or `unreadable` |
| `external.missing_entry` | `index` | the value refers to an external object the record's external-object list doesn't hold |
| `external.not_paired` | `index` | an older record version whose external-object list can't be told apart from a later version's |

### Values

| Code | Params | Meaning |
|---|---|---|
| `value.invalid_date` | | a Date holding NaN (JS "Invalid Date") |
| `value.date_out_of_range` | `ms` | outside what a calendar date can show here |
| `value.date_not_time_clipped` | | a Date whose stored double isn't a clipped time value (SpiderMonkey refuses to read it) |

### Firefox

| Code | Params | Meaning |
|---|---|---|
| `firefox.database_rows` | `rows` | the `database` table doesn't hold one row |
| `firefox.locale_sort_key` | | `value_locale` (an ICU collation key) is shown raw |

### WebKit

| Code | Params | Meaning |
|---|---|---|
| `webkit.crypto_key_wrapped` | | a CryptoKey wrapped with the device's key-encryption key (Apple); not decoded |
| `webkit.database_info_missing` | `keys` | IDBDatabaseInfo rows that aren't there |
| `webkit.blob_file_row_missing` | `url` | a BlobRecords URL without a BlobFiles row |
| `webkit.database_name_form` | `metadataVersion`, `stored` | DatabaseName is stored in the other metadata version's form (`text` under 2, `blob` under 1); the name is shown as stored |
| `webkit.origin_file_not_found` | `path` | the origin folder exists, its `origin` file doesn't |
| `webkit.origin_file_not_available` | `path` | the origin folder can't be reached (or, for a connection, no `origin` was passed) |
| `webkit.origin_file_unreadable` | `path`, `detail` | |

### Records and sources (Chromium LevelDB)

| Code | Params | Meaning |
|---|---|---|
| `leveldb.key_undecodable` | `detail` | an IndexedDB key that doesn't decode |
| `leveldb.unknown_key_type` | `type_byte` | a metadata key type the source doesn't define |
| `leveldb.scopes_not_decoded` | `count` | scopes records (the backend's cleanup and undo journal) are kept raw |
| `leveldb.database_id_unknown` | `name` | only a deletion record names the database; the record with its id is gone |
| `leveldb.copies_differ` | `seq`, `copies` | records with the same sequence number for one key hold different bytes |

### Rows and sources (SQLite backends)

| Code | Params | Meaning |
|---|---|---|
| `sqlite.value_unrecoverable` | `column` | a column of a WAL or freelist row whose bytes the page reader couldn't recover (its overflow chain isn't readable) |
| `sqlite.chunk_missing` | `blob`, `chunk` | a Blob's overflow chunk the database doesn't hold |
| `sqlite.blob_rows_missing` | `blobs` | blob references to blobs rows the database doesn't hold |
| `sqlite.blob_unreferenced` | `blob` | a blobs row no reference names |
| `sqlite.history_incomplete` | `issue` | why the WAL history's table attribution or row decoding may be incomplete (the caller's SQLite reader sets it) |
| `sqlite.no_candidate_table` | `columns` | a carved cell no IndexedDB table's (or, for an index b-tree cell, index's) field count fits |
| `sqlite.candidate_index_entry` | `index`, `table` | a carved index b-tree cell read as an ordinary index's entry (not table data) |
| `sqlite.candidate_types` | `table` | a carved row whose values can't be that table's (e.g. a number where a BLOB is) |

## Sources

Written from the browsers' sources; Firefox and WebKit sources were used as
the description of the format, not ported. Each module's docstring names the
files.

- Chromium (chromium/chromium `233df1df13641b359455682a695d477d97c282ee`):
  `content/browser/indexed_db/` (`indexed_db_leveldb_coding.cc`,
  `instance/leveldb/backing_store.cc`, `instance/sqlite/database_connection.cc`,
  `file_path_util.cc`, `indexed_db_data_format_version.h`),
  `third_party/blink/renderer/bindings/core/v8/serialization/`,
  `third_party/blink/renderer/bindings/modules/v8/serialization/`,
  `third_party/blink/renderer/modules/indexeddb/idb_value_wrapping.cc`
- V8 (v8/v8 `3ec9e3af0049a23692ba72afd37751478dc95de5`):
  `src/objects/value-serializer.cc`, `src/regexp/regexp-flags.h`,
  `src/objects/bigint.h`
- Firefox (mozilla-firefox/firefox `75dd3802a34c6708624dc36b508ed5899d22d790`):
  `dom/indexedDB/` (`DBSchema.cpp`, `ActorsParent.cpp`,
  `ActorsParentCommon.cpp`, `Key.cpp`, `KeyPath.cpp`, `IndexedDatabase.cpp`,
  `IDBObjectStore.cpp`), `js/src/vm/StructuredClone.cpp`,
  `js/public/StructuredClone.h`, `dom/base/StructuredCloneTags.h` and the DOM
  classes' serialisation code
- WebKit (WebKit/WebKit `3cf0e887a3fa676050bea0d98b87242b424dfe96`):
  `Source/WebCore/Modules/indexeddb/server/SQLiteIDBBackingStore.cpp`,
  `IDBSerialization.cpp`, `IDBKeyData.cpp`,
  `Source/JavaScriptCore/runtime/StructuredCloneTags.h`,
  `Source/WebCore/bindings/js/SerializedScriptValue.cpp`,
  `Source/WebKit/NetworkProcess/storage/NetworkStorageManager.cpp`,
  `OriginStorageManager.cpp`, `Source/WebCore/platform/KeyedCoding.h` and
  the keyed encoders (CF, GLib)
- GVariant serialisation format (GLib documentation), binary property lists
  (the standard library's `plistlib`)

## Dependencies

Standard library only. Snappy and zstd are passed in as functions; on Python
3.14 and later `compression.zstd` is used when no `zstd` is passed.

## License

Apache-2.0.
