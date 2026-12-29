# IndexedDB fixtures

Made by real browsers running `generator/generate.js`, one fixture per backend. They're
used by `crush/tests/test_indexeddb_formats.py` (the decoders in `crush/formats/indexeddb/`,
no Qt) and `crush/tests/test_indexeddb_crush.py` (parsers and views).

| Fixture | Browser | Backend | Files in the archive |
|---|---|---|---|
| `chromium156_leveldb.tar.gz` | Chromium 156.0.8078.159 (headless) | Chromium LevelDB | `Default/IndexedDB/http_127.0.0.1_8765.indexeddb.leveldb/`, `….indexeddb.blob/` |
| `chromium156_sqlite.tar.gz` | Chromium 156.0.8078.159, `--enable-features=IdbSqliteBackingStore` | Chromium SQLite | `Default/IndexedDB/http_127.0.0.1_8765/` |
| `firefox153esr.tar.gz` | Firefox 153.9.0esr (headless), `--kill`, `user.js`: `dom.indexedDB.dataThreshold` = 75000 | Firefox SQLite | `storage/default/http+++127.0.0.1+8765/idb/` (databases, `-wal` files, `<name>.files/`) |
| `webkitgtk254.tar.gz` | WebKitGTK 2.54 (Epiphany 48.5 under Xvfb), `--kill` | WebKit SQLite | `storage/<top origin>/<origin>/IndexedDB/` (databases, `-wal` files, `<n>.blob`), the origin folder's `origin` file |
| `chromium156_local_storage.tar.gz` | Chromium 156.0.8078.159, same run as `chromium156_leveldb` | none: a LevelDB that isn't IndexedDB (comparator `leveldb.BytewiseComparator`) | `Default/Local Storage/leveldb/` |

`<name>.expected.json` is what the page reported about what it wrote, before writing it:
the user agent, every operation in order (database, store, key, value, operation), the
cases the browser refused (`skipped`, with the browser's error), and a read-back of the
final state (taken before the WAL tail, see below, so it doesn't include it). Values and keys use the same JSON form as the decoders' output (`{"t": kind,
…}`, object ids and references, numbers as ECMAScript `Number::toString`). Strings and
buffers over 4096 units are described by their length and SHA-256 (strings over their
UTF-16LE code units).

## What the generator writes

- **Values** (`crush_types/values`): every value type the four writers can store, with the
  edge cases where decoders differ: negative zero, NaN, int32/uint32 bounds, BigInts at
  2^63 and 2^64 with both signs, lone surrogates, NUL, wrapper objects, Invalid and extreme
  Dates, all RegExp flags, holey and sparse arrays (few holes = dense encoding, many holes
  = sparse encoding), shared references and cycles, Maps/Sets with object, `null` and
  Python-equal keys (`1`, `true`, `1.0`), resizable ArrayBuffers, all 12 typed arrays plus
  DataView, a view on part of a buffer, two views on one buffer, all Error types with
  cause, Blob/File/FileList, the DOM geometry types, ImageData, DOMException, CryptoKeys
  (AES, HMAC, ECDSA, RSA, Ed25519, X25519, HKDF), ImageBitmap, file-system handles,
  RTCCertificate.
- **Keys** (`crush_types/keys`) and **index keys** (`crush_types/index_keys`): numbers
  (0, negative, large, ±Infinity), strings (empty, ASCII, Latin-1, U+007F, CJK, non-BMP,
  lone surrogate), Dates before and after 1970, binary (empty, bytes ≥ 0x7F, long),
  arrays (nested, empty).
- **Key paths**: inline string key path, auto-increment with and without key path,
  compound key path; unique, multi-entry, compound and nested-path indexes; an index added
  in an upgrade.
- **Large values** (`crush_types/large`): a compressible string (Snappy on Chromium), an
  incompressible buffer (stored in a blob file on Chromium; both in `<name>.files` on
  Firefox, see below), a large Blob.
- **States** (`crush_states`): an overwrite history, deletes, a cleared store, a store
  deleted and one renamed in a version upgrade (v1 → v3), an index entry left stale by an
  overwrite; and `crush_deleted`, a whole database deleted (run first). `crush_bulk` writes
  enough records that Chromium flushes `.ldb` tables. `crush_freed` writes 600 small
  incompressible records and deletes 400 of them in one transaction, so an SQLite backend
  puts pages on its freelist (connection kept open: no close-time vacuum).
- **WAL tail** (`crush_states/live`, the page's last step, right before it reports): an
  overwrite (`wal_tail`), a put and a delete (`wal_deleted`), each its own transaction.

`crush_freed` and the WAL tail were added after the first run: `chromium156_sqlite` was
regenerated with `crush_freed`, `firefox153esr` and `webkitgtk254` with both;
`chromium156_leveldb` was made before and contains neither (its expected file says so).
Chromium builds SQLite with secure delete: the freed pages and freeblocks in
`chromium156_sqlite` are zeroed, so no row can be carved from them; the deleted records are in
the WAL frames that still hold the pages' older versions. WebKitGTK uses the system SQLite
(Debian's is built with `SQLITE_SECURE_DELETE`): the same holds for `webkitgtk254`. Firefox
turns secure delete off: the freelist pages of `crush_freed` in `firefox153esr` still hold
their cells, the deleted records and older copies of records the b-tree moved when it shrank.

Firefox stores a value above `dom.indexedDB.dataThreshold` (compared with Snappy's
worst-case compressed size, default 1 MiB) as a file in `<name>.files`; with the threshold at
75000 bytes the incompressible buffer and the compressible string of `crush_types/large` are
such files, the `crush_bulk` records (about 67 kB at worst) stay in the database. Firefox
removes a deleted database as a whole (`crush_deleted` leaves no file). The origin's
`.metadata-v2` (Firefox's quota manager, not IndexedDB) is not packed.

Each browser leaves out what it can't store; `skipped` in the expected file says which and
why: Firefox 153 refuses ImageBitmap (DataCloneError); WebKitGTK 2.54 has no
`navigator.storage.getDirectory` (file-system handles) and no RTCPeerConnection
(RTCCertificate).

WebKitGTK and Safari share WebCore's IndexedDB code and wire format; Safari's on-disk
layout (`~/Library/WebKit/…/IndexedDB/`) wasn't produced here. CryptoKeys are an exception:
Apple platforms wrap the key material differently (see the WebKit table below).

## Regenerating

Dev-only, not run by the tests. Needs `chromium`, `firefox-esr`, `epiphany-browser` and
`xvfb-run`.

```
python generator/run_generator.py chromium RUNS/chromium156_kill --kill
python generator/run_generator.py chromium-sqlite RUNS/chromium156_sqlite --kill  # with crush_freed
python generator/run_generator.py firefox RUNS/firefox153 --kill --pref dom.indexedDB.dataThreshold=75000
python generator/run_generator.py webkitgtk RUNS/webkitgtk --kill
python generator/package_fixtures.py RUNS .
```

`--kill` ends Chromium with SIGKILL as soon as the page has reported. Chromium compacts the
LevelDB when the last connection closes and on `deleteDatabase`, which would leave the
`.log` empty and drop every older record version; the page keeps one connection open until
the kill for the same reason. Firefox truncates a database's WAL 2 seconds after its last
transaction (idle maintenance, `ActorsParent.cpp` `kConnectionIdleMaintenanceMS`) and on a
clean exit; with `--kill` right after the report, only the WAL tail is still in a `-wal`
(`crush_states`). WebKit checkpoints and truncates a WAL once it reaches 1000 pages
(`SQLiteDatabase.cpp` `walAutomaticTruncationHook`) and after a transaction with strict
durability; SQLite checkpoints when the last connection closes. With `--kill` the `-wal` files
hold the history of `crush_bulk` and `crush_freed` (kept open) and the WAL tail of
`crush_states`; `crush_types` was closed and has none. The WebKit folder names are
salted hashes of the origin (the profile's `salt` file, not packed), so they differ per run.
The archives are reproducible (sorted entries, fixed owner and mode, mtimes from the run).
After regenerating, update `checksums.json`.

## Coverage matrix

Sources (commits of 2026-12-27): V8 `3ec9e3af` (`src/objects/value-serializer.cc`, format
version 16); Chromium `233df1df` (Blink `serialization_tag.h`, wire version 21;
`idb_value_wrapping.cc`; `indexed_db_leveldb_coding.cc`;
`instance/sqlite/database_connection.cc`); Firefox `75dd3802` (`js/src/vm/StructuredClone.cpp`,
SC version 9; `dom/base/StructuredCloneTags.h`; `dom/indexedDB/Key.cpp`); WebKit `3cf0e887`
(`StructuredCloneTags.h`, `SerializedScriptValue.cpp`, version 17; `IDBSerialization.cpp`).
The decoders' docstrings name the files per decoder.

Columns: **Crush** = what the decoder in `crush/formats/indexeddb/` does (D decoded; status =
a named status instead of a value). **dfindexeddb** = how dfindexeddb
(`b65ff9bd`, 2026-09-25) handles it: D decoded, U raises, F wrong or silent result, n/a the
writer never stores it. **Case** = the generator label in the expected files.

The dfindexeddb column comes from reading its code; for Chromium LevelDB it was checked
on `chromium156_leveldb` with `scripts/compare_indexeddb_decoders.py`: 324 record versions
decode alike, 24 raise in dfindexeddb and 8 differ, all in rows marked F or U.

### Chromium values: V8 ValueSerializer (`v8.py`)

| Tag | Name | Crush | dfindexeddb | Case |
|---|---|---|---|---|
| `FF` | version (≤ 16) | D | D | every value |
| `\0` `?` | padding, verify object count | D | D | |
| `-` | the hole in a dense array | D (absent index, holes counted) | F (indices shift) | `array_holes_few`, `array_trailing_hole`, `array_undefined_vs_hole` |
| `_` `0` `T` `F` | undefined, null, true, false | D | D | `undefined`, `null`, `true`, `false` |
| `I` `U` `N` | int32, uint32, double | D | D | `number_*` |
| `Z` `z` | BigInt, BigInt object | D | F (sign) | `bigint_*`, `bigint_object` |
| `S` `"` `c` | UTF-8, one-byte, two-byte string | D (lone surrogates kept) | D (lone surrogate U) | `string_*` |
| `^` | object reference | D (shared and cyclic) | D shared / U cyclic | `object_shared_ref`, `object_cycle`, `array_cycle`, `map_cycle` |
| `o` `{` | object | D | D | `object_*` |
| `a` `@` | sparse array | D | D | `array_holes_many`, `array_sparse_doubles` |
| `A` `$` | dense array | D | D (holes F) | `array_dense`, `array_with_props` |
| `D` | Date | D (stored double kept; Invalid Date and out-of-range as status) | D* (raises on NaN/range) | `date*` |
| `y` `x` `n` `s` | Boolean, Number, String objects | D (wrapper kept) | D (wrapper lost) | `*_object*` |
| `R` | RegExp | D (flags as letters) | U (raises reading the flags on Chromium 156 data) | `regexp*` |
| `;` `:` | Map | D (insertion order, any key) | D / U | `map_*` |
| `'` `,` | Set | D | D / U | `set_*` |
| `B` `C` `~` | ArrayBuffer, immutable, resizable | D (maxByteLength kept) | D | `arraybuffer*` |
| `V` + sub-tag | 12 typed arrays, Float16Array, DataView | D (type, offset, length, flags, elements) | D (elements not decoded) | `typed_*`, `dataview` |
| `r` + error tags | Error (6 prototypes, message, cause, stack) | D | U | `error`, `error_types`, `error_cause` |
| `u` `E` `t` `w` `m` `p` | shared/transfer/Wasm/shared object | status (transfer only) | U | n/a |
| `\` | host object → Blink | see below | | |
| `M b i f e d l L # g G H K k` (< v13) | legacy reserved host tags | D (through Blink, wire tag `legacy:`) | D | |

### Chromium values: Blink host objects and IndexedDB wrapping (`blink.py`)

| Tag | Name | Crush | dfindexeddb | Case |
|---|---|---|---|---|
| `FF` + version, `FE` trailer | envelope (≤ 21), trailer | D | D | every value |
| `FF 11 02` | Snappy-compressed value | D (decompressed bytes shown separately) | D | `large_compressible_string`, `crush_bulk` |
| `FF 11 01` | value stored in a blob file | D (read from the blob folder; status when the file is missing) | D LevelDB (size only) / U SQLite | `large_incompressible_buffer` |
| `i` `e` `L` | Blob, File, FileList by index | D (paired with the record's external objects) | D | `blob*`, `file*`, `filelist`, `blob_and_shared_ref` |
| `b` `f` `l` | inline Blob, File, FileList | D | D | n/a for IndexedDB |
| `#` | ImageData | D | U | `imagedata` |
| `g` | ImageBitmap | D | U | `imagebitmap` |
| `Q W E R T Y U I O` | DOMPoint, DOMRect, DOMQuad, DOMMatrix (+ read-only, 2D) | D | D | `dompoint*`, `domrect*`, `domquad`, `dommatrix*` |
| `x` | DOMException | D | D | `domexception` |
| `q` `P` `X` | QuotaExceededError, WebTransportError, ToolExecutionError | D | U | |
| `K` | CryptoKey (sub-tags 1, 2, 4–9; algorithms 1–3, 5–26) | D | D / U (sub-tags 8, 9; algorithms 19–26) | `cryptokey_*` |
| `d` | DOMFileSystem | D | D | |
| `n` `N` | file-system file/directory handle | D | D / F (`N`) | `filesystem_*` |
| `k` | RTCCertificate | D | F | `rtccertificate` |
| `M h G J H r m w s A V p a v y z c D S C`, `B F t` | transfer only, Shape Detection (M71–81) | status (transfer only) | D/U | n/a |

### Chromium keys and metadata, LevelDB backend (`chromium_keys.py`, `chromium_leveldb.py`)

| Type | Name | Crush | dfindexeddb | Case |
|---|---|---|---|---|
| 0 | null (in metadata) | D | D | |
| 1 | string (UTF-16BE) | D (lone surrogates kept) | D (lone surrogate U) | `key_string_*` |
| 2 | Date | D | D* | `key_date*` |
| 3 | number | D | D | `key_number_*` |
| 4 | array | D | D | `key_array*` |
| 5 | min key | D | D | |
| 6 | binary | D | D | `key_binary*` |
| key path 0/1/2 | null, string, array | D | D | `inline`, `compound`, `auto*` |
| global, database, object store, index metadata (0–7, 100, 150, 151, 200, 201) | | D | D | every store |
| 50 | scopes (the backend's own cleanup log) | status (not decoded) | D | |
| index ids 1, 2, 3, ≥ 30 | data, exists, blob entry, index entries | D (index entries present/stale/absent) | D | `indexed_*` |

### Chromium SQLite backend (`chromium_keys.py`, `chromium_sqlite.py`)

Values use the V8/Blink decoders above (same tags, same coverage); `records.compression_type`
is undone first. Checked on `chromium156_sqlite` with `scripts/compare_indexeddb_decoders.py`
(current records only; dfindexeddb reads no WAL history): 518 decode alike, 22 raise in
dfindexeddb and 8 differ, all in V8/Blink rows marked F or U above, plus the lone-surrogate
string key.

| Type / column | Name | Crush | dfindexeddb | Case |
|---|---|---|---|---|
| `0x10` | Number key (sortable double) | D (decoded -0 and NaN as status) | D | `key_number_*` |
| `0x20` | Date key | D | D* | `key_date*` |
| `0x30` | String key (1/2/3-byte code units) | D (lone surrogates kept) | F (non-BMP) / U (lone surrogate) | `key_string_*` |
| `0x40` | Binary key (8-byte chunks) | D | D | `key_binary*` |
| `0x50` | Array key | D | D | `key_array*` |
| `compression_type` 0 / 1 / 2 | none / zstd / Snappy | D (decompressed bytes shown separately) / other: status | D | `crush_bulk`, `large_compressible_string` |
| `object_stores`, `indexes` | names (UTF-16LE), key paths (NULL / string / space-joined array), flags, key generator | D | names only | every store |
| `index_references` | index key + primary key | D | not read | `indexed_*`, `index_keys` |
| `blobs` (+ `overflow_blob_chunks`) | Blob/File in the database, file system access handle token | D | D | `blob*`, `file*`, `filesystem_*` |
| `blobs.bytes` NULL | legacy blob file in `<database file>_` | D (found / not found / not available) | D | none: gap (written only when a LevelDB database is migrated) |
| `blob_references.record_row_id` NULL | reference an open page held | D (state "active") | not read | `crush_types` |
| schema 1 | name/version in `indexed_db_metadata` | D | D | every file (Chromium 156 writes schema 1) |
| schema 2 | name/version in `meta` (`idb_name`, `idb_version`) | D | not read | none: gap (no installable Chromium writes it) |
| WAL history | record versions in non-active frames (attributed by the frame's own transaction) | D | not read | `crush_states` (overwrite, delete, clear, deleted store), `crush_freed` (400 deleted records) |
| WAL history of `indexes`, `index_references` | WITHOUT ROWID tables: a row is identified by its PRIMARY KEY; older index entries (record present / stale / absent), deleted indexes, former index names | D | not read | `crush_states` (index entries of a changed and a deleted record); deleted or renamed index: none, gap |
| freelist rows | table-leaf cell read as every fitting rowid table, index b-tree cell as every fitting WITHOUT ROWID table and ordinary index (heuristic) | D | not read | none on Chromium data (secure delete zeroes the pages): gap; `crush_freed` has 25 zeroed freelist pages |
| freeblocks | in IndexedDB table pages, raw | D | not read | `crush_states`, `crush_types`, `crush_freed` (all zeroed) |

### Firefox values: SpiderMonkey structured clone (`spidermonkey.py`)

Detected by its tables (`user_version` 26 and 27 = major << 4; Firefox 153 ESR writes
26.0). `object_data.data` is undone with raw Snappy first. Checked on `firefox153esr` with
`scripts/compare_indexeddb_decoders.py` (current records; dfindexeddb reads no WAL history):
478 records decode alike (the two values in files among them), 41 raise in dfindexeddb and
29 differ, all in rows marked F or U. dfindexeddb's own record reader raises on every
record of this database (it calls `.decode()` on `object_store.name`, which Firefox stores
as TEXT); the script passes the name as bytes so its value decoders run.

| Tag | Name | Crush | dfindexeddb | Case |
|---|---|---|---|---|
| `0xFFF10000` | header (version ≤ 9; none = old clone) | D | D | every value |
| doubles, NULL, UNDEFINED, BOOLEAN | | D | D | `number_*`, `null`, `undefined`, `true`, `false` |
| INT32 | | D (signed) | F (negative values) | `number_int32_min`, `number_minus_one` |
| STRING | Latin-1 / two-byte | D (lone surrogates kept) | D (lone surrogate U) | `string_*` |
| STRING with buffer flag | same-process only | status | U | n/a |
| DATE_OBJECT | | D (stored double kept; Invalid Date, out-of-range and an unclipped value as status) | D* (raises on NaN/range) | `date*` |
| REGEXP_OBJECT | | D (flags as letters) | D (flags as bit field) | `regexp*` |
| ARRAY_OBJECT, OBJECT_OBJECT | | D (holes kept as absent indices) | D (holes as null; array property U) | `array_*`, `object_*` |
| BOOLEAN/STRING/NUMBER_OBJECT | | D (wrapper kept) | D | `*_object*` |
| BIGINT, BIGINT_OBJECT | | D (64-bit digits, named on each BigInt) | F (negative values) | `bigint_*`, `bigint_object` |
| BACK_REFERENCE_OBJECT | | D (shared and cyclic, ids as SpiderMonkey counts them) | D / F (after DOM objects) | `object_shared_ref`, `object_cycle`, `blob_and_shared_ref` |
| MAP_OBJECT, SET_OBJECT | | D (any key, insertion order) | F (Python-equal keys merged; object keys U) | `map_*`, `set_*` |
| ARRAY_BUFFER_OBJECT (V2, current, resizable, immutable) | | D | D / U (immutable) | `arraybuffer*` |
| TYPED_ARRAY_OBJECT (V1_*, V2, current), Float16Array | | D (type, offset, length, length-tracking) | F (whole buffer, view range ignored) | `typed_*` |
| DATA_VIEW_OBJECT (V2, current) | | D | U | `dataview` |
| ERROR_OBJECT + SAVED_FRAME_OBJECT | Error (message, cause, AggregateError errors, file, line, column, stack frames with principals) | D | U | `error`, `error_types`, `error_cause` |
| SHARED_ARRAY_BUFFER, GROWABLE_SHARED_ARRAY_BUFFER, SHARED_WASM_MEMORY, transfer map | same-process only | status | U | n/a |

### Firefox values: DOM objects in the clone (`spidermonkey.py`)

| Tag | Name | Crush | dfindexeddb | Case |
|---|---|---|---|---|
| SCTAG_DOM_BLOB | Blob (file_ids index, size, type) | D (paired with its file in `<name>.files`) | D | `blob*` |
| SCTAG_DOM_FILE, FILE_WITHOUT_LASTMODIFIEDDATE | File | D | F (padding) | `file*` |
| SCTAG_DOM_FILELIST | | D | U | `filelist` |
| SCTAG_DOM_MUTABLEFILE, WASM_MODULE, URLSEARCHPARAMS | legacy | D | F / D / F | none: gap (current Firefox can't write them) |
| SCTAG_DOM_IMAGEDATA | | D (colour space when stored) | U | `imagedata` |
| SCTAG_DOM_DOMPOINT/RECT/QUAD/MATRIX (+ read-only) | | D | U | `dompoint*`, `domrect*`, `domquad`, `dommatrix*` |
| SCTAG_DOM_CRYPTOKEY | key buffers (raw / PKCS#8 / SPKI), algorithm | D | U | `cryptokey_*` |
| SCTAG_DOM_RTCCERTIFICATE | private key (JWK), certificate, expiry | D | U | `rtccertificate` |
| SCTAG_DOM_DOMEXCEPTION, QUOTAEXCEEDEDERROR | | D | U | `domexception` |
| SCTAG_DOM_FILESYSTEM(FILE/DIRECTORY)HANDLE | entry id, name, storage key | D | U | `filesystem_*` |
| SCTAG_DOM_*_PRINCIPAL | null, system, content, expanded | D | U | in every Error stack frame |
| SCTAG_DOM_IMAGEBITMAP and later, STRUCTUREDCLONETESTER | never written to disk | status (not stored) | U | `imagebitmap` refused by Firefox |

### Firefox keys and schema (`gecko_keys.py`, `firefox_sqlite.py`)

| Type / column | Name | Crush | dfindexeddb | Case |
|---|---|---|---|---|
| `0x10` `0x20` | number, Date (sortable double, trailing zeros cut) | D | D | `key_number_*`, `key_date*` |
| `0x30` | string | D (lone surrogates kept) | F | `key_string_*` |
| `0x40` | binary | D | F | `key_binary*` |
| `0x50+` | array (up to 3 nested arrays in one byte) | D | D | `key_array*` |
| `database` | name, origin, version, vacuum/analyze time and size | D (origin as stored; times raw and UTC) | name, origin, version, times | every file |
| `object_store`, `object_store_index` | key paths (string / `,`-array), auto increment, unique, multiEntry, locale | D | D | every store |
| `object_data.index_data_values` | index entries as stored | D (record detail) | not read | `indexed_*`, `index_keys`, `inline` |
| `index_data`, `unique_index_data` | index entries (record present / absent) | D (`value_locale` raw, status) | not read | `indexed_*`, `index_keys` |
| `file_ids`, `file` | Blob/File files in `<name>.files`, refcount | D (found / not found / not available) | D | `blob*`, `file*` |
| `<name>.files` lookup | next to `<name>.sqlite` (source first; on disk only for a file opened on its own) | D; a file without `.sqlite`: status, no search under another name | `with_suffix(".files")` | every file; missing suffix: unit test |
| `object_data.data` as integer | value stored in a file (`.`-entry of `file_ids`, framed Snappy, Mozilla CRC) | D (flags, index and file named in the facts) | D | `large_compressible_string`, `large_incompressible_buffer` |
| WAL history | record versions, index entries (stale / absent), deleted or renamed stores and indexes, older `database` rows (attributed by the frame's own transaction) | D | not read | `crush_states` (WAL tail: overwrite, delete); deleted/renamed store or index in the WAL: none, gap (Firefox truncates the WAL 2 s after a transaction) |
| freelist rows | table-leaf cell read as every fitting rowid table, index b-tree cell as every fitting WITHOUT ROWID table and ordinary index (heuristic) | D (`object_data` readings with key and value) | not read | `crush_freed` |
| freeblocks | in IndexedDB table pages, raw | D | not read | `crush_bulk`, `crush_freed`, `crush_states`, `crush_types` |

### WebKit values: SerializedScriptValue (`webkit.py`)

Detected by its tables (IDBDatabaseInfo MetadataVersion 1 and 2; WebKitGTK 2.54 writes
metadata version 2 and SerializedScriptValue version 15). Checked on `webkitgtk254` with
`scripts/compare_indexeddb_decoders.py` (current records): 502 decode alike, 39 raise in
dfindexeddb and 5 differ, all in rows marked F or U.

| Tag | Name | Crush | dfindexeddb | Case |
|---|---|---|---|---|
| version uint32 | major ≤ 17 (12.1 the only minor), a failing 12.0 / 14.0 read again as 12.1 / 15 | D (retry named in the facts) | U (only 15 accepted) | every value; other versions and the retry: unit tests |
| 1 / 2 | Array (dense and sparse, second terminator word from 15 and 12.1, named members), Object | D (holes kept as absent indices) | D / F (holes) | `array_*`, `object_*` |
| 3–10 | Undefined, Null, Int, Zero, One, False, True, Double | D | D | `undefined`, `null`, `number_*`, `true`, `false` |
| 11 | Date | D (stored double kept; Invalid Date and out-of-range as status) | D* (raises on NaN/range) | `date*` |
| 12, 13, 15 | File, FileList, Blob (by blob URL) | D (paired with `<n>.blob` through BlobRecords/BlobFiles; File stores no size) | D | `blob*`, `file*`, `filelist`, `large_blob` |
| 14 | ImageData (image data pool, colour space from 8, pixel format from 17) | D | D (v15 only) | `imagedata` |
| 16 / 17 | String (Latin-1 / UTF-16, string pool), EmptyString | D (lone surrogates kept) | D (lone surrogate U) | `string_*` |
| 18 | RegExp | D | D | `regexp*` |
| 19 | ObjectReference (object pool, index width by pool size) | D (shared and cyclic) | D / F (255 / 65535 pooled objects) | `object_shared_ref`, `object_cycle`, `array_cycle`, `map_cycle`, `typed_shared_buffer` |
| 21 / 54 | ArrayBuffer (uint32 length before 10), resizable | D (maxByteLength kept) | D / U (resizable) | `arraybuffer*` |
| 22 + sub-tag | ArrayBufferView: 12 typed arrays, Float16Array, DataView, auto length | D | D (Float16Array U) | `typed_*`, `dataview` |
| 24–28 | Boolean, String, Number wrapper objects | D (wrapper kept) | D | `*_object*` |
| 29–32 | Set, Map (+ their own properties) | D (any key, insertion order; Map/Set properties kept) | U (null or object keys) / F (Map properties mixed into the entries) | `map_*`, `set_*` |
| 33 | CryptoKey, unwrapped (WebKitGTK, WPE): HMAC, AES, RSA (components), EC, OKP, raw | D | U | `cryptokey_*` |
| 33 | CryptoKey, Apple wrap (binary property list: version, wrappedKEK, encryptedKey, tag) | status (key-encryption key in the device keychain), wrapping fields shown | D (wrap fields) | none: gap (WebKitGTK doesn't wrap); unit test |
| 36–42 | DOMPoint, DOMRect, DOMMatrix, DOMQuad (+ read-only) | D | U | `dompoint*`, `domrect*`, `domquad`, `dommatrix*` |
| 44 | RTCCertificate (expiry, certificate, origin, private key material, fingerprints) | D | U | none: gap (WebKitGTK 2.54 has no RTCPeerConnection) |
| 45 | ImageBitmap (flags, size, scale, colour space, pixels) | D | U | `imagebitmap` |
| 47 / 48 | BigInt, BigInt object | D | F (negative values) | `bigint_*`, `bigint_object` |
| 51 / 69 | DOMException, QuotaExceededError (line, column, URL, stack from 16) | D | U | `domexception` |
| 55 | ErrorInstance (type, message, line, column, URL, stack, cause as its string) | D | U | `error`, `error_types`, `error_cause` |
| 68 | FileSystemHandle (kind, name, identifier, origin) | D | U | none: gap (WebKitGTK 2.54 has no `navigator.storage.getDirectory`) |
| 20, 23, 43, 46, 50, 52, 53, 58–67 | transfer only | status (transfer only) | U | n/a |
| 34, 35, 49, 56, 57, shared string | SharedArrayBuffer, WasmModule, WasmMemory, in-memory port / canvas | status (same process only) | U | n/a |

### WebKit keys and schema (`webkit_keys.py`, `webkit_sqlite.py`)

| Type / column | Name | Crush | dfindexeddb | Case |
|---|---|---|---|---|
| `0x00` + `0x20` / `0x40` | number, Date (double, little-endian) | D | D | `key_number_*`, `key_date*` |
| `0x00` + `0x60` | string (UTF-16 code units) | D (lone surrogates kept) | D (lone surrogate U) | `key_string_*` |
| `0x00` + `0x80` | binary (uint64 size) | D | F (uint64 length read as uint32) | `key_binary*` |
| `0x00` + `0xA0` | array | D | D | `key_array*` |
| `0x00` + `0x00` / `0xFF` | Min / Max | D | D | |
| legacy key | binary property list (Apple) / GVariant a{sv} (GLib) through KeyedDecoder | D (encoding named on the record) | U | none: gap; property list and GVariant: unit tests |
| key paths | binary property list (Apple) / GVariant a{sv} (GLib) | D (encoding named on the store / index) | D property list / U GVariant | every store and index |
| `IDBDatabaseInfo` | MetadataVersion, DatabaseName (text in 1, UTF-16 BLOB in 2), DatabaseVersion, MaxObjectStoreID | D (DatabaseName read in the form its storage class says; the other version's form, e.g. MetadataVersion 2 with a text name, gets a status) | D | every file; the other form: unit tests |
| `origin` file | WTF::Persistence ClientOrigin (top origin, origin: protocol, host, port), two folders above the database's folder | D (origin of the database; top origin in the facts; missing, unreadable or broken: status, no origin from folder names) | not read | every file; partitioned origin, 16-bit host, statuses: unit tests |
| `ObjectStoreInfo` v1 / v2, `KeyGenerators` | name, key path, auto increment, maxIndexID (v1); the generator's last key (next = + 1) | D | names, key paths (property list) | every store; v1: none, gap |
| `IndexInfo`, `IndexRecords` v1/v2 / v3 | indexes; index entries (record present / absent, by objectStoreRecordID or primary key) | D | not read | `indexed_*`, `index_keys`, `inline` |
| `Records` v1/v2 / v3 | records (key bound as text, read as its bytes) | D | D (v3) | every record; v1/v2: none, gap |
| `BlobRecords`, `BlobFiles` | blob URL per record, file `<n>.blob` next to `IndexedDB.sqlite3` | D (found / not found / not available; files no record names listed) | D | `blob*`, `file*`, `large_blob` |
| `FileSystemHandleRecords` | handle per record (identifier, kind, path, name) | D (no blob file) | not read | none: gap |
| WAL history | record versions (Blob/File by URL), index entries (stale / absent), deleted or renamed stores and indexes, older IDBDatabaseInfo and KeyGenerators rows, older BlobFiles rows (attributed by the frame's own transaction); BlobRecords / FileSystemHandleRecords rows counted | D | not read | `crush_states` (WAL tail: overwrite, delete), `crush_freed` (400 deleted records), `crush_bulk`; deleted/renamed store or index, older blob rows in the WAL: none, gap |
| freelist rows | table-leaf cell read as every fitting table, index b-tree cell as every fitting ordinary index (heuristic) | D (`Records` readings with key and value) | not read | none on WebKitGTK data (secure delete zeroes the pages): gap; `crush_freed` has zeroed freelist pages |
| freeblocks | in IndexedDB table pages, raw | D | not read | `crush_freed`, `crush_states`, `crush_types` |
