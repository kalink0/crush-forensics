# IndexedDB fixtures

Made by real browsers running `generator/generate.js`, one fixture per backend. They're
used by `crush/tests/test_indexeddb_formats.py` (the decoders in `crush/formats/indexeddb/`,
no Qt) and `crush/tests/test_indexeddb_crush.py` (parsers and views).

| Fixture | Browser | Backend | Files in the archive |
|---|---|---|---|
| `chromium156_leveldb.tar.gz` | Chromium 156.0.8078.159 (headless) | Chromium LevelDB | `Default/IndexedDB/http_127.0.0.1_8765.indexeddb.leveldb/`, `….indexeddb.blob/` |
| `chromium156_sqlite.tar.gz` | Chromium 156.0.8078.159, `--enable-features=IdbSqliteBackingStore` | Chromium SQLite | `Default/IndexedDB/http_127.0.0.1_8765/` |
| `firefox153esr.tar.gz` | Firefox 153.9.0esr (headless) | Firefox SQLite | `storage/default/http+++127.0.0.1+8765/idb/`, `.metadata-v2` |
| `webkitgtk254.tar.gz` | WebKitGTK 2.54 (Epiphany 48.5 under Xvfb) | WebKit SQLite | `storage/<salt>/<origin>/IndexedDB/`, `origin` files |
| `chromium156_local_storage.tar.gz` | Chromium 156.0.8078.159, same run as `chromium156_leveldb` | none: a LevelDB that isn't IndexedDB (comparator `leveldb.BytewiseComparator`) | `Default/Local Storage/leveldb/` |

`<name>.expected.json` is what the page reported about what it wrote, before writing it:
the user agent, every operation in order (database, store, key, value, operation), the
cases the browser refused (`skipped`, with the browser's error), and a read-back of the
final state. Values and keys use the same JSON form as the decoders' output (`{"t": kind,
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
  incompressible buffer (stored in a blob file on Chromium), a large Blob.
- **States** (`crush_states`): an overwrite history, deletes, a cleared store, a store
  deleted and one renamed in a version upgrade (v1 → v3), an index entry left stale by an
  overwrite; and `crush_deleted`, a whole database deleted (run first). `crush_bulk` writes
  enough records that Chromium flushes `.ldb` tables. `crush_freed` writes 600 small
  incompressible records and deletes 400 of them in one transaction, so an SQLite backend
  puts pages on its freelist (connection kept open: no close-time vacuum).

`crush_freed` was added after the first run: only `chromium156_sqlite` was regenerated with it;
the other three fixtures were made before and don't contain it (their expected files say so).
Chromium builds SQLite with secure delete: the freed pages and freeblocks in
`chromium156_sqlite` are zeroed, so no row can be carved from them; the deleted records are in
the WAL frames that still hold the pages' older versions.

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
python generator/run_generator.py firefox RUNS/firefox153
python generator/run_generator.py webkitgtk RUNS/webkitgtk
python generator/package_fixtures.py RUNS .
```

`--kill` ends Chromium with SIGKILL as soon as the page has reported. Chromium compacts the
LevelDB when the last connection closes and on `deleteDatabase`, which would leave the
`.log` empty and drop every older record version; the page keeps one connection open until
the kill for the same reason. Firefox checkpoints its WAL on a clean exit, so its fixture has
no WAL content. The archives are reproducible (sorted entries, fixed owner and mode, mtimes
from the run). After regenerating, update `checksums.json`.

## Coverage matrix

Sources (commits of 2026-12-27): V8 `3ec9e3af` (`src/objects/value-serializer.cc`, format
version 16); Chromium `233df1df` (Blink `serialization_tag.h`, wire version 21;
`idb_value_wrapping.cc`; `indexed_db_leveldb_coding.cc`;
`instance/sqlite/database_connection.cc`); Firefox `75dd3802` (`js/src/vm/StructuredClone.cpp`,
SC version 9; `dom/base/StructuredCloneTags.h`; `dom/indexedDB/Key.cpp`); WebKit `3cf0e887`
(`StructuredCloneTags.h`, `SerializedScriptValue.cpp`, version 17; `IDBSerialization.cpp`).
The decoders' docstrings name the files per decoder.

Columns: **Crush** = what the decoder in `crush/formats/indexeddb/` does (D decoded; status =
a named status instead of a value; stage N = the backend is detected and the interim
status "decoding not supported yet" is shown). **dfindexeddb** = how dfindexeddb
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

### Firefox values and keys — stage 3

Detected by its tables (`user_version` 26 and 27 = major << 4).

| Tag | Name | dfindexeddb |
|---|---|---|
| `0xFFF10000` | header | D |
| double, null, undefined, boolean | | D |
| INT32 | | F (negative values) |
| STRING | latin1 / two-byte | D (lone surrogate U) |
| DATE_OBJECT, REGEXP_OBJECT | | D* / D (flags as bit field) |
| ARRAY_OBJECT, OBJECT_OBJECT | | D (array property U) |
| BOOLEAN/STRING/NUMBER_OBJECT | | D |
| BIGINT, BIGINT_OBJECT | | F (negative values) |
| BACK_REFERENCE_OBJECT | | D / F (after DOM objects) |
| MAP_OBJECT, SET_OBJECT | | F |
| ARRAY_BUFFER_OBJECT (V2, resizable) | | D |
| IMMUTABLE_ARRAY_BUFFER_OBJECT | | U |
| TYPED_ARRAY_OBJECT (V2, V1_*) | | F / U |
| DATA_VIEW_OBJECT, ERROR_OBJECT | | U |
| SCTAG_DOM_BLOB | | D |
| SCTAG_DOM_FILE (+ legacy without date) | | F (padding) |
| SCTAG_DOM_FILELIST | | U |
| SCTAG_DOM_MUTABLEFILE, URLSEARCHPARAMS | legacy | F |
| SCTAG_DOM_WASM_MODULE | legacy | D |
| ImageData, DOMPoint/Rect/Quad/Matrix, CryptoKey, RTCCertificate, QuotaExceededError, file-system handles, ImageBitmap, DOMException | | U |
| snappy, framed snappy in `.files` | | D |
| keys `0x10` float, `0x20` Date, `0x50+` array | | D |
| keys `0x30` string, `0x40` binary | | F |

### WebKit values and keys — stage 4

Detected by its tables (IDBDatabaseInfo MetadataVersion 1 and 2).

| Tag | Name | dfindexeddb |
|---|---|---|
| version uint32 | ≤ 17 | U (only 15 accepted) |
| 1 / 2 | Array, Object | D / F (arrays with holes) |
| 3–10 | primitives | D |
| 11 | Date | D* |
| 12, 13, 15 | File, FileList, Blob | D |
| 14 | ImageData | D (v15 only) |
| 16 / 17 | String, EmptyString | D (lone surrogate U) |
| 18 | RegExp | D |
| 19 | ObjectReference | D / F (255 / 65535 pooled objects) |
| 21 / 54 | ArrayBuffer, resizable | D |
| 22 + sub-tag | ArrayBufferView | D (Float16Array U) |
| 24–28 | wrapper objects | D |
| 29–32 | Set, Map | F |
| 33 | CryptoKey | D Apple wrap / U WebKitGTK wrap |
| 47 / 48 | BigInt, BigInt object | F (negative values) |
| 36–42, 44, 45, 51, 55, 68, 69 | DOM geometry, RTCCertificate, ImageBitmap, DOMException, Error, file-system handle, QuotaExceededError | U |
| keys `0x20` number, `0x40` Date, `0x60` string, `0xA0` array | | D |
| keys `0x80` binary | | F (uint64 length read as uint32) |
