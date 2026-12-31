# Realm decoder

Reads Realm database files (`.realm`) at the byte level: the 24-byte header,
both top refs, the schema, the tables with every value and the byte range
each value is stored in, the streaming form, the free list of both top refs,
and the array graph underneath. Decrypts encrypted files with their raw
64-byte key. A command line prints it as JSON. Pure Python, standard library
only; `cryptography` is needed only to decrypt.

## Source

Written from the Realm Core C++ source (<https://github.com/realm/realm-core>,
Apache-2.0): `spec.hpp`, `keys.hpp`, `column_type.hpp`, `cluster.hpp/.cpp`,
`cluster_tree.cpp`, `bplustree.hpp/.cpp`, `group.hpp`, the `array_*.hpp`
leaf formats, `array_mixed.hpp/.cpp`, `dictionary.hpp/.cpp`; for file format
9 and earlier, realm-core v5.23.9 (`table.hpp`, `spec.hpp/.cpp`,
`column_*.hpp`); for decryption `util/aes_cryptor.hpp` and
`encrypted_file_mapping.cpp`. File-relative citations are in each
function's docstring.

## What is read, and how

- **Header**: top ref 0 and 1, the `T-DB` mnemonic, the file format of each
  top ref, the reserved byte and the flags; bit 0 of the flags selects the
  active top ref. Bytes that don't start with this header give
  `header_not_detected` and nothing else is read.
- **Streaming form** (`Group::write()`, e.g. a Realm Studio export): top ref
  0 holds the sentinel `0xFFFFFFFFFFFFFFFF` and the real top ref is in a
  16-byte footer at the end of the file, checked by its magic cookie. Such a
  file has one snapshot only.
- **Both snapshots**: the active and the inactive top ref are each read in
  full (schema, tables, free list). `schema_diff` names the tables only in
  one of them and the tables whose row count differs.
- **Table names**: one entry per slot of the Group's table array, so the
  name at position N belongs to table ref N. A deleted class (Cluster
  layout) keeps its slot: `Group::remove_table` stores a tagged value
  instead of the table's ref and a null name, and the slot is reused by the
  next new table. Such a slot is None in `schema`, is listed in
  `removed_tables` and is not decoded. Pre-Cluster Realm Core (v5.23.9)
  erases the slot instead, so no removed slot stays there.
- **Column names**: the spec's names array (`ArrayStringShort`, at most 63
  bytes per name), read as stored as UTF-8 text.
- **Cluster layout** (file format 10 and later): every column is decoded by
  the type, nullability and collection flags in its ColKey (spec slot 5),
  never by the shape of the data. Leaf formats: integer (plain and
  nullable), bool, string and binary in all three forms (short, small blobs,
  big blobs), timestamp, float, double, Decimal128, ObjectId, UUID, Link,
  TypedLink, Mixed (also holding a nested List, Set or Dictionary), List and
  Set of every element type (their own B+tree), LinkList, and Dictionary with
  the key type from the spec's `m_types`. Rows come from every leaf of the
  ClusterTree; object keys from each leaf's key array.
- **Pre-Cluster layout** (file format 9 and earlier): the old Table/Spec
  layout with one B+tree per column, types Int, Bool, String, Binary,
  StringEnum, Table (subtable), Mixed, OldDateTime, Timestamp, Float,
  Double, Link, LinkList; BackLink columns are hidden as in Realm.
- **Byte ranges**: for each value, the `(start, end)` range of the bytes it
  is stored in, a list of ranges when it is stored in several arrays, or
  None; computed separately from the value decoding.
- **Free list**: positions, sizes and versions (Group slots 3, 4, 5) of both
  top refs, merged by (offset, size); each entry with the freed block's
  bytes and its array header where one starts there.
- **Decryption**: AES-256-CBC per 4096-byte page with an HMAC-SHA224 over
  the ciphertext; one metadata page with 64 IV-table entries before every 64
  data pages. AES key = key bytes 0..32, HMAC key = key bytes 32..64. The
  page's IV generation is the one whose HMAC matches (generation 1, else
  generation 2); a page whose IV-table entry is zero, or whose ciphertext is
  all zeros and matches neither HMAC, is a page Realm never wrote and reads
  as zeros, as in Realm Core. The plaintext is laid out exactly like an
  unencrypted file, so every offset in a result is into the plaintext.

## API

```python
from crush.formats import realm

result = realm.read_realm(data)                    # plaintext bytes
result.header, result.schema, result.tables, result.freed_blocks

plain, statuses = realm.decrypt_realm(raw, realm.parse_hex_key(hex_text))
result = realm.read_realm(plain)
```

### `read_realm(data) -> RealmResult`

Every offset in the result is into *data*.

| Field | Content |
|---|---|
| `header` | header dict (below), or None when *data* has no Realm header |
| `header_status` | `header_not_detected` when `header` is None, else None |
| `active_index` | the active top ref, 0 or 1 |
| `inactive_ref_index` | the other top ref; None without a header |
| `top_refs` | `top_ref_0`, `top_ref_1` (each `offset`, `active`, `array_header`, `children`), `active_index`; `streaming_form` for a file in streaming form; `schema_diff` (`only_in_active`, `only_in_inactive`, `row_count_changed`) when a snapshot has a schema |
| `schema`, `tables` | table names and tables of the active snapshot; `schema` has one entry per table slot: None for a removed table's slot, `table[N]` for a table whose name is empty or not in the file |
| `removed_tables` | the active snapshot's removed-table slots, `{"slot", "tag"}` each (`tag`: the tagged value Realm stores in the slot, the tag its next table gets, i.e. the removed table's tag + 1); empty when there are none |
| `inactive_schema`, `inactive_tables`, `inactive_removed_tables` | the same for the inactive snapshot (empty in streaming form) |
| `streaming_form` | `{"top_ref", "footer_valid"}` in streaming form, else None |
| `streaming` | `streaming_footer_ok` / `streaming_footer_bad` in streaming form, else None |
| `tables_status` | `tables_unresolved` when the streaming footer is bad, else None |
| `unsupported_row_format` | the file format of a snapshot in the pre-Cluster layout (informational), else None |
| `cluster_status`, `pre_cluster_status` | list of statuses why table data didn't decode completely (active snapshot, else inactive); None when that path didn't run or found nothing |
| `row_data` | pre-Cluster: `pre_cluster_partial` or `pre_cluster_decoded`; Cluster: the reasons list when there is one (`cluster_status`, then the two below); else None. `pre_cluster_undecoded_columns` / `cluster_undecoded_columns` is one of the reasons when a table of either snapshot has `unsupported_columns`, `tables_incomplete` when one has `statuses` |
| `freed_blocks` | merged free-list entries (below), sorted by offset |
| `free_list_statuses` | per top ref: `array_truncated` for a free-list array the file ends inside, `free_list_length_mismatch` when its arrays differ in length |

Header dict: `Top reference 0`, `Top reference 1` (text `"N (0xN)"`),
`Mnemonic`, `File format (top ref 0)`, `File format (top ref 1)`,
`Reserved`, `Flags` (text `"0xNN"`), `Active top reference`.

Array header dict (`array_header`, `parse_array_header`): `Checksum`,
`Flags (raw)`, `is_inner_bptree_node`, `has_refs`, `context_flag`,
`width_scheme`, `width_ndx`, `width`, `Element count (size)`,
`Payload bytes (raw)`, `Payload bytes (aligned)`, `Total array bytes`.
`children` entries: `index`, `offset`, `array_header` (None when the offset
is outside the file or no array starts there).

Table dict:

| Key | Content |
|---|---|
| `name` | table name as stored (e.g. `class_Person`); `table[N]` when the name is empty or the table-refs array has more entries than there are names |
| `row_count` | rows read |
| `row_count_estimated` | Cluster: True when a leaf's key array couldn't give its row count and it was taken from the element counts of the leaf's column arrays. Pre-Cluster: True when no column decoded, so the row count (0) is unknown |
| `columns` | `{column index: [value per row]}` |
| `byte_ranges` | `{column index: [range per row]}`, same shape as `columns` |
| `column_names`, `column_types` | per column; a name as stored, `col_N` (Cluster) / `column[N]` (pre-Cluster) when it is empty or not in the file; types as `describe_column_type` / `describe_pre_cluster_column_type` give them (e.g. `string (nullable)`, `int (list)`, `dictionary<string, mixed>`) |
| `column_target_tables` | per column, the target table of a Link/LinkList, else None |
| `obj_keys` | per row, the object key (Cluster; None where the key array or the row's key isn't readable or the leaf's key offset is not in the file) or the row index (pre-Cluster) |
| `unsupported_columns` | names of columns whose values didn't decode (Cluster: in at least one leaf), once each |
| `statuses` | what stopped short while decoding this table (see Tables below, per table); empty when nothing did |

Values: int, bool, float, str, bytes (Binary, and a String that isn't valid
UTF-8, without its terminating zero), None (null), list (List/Set; empty
for a row without one), dict (Dictionary), and for a pre-Cluster subtable a
list of row dicts (`{column name: value}`). Timestamps are text
`YYYY-MM-DD HH:MM:SS.nnnnnnnnn UTC` with nine digits when the instant has a
fraction of a second, `YYYY-MM-DD HH:MM:SS UTC` without; outside years 1 to
9999 the stored integers as `<seconds>s <nanoseconds>ns`, or only the
seconds when the nanoseconds are 0. OldDateTime is `YYYY-MM-DD HH:MM:SS UTC`
(the integer as text outside years 1 to 9999). ObjectId is hex text; UUID is
text in UUID form; Decimal128 is decimal text (`0` for an element of a
width-0 array whose context flag is set, None without it, as in Realm
Core); Link is the target object key (Cluster) or row index (pre-Cluster);
TypedLink is `Obj(table_key=N, key=N)`.

Freed entry dict: `index` (position in its free list), `offset`, `size`,
`version` (None when the versions array is shorter), `array_header`,
`bytes` (the freed block; empty for an entry with a status), `status`
(`freed_block_out_of_range` or None), `source` (`active`, `inactive`,
`both`).

### Decryption

- `parse_hex_key(text) -> bytes`: the 64-byte key from hex text; spaces,
  colons, dashes and a `0x` prefix are removed first.
- `decrypt_realm(data, key) -> (bytes, list[Status])`: the plaintext and the
  decryption's statuses (`no_page_decrypted`, `trailing_bytes_not_decrypted`).
- `RealmKeyError`: raised by both; `.status` is `not_hex`, `key_length`,
  `key_size`, `hmac` or `aes_unavailable`.
- `KEY_SIZE_BYTES` = 64.

### Structure functions

For walking the array graph (Crush's File Structure tab):
`parse_realm_header`, `resolve_streaming_form`, `parse_array_header`,
`array_elem_bytes`, `read_array_ref`, `extract_root_children`,
`extract_schema`, `extract_column_names`, `extract_column_info`,
`describe_column_type`, `walk_cluster_leaves`, `walk_bplustree_leaves`
(both take an optional list that collects the per-table statuses below;
a leaf's offset is None where it is not in the file),
`read_cluster_key_info`, `extract_pre_cluster_spec`,
`resolve_pre_cluster_column_refs`, `describe_pre_cluster_column_type`,
`extract_free_list`; constants `REALM_HEADER_SIZE`,
`REALM_MIN_CLUSTER_FORMAT_VERSION` (10), `REALM_MNEMONIC` (`b"T-DB"`).

## Statuses

Every status is a `Status` (`status.py`): `code`, `params` (plain values or
other statuses), `detail` (a library's own message, where one was raised).
Codes are stable; the decoder never returns text meant for display.

File and snapshots

| Code | Params | Meaning |
|---|---|---|
| `header_not_detected` | | no Realm header; nothing else read |
| `streaming_footer_ok` | `top_ref` | streaming form, top ref from the footer |
| `streaming_footer_bad` | | streaming form, footer missing or its magic cookie doesn't match |
| `tables_unresolved` | | no schema, because the streaming footer is bad |
| `pre_cluster_decoded` | | pre-Cluster layout, every column decoded |
| `pre_cluster_partial` | `reasons` (list of statuses) | pre-Cluster layout, not everything decoded |
| `pre_cluster_undecoded_columns` | `columns`, `tables` | columns whose values didn't decode (see `unsupported_columns`) |
| `cluster_undecoded_columns` | `columns`, `tables` | the same for a Cluster file: columns of an unknown type, or whose leaf array doesn't read, in at least one leaf |
| `tables_incomplete` | `active`, `inactive` | how many tables of each snapshot have `statuses` |

Tables (in `cluster_status` / `pre_cluster_status`)

| Code | Params | Meaning |
|---|---|---|
| `group_top_malformed` | | the Group top array is malformed or has no refs |
| `group_no_table_refs_slot` | | the Group top array has fewer than 2 children |
| `table_refs_ref_invalid` | | the table-refs ref is 0 or points outside the file |
| `table_refs_malformed` | | the table-refs array is malformed |
| `table_refs_empty` | `classes` | table names exist, the table-refs array is empty |
| `table_failed` | `table`, `reason` (a status below) | one table didn't decode |

Reasons inside `table_failed`

| Code | Meaning |
|---|---|
| `table_ref_invalid` | the table's ref is 0 or points outside the file |
| `table_top_no_cluster_tree_slot` | the table top array has no ClusterTree slot |
| `cluster_tree_ref_invalid` | the ClusterTree ref is 0 or points outside the file |
| `colkeys_empty` | the spec's ColKey array is missing or empty |
| `cluster_tree_root_malformed` | the ClusterTree has no readable leaf |
| `table_top_no_spec_slots` | pre-Cluster: the table top array has no spec/columns slots |
| `table_top_zero_width` | pre-Cluster: the table top array has element width 0 |
| `spec_ref_invalid` | pre-Cluster: the spec ref is 0 or points outside the file |
| `spec_no_columns` | pre-Cluster: the spec has no readable columns |

Per table (in the table's `statuses`, one per code, offset and row)

| Code | Params | Meaning |
|---|---|---|
| `array_truncated` | `offset`, `declared`, `read` | an integer array (string/binary offsets or nulls, child offsets of a tree node) the file ends inside; only `read` of `declared` values are read |
| `string_offsets_invalid` | `offset`, `row` | entry `row` of the String/Binary offsets array at `offset` ends before its start, past the blob, or (String) at its start, leaving no room for the terminating zero; the value is `<invalid string offsets>` |
| `cluster_key_offsets_missing` | `offset`, `children` | the ClusterTree inner node at `offset` has a key-offsets array without an entry for `children` child nodes; their rows have `obj_keys` None |
| `cluster_keys_unreadable` | `offset`, `rows` | `rows` keys of the leaf's key array at `offset` can't be read; those rows have `obj_keys` None |
| `bptree_offsets_missing` | `offset`, `children` | the B+-tree inner node at `offset` has an offsets array without an entry for `children` child nodes; their element positions are unknown |

Free list

| Code | Params | Meaning |
|---|---|---|
| `freed_block_out_of_range` | `offset`, `size`, `file_size` | the entry names no block inside the file (position or size 0, or past the end) |
| `array_truncated` | `offset`, `declared`, `read`, `top_ref` | the file ends inside the positions, sizes or versions array at `offset`; only `read` of `declared` values are read |
| `free_list_length_mismatch` | `positions`, `sizes`, `versions`, `top_ref` | the three arrays differ in length; a position or size without a partner forms no entry |

Decryption (`RealmKeyError.status`, except `no_page_decrypted` and
`trailing_bytes_not_decrypted`, which `decrypt_realm` returns)

| Code | Params | Meaning |
|---|---|---|
| `not_hex` | detail | the key text isn't hex |
| `key_length` | `size`, `hex_chars`, `got` | the key text isn't 64 bytes |
| `key_size` | `size` | the key passed to `decrypt_realm` isn't 64 bytes |
| `hmac` | | a page's HMAC matches neither generation: wrong key or damaged page |
| `aes_unavailable` | detail | `cryptography` isn't installed |
| `no_page_decrypted` | | no data page went through the HMAC check (no whole data page in the file, or only pages Realm never wrote), so the key was not tested and nothing was decrypted |
| `trailing_bytes_not_decrypted` | `count`, `offset` | the file ends inside a page; those bytes (from `offset` in the encrypted file) are not decrypted and not in the plaintext |

## Values the decoder writes

These texts stand in a value's place; they are not file content.

| Text | Where |
|---|---|
| `<mixed: unsupported type_N>` | Mixed value of a data type Realm's Mixed storage has no case for (e.g. Geospatial) |
| `<mixed: unresolved payload index for type_N>` | Mixed value whose payload index points outside its payload array |
| `<mixed: nesting depth limit (16) reached>` | Mixed value holding collections nested deeper than 16 levels |
| `<mixed: timestamp index N out of range>`, `<mixed: binary index N out of range>` | pre-Cluster Mixed value whose payload index points outside its array |
| `<null key N>` | Dictionary entry whose key is null |
| `<dictionary: value tree shorter than keys tree>` | Dictionary key without a value |
| `<fixed_bytes: truncated>` | ObjectId/UUID element past the end of its array |
| `<decimal128 raw NB: hex>` | Decimal128 of 4-byte width (Bid32), not decoded |
| `<decimal128 unsupported width Nb>` | Decimal128 width other than 64/128 bits |
| `<string_enum: index N out of range>` | pre-Cluster StringEnum index outside its key list |
| `<unsupported: type>` | column (pre-Cluster: also subtable column) whose values didn't decode, one per row (Cluster: per row of each leaf it didn't decode in) |
| `<invalid string offsets>` | String/Binary value whose offsets give no readable bytes (`string_offsets_invalid`) |

## Limits

- Not decoded: pre-Cluster column types outside the list above, any
  pre-Cluster column whose arrays don't read, and any Cluster column of an
  unknown type code or whose leaf array doesn't read (`unsupported_columns`,
  `pre_cluster_undecoded_columns` / `cluster_undecoded_columns`,
  `<unsupported: type>`); Bid32 Decimal128; Geospatial in Mixed.
  TypedLink's table key is not resolved to a table name.
- Table and column names that aren't valid UTF-8 are decoded with U+FFFD
  replacement characters (a name has to be text).
- A Decimal128 element past the end of its array is None.
- Several decoders (Decimal128, ObjectId, UUID, Mixed, Float/Double,
  Dictionary, TypedLink) are written from the Realm Core source and checked
  against hand-built files, not against a file a Realm app wrote.
- A nested Dictionary inside a Mixed value is read with String keys
  (Realm Core sets no other key type there).

## Command line

```
python -m crush.formats.realm FILE [--key HEX] COMMAND
```

JSON on stdout. Statuses as `code`/`params`/`detail`, bytes as hex; a bytes
value in a table column as `{"bytes": hex}`, so it isn't taken for text;
infinity/NaN as text. Nothing is left out or shortened. FILE is read only,
nothing is written.

- `header`: header fields, `header_status`, `active_index`,
  `inactive_ref_index`, `top_refs`, `streaming_form`, `streaming`.
- `schema`: `schema` and `inactive_schema`, each table with its columns
  (`name`, `type`, `target_table`; `columns` null for a table whose data
  didn't decode; removed slots left out), `removed_tables`,
  `inactive_removed_tables`, `schema_diff`, `tables_status`,
  `unsupported_row_format`.
- `tables`: `tables` and `inactive_tables` with every table key above,
  `row_data`, `cluster_status`, `pre_cluster_status`, `tables_status`,
  `unsupported_row_format`.
- `freelist`: `freed_blocks` (bytes as hex), `free_list_statuses`.
- Every command also writes `file`, `command`, `decrypted`, and with
  `--key` `decryption` (the decryption's statuses).
- `--key`: the 64-byte key as hex (separators as `parse_hex_key` takes
  them). A key that can't be used or doesn't open the file gives
  `{"key_error": status}` and exit code 2.
- Exit code 0 when the file was read, also when a status says something
  didn't decode; 1 when FILE can't be read; 2 for wrong arguments and key
  errors.

## Dependencies

Standard library only. `cryptography` is imported when a page is
decrypted; without it decryption raises `RealmKeyError` with
`aes_unavailable`, and everything else works.

## License

Apache-2.0.
