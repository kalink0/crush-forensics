# FlatBuffers decoder

Reads a FlatBuffer without a schema (its certain structure, and every
structurally consistent reading of what isn't recorded), or against a
binary schema (`.bfbs`, field names and declared types). Every node maps to
its exact byte ranges. Pure Python, standard library only.

## Source

Written from the FlatBuffers internals documentation
(<https://flatbuffers.dev/internals/>) and the Verifier's checks; the
binary schema is read by hand from reflection.fbs, the schema of schemas
(<https://github.com/google/flatbuffers/blob/master/reflection/reflection.fbs>).

## What is read, and how

A buffer is tried in both root layouts: **plain** (uint32 root offset at 0)
and **size-prefixed** (uint32 size at 0, root offset at 4). Every layout
that validates becomes a `buffer` node; for each one that doesn't,
`root_failures` holds a `layout_failed` status with the reason. Bytes after
a size prefix's end are the buffer's `trailing` range.

Each table's soffset, its vtable (size, inline size, one uint16 per slot)
and every offset followed are checked against the buffer bounds and the
alignment the format requires: tables 4-aligned, vtables 2-aligned with an
even size of at least 4, slots inside the table's inline data, strings
with their 0 terminator. Offsets point only forward, so nothing can contain
itself; a guard counts any `cycles` anyway.

A table or vector reached a second time is decoded once: the second place
is a `ref` node (vector: `vector_ref` candidate) whose `target_node` is the
node decoded first. The decode is iterative: no depth limit, no recursion
error on deep chains. No size, node or count limit.

`unreferenced` lists the byte ranges no structure and no candidate reading
covers (padding, or remnants of earlier data).

### Schema-less

What is certain: the root offset, each table's soffset, the vtable and the
slot offsets. What isn't recorded: a field's width and type. Each stored
slot is a `field` node with `slot_offset`, `gap` (bytes to the next stored
slot, or to the end of the table's inline data) and `widths`, and one
`candidate` child per reading (see Heuristics):

- `scalar` (`width` 1, 2, 4, 8; `value` unsigned little-endian;
  `interpretations`, see Candidate readings);
- `table`, `string` (`text`, `null` when not UTF-8, `length`) or `vector`
  behind a 4-byte offset (`via: "offset32"`); behind an 8-byte offset
  (`offset64`) a string or a vector with a 32- or a 64-bit length
  (`length_size` 4 or 8);
- `struct` (`size` = the whole gap) when the gap is 2 bytes or more.

A `vector` candidate (`count`, `target`) has one `elements` child per
reading: `scalars` at element width 1, 2, 4 and 8 where they fit and are
aligned, `strings` / `tables` when every 4-byte element is an offset to
one, and `nested` (a byte vector read as a FlatBuffer of its own, with its
`buffer` nodes) when a root layout validates on its bytes. An absent slot
is a `field` with `stored: false`.

Counts: `ambiguous` (fields and vectors with more than one reading),
`cycles`.

### Against a schema

The schema decides every width and type. A table is a `table` node with
`type`; each schema field is a `field` node with `name`, `id`, `type_text`
(the schema-language spelling) and its value: `value` for scalars and
strings (`enum` with the member name, bit flags joined by ` | `), the target
`table`, `struct` with its fields, a vector (`count`, `elements` for
scalars, `element` children otherwise), a union's `union_member`, a
`nested_flatbuffer` vector's nested `buffer` nodes. A scalar not stored
gets its schema default with `default: true` (an optional scalar gets no
value). A slot the schema doesn't know is a `field` with `name: null` and
the bytes up to the next stored slot.

Every disagreement between bytes and schema is a status in the node's
`issue` and counted in `issues`; the decode goes on with the rest. The
schema's `file_identifier` is checked for its own root type only.

### Nodes

Plain dicts. Every node has `node` (its kind: `buffer`, `header`, `table`,
`vtable`, `vtable_entry`, `field`, `candidate`, `elements`, `element`,
`ref`, `cycle`), `range` (absolute half-open byte range), `highlight` (the
exact ranges that belong to it, e.g. a field's vtable slot and its value).
`value_range` is the range of the node's own value bytes; nodes hold no
copies of the bytes, except a `header`'s `file_identifier` value. Children
are in `children`. A `buffer` has `layout` and `root`; `header` nodes are
`size_prefix`, `root_offset` and `file_identifier` (when the root table
starts after it).

## Heuristics

Without a schema the type of a value isn't recorded. These are
heuristics, and the result says so by offering candidates, never one
value:

- **Field widths** are inferred from the gap to the next stored slot;
  padding makes that ambiguous, so every width that fits and is aligned is
  offered, and the whole gap as a struct.
- **Every candidate reading is shown**: each width's scalar readings, and
  every offset reading whose target validates.
- **Offset candidates are followed** recursively as long as they validate,
  without depth or count limit.
- **Byte vectors are tried as nested buffers.**
- A table reached a second time is decoded at the first place it is
  reached; a table reading is tried before the vector readings of the same
  slot.

## Candidate readings

Each reading has `code` (stable), `label` (English text) and `value` (text).
1- and 2-byte slots, always from this package: `uint8` / `uint16`,
`int8` / `int16` (when it differs), `bool` (1 byte, value 0 or 1).

4- and 8-byte slots: the readings of the `scalar_readings` callable the
caller passes; without it this package's own: `uint32` / `uint64`,
`int32` / `int64` (when it differs), `float` / `double` (not NaN or
infinite, Python `repr()`), the same codes and labels as the Protobuf
package's.

## Timestamp candidates need the Protobuf package

The timestamp candidates of 4- and 8-byte slots (Unix seconds,
milliseconds, microseconds, Cocoa, FILETIME, Chrome/WebKit) come from the
Protobuf decoder package (`crush.formats.protobuf`). This package doesn't
import it. Without it, 4- and 8-byte slots have no timestamp candidates,
and the result's `statuses` holds `timestamp_readings_not_computed`. Pass
it in:

```python
from crush.formats.protobuf import interpret_fixed32, interpret_fixed64

decoded = flatbuffers.decode_buffer(
    data, scalar_readings=lambda raw: interpret_fixed32(raw) if len(raw) == 4 else interpret_fixed64(raw),
)
```

## API

```python
from crush.formats import flatbuffers

decoded = flatbuffers.decode_buffer(data)          # schema-less, bytes in
decoded["buffers"], decoded["root_failures"], decoded["unreferenced"]
decoded["ambiguous"], decoded["cycles"], decoded["statuses"]

schema = flatbuffers.read_bfbs(bfbs_bytes)         # SchemaError(status) if not usable
decoded = flatbuffers.decode_with_schema(schema, schema.root_table, data)
decoded["issues"], decoded["root_type"]            # plus buffers, root_failures, unreferenced
```

- `decode_buffer(raw: bytes, *, scalar_readings=None) -> dict`
- `read_bfbs(data: bytes) -> Schema`; `is_bfbs(data) -> bool` (the `BFBS`
  file_identifier at bytes 4-7).
- `decode_with_schema(schema, root_type, raw) -> dict`; `ValueError` when
  `root_type` isn't a table of the schema.
- `Schema` (`objects`, `enums`, `file_ident`, `file_ext`, `root_table`,
  `table_names()`, `object_named()`), `Object`, `Field`, `Enum`, `EnumVal`,
  `Type`: the reflection.fbs model. `source_name`, `compiled_by` and
  `compiler_messages` are left for the caller to fill.
- `type_text(schema, type, field=None)`, `typed_element_values(raw,
  base_type)`, `interpret_scalar(raw, scalar_readings=None)`,
  `root_candidates(raw)`.
- `Interpretation(code, label, value)`, `Status`, `SchemaError`.

## Statuses

Every status is a `Status` (`status.py`): `code`, `params` (plain JSON
values, or statuses), `detail` (a library message). Codes are stable; the
decoder never returns text meant for display. They sit in
`root_failures`, `statuses`, a node's `issue`, and `SchemaError.status`.

Root layouts (`root_failures`, and inside each other):

| Code | Params | Meaning |
|---|---|---|
| `layout_failed` | `layout` (status), `reason` (status) | this root layout doesn't validate |
| `layout_plain` | | the plain layout |
| `layout_size_prefixed` | | the size-prefixed layout |
| `too_short` | `size` | too short for a root offset and a table |
| `prefix_too_large` | `size`, `available` | the size prefix exceeds the bytes after it |
| `root_offset_invalid` | `offset` | root offset 0 or negative |
| `root_out_of_bounds` | `table`, `size` | the root table lies outside the buffer |
| `table_unaligned` | `table` | a table isn't 4-byte aligned |
| `table_out_of_bounds` | `table` | a table lies outside the buffer |
| `vtable_out_of_bounds` | `table`, `vtable` | its vtable lies outside the buffer |
| `vtable_unaligned` | `table`, `vtable` | its vtable isn't 2-byte aligned |
| `vtable_size_invalid` | `table`, `vtable`, `size` | vtable size odd or below 4 |
| `table_inline_out_of_bounds` | `table`, `size` | the table's inline data doesn't fit |
| `slot_outside_table` | `table`, `slot`, `offset`, `size` | a slot points outside the inline data |

The table codes are also a schema decode's node `issue` for a table that
doesn't validate.

Decode as a whole (`statuses`, schema-less):

| Code | Params | Meaning |
|---|---|---|
| `timestamp_readings_not_computed` | | no `scalar_readings` passed in: 4- and 8-byte slots have no timestamp candidates |

Schema (`SchemaError.status`):

| Code | Params | Meaning |
|---|---|---|
| `schema.not_bfbs` | | bytes 4-7 aren't `BFBS` |
| `schema.bfbs_invalid` | detail | damaged, or not a reflection schema |
| `schema.no_tables` | | the schema declares no table |

Schema decode (node `issue`):

| Code | Params | Meaning |
|---|---|---|
| `schema.identifier_differs` | `stored`, `expected` | bytes 4-7 aren't the schema's file_identifier |
| `schema.cycle` | `offset` | an offset leads back into the table holding it |
| `schema.slot_not_in_schema` | `slot`, `offset`, `gap` | a stored slot the schema has no field for |
| `schema.required_missing` | `field` | a required field isn't stored |
| `schema.out_of_bounds` | `offset`, `size` | a value lies outside the buffer |
| `schema.offset_invalid` | `offset` | an offset is 0, negative or points outside |
| `schema.type_unsupported` | `type` | a base type the decode doesn't read |
| `schema.flags_undeclared` | `bits`, `enum` | bits set that the bit_flags enum doesn't declare |
| `schema.enum_undeclared` | `value`, `enum` | a value the enum doesn't declare |
| `schema.union_member_undeclared` | `value`, `enum` | a union type that isn't a member |
| `schema.string_invalid` | `offset` | a string doesn't fit or lacks its terminator |
| `schema.string_not_utf8` | `offset` | a string isn't UTF-8 (first invalid byte) |
| `schema.vector_invalid` | `offset` | a vector doesn't fit |
| `schema.flexbuffer_not_decoded` | | declared FlexBuffers content, not decoded |
| `schema.union_type_missing` | `field` | the union's `_type` field isn't stored |
| `schema.union_type_count_mismatch` | `field`, `types`, `values` | union vector and type vector differ in length |
| `schema.nested_type_unknown` | `type` | the nested_flatbuffer type isn't a table |
| `schema.nested_no_root` | `reasons` (statuses) | no root layout validates on the nested bytes |

## Command line

```
python -m crush.formats.flatbuffers FILE [--schema SCHEMA.bfbs [--root-type TYPE]] [--json]
```

- Without `--schema`: schema-less decode. With it: decode against the
  schema, as `--root-type` (default: the schema's root_type).
- `--schema` takes a binary schema only. A `.fbs`, or anything else without
  the `BFBS` identifier, gives `schema.not_bfbs` with the hint to compile it
  with `flatc -b --schema --bfbs-builtins` (`--bfbs-builtins` keeps the
  bit_flags, nested_flatbuffer and flexbuffer attributes), exit code 2.
- The command line passes no `scalar_readings`, so a schema-less result
  carries `timestamp_readings_not_computed`.
- Without `--json`: one line per node on stdout (kind, every fact, byte
  range), indented by nesting, its readings (`= code: value`) and its
  status (`! code {params}`) below it, then `unreferenced [start, end)`
  lines. On stderr: `statuses`, each `root_failure`, and `ambiguous`,
  `cycles`, `issues` when not 0.
- `--json`: `file`, `schema` and the full result: every node with all its
  keys, ranges as lists, bytes as hex, readings as `code`, `label`,
  `value`, statuses as `code`, `params`, `detail`, NaN and infinity as
  `"nan"`, `"inf"`, `"-inf"`. A `ref`'s `target_node` isn't repeated: the
  node it holds is listed where it was decoded first, at the offset the
  ref's `target` names. Nothing else is left out or shortened.
- Exit code 0 when the file was read, also when no root layout validates.
  1 when a file can't be read, 2 for wrong arguments (a schema that isn't
  a usable `.bfbs`, a root type that isn't a table of it).

## Not covered

- FlexBuffers: a field declared `flexbuffer` gets
  `schema.flexbuffer_not_decoded`; its bytes stay in the node's range.
- Compiling a text schema (`.fbs`): use `flatc -b --schema --bfbs-builtins`.

## Dependencies

Standard library only. Timestamp candidates need the Protobuf decoder
package, passed in (see above).

## License

Apache-2.0.
