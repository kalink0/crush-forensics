# Protobuf decoder (schema-less)

Reads a Protobuf message without a schema: every field with its number, wire
type, byte ranges and value, and every plausible reading of the value. Pure
Python, standard library only.

## Source

Written from the Protocol Buffers encoding specification
(<https://protobuf.dev/programming-guides/encoding/>): varints, the field key
(`field_number << 3 | wire_type`), and the wire types `VARINT` 0, `I64` 1,
`LEN` 2, `SGROUP` 3, `EGROUP` 4 and `I32` 5.

## What is read, and how

Fields are read in file order until the end of the data or the first field
that can't be read; the fields before it are kept and a status says why
decoding stopped.

| Wire type | Read as | `value` |
|---|---|---|
| 0 varint | up to 10 bytes, 64-bit | the unsigned integer |
| 1 fixed64 | 8 bytes, little-endian | the unsigned integer |
| 5 fixed32 | 4 bytes, little-endian | the unsigned integer |
| 2 length-delimited | varint length + payload | see below |
| 3 / 4 groups (proto2, deprecated) | skipped up to the matching end-group tag | no entry |

A length-delimited payload is tried as a nested message (down to `MAX_DEPTH`,
see below). Its `value` is a dict with `type`:

- `message` (`entries`): the payload decodes as a message with at least one
  field and no status, and isn't text;
- `candidates` (`candidates`: `[{"type": "message", "entries"}, {"type":
  "string", "text"}]`): the payload decodes as a message and is also text
  (see Heuristics); neither reading is the field's value. Counted in
  `ambiguous`;
- `string` (`text`): not a message, but text;
- `bytes` (`length`, `hex_preview`): neither. An empty payload is
  `bytes` with length 0.

A payload taken as a message (or as the message candidate) gets the
candidate reading `raw_bytes` beside it: wire type 2 doesn't declare that
the bytes are a submessage.

### Entries

Every entry has `field`, `wire_type` (`varint`, `fixed64`, `fixed32`,
`length-delimited`), `value`, and the ranges `byte_range` (key to end of the
value), `key_range` and `value_range`, half-open absolute offsets `(start,
end)` into the data. Scalars have `interpretations`. Length-delimited entries
also have `length`, `length_range` and `raw`, the full payload bytes;
`interpretations` where the payload was taken as a message.

### Limits

- `MAX_DEPTH = 100`: the default recursion limit of the official protobuf
  libraries. A length-delimited payload at depth 100 is not tried as a
  message; it is shown as `string` or `bytes` and counted in
  `depth_limited`. A count from a payload that in the end isn't taken as a
  message still counts.
- No entry or size limit.

## Heuristics

The wire format doesn't say what a value means. These are heuristics, and
the result says so:

- **Candidate readings.** Every scalar gets every plausible reading
  (`interpretations`, table below). Timestamp readings are offered only
  inside fixed windows, about the years 2000 to 2100 (exact bounds in the
  table); a value outside a window doesn't get that reading.
- **Text.** A payload is text when it is valid UTF-8 and more than 90 % of
  its characters are printable (tab, CR and LF count as printable). A
  payload that is both a valid message and text is `candidates`.
- **Message.** Every non-empty payload is tried as a message; bytes that
  happen to be valid protobuf decode as one. `raw_bytes` is
  always a reading beside it, and the entry's `raw` holds the full payload.

`hex_preview` is the first 64 bytes (`PREVIEW_BYTES`) as hex, followed by
` …` when the payload is longer; `raw` always holds the full payload.

## Candidate readings

Each reading is an `Interpretation(code, label, value)`: `code` is stable,
`label` is English text for display, `value` is text.

| Code | Label | Wire types | Shown when | Value |
|---|---|---|---|---|
| `uint64` | uint64 | varint, fixed64 | always | unsigned integer |
| `int64` | int64 | varint, fixed64 | it differs from `uint64` | two's complement |
| `sint64_zigzag` | sint64 (zigzag) | varint | always | zigzag-decoded |
| `bool` | bool | varint | value 0 or 1 | `false` / `true` |
| `double` | double | fixed64 | not NaN or infinite | Python `repr()` |
| `uint32` | uint32 | fixed32 | always | unsigned integer |
| `int32` | int32 | fixed32 | it differs from `uint32` | two's complement |
| `float` | float | fixed32 | not NaN or infinite | Python `repr()` of the float32 widened to float64 |
| `unix_s` | Unix timestamp (s) | varint | 946684800 … 4102444800 (2000-01-01 … 2100-01-01) | whole seconds |
| `unix_uint64_s` | Unix timestamp (uint64, s) | fixed64 | as `unix_s` | whole seconds |
| `unix_uint32_s` | Unix timestamp (uint32, s) | fixed32 | as `unix_s` | whole seconds |
| `unix_double_s` | Unix timestamp (double, s) | fixed64 | double in 946684800 … 4102444800 | exact, see below |
| `cocoa` | Cocoa timestamp | fixed64 | double in 1 … 3155673600 (seconds since 2001-01-01, up to 2101-01-01) | exact, see below |
| `unix_ms` | Unix timestamp (ms) | varint, fixed64 | 2000-01-01 … 2100-01-01 in ms | 3 fraction digits |
| `unix_us` | Unix timestamp (µs) | varint, fixed64 | 2000-01-01 … 2100-01-01 in µs | 6 fraction digits |
| `filetime` | Windows FILETIME (100 ns) | varint, fixed64 | 2000-01-01 … 2100-01-01 in 100 ns since 1601-01-01 | 7 fraction digits |
| `chrome_us` | Chrome/WebKit timestamp (µs) | varint, fixed64 | 12591158400000000 … 15778800000000000 µs since 1601-01-01 (2000-01-01 … 2101-01-05) | 6 fraction digits |
| `raw_bytes` | raw bytes | length-delimited | payload taken as a message | `hex_preview` of the payload |

Windows are inclusive. The `cocoa` window starts one second after the Cocoa
epoch because a small integer in an 8-byte field reads as a tiny subnormal
double (5 as 2.5e-323), and no real Cocoa timestamp lies in the first second
of 2001. Timestamps are UTC, written `YYYY-MM-DD HH:MM:SS[.fraction] UTC`.
Integer tick counts are converted with integer arithmetic. A double
(`cocoa`, `unix_double_s`) is read by its shortest `repr()`, the digits the
double holds, and shown with exactly as many fraction digits as that value
has, none for a whole second.

## API

```python
from crush.formats import protobuf

decoded, status = protobuf.decode_message(data)    # bytes in
status                                             # protobuf.Status or None
decoded["depth_limited"], decoded["ambiguous"]     # counts
for entry in decoded["entries"]:
    entry["field"], entry["wire_type"], entry["value"], entry["byte_range"]
    for reading in entry.get("interpretations", []):
        reading.code, reading.label, reading.value
```

- `decode_message(data: bytes, *, max_depth: int = MAX_DEPTH) -> (dict, Status | None)`
- `interpret_varint(value: int)`, `interpret_fixed64(raw: bytes)`,
  `interpret_fixed32(raw: bytes) -> list[Interpretation]`: the readings of
  one value (8 and 4 bytes; any other length gives `[]`).
- `read_varint(data: bytes, idx: int) -> (value | None, new_idx)`: at most
  10 bytes; `None` when the data ends first.
- Constants: `MAX_DEPTH`, `PREVIEW_BYTES`.

## Statuses

Every status is a `Status` (`status.py`): `code`, `params` (plain JSON
values), `detail` (the error message where decoding stopped). Codes are
stable; the decoder never returns text meant for display. `decode_message`
returns at most one: why the message wasn't read to its end. A nested
payload's status only decides that the payload isn't taken as a message.

| Code | Params | Meaning |
|---|---|---|
| `truncated_key` | | a field key runs past the end of the data |
| `truncated_varint` | | a varint value runs past the end |
| `truncated_fixed64` | | fewer than 8 bytes left for a fixed64 value |
| `truncated_fixed32` | | fewer than 4 bytes left for a fixed32 value |
| `truncated_length` | | the length of a length-delimited field runs past the end |
| `truncated_payload` | | the payload is longer than the data left |
| `truncated_group` | `field` | a group without its matching end-group tag, or a field in it that can't be read |
| `unexpected_end_group` | `field` | an end-group tag outside a group |
| `unknown_wire_type` | `wire_type` | wire type 6 or 7 |
| `decode_error` | detail | an unexpected error; `detail` is its message |
| `nesting_limit` | | groups nested deeper than Python's recursion limit |

Counts in the result, not statuses: `depth_limited` (payloads not tried
because of `MAX_DEPTH`) and `ambiguous` (`candidates` values, nested ones
included).

## Command line

```
python -m crush.formats.protobuf FILE [--json]
```

- Without `--json`: one line per field on stdout: field number, wire type,
  byte range, value (strings as JSON strings, bytes as full hex). Each
  candidate reading on a line below it (`= code: value`; `raw_bytes` with
  the full payload). Nested messages and candidates are indented. The
  status, `depth_limited` and `ambiguous` (when not 0) go to stderr.
- `--json`: `file`, `status` (`code`, `params`, `detail` where set, or
  `null`), `depth_limited`, `ambiguous` and `entries`: every entry with all
  its keys, ranges as lists, `raw` as full hex, readings as `code`, `label`,
  `value`. Nothing is left out or shortened.
- Exit code 0 when the file was read, also when a status says decoding
  stopped. 1 when the file can't be read, 2 for wrong arguments.

## Not covered

- Decoding with a schema (field names, declared types, enums, packed
  repeated fields): use the `google.protobuf` library.
- Groups (wire types 3 and 4) are only skipped: their fields aren't
  entries.

## Dependencies

Standard library only.

## License

Apache-2.0.
