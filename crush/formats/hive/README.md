# Hive box reader

Reads Hive boxes, the key-value files of the Dart/Flutter packages
[hive](https://pub.dev/packages/hive) 2.x (isar/hive) and
[Hive CE](https://pub.dev/packages/hive_ce). Pure Python, standard
library only; `cryptography` is needed only to decrypt encrypted boxes.

Hive 4 (development versions, boxes stored as Isar databases) is a different
format and not read.

## Sources

Written from the Dart sources, not from another reader:

- isar/hive v2.2.3: `lib/src/binary/binary_writer_impl.dart`,
  `binary_reader_impl.dart`, `frame.dart`,
  `backend/vm/storage_backend_vm.dart`, `crypto/hive_aes_cipher.dart`,
  `crypto/aes_cbc_pkcs7.dart`, `adapters/`
- hive_ce 2.26.5: the same files plus `registry/type_registry_impl.dart`;
  the type-ID history was compared across hive_ce 2.3.0 to 2.21.0.

## Format

A box file is a sequence of frames without a file header:

| Field | Bytes |
|---|---|
| frame length (includes itself and the CRC) | uint32 LE |
| key | type 0: uint32 LE; type 1: uint8 length + UTF-8 bytes |
| value | absent for a deletion frame; else a type ID and its data. Encrypted: 16-byte IV + AES-256-CBC/PKCS7 ciphertext of it |
| CRC32 over everything before it | uint32 LE, seeded with 0, or with CRC32(SHA-256(key)) in an encrypted box |

## What is read, and how

- **Frames.** The walk follows Hive's `BinaryReaderImpl.readFrame` from
  offset 0. Where Hive stops (frame length below 8, frame past the end of the
  file, CRC mismatch, fewer than 4 bytes left) the walk stops too, with the
  offset and the reason: that is where Hive's crash recovery truncates the
  file the next time the app opens the box. Where Hive raises an error
  instead (unknown key type, key past its frame), the walk stops and says so.
- **States.** The last frame of a key is `Live` (`Deleted` for a deletion
  frame), every earlier one `Overwritten`.
- **Values** are decoded only by their declared type ID: every built-in type
  of hive 2.2.3 and Hive CE (null, int, double, bool, String, Uint8List,
  typed and dynamic lists, Map, HiveList, sets, legacy DateTime, BigInt,
  DateTime with `isUtc`, Duration) and the 16-bit type-ID extension. Hive CE
  stores integers as float64; DateTime (type 18) as float64 milliseconds
  since the Unix epoch (from hive_ce 2.21 with the microseconds as fraction)
  plus an `isUtc` byte; legacy DateTime (type 16) as float64 milliseconds
  only; Duration (type 20) as float64 milliseconds. Bytes after a value up to
  the frame end are reported (Hive skips them).
- **Encrypted boxes** with a key: values are decrypted as `HiveAesCipher`
  does (AES-256-CBC, PKCS7 checked as `aes_cbc_pkcs7.dart` does). Frames
  with a seed-0 CRC are accepted as Hive CE does (IsolatedHive in hive_ce
  2.11 to 2.17 wrote them).

### Heuristics (marked as such)

- **Custom (app-defined) types** have no schema in the file. A
  hive_generator-style reading (class: field count, then field index + value
  per field; enum: one byte; ignored type: no payload) is offered only when
  it accounts for the value up to the frame end. Every reading that covers
  the same bytes is kept (`interpretations`), and the node and every node
  above it carry `heuristic: true`. Otherwise the raw bytes are shown with
  the reason.
- **Recovered frames**: after the place where the walk stops, every
  CRC-valid frame is found by trying every offset (also inside frames
  already found). They are state `Recovered`, never part of the live chain
  or its counts.
- **Unverified frames**: read without a key, a CRC stop may come from an
  encrypted box (its CRCs are seeded with the key). From the stop on, frames
  are followed by their lengths alone while the key reads, the value is
  absent or has AES-CBC shape, and the frame fails the seed-0 CRC. They are
  state `Unverified`; their values are not decoded and their CRCs are not
  checked.
- **Value of AES-CBC shape** without a key: a value whose length is a
  16-byte IV plus whole AES blocks and that doesn't read exactly by its type
  gets `value_aes_shape`; it may be ciphertext. This is never confirmed
  without the key.

## API

```python
from crush.formats import hive

box = hive.read_box(data, key=None)       # key: 32 bytes, or None
problem = hive.key_problem(box)           # Status when the key can't be right
for rec in box.records + box.unverified + box.recovered:
    rec["offset"], rec["state"], rec["key"], rec["value"], rec["issues"]
box.stop                                  # where the walk stopped, or None
```

- `read_box(data, key=None, size=None) -> BoxRead`: `records` (the chain),
  `unverified`, `recovered` (plain dicts, see `frame_record`), `stop`
  (`offset`, `reason`, `behaviour`, `hint`, `declared_length`,
  `bytes_after`), `unverified_info`, `counts`, `crc_seeds`, `aes_count`.
- `key_problem(box) -> Status | None`.
- Lower level: `walk`, `unverified_chain`, `carve` (frames),
  `decode_value`, `decrypt_value`, `first_frame_is_hive` (content check for
  an unencrypted box), `type_name`, `declared_type_id`, `stored_type_id`.

A value is a dict: `type_id`, `type`, `start`/`end` (offsets in the value
buffer: file offsets when not encrypted), `text`, `inner` (the text as used
inside a container), `children` (`[{"label", "node"}]`), `facts`, `issue`
(a `Status` or `None`), `heuristic`, and where present `interpretations`
and `content` (`(start, end)` of a String's or Uint8List's bytes without
Hive's type ID and length). The key `_eq` is internal (Dart equality of map
keys and set elements).

## Statuses

Every status is a `Status` (`status.py`): `code`, `params` (plain JSON
values), `detail` (a library's own message, where one was raised). Codes
are stable; the reader never returns text meant for display.

Values

| Code | Params | Meaning |
|---|---|---|
| `value_past_end` | `what`, `offset`, `need`, `left` | a field runs past the frame end |
| `type_reserved` | `type_id`, `offset` | a type ID reserved by Hive that no writer stores |
| `int_not_finite` | `type` | NaN/Infinity stored under an integer-based type |
| `time_out_of_range` | | instant outside the years 1 to 9999 |
| `string_not_utf8` | `offset`, detail | |
| `bigint_invalid` | `offset`, detail | BigInt digits that aren't a decimal number |
| `map_repeated_keys` | `groups` | entries whose keys are equal in Dart |
| `set_repeated_elements` | `groups` | elements equal in Dart |
| `several_readings` | `count` | readings of custom-type bytes ending at the frame end |
| `trailing_value_bytes` | `count`, `offset` | bytes after the value up to the frame end |
| `custom_no_reading` | `type_id` | no hive_generator-style reading fits; raw bytes shown |
| `custom_nested_unresolved` | `type_id`, `offset` | a nested custom value whose length can't be determined |
| `value_undecodable` | | the value doesn't decode, without a more specific reason |
| `nesting_limit` | | the value nests deeper than Python's recursion limit |

Keys and frames

| Code | Params | Meaning |
|---|---|---|
| `key_past_end` | `offset` | the key runs past its frame (Hive raises an error) |
| `key_not_utf8` | `offset`, detail | |
| `key_type_unknown` | `key_type`, `offset` | not 0 or 1 (Hive raises an error) |
| `stop_trailing` | `count` | fewer than 4 bytes left |
| `stop_length_small` | `length` | frame length below 8 |
| `stop_past_eof` | `length`, `left` | frame past the end of the file |
| `stop_crc` | `length` | CRC mismatch |
| `stop_crc_no_key` | `length` | CRC mismatch read without a key: encrypted box or damaged frame |
| `stop_crc_hint` | | an encrypted box's CRCs fail without its key |
| `behaviour_recovery` | | Hive's crash recovery truncates the file at the stop |
| `behaviour_recovery_if_not_encrypted` | | the same, if the box isn't encrypted |
| `behaviour_error` | | Hive raises an error at the stop and doesn't open the box |
| `recovered_inside` | `index` | a recovered frame inside the bytes of another one |

Unverified frames

| Code | Params | Meaning |
|---|---|---|
| `unverified_frame` | | CRC can't be checked without the key; value not decoded |
| `unverified_position_earlier` | | if the CRCs are valid: a later frame exists for this key |
| `unverified_position_deleted` | | if the CRCs are valid: the key's last frame, a deletion |
| `unverified_position_last` | | if the CRCs are valid: the key's last frame |
| `unverified_seed_zero` | `length` | the chain ends: this frame passes the seed-0 CRC |
| `unverified_not_aes` | `length` | the chain ends: the value isn't of AES-CBC shape |
| `later_frame_unverified` | | a chain frame has an unverified later frame for its key |

Encryption

| Code | Params | Meaning |
|---|---|---|
| `cipher_length` | `length` | not a 16-byte IV plus whole AES blocks |
| `padding_invalid` | | PKCS7 padding invalid with this key |
| `aes_unavailable` | detail | `cryptography` isn't installed; not decrypted |
| `value_aes_shape` | `length` | without a key: the value may be ciphertext |
| `wrong_key_crc` | | the first frame fails both the key-seeded and the seed-0 CRC |
| `wrong_key_padding` | | no value decrypts with valid padding |
| `key_length` | `length` | the key isn't 32 bytes (command line) |

## Command line

```
python -m crush.formats.hive BOX [--key HEX] [--json]
```

- Without `--json`: one line per frame (index, offset, length, state, CRC
  seed, key, type and value, statuses), then where the walk stopped.
- `--json`: every frame in file order (chain, unverified and recovered) with
  `offset`, `length`, `state`, `crc_seed`, `key_type`, `key`, `type_id`,
  `type_name`, `value` (the tree), `value_hex` (the stored value bytes),
  `value_plain_hex` (decrypted, with a key), `statuses`; plus `stop`,
  `unverified_chain`, `counts`, `crc_seeds` and `key_problem`. Nothing is
  left out or shortened.
- `--key`: the 32-byte AES key as hex. A key of another length gives
  `key_length` on stderr and exit code 2.
- Exit code 0 when the file was read, also when the walk stops early. 1 when
  the file can't be read, 2 for wrong arguments.

## Dependencies

Standard library only. `cryptography` is imported when a value is
decrypted; without it the value gets `aes_unavailable` and every frame is
still listed.

## License

Apache-2.0.
