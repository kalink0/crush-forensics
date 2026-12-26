# Hive box fixtures

Every `*.hive` / `*.hivec` file here is written by **Hive's own writer** (Dart), through the
public API (`Hive.openBox`, `put`, `delete`, `add`, `compact`, `IsolatedHive`, `LazyBox`).
No file is built by Crush code or by hand. The expected values (`*.expected.json`) come
from the generators' input, i.e. what was handed to Hive, not from a reader's output.

## Writers and versions

| Folder | Writer | Code generator | Fixtures |
|---|---|---|---|
| `gen_hive_2_2_3/` | isar/hive 2.2.3 | hive_generator 2.0.1 (build_runner 2.4.13) | `h223_*` |
| `gen_hive_ce_2_26_5/` | hive_ce 2.26.5 | hive_ce_generator 1.13.1 (build_runner 2.17.2) | `ce_*` |
| `gen_hive_ce_2_20_2/` | hive_ce 2.20.2 | – | `ce2202_*` |
| `gen_hive_ce_2_17_0/` | hive_ce 2.17.0 | – | `ce2170_*` |
| `common/` | – (no Hive import) | – | expected-value log shared by all generators |

Each folder has its `pubspec.yaml` with exact versions and the resolved `pubspec.lock`.
`lib/models.g.dart` is the generator's output, committed so the fixtures can be rebuilt
without running the code generator.

Generated with Dart SDK 3.14.5 (stable, linux-x64). hive 2.2.3 declares `sdk: <3.0.0`;
Dart 3 accepts it because its lower bound is 2.12. hive_generator 2.0.1 prints an analyzer
version warning under Dart 3.14 and still generates the adapters.

## Regenerating

```
cd crush/tests/fixtures/hive/gen_hive_ce_2_26_5
dart pub get
dart run build_runner build      # only if lib/models.dart changed
dart run bin/generate.dart ..
```

The same for the other three folders (`gen_hive_2_2_3` also has `lib/models.dart`; the
two small ones have no code generator). Then update `../checksums.json` with the new
SHA-256 digests.

Encrypted fixtures use the key `000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f`
(bytes 0x00..0x1F). Hive draws a random IV per frame, so regenerating changes their bytes
(not their decrypted values). DateTime values are built from fixed instants
(`DateTime.utc` or `fromMicrosecondsSinceEpoch`), so the files don't depend on the time zone
of the machine that generates them.

## Files changed after Hive wrote them

These simulate damage; the generator writes the file with Hive first, then changes it,
and records the change under `"damage"` in the expected JSON:

| Fixture | Change |
|---|---|
| `ce_damaged_tail.hive`, `h223_damaged_tail.hive`, `ce_encrypted_damaged_tail.hive` | the last 7 bytes cut off (a crash during the last write) |
| `ce_crc_mid.hive` | one bit flipped in the last value byte of frame 2; frames 3-5 stay valid |
| `ce_compaction_interrupted.hivec` | copy of `ce_compacted.hive`, cut 5 bytes into its last frame (a crash during compaction leaves `<name>.hivec` with the frames copied so far) |
| `ce_large_frame.hive.gz` | gzip-compressed (1.5 MiB frame) |

## Lazy box and IsolatedHive

The hive_ce 2.26.5 generator writes the same five operations through `Hive.openBox`,
`Hive.openLazyBox` and `IsolatedHive.openBox` and compares the files: all three are
byte-identical (the generator fails if they aren't). So there are no separate fixtures for
lazy or isolated boxes, except for encryption:

- `ce_isolated_encrypted.hive` (hive_ce 2.26.5, IsolatedHive): frame CRCs seeded with the key CRC.
- `ce2170_isolated_encrypted.hive` (hive_ce 2.17.0, IsolatedHive): frame CRCs seeded with **0**
  although the values are encrypted (the value is encrypted in the calling isolate and
  written by the backend isolate without a cipher). hive_ce 2.18 and later still read it.
- `ce2170_encrypted.hive`: the same values through `Hive.openBox` in 2.17.0 (key-seeded CRCs).
- `ce_mixed_seed_encrypted.hive`: `ce2170_isolated_encrypted.hive` continued by IsolatedHive
  2.26.5 (as after an app update): frames 0-3 keep their seed-0 CRCs, frames 4-5 have
  key-seeded CRCs. hive_ce 2.26.5 reads the old frames and prints "CRC recompute needed".
  The 2.26.5 generator builds it from `../ce2170_isolated_encrypted.hive`, so run
  `gen_hive_ce_2_17_0` first.

`ce_empty.hive` is a box Hive opened and closed without a write: Hive creates the file on
`openBox`, so it is 0 B.

## Coverage matrix

Libraries: **both** = hive 2.2.3 and hive_ce; **ce** = hive_ce only.
Tests: `crush/tests/test_hive_parser.py` compares every fixture with its expected JSON
(`test_fixture_matches_expected`); the named tests check the specific case.

### Keys and frames

| Item | Library | Fixture(s) | Test(s) |
|---|---|---|---|
| key type 0: uint32 (0, 1, 7, 0xFFFFFFFF, auto-increment) | both | `ce_keys`, `h223_keys` | `test_fixture_matches_expected` |
| key type 1: UTF-8 string (empty, 255 ASCII bytes, 255 UTF-8 bytes, Cyrillic, emoji) | both | `ce_keys`, `h223_keys` | `test_fixture_matches_expected` |
| int key 7 and string key "7" are different keys | both | `ce_keys`, `h223_keys` | `test_int_and_string_keys_are_distinct` |
| string key over 255 UTF-8 bytes (length byte = length mod 256) | both | `ce_key_overlong`, `h223_key_overlong` | `test_overlong_key_reads_as_hive_does` |
| deletion frame (key, no value) | both | `ce_overwrite_delete`, `h223_overwrite_delete`, `ce_encrypted` | `test_fixture_matches_expected` |
| overwritten / deleted / re-put after delete | both | `ce_overwrite_delete`, `h223_overwrite_delete` | `test_states_and_counts` |
| compacted box | both | `ce_compacted`, `h223_compacted` | `test_fixture_matches_expected` |
| interrupted compaction (`.hivec`) | ce (same format in both) | `ce_compaction_interrupted.hivec` | `test_truncated_files_stop_where_hive_stops` |
| crash mid-write (cut tail) | both | `ce_damaged_tail`, `h223_damaged_tail` | `test_truncated_files_stop_where_hive_stops` |
| CRC mismatch mid-file, valid frames after it | ce (same format in both) | `ce_crc_mid` | `test_crc_mismatch_stops_and_recovers` |
| frame > 1 MiB | ce (same format in both) | `ce_large_frame.hive.gz` | `test_large_frame` |
| first frame holds a Duration | ce | `ce_first_duration` | `test_detection_of_every_unencrypted_fixture` |
| encrypted, CRC seeded with key | both | `ce_encrypted`, `h223_encrypted`, `ce_isolated_encrypted`, `ce2170_encrypted` | `test_encrypted_fixture_matches_expected` |
| encrypted, CRC seed 0 (IsolatedHive) | ce 2.11-2.17 | `ce2170_isolated_encrypted` | `test_seed_zero_encrypted_box`, `test_seed_zero_encrypted_box_without_key` |
| seed-0 frames followed by key-seeded frames (app update) | ce 2.17 → 2.26.5 | `ce_mixed_seed_encrypted` | `test_mixed_seed_box` |
| encrypted box read without the key (unverified frames) | both | `ce_encrypted`, `h223_encrypted`, `ce_isolated_encrypted` | `test_encrypted_box_without_key_lists_unverified_frames` |
| encrypted box with a cut tail | ce (same format in both) | `ce_encrypted_damaged_tail` | `test_encrypted_box_with_cut_tail_ends_the_chain_with_its_reason` |
| wrong key | both | `ce_encrypted`, `ce2170_isolated_encrypted` | `test_wrong_key_is_rejected` |
| empty box (opened, never written) | ce (same in both) | `ce_empty` | `test_empty_file_says_so` |
| lazy box, IsolatedHive (unencrypted) | ce | byte-identical to a normal box (see above) | generator check |

### Value type IDs

| ID | Name / encoding | Library | Fixture(s) | Test(s) |
|---|---|---|---|---|
| 0 | null | both | `ce_types`, `h223_types` | `test_fixture_matches_expected` |
| 1 | int (float64) | both | `ce_types`, `h223_types`, `ce_doubles`, `h223_doubles` | `test_fixture_matches_expected` |
| 2 | double (NaN, ±Infinity, −0.0, min subnormal, max) | both | `ce_doubles`, `h223_doubles` | `test_fixture_matches_expected` |
| 3 | bool | both | `ce_types`, `h223_types` | `test_fixture_matches_expected` |
| 4 | String (uint32 length + UTF-8) | both | `ce_types`, `h223_types` | `test_fixture_matches_expected` |
| 5 | Uint8List (incl. empty, 1.5 MiB) | both | `ce_types`, `h223_types`, `ce_large_frame` | `test_fixture_matches_expected`, `test_large_frame` |
| 6 | List<int> | both | `ce_types`, `h223_types` | `test_fixture_matches_expected` |
| 7 | List<double> | both | `ce_types`, `h223_types`, `ce_doubles` | `test_fixture_matches_expected` |
| 8 | List<bool> | both | `ce_types`, `h223_types` | `test_fixture_matches_expected` |
| 9 | List<String> | both | `ce_types`, `h223_types` | `test_fixture_matches_expected` |
| 10 | List (dynamic; a list containing null) | both | `ce_types`, `h223_types`, `ce_nested`, `h223_nested` | `test_fixture_matches_expected` |
| 11 | Map (nested; repeated keys) | both | `ce_types`, `ce_nested`, `h223_nested` | `test_fixture_matches_expected`, `test_map_repeated_keys_note` |
| 12 | HiveList | both | `ce_hivelist`, `h223_hivelist` (+ `*_hivelist_contacts`) | `test_fixture_matches_expected` |
| 13 | Set<int> | ce ≥ 2.4 | `ce_types` | `test_fixture_matches_expected` |
| 14 | Set<double> | ce ≥ 2.4 | `ce_types` | `test_fixture_matches_expected` |
| 15 | Set<String> | ce ≥ 2.4 | `ce_types` | `test_fixture_matches_expected` |
| 16 | DateTime without isUtc (float64 ms) | both | `ce_types`, `h223_types` | `test_fixture_matches_expected` |
| 17 | BigInt (length byte + decimal) | both | `ce_types`, `h223_types` | `test_fixture_matches_expected` |
| 18 | DateTime: float64 ms + isUtc; whole ms | both, ce ≤ 2.20 | `h223_types`, `ce2202_datetime_duration` | `test_fixture_matches_expected` |
| 18 | DateTime: float64 ms with µs fraction + isUtc | ce ≥ 2.21 | `ce_types`, `ce_encrypted` | `test_fixture_matches_expected` |
| 19 | Set (dynamic) | ce ≥ 2.4 | `ce_types` | `test_fixture_matches_expected` |
| 20 | Duration: float64 whole ms | ce 2.4-2.20 | `ce2202_datetime_duration` | `test_fixture_matches_expected` |
| 20 | Duration: float64 ms with µs fraction | ce ≥ 2.21 | `ce_types`, `ce_first_duration` | `test_fixture_matches_expected` |
| 21 | type-ID extension marker + uint16 | ce ≥ 2.10 | `ce_custom` (declared 224 → 320, declared 1000 → 1096) | `test_fixture_matches_expected` |
| 22-31 | reserved, not written by any version | – | **gap: not producible with Hive's writer** | `test_reserved_type_id_is_explicit` (decoder unit test on a byte string, no file) |
| 32-255 | app type, declared 0-223 + 32 | both | `ce_custom`, `h223_custom` (declared 0, 1, 223, 40, 50) | `test_fixture_matches_expected` |
| 256-319 | extended, reserved for Hive's own types (none in 2.26.5) | – | **gap: not producible with Hive's writer** | `test_reserved_type_id_is_explicit` (decoder unit test on a byte string, no file) |
| ≥ 320 | app type, declared ≥ 224 + 96 | ce ≥ 2.10 | `ce_custom` | `test_fixture_matches_expected` |

### Custom-type cases

| Case | Fixture(s) |
|---|---|
| generated class adapter (field count + index/value; gap in field indices) | `ce_custom`, `h223_custom` |
| generated enum adapter (one byte; enum byte 0 also reads as a class with 0 fields) | `ce_custom`, `h223_custom` |
| list of enums (custom values nested in a list) | `h223_custom` (`moods`), `ce_custom` (`note`) |
| custom value nested in a custom value | `ce_custom` (`note` → `Contact`, `EdgeExt`) |
| hand-written adapter (no generator layout) | `ce_custom`, `h223_custom` (`raw_blob`) |
| ignored type ID (`Hive.ignoreTypeId`, no payload) | `ce_custom`, `h223_custom` (`legacy`) |

## Real data

`crush/tests/test_hive_corpus.py` reads real boxes from the shared test data when the
corpus is available (not in CI); see `crush/docs/developer-guide.md`, "Real-world corpus
tests".

Checked on 2026-12-26 against 11 boxes from two device extractions (one Android, one iOS):
two unencrypted boxes (40 and 7 frames, overwritten frames in both) hold only type 4
(String) values; five boxes are encrypted with key-seeded CRCs (no key available), and
without the key their frames follow by length exactly to the end of each file; four are
empty files. No other type ID of the matrix occurs in that data.
