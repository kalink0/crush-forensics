### Hive Viewer

Opens a Hive box, the key-value store of the Dart/Flutter Hive library (isar/hive 2.x and its continuation Hive CE), usually a `<name>.hive` file in a Flutter app's data directory. Hive boxes have no magic bytes. Crush recognizes one by its first frame: the frame is complete, its CRC32 matches and its key and value read completely. A double-click opens it; the name is not used. Encrypted boxes don't pass that check (their CRC is seeded with the key); open them via right-click → **Open as** → **Hive (Encrypted)…**. **Open as** → **Hive** reads any file as a box, also one whose first frame is damaged. See the [Filesystem Panel](filesystem-panel.md) section above.

A box is a sequence of frames: every write and every delete appends one, so earlier values and deleted keys stay in the file until Hive compacts the box. Crush reads the frames from the start of the file the way Hive does. Where Hive would stop (a frame running past the end of the file, a CRC mismatch, a frame length below 8 bytes), Crush stops too and states the offset, the reason and what Hive does there: Hive's crash recovery cuts the file at that offset the next time the app opens the box. Frames found after that point are listed separately as **Recovered**.

**Overview tab** — frame counts by state, whether a key was used, where reading stopped (or that the frames reach exactly to the end of the file) and how many recovered frames were found. Without a key, it also counts values whose length is a 16-byte IV plus whole AES blocks and that don't read by their type (see below).

**Frames tab** — every frame in file order, not collapsed to one row per key:

| Column | Content |
|---|---|
| # | Position of the frame in the file |
| Offset / Length (B) | Where the frame starts and how long it is, as stored in its length field |
| State | **Live** (the last frame of its key), **Overwritten** (a later frame exists for the same key) or **Deleted** (the last frame of its key is a deletion frame, which has a key and no value) |
| Key type / Key | `int` (unsigned 32-bit) or `string` (UTF-8, up to 255 bytes); `7` and `"7"` are different keys |
| Value type | The type the value's stored type ID declares: `int`, `double`, `String`, `Uint8List`, `List<int>`, `Map`, `Set<String>`, `DateTime`, `Duration`, `BigInt`, `HiveList`, … or `custom type N (declared M)` for an app-defined type |
| Value | The decoded value |
| Note | Why a value isn't decoded, and other facts about it (see below) |

A frame with a nested value opens to show its parts: list and set elements, map entries (key and value) and the fields of a custom object. Selecting a row highlights the frame, its key and its value in the hex pane; clicking a byte in the hex pane selects the row that holds it, down to a single field. The complete text of the selected row is in the **Value:** field.

Values are decoded only by their stored type ID:

- Integers are stored as 64-bit floats (Hive's own format); integers beyond 2^53 lose precision when the app writes them.
- **DateTime** is the stored instant in UTC plus the stored `isUtc` flag. Hive doesn't store the time zone of a local DateTime, only that it was local. Hive CE from 2.21 stores microseconds; older versions whole milliseconds. Type 16 (legacy DateTime) has no flag.
- **Duration** is shown as days, hours, minutes, seconds and microseconds.
- A map whose stored keys are equal in Dart (for example `1` and `1.0`) shows every stored entry, with a note that Dart keeps the first key and the last value of such a group.
- **Custom types** (the app's own classes and enums) carry no field names or types in the file. Crush offers the reading Hive's code generator produces (a field count, then field index and value per field; one byte for an enum; no payload for an ignored type) only when it accounts for the value up to the frame end. It is marked as a heuristic (tooltip). Where several readings cover the same bytes, all are listed. Otherwise the raw bytes are shown with the reason. A value that contains a custom type whose length can't be determined is not decoded.
- Bytes after a value up to the frame end are reported; Hive's reader skips them.

**Recovered tab** (only when reading stopped before the end of the file) — every CRC-valid frame found by scanning from the offset where reading stopped, in the same columns, with the state **Recovered**. Every offset is tried, so a frame lying inside another frame's bytes is listed too, with a note. This is a heuristic: Hive itself never reads these frames, and they are not counted as live.

**Encrypted boxes** — Hive encrypts only the values (AES-256-CBC with a random 16-byte IV in front); keys stay readable. **Hive (Encrypted)…** asks for the 32-byte key as 64 hex digits or as base64. A wrong key is rejected and the prompt shown again, instead of showing undecodable values. Hive CE 2.11 to 2.17 wrote encrypted values through `IsolatedHive` with an unseeded CRC. Those boxes are recognized without a key; their values then don't read by their type and carry a note that their length fits an encrypted value. With the key they decrypt normally.

Toolbar controls:

| Control | Action |
|---|---|
| **All / Live / Overwritten / Deleted** | Filter frames by state; each button shows how many frames it holds |
| **Search** | Case-insensitive filter over key, value, value type and note |
| **Export CSV…** | Save the visible frames, with the CRC seed, the stored value bytes as hex and, for an encrypted box, the decrypted value bytes as hex |

Right-click a row for:
- **Inspect Value…** — opens the [BLOB Inspector](blob-inspector.md): for a string its UTF-8 text, for a byte list its bytes (without Hive's type ID and length), for anything else the stored value bytes (decrypted for an encrypted box)
- **Copy Key** / **Copy Value** — copies the key, or the value's complete text
- **Copy Stored Value Bytes (hex)** — the value bytes exactly as stored in the file (the ciphertext for an encrypted box)

