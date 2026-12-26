# Format Support — Parsers & Viewers

This page lists what Crush can parse and how each viewer behaves, plus the current limitations. It is meant to be honest and actionable: if something is missing, you will see it here. Scope: this page covers file **formats** — what gets detected, parsed, and displayed for a given file — not general-purpose tools like the Value Inspector or Blob Inspector, and not how evidence sources (folders, ZIP/TAR/7z archives, device backups) are opened in the first place.

## Contents

**Parsers** — [SQLite Database](#sqlite-database) · [Property List (plist)](#property-list-plist) · [XML](#xml) · [JSON](#json) · [Protobuf](#protobuf-explicit-only) · [FlatBuffers](#flatbuffers-explicit-only) · [Android Binary XML (ABX)](#android-binary-xml-abx) · [SEGB (Biome)](#segb-biome) · [ESE Database](#ese-database-jet-blue) · [LevelDB](#leveldb) · [Chromium Disk Cache](#chromium-disk-cache) · [MMKV](#mmkv-explicit-only) · [Hive](#hive-dart--flutter) · [Realm Database](#realm-database) · [Images](#images) · [Media (Audio/Video)](#media-audiovideo) · [PDF](#pdf) · [Log Files](#log-files-explicit-only) · [Hex Fallback](#hex-fallback)

**Viewers** — [Table](#table-viewer) · [Tree](#tree-viewer) · [Text](#text-viewer) · [Hex](#hex-viewer) · [Image](#image-viewer) · [Media](#media-viewer) · [ABX](#abx-viewer) · [LevelDB](#leveldb-viewer) · [Chromium Disk Cache](#chromium-disk-cache-viewer) · [MMKV](#mmkv-viewer) · [Hive](#hive-viewer) · [Multi-Log Studio](#multi-log-studio) · [Realm](#realm-viewer) · [Protobuf](#protobuf-viewer) · [FlatBuffers](#flatbuffers-viewer)

[Known Gaps](#known-gaps-planned)

## How Detection Works

- File types are identified by magic bytes, not by extension.
- A parser is chosen from the registry in priority order. If no parser matches, the Hex Viewer is used.
- Some parsers are explicit-only and must be selected via the context menu.

## Parsers (What They Do)

### SQLite Database
- Detects SQLite by magic bytes and loads tables and rows into the Table Viewer.
- Copies companion `-wal` and `-shm` files if present.
- The Table Viewer has an embedded Show Hex pane, byte-precise per cell: selecting a cell highlights its whole row and that specific column's own on-disk bytes; a row whose current version exists only in a not-yet-checkpointed `-wal` frame switches the pane to that file instead of the base file's stale bytes.
- The `-wal` companion is parsed directly, frame by frame, rather than only letting SQLite apply it: every frame is classified as **Active** (the current version of that page), **Superseded** (an older version of a page later overwritten in the same WAL — may still hold rows since edited or deleted), **Uncommitted** (part of a transaction that never committed, e.g. a device seized mid-write), or **WAL slack** (salt-mismatch frames left over from a previous WAL reuse cycle, i.e. stale data still physically present in the file). Pages are attributed back to their table by walking the B-tree from each table's root page in `sqlite_master`, across both the WAL frames and the main file. A **WAL Frames** tab lists every frame with its frame number, page, transaction, status, and attributed table; double-click a frame to open its raw page bytes in the Hex Viewer, or select it with the embedded Show Hex pane open to highlight the same header+page bytes in place (bidirectional — clicking a highlighted byte selects the matching frame back). Per table, a **Show WAL history** toggle re-parses the table's non-Active frames as table-leaf pages and injects their rows straight into the row grid alongside the current data, colour-coded by status and labelled with the source frame (e.g. `WAL Superseded (frame 12)`) — these WAL-sourced rows are additional to, and not subject to, the 10,000-row display cap below, and get the same Show Hex precision (row + specific column) as a normal row, keyed by their own frame bytes since they have no rowid.
- SQLCipher-encrypted databases are supported when the password or key is known — right-click the file → **Open as** → **SQLite DB (Encrypted)…**; a wrong password/key re-prompts instead of failing silently. This opens the real SQLCipher engine (the `sqlcipher3` package, not a custom decryption), so page and WAL-frame decryption/checkpointing are handled natively rather than reimplemented — including data that only ever made it into a `-wal` companion, never checkpointed into the main file (a device seized mid-session, before the app itself closed its DB connection). By default, opening tries the linked library's current default cipher settings first, then each legacy `cipher_compatibility` preset (SQLCipher 4 down to 1) in turn — each attempt is a real, cryptographically-verified pass/fail via the engine's own per-page HMAC check, not a guess. As with encrypted `.realm` files, a normal double-click open never auto-prompts, since ciphertext (including what would be the plaintext magic header) can't be told apart from corrupt/other binary data.
- The credentials dialog has a **Raw key** option for a key that isn't a passphrase — SQLCipher's own recommended approach when the key is "managed externally" (e.g. an Android Keystore-derived key), rather than typed by a user. Raw key applies independently of whether Advanced parameters are also set, since page size and HMAC algorithm still matter even without a passphrase KDF.
- An **Advanced** section exposes explicit cipher parameters (page size, KDF iterations, KDF/HMAC digest, plaintext header size) for apps whose settings don't match any standard `cipher_compatibility` preset — notably Signal and its forks (Session, Molly), which set `kdf_iter = 1` since their key already comes from the platform keystore at full entropy, making the passphrase-stretching KDF pointless overhead. When Advanced is used, those exact parameters are applied in a single attempt instead of the auto-try.
- The main database file's own freelist and in-page freeblocks — not just the WAL — are carved for leftover/deleted data, across three tabs: **Freelist Recovery** walks the freelist trunk chain and carves any table-leaf cells still intact on freed pages (SQLite doesn't zero a page's content when it's freed, only when a new allocation reuses it), including values that spill onto overflow pages, reconstructed by following the overflow chain through pages still confirmed unmodified on the freelist; a "Candidate Tables" column matches by column count against the current schema — a heuristic hint, not a definitive attribution, since a freed page is no longer referenced by any B-tree. **Freeblocks** catches the far more common case of an ordinary single-row `DELETE` that never frees a whole page — SQLite splices the deleted cell into the page's in-page freeblock list instead, and since the page is still part of a live table's B-tree, attribution here is definite, not a guess. **Unallocated Space** shows the raw, unverified bytes sitting in the gap between a page's cell-pointer array and its content area for manual review — SQLite doesn't guarantee anything meaningful survives there (often stale pointer values or all-zero), unlike Freeblocks. All three also see not-yet-checkpointed WAL content: each scan first checks a page's latest committed `-wal` frame before falling back to the main file's own bytes for that page, so a deletion whose only trace is in the WAL is still carved. Freeblocks and Unallocated Space rows also support the embedded Show Hex pane, at exact cell precision, since each row already knows its own on-disk offset and size; Freelist Recovery does not (double-click a row to open its whole containing page in an isolated Hex Viewer tab instead, same as Freeblocks/Unallocated Space's own double-click action). A status line above each of these tables (and above WAL Frames and a table with Show WAL history on) says what the scan couldn't cover: an unreadable file or page, where and why a freelist or freeblock chain stopped, cells on a page that couldn't be decoded, missing table attribution; Freelist Recovery also sums up what every walked page turned out to hold. "No … found" appears only when the scan read everything.
- Apple Core Data stores are recognised by their tables (`Z_PRIMARYKEY` and `Z_METADATA` with their columns), whatever the file is called, and get six more views: **Core Data Entities** (records per entity with property names, values decoded by model type next to the stored value, subentities nested, relationships followed), **Core Data Store** (`Z_METADATA` with every `Z_PLIST` key), **Core Data Model** (from `Z_MODELCACHE`: raw deflate, NSKeyedArchiver), **Core Data History** (persistent history with resolved transaction strings and tombstones), **Core Data Keys** (`Z_MAX` against the `Z_PK` values present) and **Core Data External Data** (references to files in the store's `_SUPPORT` folder, and every file there). They read the same database state as the grid (`-wal`, rollback-recovered state, SQLCipher) and have no row limit. Plain tables stay as stored; a `Z_ENT` cell shows its entity name as a tooltip. Every link that rests on a naming convention or an observed order is marked `heuristic` where it is shown. The Properties panel shows the **Core Data Store** format knowledge with SQLite as its base format (the format database also has **Core Data Model** and **Core Data Optimized Model** entries). See the [Feature Reference](feature-reference.md#core-data-stores).
- A **File Structure** tab shows the database file's physical page/cell/header layout (allocation status, cell pointers, freeblocks, unallocated space) — the raw on-disk structure itself, independent of any table/schema interpretation. Selecting a structure item highlights its exact bytes using the same Show Hex byte-provenance as table cells, across the base file and WAL, and vice versa. Each page's row/column detail loads lazily on first expand rather than all at once, so opening a database with many pages stays responsive. A page that can't be read is still listed, marked as such. Cell values are shown whole on one line (control characters as `\n`, `\t`, `\xHH`), elided only by the column width; the tooltip shows the full value.

Limitations
- Table display is capped at 10,000 rows per table and view (WAL-sourced rows from the history toggle are not counted against this cap). Use SQL queries to load more of the committed table. The CSV export writes every row.
- WAL row injection (the **Show WAL history** toggle) still decodes table-leaf pages only — overflow payloads there are not followed and show as `<OVERFLOW>`, unlike Freelist Recovery, which does follow them. Frame classification relies on the WAL header's salt and per-frame commit marker, so a WAL file that has itself been partially overwritten past those markers may misclassify trailing frames.
- Core Data: Apple does not document the storage layout; it is interpreted from observed stores. Property-to-column links rest on the naming convention Z + uppercase name (marked as a heuristic): an ambiguous link lists every candidate and decodes nothing. Relationships are followed only by rules established on observed stores; a relationship none resolves (seen: numbered column collisions between subentities, reflexive join tables) shows its stored values and candidates without a link. Which property a `ZCOLUMNS` bit stands for is not determined. Tombstone slots are assigned by an order observed in real stores, not documented. Rows can't be rebuilt from tombstones. Optimized models (`.omo`) are not decoded.
- The File Structure tab has no text search of its own — searching it would mean either decoding every not-yet-expanded page up front (reintroducing the hang the lazy loading exists to avoid) or silently skipping unexpanded pages. Use SQL on the table itself, or the Hex pane's own search, instead.
- Parse failures fall back to Hex Viewer.

### Property List (plist)
- Parses binary and XML plists into the Tree Viewer. XML plists are recognised by content also with a UTF-8 BOM or whitespace before the XML, and without an XML declaration (starting with the plist `DOCTYPE` or `<plist>`); the Text tab shows the bytes as stored.
- Resolves NSKeyedArchiver archives, binary and XML, into an object tree. Besides dictionaries, arrays, sets, strings and dates, `NSData` becomes its bytes, `NSNull` null, `NSUUID` its UUID string (uppercase, from exactly 16 `NS.uuidbytes`) and `NSDateComponents` a one-line summary.
- A bytes value that holds a plist (binary or XML, NSKeyedArchiver or not — recognised by content) keeps its bytes as the value and gets a derived child row `decoded (plist)` / `decoded (NSKeyedArchiver)` with the decoded tree, down to any depth; when it can't be decoded, the child row says why. The Text tab writes such a value as `bytes` plus its `decoded (…)` form.
- NSKeyedArchiver archives (binary and XML) get object-graph counts in the Properties panel, taken from the archive as stored: `Root class` (the class of the object `$top`'s `root` points to), `Objects`, `Shared objects` (referenced by more than one UID; class definitions, which every instance of a class refers to, counted separately), `Unreachable objects` (no UID path from any `$top` key reaches them), `Missing references` (UIDs past the end of `$objects`) and `Top keys`; a resolved archive also `NSDate kept as stored`. Every row is shown, also when 0. The `$null` placeholder at index 0, which every nil reference points to, is not counted as shared or unreachable. Every archive also gets a **Stored archive** tab with the stored structure — also where the tree shows the same (XML, or resolving failed), so it is always in one place. The BLOB Inspector's **Plist / bplist** view (e.g. for a SQLite BLOB) shows the same tree, tabs and counts. Layout per Apple's open-source Foundation (swift-corelibs-foundation `NSKeyedArchiver.swift`, `CFPropertyList.c`).
- Binary plists have an embedded Show Hex pane on the trees that show the stored structure (**Decoded** when it isn't a resolved archive, and **Stored archive**): a row highlights its object's bytes, a dictionary entry its key too, and a clicked byte selects the row. Read from the file's own offset table and checked against the decoded value at every step; **Hex offsets** in the Properties panel says when that isn't possible.

Limitations
- Objects of classes other than those listed above keep their stored keys in the resolved tree (their class name in the Type column). A dictionary whose keys can't be Python dictionary keys, an `NSUUID` whose `NS.uuidbytes` aren't 16 bytes, and an `NSDate` whose `NS.time` is no date Python can represent (NaN, before 0001-01-01 or after 9999-12-31 in the proleptic Gregorian calendar — `NSDate.distantPast` is two days before that) stay as stored; the rest of the archive resolves. `NSDate kept as stored` counts those dates.
- When `$top` holds only `root`, the resolved tree is the root object. When it holds other keys too, or no `root`, the tree is `$top` itself with every key resolved under its name. An object referenced from several places appears in the resolved tree once per reference.
- An archive with `Missing references`, or with an object that reaches itself through its references (a cycle), is never resolved, wherever in `$objects` that is — resolving would fail partway if the tree reached it, or never end: `Format` and `Status` say so and the tree shows the stored object table. The BLOB Inspector's text says the same.
- An XML archive is resolved by writing it as a binary plist in memory (`{"CF$UID": n}` read as a UID, as CoreFoundation does); its Text and Stored archive tabs show the XML as stored.
- XML plists in UTF-16 or UTF-32 are read only when they carry a BOM and start with `<?xml` or `<plist` right after it.
- A compiled Core Data model (`.mom`) is recognised by its content — a keyed archive whose root object is an `NSManagedObjectModel`, whatever the name — and gets a **Core Data Model** tab (every entity property, every stored key of the selected row); the plist tabs stay. An optimized model (`.omo`, first bytes `momv2$sr`) opens in the Hex Viewer with a status that it is not decoded.
- UIDs in the Stored archive tab are not clickable; follow a reference by its `$objects` index.
- Parse failures fall back to Hex Viewer.

### XML
- Parses XML into the Tree Viewer.
- Flattens Android-style `<map>` structures for easier reading.
- An element's text up to its first child is its `@text`; the text between a child and the next is that child's `@tail`.
- Entity references are shown as written: a row `&name;` whose `@declared` holds the value the document's internal DTD subset declares (or says it isn't declared there). The BLOB Inspector's XML text keeps the references and the DOCTYPE with its declarations.

Limitations
- Not a validating parser; malformed XML shows an error record with the parser's message and location, plus an excerpt around the error position (labelled with its character range); the full content stays reachable via **Open as** → Text / Hex.
- External DTDs and external entities are not read.
- Inside attribute values, the XML library (libxml2) always replaces entity references with their declared text; there the replacement is shown.
- A document that goes past a limit of libxml2 (more than 256 levels of nesting, a text node over 10 MB) is not read; the status names that limit as the library's, not as malformed XML.
- Plist XML is handled by the plist parser instead.

### JSON
- Parses JSON into the Tree Viewer.

Limitations
- Assumes UTF-8 input; non-UTF encodings may show replacement characters.
- Parse errors show an error node in the Tree Viewer.
- JSON nested deeper than Crush can follow (Python's recursion limit, about 1,000 levels) is shown as text; the status says this is Crush's limit, not a defect of the file. The same holds wherever nesting reaches that limit in other formats (plist, NSKeyedArchiver, ABX, SEGB, Protobuf, C2PA): the reason says so instead of "parse failed" with Python's message.

### Protobuf (Explicit Only)
- Open via context menu: **Open as** → **Protobuf**.
- Performs a schema-less wire-format decode and displays it in the Protobuf Viewer. Every varint/fixed32/fixed64 scalar is shown with every plausible interpretation (unsigned/signed/zigzag-signed integer, bool, float/double, Unix/Chrome-WebKit timestamp), not just the raw wire value. A length-delimited field is decoded as a nested message when its bytes happen to parse as one, as a UTF-8 string when the decoded text is mostly printable, or as a hex preview otherwise.
- Deprecated group encoding (wire types 3/4) is skipped over rather than aborting the rest of the decode.

Limitations
- Length-delimited fields are tried as nested messages down to a depth of 100 (the default recursion limit of the official protobuf libraries); length-delimited fields at depth 100 are not tried and are shown as string/bytes, and a `Nesting` row says how many fields that affected. There is no entry-count cap.
- Schema-based decoding requires a `.proto` file or descriptor set.

### FlatBuffers (Explicit Only)
- Open via context menu: **Open as** → **FlatBuffers**; a table cell via **Open as new tab** → **FlatBuffers**; any bytes via the Blob Inspector. FlatBuffers has no reliable magic bytes; files with the `TFL3` (TensorFlow Lite) or `BFBS` (binary schema) file_identifier are named in the Properties panel's `Format (identified)` row.
- Schema-less decode: the root offset (plain and size-prefixed layout), each table's vtable and stored slots are decoded and validated against the buffer bounds and alignment (the FlatBuffers Verifier's checks). Every structurally consistent reading of a field is shown as a candidate: scalars of 1, 2, 4 and 8 bytes with their interpretations (timestamps as in the Protobuf viewer), offsets to strings, vectors (read with 1/2/4/8-byte elements, as offsets to strings or tables, a byte vector also as a nested FlatBuffer) and tables, 64-bit offsets, inline structs (every gap of 2 bytes or more). Offsets are followed with no depth limit.
- Bytes covered by no structure and no reading are listed as unreferenced ranges.
- Schema decode with a `.bfbs` (read directly) or a `.fbs` (compiled by the bundled `flatc`); every disagreement between schema and bytes is reported on its field.

Limitations
- Without a schema, a field's width and type are inferred from the gap to the next stored slot (heuristic; stated in the Properties panel); vector elements of sizes other than 1, 2, 4 or 8 bytes (structs) aren't listed as readings.
- A table or vector reached by more than one reading is decoded at the first; the others show a row to double-click to go there.
- A `.bfbs` written without `flatc --bfbs-builtins` doesn't record `bit_flags`, `nested_flatbuffer` or `flexbuffer` attributes: flag combinations then show as undeclared enum values, nested buffers as bytes. A `.fbs` loaded in Crush is compiled with them.
- `.fbs` schemas need the bundled `flatc` (portable builds; from source: `scripts/download_flatc_binaries.py`). Linux x86_64 and Windows use the official binaries; macOS and Linux aarch64 build it from source.
- FlexBuffers content isn't decoded; its bytes are shown with that note, and FlexBuffers data opened as FlatBuffers fails with the reason.

### Android Binary XML (ABX)
- Decodes ABX v1/v2 into a structured tree and reconstructed XML (ABX Viewer). As in the XML tree, the text between a child element and the next is that child's `@tail`.
- Files with more than one top-level element and no enclosing root (e.g. `settings_secure.xml`) are wrapped in a synthetic `<abx-root>` so they still parse into a tree, instead of failing on "extra content" errors.
- Raw XML-illegal control characters in decoded values (occasionally present in real `settings_secure.xml` data) are re-encoded visibly (`\xHH`) rather than breaking reconstruction or being silently dropped.

Limitations
- Best-effort decode; newer ABX variants may not parse. Every decoder warning is listed in the Properties panel.
- `ENTITY_REF`/`PROCESSING_INSTRUCTION`/`DOCDECL` tokens are not known to be emitted by Android's serializer; if encountered they are shown as a comment with a warning rather than reconstructed to exact original syntax.

### SEGB (Biome)
- Parses SEGB v1/v2 records into the Table Viewer.
- The Properties panel shows the file's Biome stream name (e.g. `Device.Wireless.Bluetooth`), derived from the file's own path rather than its payload — shown for any stream, including ones whose field-level meaning isn't otherwise decoded.
- Protobuf payloads decoded automatically: double fields in the plausible Cocoa-timestamp range get a `[possible Cocoa timestamp: ...]` hint alongside the raw number (same range check as the schema-less Protobuf Viewer — see Protobuf Viewer Limitations), nested messages expanded inline with a `[raw: N B: hex…]` hint alongside them (wire type 2 doesn't declare that the bytes really are a submessage — see Protobuf Viewer Limitations), repeated fields collected into arrays. Length-delimited fields that don't decode as UTF-8 or as a nested message are shown as a `<N B: hex…>` preview rather than being dropped. Full protobuf field number range (up to 2²⁹−1) is supported.
- A backing SQLite database is created on open, enabling SQL queries via the built-in editor with autocomplete. The `Payload` column holds human-readable rendered text; `Payload JSON` holds the same data as JSON for `json_extract` queries — floats are always stored as JSON numbers (never swapped for a date string) so comparisons stay type-consistent:
  - Single field: `json_extract("Payload JSON", '$.2')` → value of field 2
  - Nested field: `json_extract("Payload JSON", '$.6.1')` → sub-field 1 of field 6
  - Repeated field: `json_extract("Payload JSON", '$.9[0]')` → first occurrence of field 9
- Double-clicking a Payload cell always opens the raw protobuf bytes in the Blob Inspector, and **Copy cell** copies them as hex (the rendered text is what **Copy row** copies).
- The Table Viewer's embedded **Show Hex** pane is byte-precise here too: selecting a row highlights its exact on-disk bytes (v2's trailer entry included, even though it physically lives at the end of the file, separate from the row's own data), and selecting a specific column narrows the highlight further where that field maps to a distinct stored byte range (State, Timestamp/Creation, CRC Stored, Payload, and — for v2 — Trailer Offset/Entry End Offset).

Limitations
- Record parsing is best-effort. If a record can't be read, reading stops there and the `Parse warning` row says so, including that later records were not read.
- Payloads that cannot be decoded as protobuf are stored as raw bytes accessible via the Blob Inspector.
- The inline protobuf decode stops at the first field with an unsupported wire type (a deprecated group, or anything outside varint/fixed64/length-delimited/fixed32); the Payload text then ends with `[not decoded from byte N on]`, and a `Payload decoding` row counts the affected records.
- The inline rendering is schema-less and heuristic (marked by the `Payload rendering` row): valid UTF-8 is shown as text even where it could be a nested message, and 64/32-bit fields as double/float, never as integers. The exact bytes are always in the cell (Blob Inspector / **Open as** → Protobuf, which shows every candidate interpretation).

### ESE Database (JET Blue)
- Detects ESE (Extensible Storage Engine) databases by the file header signature `0x89ABCDEF` at offset 4 — e.g. `SRUDB.dat` (SRUM), `Windows.edb` (Windows Search up to Windows 10), `WebCacheV01.dat`, `ntds.dit`, Exchange `.edb`. A streaming file (`.stm`) shares the signature, and a damaged header can give a page size ESE doesn't use: such a file opens in the Hex Viewer with the reason under **Parse error**. The transaction logs, checkpoint and other files `esent.dll` writes beside a database (`.log`, `.chk`, `.jrs`, `.jfm`) don't carry the signature.
- Every table in the catalog (`MSysObjects`, system tables included) opens in the Table Viewer, each row with its **Record state** and the **Page** it is stored on in front of the table's own columns. **Live** is a normal record; **Deleted** is a record ESE has flagged deleted in the B+-tree but not yet removed from the page.
- Values are decoded by each column's declared type and codepage from the catalog: integers, floats, Currency, GUID, Bit, Binary, Text (UTF-16 / Windows-1252 / ASCII / UTF-8 codepages) with its stored bytes kept with the cell (an application can store other text than its column declares: UTF-8 XML in a column declared UTF-16 reads as CJK-looking text, and the stored bytes show what it is), and DateTime as an OLE Automation date (days since 1899-12-30) shown as ISO text, with the 8 stored bytes kept with the cell. A text, GUID or DateTime cell shows and copies (**Copy cell**) its decoded text; **Inspect Cell**, **Open in Hex** and **Export…** give its stored bytes. Multi-valued columns are lists, shown as the decoded values. Long values stored in the separate long-value tree are reassembled from their chunks, each found by searching that tree for its key when its record is read (the tree is not loaded whole); compressed values and chunks are decompressed (7-bit ASCII/Unicode, Xpress (plain LZ77) and LZ4 — current Windows uses LZ4).
- A **[Schema]** table lists every column of every table with its ESE type, codepage and flags; columns a table takes from a template table are marked.
- The first 10,000 rows of each table are shown (a table that has more is named under **Row limit**); every row is also in a temporary SQLite copy for SQL queries and loading more. The CSV export of such a table reads every row from the database file again, decoded as the shown ones.
- The catalog tables `MSysObjects` and `MSysObjectsShadow` store the same record offset for each of their own fixed columns; they are read with the layout the catalog is read with instead.
- The table has an embedded **Show Hex** pane over the database file itself (not the SQLite copy): selecting a row highlights its record's node and the node's tag at the end of the page, and selecting a cell highlights the bytes that store that value: a fixed or variable column's own bytes, a tagged column's value with its header byte, and for a long value its reference in the record plus its root and every chunk in the long-value tree, whichever pages they are on. **Record state** highlights the two bytes holding the node's flags (the deleted flag among them). A NULL or empty value points at its null bit's byte or its offset entry; a value the record doesn't store (a catalog default, a column added after the record was written) and **Page** highlight the row only. Clicking a byte of a record, or of a long value's root or chunk in the long-value tree, selects its row and cell.
- The Properties panel shows the format version, page size, database state, creation time and record counts. A database in **dirty shutdown** state says so: changes may still be only in its transaction logs.
- Text that ends in an incomplete character (an odd-sized fixed Unicode column, or text cut at a byte limit inside a UTF-16 surrogate pair, as Windows Search does with `System_Search_AutoSummary`) is shown up to that character with all stored bytes kept, and listed under **Partly decoded**. Text with invalid bytes anywhere else, and UTF-16 text of an odd length outside a fixed column, is shown as raw bytes under **Not decoded**.
- A value, record or page that can't be read is listed with the reason and the rest of the database is still shown: a malformed multi-value list or an infinite DateTime under **Not decoded**, a record or page (with the pages below a branch page) under **Parse warning**, long-value tree pages included.
- Decoding is written against Microsoft's open-source ESE engine and the libyal/libesedb format documentation, and checked against databases written by Windows' own `esent.dll`.

Limitations
- Transaction logs (`.log`) are not replayed: for a dirty database, what is only in the logs is not shown.
- A table with more columns than SQLite allows (2,000 by default) can't go into the SQL copy; the Properties panel names it under **SQL**, and only its first 10,000 rows are shown (the CSV export still writes every row).
- Page checksums are not verified.
- Records ESE has already removed from a page (after a deleted record was cleaned up, or space reused) are not carved from free space.
- Not decoded (the raw bytes are shown and the reason is listed under **Not decoded**): encrypted values, the Xpress9/Xpress10 compression schemes (Exchange), codepages other than the four above. The pre-Windows XP SP3 tagged-column format (format revision below 9) is not supported: such a database is read with the current layout and says so under **Status**.
- DateTime columns are shown as OLE Automation dates as the type declares; an application that stores a FILETIME or another epoch in a DateTime, LongLong or Binary column needs **Decode column as timestamp**. Times in the file header are the writing system's local time.
- Tested on databases from current Windows 11 (format 0x620, revision 0x12c) with 8 KiB and 32 KiB pages; older revisions follow the same documented layout but have no fixture yet. An opt-in test (`crush/tests/test_ese_corpus.py`, run when `CRUSH_TEST_CORPUS` points at a corpus root, or `CRUSH_ESE_CORPUS` at its ESE folder, kept outside the repository) compares the records of every table with a reference tool's counts for real-world databases (revisions 0x14, 0x6e and 0xb4, 4 to 32 KiB pages, dirty databases).
- Show Hex: query results and the [Schema] table have no byte location.

### LevelDB
- Parses LevelDB directories (`.ldb`/`.log`/`.sst` data files, `MANIFEST-*`, `CURRENT`, `LOG`) into a dedicated LevelDB Viewer.
- Every record's key state is classified as **Live**, **Deleted**, or **Unknown** from the underlying key-value log — LevelDB marks a deleted key with a tombstone rather than erasing bytes immediately, so a deleted key's last value stays readable until compaction actually reclaims the space. The Records tab lists all states together with an All/Live/Deleted/Unknown filter and full-text search across key/value; the Files tab breaks out per-file Live/Deleted/Unknown counts.
- Parses every `MANIFEST-*` file present (not just the current one) into an Overview tab, plus `CURRENT` and the full `LOG`/`LOG.old` content in their own tabs. A MANIFEST read only up to an error carries a `Status` entry; files that exist but can't be read or parsed whole, or hold records whose stored checksum doesn't match, are listed under **Read problems** with the reason. Key ranges are shown in full.
- Record rows expose key and value as text and hex; selecting a row shows Key / Value / Internal Key in an embedded Hex Viewer.

Limitations
- Works on directories only, not single files.
- No record-count cap — all records are loaded into the UI's item model, so a very large store (millions of records) can be slow to open and memory-heavy.
- Deleted-state tracking only reflects what the on-disk files still contain a tombstone for; a delete marker that has itself already been compacted away leaves no trace either way.

### Chromium Disk Cache
- Reads both Chromium cache backends into the Chromium Disk Cache Viewer: **Simple** (one file per entry — `<hash>_0`, `_1`, `_s` — plus the backend marker `index` and `index-dir/the-real-index`) and **Blockfile** (`index`, `data_<n>` block files, `f_<hex>` external files). Written from the Chromium source (revision noted in `crush/parsers/chromium_cache_parser.py` and its sibling modules), not from a third-party reader.
- Recognised by content: a folder opens as a cache when it holds a file with the Simple entry magic, the Simple index magic or the Blockfile index magic — whatever the files are called (a Cronet `disk_cache/index` with the Simple magic is a Simple cache). A Simple entry file or `the-real-index` opened on its own is read on its own and says what it can't show without its folder; so does the `index-dir` folder opened on its own (its index records are listed with *entry files not checked*, since the entry files lie in the folder above). Where the index lies in the opened folder itself, records still meet the entries there by key hash; only records without one are *entry files not checked*. A lone Blockfile `index` or `data_<n>` opens in the Hex Fallback, whose `Parser support` row says to open the folder. Blockfile addresses its own files by name (`data_<n>`, `f_<hex>`), as Chromium does; a file it addresses that isn't in the folder is named in the Overview's Status.
- Per entry: the key split into its parts (URL, top-frame and frame site of a partitioned key, credential and upload-id prefixes, subframe and cross-site navigation prefixes), request and response times, every response header, server IP and port, protocol (connection info, ALPN), TLS version and cipher suite, the certificate chain (subject, issuer, validity, fingerprints, SANs; each certificate can be opened as DER), the last-used time (Simple index or Blockfile rankings node), the Blockfile creation time and the entry state — normal, evicted, doomed (Blockfile's stored state; a Simple `todelete_…` file is doomed). Entries are linked to their index record by the SHA-1 of their key, read from the file, not by file name.
- How stream 0 is read follows from what the entry shows: an HTTP-cache key → `HttpResponseInfo` — since Chromium 95 `<credentials>/<upload id>/[_dk_…]<url>`, before that `[<upload id>/][_dk_…]<url>` (the upload id only for a request with an upload; the change is Chromium commit 54013f2a5d6c); a Code Cache key (`_key…`) → the Code Cache header (response time, code size); a SHA-256 key in a Code Cache folder → de-duplicated code data; a CacheStorage cache, identified by the parent folder's `index.txt` (a `CacheStorageIndex`) naming its folder → `CacheMetadata` with Chromium's schema. A key that is a URL alone is written both by the HTTP cache before Chromium 95 and by CacheStorage (its request URL): in a folder `index.txt` names it is CacheStorage; in a Blockfile cache it is the HTTP cache (CacheStorage creates Simple caches only); otherwise the kind is *HTTP cache or CacheStorage (heuristic)*, the URL column is filled (both readings agree the key is the URL), the Summary lists both candidates with why, and stream 0 is read as below. For such an entry whose stream 0 reads as `HttpResponseInfo`, the declared `Content-Encoding` is undone into a derived body labelled as a **candidate**: it holds under the HTTP-cache reading (bodies stored as transferred), not under the CacheStorage one (bodies stored decoded); the note says both. Where none of that applies (a Service Worker script cache keyed by number, a CacheStorage folder without `index.txt`, GPU/shader caches), every reading that is a complete, valid record — `HttpResponseInfo`, `CacheMetadata` — is shown and marked as a heuristic; with none, the entry says its content wasn't decoded.
- The Simple index's first record field is the last-used time for most cache types but the trailer prefetch size for `net::APP_CACHE` (CacheStorage, Service Worker scripts). It's read as a time when the entries' keys show an HTTP or Code Cache (a URL-alone key, where the HTTP cache is only a candidate, doesn't), as the prefetch size for a CacheStorage cache, and both ways — marked as a heuristic — otherwise (both columns filled, in Entries and in Orphans). A record whose packed entry size doesn't fit in 38 bits makes Chromium reject the whole index; all records are still shown, the record and the index's status say so.
- Body: the RAW bytes as stored are never altered. For an HTTP-cache entry, a body the cache stored zstd-compressed itself (a flag in the response info) and the declared `Content-Encoding` (gzip, deflate, br, zstd) are undone into a separate **derived** body, decoded as Chromium decodes it (one gzip, deflate or brotli stream; zstd frames in a row); when that fails, the reason is shown. Bytes after the end of a complete stream are ignored by Chromium: the body counts as complete, the note says how many bytes follow and where, and RAW keeps them. When the coded data ends early or breaks off (e.g. an entry marked `TRUNCATED`, a download that didn't finish), the derived body holds what decodes up to that point, marked **partial**, with how many bytes it covers and why it stops; nothing is derived when not a single byte decodes. A derived body stops at 512 MiB, Crush's limit (a few hundred bytes of brotli can declare gigabytes): it holds the first 512 MiB, is marked **partial**, and the note names the limit; **Decode completely** in the Body tab decodes the whole body behind the wait dialog. Bodies and streams open in a new tab, where the content picks the viewer (image, JSON, HTML/text, PDF, hex). Sparse data (Simple `_s` files, Blockfile child entries) is listed as the byte ranges it covers, with the gaps between them; for a Blockfile child that includes the partly written block its header keeps apart from the block bitmap, as Chromium counts it. A Blockfile child entry is part of its parent's data only when it passes the checks Chromium makes before reading it (the parent's sparse header, the child's `CHILD_ENTRY` flag, header size, signature and magic matching the parent, the parent's child bitmap marking it); children that don't are listed apart — with why and their blocks — and are not mixed into the body.
- Recovery: Simple index records whose entry file is gone are listed under **Orphans / Recovered** with hash, last-used time (or prefetch size) and size. Blockfile entries in the evicted or doomed state are entries like any other, with their state. Heuristic carving: a block that a 256-byte block file's allocation bitmap marks free, holding an entry record whose stored key hash is the SuperFastHash of its key, is listed as a heuristic recovery with what else holds (record self hash, rankings node pointing back). A key stored outside the record is read at the record's long key address; when that address can't be read, the record is still listed, marked as weak (its key hash isn't checked).
- Code Cache and GPU/shader content isn't decoded: the entry shows its key, time and RAW streams with the status *V8 bytecode – not decoded* or *Content not decoded*.
- Parsed in the background behind a "please wait" dialog when the folder holds more than 8 MiB; the entry table has no row cap, and an entry's details and body are read when it is selected.

Limitations
- CacheStorage keeps a response's headers but stores the body as the page received it (already decoded by the network stack): a `Content-Encoding` header there doesn't describe the stored bytes, so no derived body is made — the Body tab says so. The same holds for entries read as `HttpResponseInfo` only heuristically.
- Chromium overwrites a deleted Blockfile entry's blocks with zeros, so the carving finds records only where blocks were freed without that (e.g. after a crash).
- Signed certificate timestamps in the earlier response-info layout aren't decoded; reading that entry's response info stops there and says so.
- One index per format is read; a further one is named in the Overview's Status.

### MMKV (Explicit Only)
- Open via context menu: **Open as** → **MMKV** (or **MMKV (Encrypted)…** for an AES-encrypted store). MMKV has no magic bytes, so — unlike every other supported format — it cannot be auto-detected from file content at all; it is reachable only through this explicit action, same as Protobuf.
- Built on [abrignoni/mmkv-parser](https://github.com/abrignoni/mmkv-parser) (MIT), vendored unmodified under `crush/third_party/mmkv_parser/` — see the file's own header for the exact commit it was vendored from. Crush's own wrapper (`crush/parsers/mmkv_parser.py`) adapts the vendored reader's path-based API to Crush's VFS via temp files, and adds its own encryption-flag cross-check and value-container handling on top (see below); the on-disk format itself was independently re-verified against Tencent/MMKV's own pinned source (see CHANGELOG) rather than trusted from the reference reader's documentation alone.
- Every entry is shown in file order (Records tab), each tagged **Live** (the last write for that key), **Superseded** (an earlier write of a key later overwritten — MMKV is append-only between rewrites, so these remain physically present and readable until the next full rewrite), or **Removed** (the key's last write recorded a zero-length value, which is how MMKV represents a removal rather than actually erasing the entry).
- The companion `<name>.crc` meta file (found automatically next to the main file) is read for its version/sequence/CRC fields (Overview tab) and its AES vector; an all-zero vector means the store is not encrypted. A non-zero vector doesn't mean it is: MMKV writes one when it clears a store, encrypted or not, and nothing zeroes it again. So whether a store with a vector is encrypted is decided by reading it, with or without a key: a store whose recorded data walks cleanly to its last byte is plaintext, and Crush says the vector is non-zero (and that a supplied key was ignored). A store with a vector whose recorded data size is 0 — what clearing a store leaves — opens empty with its encryption shown as unknown, since there is nothing to tell it by. A store that doesn't read as plaintext is reported as encrypted or damaged, as the two can't be told apart without the key.
- A string-shaped value's on-disk container carries MMKV's own internal length-prefix varint ahead of the actual bytes (framing that tells a string apart from a bare scalar, since the format itself is otherwise untyped — see below). The hex pane and CSV export always show the complete, untouched container, prefix included — Crush never removes anything from what it calls raw. A separate, additional copy with that prefix stripped is used only for the right-click "Inspect Value…" action, so a value that's itself JSON/XML/etc. can actually be re-parsed as such instead of failing on a stray leading byte.
- Encrypted stores (AES-CFB, the mode MMKV uses) are supported via **MMKV (Encrypted)…**, given the key as either literal text or a hex string (the dialog asks explicitly rather than guessing from the text's shape, since a real passphrase could coincidentally look like valid hex) — AES-128 (MMKV's default) or AES-256 is also an explicit checkbox. A wrong key is detected structurally (the reference reader requires the decrypted region to walk cleanly to its last byte) and re-prompts rather than showing decrypted-looking garbage. A key supplied for a store that isn't encrypted (zero vector, no `.crc` at all, or a store that reads as plaintext) is ignored, and the parse metadata reports that instead of claiming decryption.
- Each entry's real on-disk byte span (key+value together, and the value container on its own) is computed independently of the vendored reader (which discards positions while walking) by re-deriving the same walk with its own helper functions reused directly, not duplicated. AES-CFB is a position-preserving stream cipher, so this works the same way for encrypted stores too — the file offset math doesn't change, only finding where entries end needs the decrypted bytes.

Limitations
- No usable `.crc` file next to the main file means encryption status and the header's recorded region size can't be cross-checked against the meta file's own copy — the Overview tab states this explicitly rather than silently assuming "not encrypted", and says whether the file is missing, unreadable, or too short.
- If entry byte offsets can't be re-derived, a `Hex offsets` row says so (Locate in Hex is then unavailable).
- A value's on-disk container is untyped (MMKV records the type in the calling app's code, not in the file) — a container that's exactly a length-prefixed string is shown as text, anything else as a varint scalar; this means a single zero byte (empty string, integer `0`, and boolean `false` are all encoded identically) cannot be told apart and is shown as an empty string. This is an inherent format limitation, not a decode failure.
- No record-count cap, same tradeoff as LevelDB above.

### Hive (Dart / Flutter)
- Reads Hive boxes of isar/hive 2.x and Hive CE with Crush's own reader (`crush/parsers/hive_format.py`), written from the Dart sources of hive 2.2.3 and hive_ce 2.26.5; the type-ID history was compared across hive_ce 2.3.0 to 2.21.0.
- Detected by content: the first frame must be complete, its CRC32 (seed 0) must match, and its key and value must read completely by their declared types. The file name and the `.hive` extension are not used. **Open as** → **Hive** reads any file as a box.
- Every frame in file order, tagged **Live**, **Overwritten** or **Deleted**. Reading follows Hive's own reader from offset 0; where Hive stops (frame past the end of the file, CRC mismatch, length below 8, fewer than 4 bytes left) or raises an error (unknown key type, key past the frame), Crush stops, says where and why, and what Hive does there (crash recovery truncates the file at that offset on the next open, or the box doesn't open). CRC-valid frames after that point are listed as **Recovered** (heuristic), never mixed into the live frames or their counts.
- Values decoded by their declared type ID: all built-in types of hive 2.2.3 and Hive CE (null, int, double, bool, String, Uint8List, typed and dynamic lists, Map, HiveList, sets, legacy DateTime, BigInt, DateTime with `isUtc`, Duration) and the 16-bit type-ID extension. DateTime is shown as the stored UTC instant plus the stored `isUtc` flag; both encodings (whole milliseconds, and milliseconds with microsecond fraction from hive_ce 2.21) read the same way.
- Custom (app-defined) types: the type ID and the declared ID are shown. A hive_generator-style reading (class fields by index, enum byte, ignored type without payload) is offered only when it accounts for the value up to the frame end, marked as a heuristic, with every reading that covers the same bytes. Otherwise the raw bytes and the reason are shown.
- Encrypted boxes via **Hive (Encrypted)…** with the 32-byte key as hex or base64: values are decrypted (AES-256-CBC, PKCS7 checked as Hive does); frames with an unseeded CRC (IsolatedHive in Hive CE 2.11 to 2.17) are accepted as Hive CE does. A wrong key re-prompts. Without a key, values whose length is a 16-byte IV plus whole AES blocks and that don't read by their type carry a note that they may be encrypted.

Limitations
- Encrypted boxes are not detected by double-click: their CRC is seeded with the key.
- Custom types have no schema in the file; their readings are heuristics. A value containing a custom type whose length can't be determined (no reading reaches the frame end) is not decoded; its raw bytes stay in the hex pane and CSV export.
- Hive 4 (development versions, boxes stored as Isar databases) is a different format and not read.
- The scan for recovered frames tries every offset after the stop; on a large damaged file this takes time (it runs behind the wait dialog).

### Realm Database
- Parses `.realm` files and opens them in the Realm Viewer.
- Extracts: file header metadata, schema/class list, top-ref comparison across header slots, and table/column data.
- Column decoding is spec-driven — each column's on-disk layout (Cluster/ClusterTree B+-tree, and each of Int/Bool/String/Binary/Timestamp/Float/Double/Decimal128/ObjectId/UUID/Link/LinkList/Set/Dictionary) is dispatched from its actual declared type, not guessed from the data's shape.
- Files at file format 9 and earlier (pre-Cluster, last written by realm-core ≤5.23.9 / realm-java up to 6.1.0) use a structurally different, older Table/Spec/per-column-B+tree layout — decoded via a separate dedicated path covering all old column types (Int, Bool, String, Binary, StringEnum, Table/Subtable, Mixed, OldDateTime, Timestamp, Float, Double, Link, LinkList, BackLink).
- Realm's "streaming form" (e.g. `Group::write()` output, or a Realm Studio file export — where the real top reference lives in a footer at the end of the file rather than the normal header slots) is also resolved automatically, regardless of file format.
- SQL queries run against a temporary SQLite representation of the data; the SQL editor supports autocomplete. Tables with Link/LinkList columns get a matching `v_<table>` view with those columns already resolved to the linked row's data.
- The Tables tab's embedded **Show Hex** pane highlights real bytes in the actual `.realm` file, not the temporary SQLite copy above — precomputed per cell while the file is decoded, for both the modern Cluster format and the legacy pre-Cluster layout.
- A **File Structure** tab shows the file's own physical array/reference-graph layout (file header, streaming-form footer where applicable, Group top array and its children, free list, and per-table Spec/row-storage), independent of the decoded Tables view, with the same Show Hex byte-provenance — selecting a structure item highlights its exact bytes and vice versa. Pre-Cluster tables' row storage (a separate top-level B+-tree per column, rather than one shared Cluster tree) is walked and shown the same way, under a "Column B+-Trees" branch instead of "ClusterTree".
- Double-clicking a Summary row navigates directly to that table.
- The Views tab resolves Link/LinkList columns to chosen columns of the linked table interactively, opened as a new tab (no SQL needed). A chosen target column that's itself a Link/LinkList can be expanded into its own checklist to resolve one hop further (capped at 8 hops, and a table already on the current chain is never offered again, guarding against a cyclic schema), so a multi-table chain resolves in one view instead of stopping after the first hop — unlike the `v_<table>` SQL views above, which stay single-hop by design since chaining those further is already straightforward by hand with `json_each()`. A resolved to-one Link column lands in its own named column per selected field (e.g. `messageAttributes.subject`, or `messageAttributes.spamInfo.category` for a further-nested link), so each field stays independently sortable/filterable; a to-many LinkList column still collapses into one combined text cell, since a variable-length list of targets can't become a fixed set of columns without multiplying rows. The opened tab is backed by a real temp SQLite file, so its own SQL box can further pick/reorder/filter columns for display or CSV export (`SELECT col_a, col_c FROM ...`) without touching the Views tab's configuration.
- BLOB column cells expose raw bytes in the Blob Inspector on double-click.
- Encrypted `.realm` files (Realm's built-in AES-256-CBC + HMAC-SHA224 per-page encryption) are supported when the 64-byte encryption key is known — right-click the file → **Open as** → **Realm DB (Encrypted)…**, enter the key as a hex string. This is a raw key the app itself generates and stores (e.g. Keychain/Keystore), not a password — there is no key-derivation step. Auto-detection on a normal double-click open is intentionally not attempted (a header that fails to decode is equally consistent with "encrypted" and "corrupt/non-standard", and content alone can't distinguish the two), so encrypted files are only recognized as `.realm` at all via their extension.

Limitations
- An encrypted file without a `.realm` extension cannot be identified as a Realm database at all — its content is ciphertext, indistinguishable from random bytes without the key, so there is no reliable content-based signal to fall back on the way there is for unencrypted files (the "T-DB" mnemonic).
- Dictionary<K,Mixed> columns are decoded — a per-row 2-slot array whose slots are independent BPlusTree roots for keys and values, paired by index position (dictionary.cpp), with the key's declared type read from the spec's `m_types` array rather than the colkey. Values are always Mixed, same decoder/limitations as Mixed columns below.
- Mixed and TypedLink values are decoded on their own or as a List/Set/Dictionary-value element. A Mixed value that itself holds a nested List/Set/Dictionary is expanded too (recursively, up to a depth cap that guards against a corrupt/malicious reference chain), with a nested Dictionary always treated as String-keyed since there is no Spec column to read a key type from in that case. Geospatial values (`type_Geospatial`) have no dedicated on-disk case in Realm Core's Mixed storage at all, so any occurrence falls through to a clearly labelled "unsupported type" marker rather than being silently dropped or shown as blank.
- Decimal128, ObjectId, UUID, Mixed, Float/Double, and Dictionary are all dispatched from the declared type same as every other column — none of them are guessed from shape. They are verified against hand-built synthetic test data matching the on-disk format spec (and, for Mixed's Decimal128 word order and UUID's byte order specifically, against the relevant Realm Core source directly) rather than a confirmed real-world sample of that type, since none has appeared in the files this parser has been tested against so far.
- On a corrupt or partially-overwritten file, if a Cluster leaf's own row-count slot can't be read, the row count is recovered by cross-checking the (still spec-defined) element counts of that leaf's column arrays instead — a corruption-recovery vote across redundant copies, not a guess on well-formed data. Affected tables are marked "(estimated — file corruption)" in the Schema tab and get a note in the Summary tab; this never happens on an intact file.
- When row/table data can't be extracted for a class (on either the pre-Cluster or modern path), the Properties panel's "Row data" field states the specific structural reason (e.g. a missing table-refs slot, an invalid Spec reference), not just that it failed.
- Parse failures fall back to Hex Viewer.

### Images
- Routes supported image formats to the Image Viewer: JPEG, PNG, GIF, BMP, WebP, TIFF, HEIC/HEIF/AVIF, JPEG XL, Apple ATX texture archives (`.atx`, magic `AAPL\r\n\x1a\n` — iOS PosterBoard/wallpaper assets), and Khronos KTX 1.1 textures (`.ktx`, magic `\xabKTX 11\xbb\r\n\x1a\n` — iOS app snapshots, Safari tab thumbnails and some Photos attachment previews). `.ktx` is used for both this container and Apple's ATX one; snapshots appear in either depending on the release, and Safari tab thumbnails were this container in every tested image.
- The Properties panel's `Format` row is taken from the file's signature bytes, not its extension; a file opened here by extension alone whose content matches no image signature says so.
- Extracts a focused set of EXIF metadata (camera, time, GPS, dimensions). An `EXIF` row always says what was found: present, not present, not checked for this format yet, not defined for this format (GIF, BMP, bare JPEG XL codestream), or why it couldn't be parsed. With several EXIF blocks it gives their number and the offset and state of the one shown; EXIF found only in a compressed JPEG XL `brob` box is reported as such; where a JPEG, PNG, WebP or JPEG XL file's structure ends early, it names the offset instead of "not present". Listed tags that are present but unreadable (value outside the EXIF data, undecoded type) are listed under `EXIF problems`; a rational with denominator 0 is shown as invalid, never as 0.
- An `XMP` row likewise always says whether an XMP packet was found, couldn't be parsed (with the XML parser's message), or has no closing tag, and how many packets there are when there is more than one.
- Files holding several frames/pages/images (animated GIF, multi-page TIFF, HEIC sequences, JPEG with an MPF second image) get a `Frames` row with the count; the viewer shows the first.
- Detects embedded C2PA (Content Credentials) manifests for JPEG, PNG, GIF, WebP, TIFF/BigTIFF, and HEIC/HEIF/AVIF, and box-form JPEG XL — generator software, actions and their software agent(s), IPTC Digital Source Type (AI-provenance signal, shown with its official IPTC name), ingredients (prior assets), and the claim signature's leaf certificate identity (Signed By/Cert Issuer/Cert Valid). A second, independent check reads the IPTC Digital Source Type directly from XMP (container-agnostic) for images with no C2PA manifest at all.
- The `C2PA` row says "Not present" only when the container's structure was read to its end without C2PA data. A structure that ends early is reported with the offset where the scan stopped; C2PA data found but not evaluated is listed with its offset under `C2PA scan notes`; more than one Manifest Store in a file is reported by offset, each store's rows numbered (`C2PA #1 …`).
- ATX is parsed as a chunked container (`HEAD`/`FILL`/`astc`/`LZFS` chunks); a raw ASTC 4x4 payload is decoded to an image, with width/height/depth/array layers/mipmap count/pixel format/texture UUID shown in the Properties panel. ASTC's Morton-order block layout has two plausible X/Y interpretations the format itself doesn't disambiguate — both are decoded and the one with smoother macro-tile boundaries is kept. The Properties panel's `Block order` row marks this as a heuristic and shows both candidates' seam scores. A raw payload of exactly one block per 4x4 pixels that is too short for the macro tiles is decoded in raster order; the `Block order` row says so with both sizes. A pixel-format pair the parser doesn't list is decoded as ASTC 4x4 when HEAD word 4 holds the Khronos GL internal format for ASTC 4x4 (`0x93B0`); the `Pixel format` row names that value.
- KTX 1.1 is parsed to the Khronos specification and decoded to an image for these pixel formats: ASTC at every block size (4x4 to 12x12, linear and sRGB; iOS snapshots and thumbnails are ASTC 4x4), ETC1, ETC2 and EAC, PVRTC 1 (2 and 4 bpp), BC1, BC3, BC4, BC5 and BC7, and uncompressed 8-bit RGBA, BGRA, RGB, BGR, luminance/alpha, luminance, red and alpha. Red-only data (R8, BC4, EAC R11) is shown in red, as OpenGL reads it; alpha-only data (A8) has no colour and is shown as greyscale, which the `Shown as` row in the Properties panel states. The Properties panel shows dimensions, depth, array layers, faces, mipmap count, pixel format, byte order and the key/value entries. iOS also writes an LZFSE-compressed variant, flagged by a `Compression_APPLE` key/value entry and carrying an `LZFS` marker ahead of the compressed block; that is decompressed before decoding. An app snapshot is the image the system captured when the app was last backgrounded, so a decoded snapshot can show what was on screen at that point.

Limitations
- EXIF coverage is not complete; only a subset of tags is shown.
- When a file holds more than one EXIF block, the Properties panel shows the first that isn't compressed; the `EXIF` row gives their number.
- JPEG XL: an `Exif` box inside a Brotli-compressed `brob` box is reported, not decompressed.
- PNG: a `zTXt`/`iTXt` text is shown up to 1 MiB decompressed; a longer one is cut and listed under `PNG text problems`.
- Only the first frame of a multi-frame file is displayed.
- Decoding depends on Qt image codecs installed on the system, with Pillow (plus pillow-heif / pillow-jxl-plugin) as fallback; when neither can decode a file, the viewer shows Pillow's reason.
- HEIF/HEIC/AVIF: the TIFF block's start offset inside the container's `exif` payload is located by pattern/offset heuristics (pillow-heif doesn't expose it directly) — on an HEIF variant whose prefix doesn't match, the `EXIF` row reports a parse failure.
- C2PA detection is structure parsing only: the claim signature's leaf certificate is read but never cryptographically verified against a trust store, and revocation is never checked (the Properties panel's `C2PA Signature` row states this explicitly). BMP, ATX, and KTX have no C2PA embedding defined by the spec at all, and a bare (box-less) JPEG XL codestream cannot carry a manifest either — all four are reported as such, not as "not present".
- ATX: only ASTC 4x4 payloads (raw `astc`/`ASTC` or `LZFS`-compressed) decode to an image; other pixel formats are parsed for metadata only, shown as text. For raw macro-tiled payloads the Morton-orientation choice is a heuristic (see above), not a documented Apple flag; only the chosen candidate is displayed. Raster order is derived from the payload size; the file does not record it.
- KTX: pixel formats outside the list above (e.g. BC2, BC6H, half-float, packed 16-bit or PVRTC 2) are parsed for metadata only, shown as text. Texture data the decoder rejects (e.g. PVRTC whose block counts aren't powers of two) is not decoded, and the decoder's reason is shown instead. Texture data shorter than the declared dimensions need is not decoded, and the reason is shown instead. ASTC decoding uses the linear profile for sRGB variants too, so their colours are not converted. KTX 2.0 is not read. Only the first mipmap level, array layer and face is decoded; a file declaring more than one is decoded to its first image with a warning.

### Media (Audio/Video)
- Routes supported media formats to the Media Viewer for playback. Audio: MP3, WAV, M4A, AAC, FLAC, OGG, Opus, WMA, AMR. Video: MP4, M4V, MOV, MKV, AVI, WebM, 3GP, 3G2.
- Detection is primarily by extension; OGG/Opus and AMR files renamed to another extension (e.g. a voice note saved as `.bin`) are still recognized by magic bytes (`OggS` / `#!AMR`).
- For OGG/Opus/AMR files specifically, codec, sample rate, channel count, duration, and embedded Vorbis/Opus comment tags (encoder, title, artist, album, date, comment, creation time) are extracted via PyAV and shown in the Properties panel — the encoder tag can reveal the originating app.
- Detects embedded C2PA (Content Credentials) manifests with the same rows and statuses as for images, in every container the C2PA spec 2.4 defines an embedding for, recognised by content: BMFF with an `ftyp` box of any brand (MP4, MOV, M4A, 3GP …; `uuid` box, box_purpose `manifest`, `original`, `update`), RIFF WAVE/AVI (`C2PA` chunk), an ID3v2.2–2.4 tag at the start of the file — MP3, FLAC with a prepended tag — (GEOB frame), and Ogg (dedicated logical bitstream). The XMP Digital Source Type is read as for images.

Limitations
- Detection for every other container (MP4/MOV/MKV/AVI/etc.) is extension-only; a renamed file with a mismatched extension is not recognized.
- Metadata extraction (codec/tags) only runs for OGG/Opus/AMR; for other containers a `Metadata` row says so.
- Metadata extraction requires PyAV; without it, or when PyAV can't read the file, the `Metadata` row says why.
- C2PA: native FLAC (starting with `fLaC`), Matroska/WebM, ASF and AMR have no embedding defined by the spec and are reported as such. MP3 without an ID3v2 tag and AAC in ADTS are not identified by content and are reported as not checked, as are RF64/BW64 WAV files (they start with `RF64`/`BW64`, not with the `RIFF` chunk the spec's RIFF embedding is defined for). An ID3v2.4 tag appended at the end of a file (footer `3DI`) is not searched. Bytes after the first RIFF chunk (e.g. the `AVIX` chunks of an AVI over 1 GB) are not scanned; a `C2PA scan notes` entry says how many. Compressed or encrypted ID3 frames are not decoded; a GEOB frame of that kind is listed under `C2PA scan notes`. The Ogg embedding is new in spec 2.4 and is read from the spec text alone (no published sample files to check against yet).
- Playback depends on system multimedia codecs; when playback fails, the viewer shows Qt Multimedia's error (and PyAV's, for OGG/Opus/AMR).

### PDF
- Renders pages as images (via `pypdfium2`) in a **Pages** tab, with prev/next navigation and zoom (also Ctrl+scroll wheel), alongside a **Text** tab with the text extracted via `pypdf`.
- Password-protected PDFs: right-click → **Open as** → **PDF (Encrypted)…**; a wrong password re-prompts instead of failing silently. A normal double-click never auto-prompts, since an encrypted PDF's content can't be told apart from a corrupt one from the header alone.
- Properties panel: PDF version, `/Info` fields, and separately XMP metadata (a mismatch between the two is itself a forensic signal). JavaScript presence (`/Names/JavaScript`, `/OpenAction`), signature form fields (`/AcroForm` `/FT /Sig`), and attachment count are always shown, even when none are found, so it's clear these were actually checked; a negative result names what was checked, and a check that fails says "could not be checked" with the reason instead of reporting absence. The same applies per revision in the History tab.
- Text extraction failures are listed per page (`Text extraction` row and above the Text tab), as is a PDF with no extractable text. If the revision chain can't be followed to its end, a `Revision chain` row says where and why it stopped.
- Embedded files get an **Attachments** tab — open one as a new tab (routed through the normal parser pipeline) or export to disk.
- **Revision history**: PDFs saved multiple times without a full rewrite (incremental updates, chained via each trailer's `/Prev` offset) get a **History** tab exposing every revision, including content, JavaScript, or attachments only present in an earlier revision and since removed from the current one. Sub-tabs: **Browse** (one revision at a time, full Pages/Text/Attachments; revisions with JavaScript/signatures/attachments are flagged with ⚠), **Text Diff** (line-level diff between any two revisions), and **Visual Diff** (pixel-level page comparison — catches a redaction box drawn *over* text, which a text diff can't see since the underlying content stream is untouched).

Limitations
- Without `pypdf`/`pypdfium2` installed, PDFs open in Hex Viewer with a note.
- Some PDFs have no extractable text (scanned or protected files) — the Pages tab still renders normally in that case, and the Text tab says there is no text.
- JavaScript detection only checks the two standard document-level locations, not every annotation/form-field's own `/AA` actions. Signature-field detection only checks top-level `/AcroForm` fields, not fields nested inside a `/Kids` hierarchy.
- Revision detection was validated against classic cross-reference tables; PDF 1.5+ cross-reference *streams* use the same `/Prev` mechanism through `pypdf`'s public API and aren't expected to need special handling, but weren't separately tested against a real-world sample.
- Visual Diff doesn't diff pages whose size differs between the two selected revisions (shows the newer one only, to avoid a misleading resize).
- The global/case-wide text search index only covers the first 4,000 characters of a PDF's extracted text; the Text tab itself always shows the complete extraction regardless of length.

### Log Files (Explicit Only)
- Open via context menu: **Multi-Log Studio → Open in Multi-Log Studio**.
- Detects JSON Lines, Android logcat, Syslog (RFC 3164), and generic timestamped/plain-text logs. Text logs have no format marker, so this is a heuristic: every candidate is scored against every line, the first to reach its threshold (JSON Lines ≥ 60 % of lines, logcat ≥ 50 %, Syslog ≥ 50 %, Generic ≥ 2 lines) is used, and the format label says "(heuristic)". The ⓘ next to a source shows all candidate scores, the rule, lines that didn't match, timestamp notes and encoding problems. **Format → Re-parse … as** overrides the choice.
- Syslog, generic and plain-text logs have no level field: the level is guessed from a keyword in the message and shown as "(guessed)".
- Timestamps show only what the log recorded: a time without a zone is shown as recorded with "(no zone)" and is never converted by **Display TZ**; a log without a year (Syslog RFC 3164, logcat) shows the year as `????`. Offsets in a timestamp (`+02:00`, `Z`) are applied.
- **Apple Unified Log** (`.tracev3` / `.logarchive`): parsed via the bundled Mandiant `unifiedlog_iterator` binary, invoked in CSV mode. Extracts timestamp, level, process, PID, subsystem, category, event type, and euid. `lossEvent` entries (buffer overflow gaps) are flagged as WARN. A message the binary couldn't fully resolve (e.g. a redacted/private string in a live-system export) comes back as `[partial] <raw message text>` rather than a blank field.
- **Send to → Peach**: right-click a `.logarchive` bundle, an iOS full-FS acquisition's `diagnostics/` folder, or any other file → **Send to → Peach** hands the source off to the sibling [peach-forensics](https://github.com/kalink0/peach-forensics) log viewer (tagging, Splunk-style search) via a one-shot CLI spawn — no IPC afterward, peach keeps running independently even after Crush closes. Offered for any file, not just recognized log formats — same as **Open in Multi-Log Studio**'s existing lack of pre-filtering, since peach's own TOML text-log configs live in its per-user data dir and aren't visible to Crush to check against; peach's manual sourcetype-confirm-before-Load step is the real gate. The peach binary is bundled the same way as `unifiedlog_iterator` (`scripts/download_peach_binaries.py` when running from source); **Tools → Peach → Binary Path…** overrides it with a different build, **Tools → Peach → Open Peach** launches an empty instance. Since peach has no IPC, correlating several sources in one session means sending them together — multi-select files in the tree (**Send to → Peach (N files)**) or right-click a plain folder (**Send to → Peach (Logs)…**, recursive discovery with a confirm checklist, same picker **Open Logs in Multi-Log Studio** uses).
- Multiple files can be loaded simultaneously into a shared, merged timeline.
- Custom formats can be defined via a named-group regex and a `strptime` timestamp format; profiles are saved to `~/.config/crush/log_profiles/`.

Limitations
- Not auto-detected by default; must be opened explicitly.
- Syslog (RFC 3164) and logcat record no year: those entries sort on a placeholder year, so their order against other sources is not meaningful. Zone-less times sort and filter as if they were UTC.
- Apple Unified Log parsing requires the platform `unifiedlog_iterator` binary (included in portable builds; run `scripts/download_unifiedlog_binaries.py` when running from source).
- Apple Unified Log support is effectively binary-`.tracev3`/`.logarchive`-only: the parser module also has code paths for `log show`'s own JSON/NDJSON/plain-text export styles, but nothing in the auto-detection or explicit-open flow calls them, so a `log show`-exported file is not recognized as Apple Unified Log at all — an NDJSON export in particular would likely get misdetected as generic JSON Lines instead, with unknown levels and garbled messages.
- Apple Unified Log: when a `.tracev3` is parsed without a matching boot record, `unifiedlog_iterator` outputs Unix-epoch-relative timestamps (landing near 1970) instead of real wall-clock time. Any entry timestamp before 2000-01-01 is therefore left blank in the Timestamp column rather than shown as a misleading date — but the excluded value is never discarded, only moved: it's kept in the entry's `extra["excluded_timestamp"]` field, visible in the detail panel, since a genuinely tampered/reset device clock would also produce a pre-2000 timestamp and that's evidence, not noise.

### Hex Fallback
- Any file without a matching parser opens in the Hex Viewer.
- The Properties panel's `Format (identified)` row always says whether the format database recognized the file (or why identification failed). If it did, the panel shows its name, category, platforms, forensic-relevance notes, every reference link, and how Crush supports it: not yet, via **Open as** (MMKV, Protobuf, FlatBuffers), as a browsable source (Open in New Window), as a LevelDB folder, as a Chromium Blockfile cache folder, in Multi-Log Studio, or — for formats detected from content — that this file's content didn't match the parser.

Limitations
- Raw bytes only; no structured decoding.

## Viewers (What They Do)

### Table Viewer
- Sortable grid, row filtering, SQL queries (`SELECT`, `WITH`, and `PRAGMA` only), CSV export.
- BLOB inspection and "Open as new tab" for embedded artifacts.
- For SQLite databases, the Summary view lists tables and computes row counts.
- For SQLite databases with a `-wal` companion: a **WAL Frames** tab (full frame inventory, double-click for raw page bytes) and, per table, a **Show WAL history** toggle that injects Superseded/Uncommitted/WAL-slack rows into the grid — see SQLite Database above.
- For SQLite databases: **Freelist Recovery**, **Freeblocks**, **Unallocated Space**, and **File Structure** tabs expose the physical file layout and carve leftover/deleted data — see SQLite Database above.

Limitations
- Read-only; write queries are blocked.
- Large datasets are capped by parser limits (e.g., SQLite and ESE: 10,000 rows per table without SQL). The CSV export is not: it writes every row, BLOBs complete as Base64.

### Tree Viewer
- Hierarchical view for plist/XML/JSON structures with search and copy.
- The Value field below the tree shows the whole value, a blob as its bytes in hex (its cell only says `<BLOB n B>`); Copy value copies the same. The Protobuf, FlatBuffers, MMKV, Hive and Analyzer result views' Value fields also hold the whole value.
- Rows below the top level are built the first time their parent is expanded. On opening, the first two levels are expanded as long as that shows at most 1,000 rows (checked a whole level at a time); a larger structure opens collapsed, every row still one click away. The search covers the whole structure, including rows not built yet.
- A plist, XML or JSON file over 8 MiB is parsed in the background behind a "please wait" dialog.

Limitations
- Read-only; no inline editing or advanced type casting.
- The top-level rows are always built when the file opens: a structure with hundreds of thousands of top-level entries (e.g. a JSON export that is one large array) takes several seconds to show.
- Expand All, and a search that matches most rows (e.g. a single letter), build every matching row at once: on a very large structure (over a million rows) that takes tens of seconds, during which the window doesn't respond.
- Selecting a very large value fills the Value field with all of it, on the UI thread: a 1 MiB blob takes about half a second, a 10 MiB blob several seconds.

### Text Viewer
- Line numbers, search, and lightweight syntax highlighting.
- Auto-detects common encodings (UTF-8 and common UTF-16 variants).

Limitations
- Non-UTF encodings may show replacement characters.
- Highlighting is heuristic, not a full parser.

### Hex Viewer
- Paged hex + ASCII view, hex and ASCII search, copy options.

Limitations
- Read-only; no edit mode.
- Copy is page-based, not entire file bytes.

### Image Viewer
- Fit-to-window scaling, zoom, magnifier.
- Rotate left/right (90° steps); the rotated pixmap is cached per angle.

Limitations
- No crop/export controls in the viewer.

### Media Viewer
- Playback with scrub and time display.

Limitations
- Dependent on OS/Qt codec support.

### ABX Viewer
- Split view with parsed tree and reconstructed XML.
- The XML pane is pretty-printed (indented, multi-line) and includes a Ctrl+F search bar (regex/case options, hit navigation) shared with the generic Text/XML viewer.
- The tree has an embedded **Show Hex** pane over the file itself: an element highlights everything from its start tag to its end tag, its tag row the two tag tokens, an attribute (and a map entry's value attribute) its attribute token, and text its TEXT or CDATA tokens, including inside the entries a `<map>` lists by name. Clicking a byte selects the deepest row it belongs to.

Limitations
- XML reconstruction is best-effort.
- Show Hex: a file whose reconstructed XML can't be parsed has no tree, so no byte locations either; **Hex offsets** in the Properties panel says so, and if the decoded file and the reconstructed XML ever don't line up, it names the first node where they differ, or both node counts when one simply has more nodes. The synthetic `<abx-root>` around several top-level elements has none of its own, and a namespace declaration (`xmlns:…`) is not an attribute of the tree.

### LevelDB Viewer
- Tabbed view: **Overview** (parsed MANIFEST content), **Files** (per-`.ldb`/`.log`/`.sst` file stats, level, key range, Live/Deleted/Unknown counts), **Records** (all records with an All/Live/Deleted/Unknown filter and search), plus one tab each for `LOG`/`LOG.old` if present.
- Selecting a record shows its Key / Value / Internal Key bytes in an embedded Hex Viewer.

Limitations
- No pagination — very large record sets are all loaded at once (see LevelDB parser limitations above).

### Chromium Disk Cache Viewer
- Tabbed view: **Overview** (format and versions, cache kind, entry counts by state, the CacheStorage index, how the index field is read, the index or Blockfile index header, every file with its role, Status and Read problems), **Entries** (every entry; State filter, search, CSV export) and **Orphans / Recovered** (Simple index records without an entry file, Blockfile records from free blocks with their reason). A tab with nothing in it says why.
- Selecting a row reads that entry and shows: **Summary** (kind and what determined it, key parts, notes), **Structure** per file the entry is stored in (decoded fields as a tree next to the file's hex; selecting a field highlights its bytes), **Headers**, **Certificates**, **Body** (RAW, derived — marked partial where it is, with **Decode completely** where it stopped at Crush's limit —, sparse ranges, sparse children not in the body with why; open in a new tab) and **Streams** (each stream's RAW bytes).
- The table holds the parser's rows without copying them into Qt items, so 40,000+ entries open at once; sorting, search and the state filter stay quick on that many rows. A detail tab is built when it is first shown; an entry whose files exceed 8 MiB, and the CSV export, are read and written in the background behind a "please wait" dialog.

Limitations
- The structure tabs of a Blockfile entry show the whole `data_<n>` file in their hex view; on a large desktop cache that is a large file.

### MMKV Viewer
- Tabbed view: **Overview** (the `.crc` companion's version/sequence/CRC fields and whether the store is encrypted — yes, no or unknown, with the reason when its AES vector is non-zero but the store reads as plaintext or has no recorded data) and **Records** (every entry in file order, tagged Live/Superseded/Removed — see MMKV parser above).
- Records table columns: Index, Key, State, Type, Size, Value; Superseded/Removed rows are colour-coded. A search box and a Live/Superseded/Removed state filter narrow the list.
- Long values are truncated in the table cell (hex preview capped at 64 bytes, text preview capped at 256 characters) purely for render performance — the full value is always reachable via the Value field below the table, search, **Copy Value**, CSV export, and **Inspect Value…**, never actually discarded.

### Hive Viewer
- Tabbed view: **Overview** (counts by state, key use, where reading stopped and why), **Frames** (every frame in file order) and, when reading stopped early, **Recovered**.
- Frame columns: #, Offset, Length, State, Key type, Key, Value type, Value, Note. A frame's nested value (list elements, map entries, custom-type fields, alternative readings) opens as child rows, built when the row is first expanded.
- The hex pane shows the whole file: selecting a row highlights the frame, its key and its value; clicking a byte selects the row holding it, down to a single field. For an encrypted box a nested value's row highlights the whole stored (encrypted) value.
- Live/Overwritten/Deleted filter, search, CSV export (with CRC seed, stored value bytes and decrypted value bytes as hex), **Inspect Value…**, **Copy Key**, **Copy Value**, **Copy Stored Value Bytes (hex)**.
- Rows stay in file order; the columns are not sortable.
- **Inspect Value…** opens the value's raw bytes in the Blob Inspector. CSV export is also available.
- Selecting a row shows the real store file in the embedded hex pane below the table, with that entry's own on-disk bytes highlighted — real byte provenance in context, not just the entry's own bytes shown in isolation. Falls back to showing just the entry's own bytes when its on-disk span couldn't be computed.

Limitations
- No pagination — same tradeoff as the LevelDB Viewer above: a very large store is loaded into the table all at once.

### Multi-Log Studio
- Level toggles (ERROR / WARN / INFO / DEBUG / TRACE / UNKNOWN), free-text search (message, process, PID, subsystem, category), time-range filter with calendar pickers, and per-source visibility toggle.
- Sources are colour-coded; each appears as a chip in the source bar that toggles the source on/off.
- Background async loading: the tab opens immediately and rows stream in as they are parsed; files of any size are supported without blocking the UI.
- Column sorting runs in a background thread — the UI stays responsive during sort; a progress bar appears while sorting large datasets.
- Virtual model: no Qt item objects per cell — handles 200 k+ entries with low memory overhead.
- Custom format profiles: define a named-group regex (groups `timestamp`, `level`, `process`, `pid`, `message`; extras go to a side panel), a `strptime` string, an optional line-start regex for multiline events, and a level translation map. Live preview highlights each group in a distinct colour. Profiles are saved as JSON and reloaded on next start.
- Detail panel shows the raw original line(s) and any extra fields (e.g. `subsystem`, `category`, `event_type`, `euid`, `thread_id` for Apple Unified Log entries).
- Context menu: copy message, copy raw line, copy selection as TSV, filter by column value (pins an exact-match filter chip below the toolbar).
- **Column filter bar** — a persistent text-input row above the log table with one field per filterable column (Level, Process, PID, Subsystem, Category, Message); typing performs a live contains-match filter complementing the right-click exact-value filter.

Limitations
- Time filtering only applies to entries with a parsed timestamp.
- Multiline event grouping for custom formats requires an explicit line-start regex.

### Realm Viewer
- Tabbed view: **Header** (file metadata), **Schema** (class/table list, with Link/LinkList target tables shown), **Top Refs** (comparison across header slots), **File Structure** (physical array/reference-graph layout, with the embedded Show Hex byte-provenance pane), **Tables** (column data, also with Show Hex), **Views** (interactive Link/LinkList resolution), **Freed Data**, **Strings**, **Hex Preview**.

Limitations
- On a corrupt or partially overwritten file, a column's name may be unrecoverable and falls back to `col_0`, `col_1`, etc.

### Protobuf Viewer
- Schema-less decode in a tree view (field numbers, wire types, values).
- Wire type 2 (length-delimited) doesn't declare whether a payload is a nested message, a string, or opaque bytes — a field is rendered as a nested message when its bytes happen to parse as one, but a dimmed "raw bytes" hint is always shown alongside it, the same way numeric fields show every plausible interpretation, since a short blob can coincidentally be grammatically valid protobuf without actually being a submessage.
- Optional schema-based decode after loading a `.proto` file or descriptor set.
- The **Blob Inspector** (any BLOB field, not just files opened as Protobuf) offers the same schema-based decode: select **Protobuf (schema-less)** first, then a schema-loading toolbar appears above the content view.

Limitations
- Schema-based decoding depends on the `protobuf` Python library and a valid schema. Loading a raw `.proto` file (rather than a pre-compiled `.pb`/`.desc`/`.fds` descriptor set) additionally requires `grpcio-tools` to compile it first.

### FlatBuffers Viewer
- The Protobuf viewer's tree with Field / Value / Type / Offset columns: buffer, root offset and file_identifier bytes, each table with its vtable as stored, each field with its candidate readings (schema-less) or its schema name and value (schema decode); interpretations as dimmed child rows; a field's disagreement with the schema as an *issue* row.
- Child rows are built when their parent is opened, by the search or by a hex click; nothing is left out.
- Show Hex highlights a row's exact bytes, including the vtable slot and the offset field.
- Export (text / JSON) writes the buffer's bytes once as hex, then each row with its value or its byte range.

Limitations
- A search with a short text on a large buffer builds every matching row on the UI thread (wait cursor), as in the plist / XML tree.

## Known Gaps (Planned)

Format/viewer content gaps only — planned parsing or display work, not general app features (those get tracked as issues instead).

- Extended EXIF/metadata viewer.
- General XMP metadata (creation/editing history, software chain, beyond the IPTC Digital Source Type tag — see the Images section above) is not extracted for images or media.
- Embedded Show Hex byte-provenance is not yet extended to every viewer — done so far: Protobuf, FlatBuffers, SQLite Table (cells, WAL Frames, File Structure), SEGB/Biome, Realm (Tables, File Structure), ESE Database (Tables), MMKV, Hive (Frames, Recovered), ABX (Tree), Chromium Disk Cache (each entry's Structure tabs), and binary plists (the trees of the stored structure). Not yet covered: the resolved tree of an NSKeyedArchiver archive (it comes from a separate resolution pass, so each row needs to be traced back to the stored objects it was built from), and a plist embedded in a bytes value. Not planned for JSON, XML (XML plists included), or Multi-Log Studio/Log Viewer — their content is already plain readable text, so a byte-offset hex highlight adds nothing a text position wouldn't already show. Also not planned for the Blob Inspector (it only ever shows already-extracted, isolated blob bytes, never the source file's own bytes in context, which is the entire point of this feature) or LevelDB (real-world `.ldb`/`.sst` files are Snappy-compressed by default, and a compressed value's bytes only exist post-decompression, not as a byte range in the file — most records would get no real provenance either way).
