### IndexedDB Views

IndexedDB is the database browsers and WebViews give to web pages and web apps. Crush reads four storage backends of it and shows them all the same way:

| Backend | Opened in | Recognised by |
|---|---|---|
| Chromium (Chrome, Edge, Android WebView, Electron, …), LevelDB | [LevelDB Viewer](leveldb-viewer.md), as extra tabs | the comparator `idb_cmp1` its MANIFEST names |
| Chromium, SQLite (newer versions) | [SQLite / Database Viewer](sqlite-database-viewer.md), as generated views in the table dropdown | its schema |
| Firefox | SQLite / Database Viewer | its schema and `user_version` |
| WebKit (Safari, iOS and macOS WebViews) | SQLite / Database Viewer | its schema |

A database is recognised by its content, never by a file or folder name. A SQLite database is taken as IndexedDB only when every table of one backend's layout is there with exactly its columns. When only part of a layout is there, or the schema version is one Crush doesn't read, the database opens as plain SQLite and the Properties panel's **IndexedDB** row says what is missing, extra or not supported.

Every view lists every row it has, with no row limit. The list views (all but Databases) have a **Show** filter by state (each button with its count), **Search** across all columns and **Export CSV…** (the visible rows). Statuses are shown in words; a key, value or field that couldn't be decoded says why instead of staying empty.

**IndexedDB Databases (generated)** — a tree: database → object stores → indexes. Columns: Name, Kind, State, Version, Key path, Auto increment, Key generator (current number), Unique, Multi-entry, Id, Origin (as stored), Former names (earlier names a rename left behind), Stored facts and Status. Above the tree: the backend and the facts read from the store (e.g. its schema version).

**IndexedDB Records (generated)** — every stored version of every record:

| Column | Content |
|---|---|
| Database / Object store | Where the record belongs |
| Key / Key type | The record's key, decoded |
| Value | A summary of the decoded value |
| State | See *States* below |
| Source | Where the version is stored: file and offset, LevelDB sequence number and state, SQLite table and row, WAL frames, page |
| Raw key (hex) / Raw value (hex) | The bytes as stored |
| Status | Everything the analyst must know about this version (e.g. where decoding stopped) |

Selecting a record fills the tabs below:

| Tab | Content |
|---|---|
| **Value** | The value as a tree (objects, arrays, Maps, Sets, Dates, typed arrays, Blobs and Files, …) with each part's type, value and, where the format has them, wire tag and offset |
| **Raw value** | The stored value bytes, untouched |
| **Decompressed value (derived)** | The value after decompression (Snappy or zstd, as the backend stores it), labelled as derived; for a value that wasn't compressed it says so |
| **Raw key** | The stored key bytes |
| **Facts** | The record's location, statuses and the backend's own fields (e.g. the index values a Firefox record stores with it) |

Values are decoded from each browser's own serialization format: V8 with Blink's envelope (Chromium), SpiderMonkey's structured clone (Firefox) and WebKit's SerializedScriptValue. Right-click a record for **Inspect Raw Key…**, **Inspect Raw Value…** and, for a compressed value, **Inspect Decompressed Value…**, which open the [BLOB Inspector](blob-inspector.md) with the record's location as provenance.

**IndexedDB Index Entries (generated)** — every index entry: Database, Object store, Index, Index key, Primary key, Record (*present (same version)*, *stale (the record has another version)* or *absent from the current state*), State, Source, Raw key (hex) and Status.

**IndexedDB External Blobs (generated)** — every Blob and File a record refers to, and every other file in the blob folder: Database, Object store, Record key, Position, Type, MIME type, Size, File name, Last modified (UTC and as stored), Blob number, Handle token, Path, File (*found*, *not found*, *not available in this source*, *in the database*, …), File size, State and Source. A note above the list says whether the blob folder was found in the source, next to the opened item on disk (not part of the opened source), or not at all, and when no record refers to any blob. Double-click a row whose file was found, or whose bytes are held in the database, to open it in the viewer its content calls for.

**SQLite backends only:**

- **IndexedDB Freelist Candidates (generated)** — rows carved from freelist pages. A freed page doesn't say which table it belonged to, so each carved row is shown once for every IndexedDB table whose layout it fits, all marked *heuristic*, side by side. Selecting one shows its decoded value and its fields.
- **IndexedDB Freeblocks (generated)** — freed space in the pages of IndexedDB tables, raw (the freeblock's own header overwrote the start of the old row, so it isn't decoded). Double-click opens the bytes in the BLOB Inspector. The SQLite viewer's own **Freeblocks** view lists every freeblock of the file.

#### States

| State | Backend | Meaning |
|---|---|---|
| **current** | all | The version the browser reads now |
| **superseded** | LevelDB | An older version of the same key, still in a `.log` or table file |
| **deletion marker** | LevelDB | A delete record: the key was deleted at that point, no value |
| **WAL history (superseded / uncommitted / invalid frame, WAL slack)** | SQLite | A version that differs from the current one, found in the WAL frames of that status ([WAL forensic analysis](sqlite-database-viewer.md#wal-forensic-analysis)) |
| **active reference (no record)** | External Blobs | A blob reference whose record isn't held |

The IndexedDB views always show the database as it is now (and its history as listed above). While an earlier [database state of the WAL](sqlite-database-viewer.md#database-states-of-the-wal) is chosen in the SQLite viewer, they say so.
