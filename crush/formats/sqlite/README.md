# SQLite decoder

Reads SQLite database files and write-ahead logs at the byte level: records,
b-tree pages, which page belongs to which table, the record layout of each
table, WAL frames and the WAL-index, the earlier database states a WAL
gives, and the exact byte ranges of a row. Pure Python, standard library
only.

## Source

Written from the SQLite file format documentation
(<https://www.sqlite.org/fileformat2.html>) and the WAL-index format
documentation (<https://www.sqlite.org/walformat.html>). The WAL-index
header checks follow SQLite's `walIndexTryHdr()` / `walIndexReadHdr()`.

## What is read, and how

- **Varint and record format**: the varint (1-9 bytes), the record header
  and every serial type. TEXT that isn't UTF-8 is returned as its stored
  bytes. A value whose bytes lie past the payload read is `"<OVERFLOW>"`
  (BLOB/TEXT) or `"<TRUNCATED>"` (numbers); reserved serial types 10 and 11
  are `None`.
- **Pages**: table-leaf pages (0x0D) and index pages, leaf (0x0A) and
  interior (0x02). Page 1's b-tree header starts at byte 100. The inline
  payload size follows the format's formulas; overflow chains are followed
  when the caller passes an `overflow_reader`, until the payload is
  complete, the chain breaks or a page repeats. Each cell's byte layout
  (`RowByteLayout`) keeps where its parts lie. A cell that can't be decoded
  is left out and counted (`page.cells_skipped`).
- **B-trees**: every page reachable from a table's root, through the
  left-child pointers of every interior cell and the right-most pointer. A
  rowid table's b-tree is a table b-tree, a WITHOUT ROWID table's an index
  b-tree; which one comes from the declared schema, not from the page type.
  Ordinary indexes are not in the page -> table map.
- **Record layout from the schema**: the declared columns and their order
  in the record (PRAGMA `table_xinfo`, `table_list`, `index_list`,
  `index_xinfo`). A WITHOUT ROWID table stores its PRIMARY KEY columns
  first (file format, sections 2.4 and 2.4.1); that order is checked
  against the PRIMARY KEY index. Tables with generated columns and WITHOUT
  ROWID tables whose order can't be settled get no layout, with a status.
- **WAL**: header, frames, salts and the cumulative checksum. The log
  SQLite reads is the valid frame prefix; every frame is classified as
  `Active`, `Superseded`, `Uncommitted`, `Invalid` (with the reason) or
  `WAL slack` (salts of an earlier WAL generation). A WAL whose header
  checksum or page size isn't valid is ignored as a whole, as SQLite does.
- **WAL-index (`-shm`)**: both header copies, `isInit`, version, header
  checksum, salts against the WAL, `nBackfill` <= `mxFrame`, `mxFrame` = the
  log's last commit frame. Usable only when every check holds; the decoded
  values are kept also when it isn't.
- **Page overlay**: each page's latest committed version from the WAL.
- **Earlier database states**: the database file before the WAL, the state
  after each committed transaction, the state with the uncommitted frames,
  and a state an overlay of pages gives (e.g. what a rollback journal
  restores). Pages a checkpoint overwrote (frames up to `nBackfill`) are
  marked lost for every earlier state. Each state's page -> table map is
  read from the files without sqlite3.
- **Byte ranges**: a row's (and a column's) ranges in the file its page
  currently lives in (`"base"`: the database file, `"wal"`: the -wal file),
  and back from an offset to the row and column. `None` where a row can't
  be resolved, never a nearby row.

## The caller opens the database

`build_page_table_map()`, `read_table_layouts()` and
`without_rowid_tables()` read the schema through a `sqlite3.Connection`
the caller opened. The package never opens a database through sqlite3
itself: how evidence is opened (on a copy, read-only, with a SQLCipher key)
is the caller's decision. Database files are read directly (opened `rb`)
only to read pages. The one connection the package opens is an empty
in-memory database, to let SQLite parse an earlier state's `CREATE TABLE`
texts.

Read the `-shm` with `read_wal_index()` before any connection opens the
database: SQLite's WAL-index recovery rewrites the `-shm`.

## API

```python
import sqlite3
from pathlib import Path
from crush.formats import sqlite as sq

db = Path("copy/app.db")
wal = Path("copy/app.db-wal").read_bytes()
checkpoint = sq.read_wal_index(Path("copy/app.db-shm").read_bytes(), wal)  # before connecting

conn = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
problems: list[sq.Status] = []
page_size = conn.execute("PRAGMA page_size").fetchone()[0]
page_map = sq.build_page_table_map(conn, wal, page_size, problems)
layouts = sq.read_table_layouts(conn, problems)

page_size_wal, frames = sq.classify_wal_frames(wal, problems)
tables_of_frames = sq.wal_frame_tables(db, wal, frames, page_size, page_map, problems, checkpoint)

found = sq.locate_cell(db, "messages", 42, 1, page_size, page_map, wal, layouts["messages"])
# found.file_kind ("base" / "wal"), found.row_ranges, found.column_ranges
```

- Pages: `parse_table_leaf_page()`, `parse_index_page()`,
  `get_btree_page_type()`, `get_page_type()`, `RowByteLayout`,
  `PAGE_TYPE_*`.
- B-trees and layouts: `build_page_table_map()`, `walk_btree()`,
  `without_rowid_tables()`, `read_table_layouts()` -> `TableRecordLayout`,
  `record_to_columns()`, `record_field_names()`, `decode_table_page()` ->
  `DecodedRow`, `list_page_cells()` -> `ListedCell` and a page state
  (`"rows"`, `PAGE_NO_RECORDS`, `PAGE_EMPTY`, `PAGE_INDEX_NOT_TABLE`),
  `placement_issue()`, `rows_not_mapped_issue()`.
- WAL: `classify_wal_frames()`, `wal_log_end()`, `read_wal_index()` ->
  `WalCheckpoint` (`usable`, `reason`, `mx_frame`, `n_backfill`,
  `n_backfill_attempted`, `big_endian`, `backfilled`, `status()`,
  `header_values()`), `build_wal_page_index()`, `build_wal_page_overlay()`.
- States: `WalStates` (`state(end_frame)` -> `DbState`, `close()`),
  `wal_frame_tables()`, `page_tables_of_state()`.
- Byte ranges: `locate_cell()` -> `CellRanges`, `locate_offset()` ->
  `(row key, column)`, `page_accessors()`, `row_ranges_from_layout()`,
  `column_ranges_from_layout()`. A WITHOUT ROWID table's row key is the
  tuple of its PRIMARY KEY values.

Functions that take `problems` append statuses to it; pass `None` to skip
them.

## Statuses

Every status is a `Status` (`status.py`): `code`, `params` (plain values,
or statuses), `detail` (a library message). Codes are stable; the decoder
never returns text meant for display. They sit in the `problems` lists, a
frame's `reason`, `TableRecordLayout.issue`, `DecodedRow.issue`,
`ListedCell.issue`, `WalCheckpoint.reason`, and the return values of
`wal_log_end()`, `WalCheckpoint.status()` / `header_values()`,
`placement_issue()` and `rows_not_mapped_issue()`.

WAL (`wal.*`):

| Code | Params | Meaning |
|---|---|---|
| `wal.header_checksum_mismatch` | | the WAL header's checksum doesn't match: SQLite ignores the whole WAL |
| `wal.header_page_size_invalid` | `page_size` | the header's page size isn't a power of two from 512 to 65536: SQLite ignores the whole WAL |
| `wal.frame_checksum_mismatch` | | this frame's checksum doesn't match (frame `reason`) |
| `wal.frame_after_checksum_mismatch` | `frame` | outside the log: an earlier frame's checksum doesn't match |
| `wal.frame_after_salt_mismatch` | `frame` | outside the log: an earlier frame's salts don't match |
| `wal.frame_after_header_mismatch` | | outside the log: the header isn't valid |
| `wal.log_end_salt` | `frame` | the log ends at this frame (salts) |
| `wal.log_end_checksum` | `frame` | the log ends at this frame (checksum) |
| `wal.log_end_header` | | the log ends before frame 1 (header not valid) |
| `wal.log_end_file` | | the log ends at the last full frame |
| `wal.shm_missing` | | no `-shm` |
| `wal.shm_too_short` | `size`, `needed` | the `-shm` is shorter than the WAL-index header |
| `wal.shm_copies_differ` | | the two header copies differ |
| `wal.shm_not_init` | | `isInit` not set |
| `wal.shm_version` | `version` | not version 3007000 |
| `wal.shm_checksum` | | the header checksum doesn't match |
| `wal.shm_other_generation` | | the salts aren't the WAL's: another WAL generation |
| `wal.shm_backfill_beyond` | `n_backfill`, `mx_frame` | `nBackfill` exceeds `mxFrame` |
| `wal.shm_mx_frame_mismatch` | `mx_frame`, `last_commit` | `mxFrame` isn't the log's last commit frame |
| `wal.shm_not_read` | | no WAL-index was read (inside `states_unverified`) |
| `wal.shm_header_values` | `mx_frame`, `n_backfill`, `attempted`, `order` | the decoded header values (`order`: `big-endian` / `little-endian`) |
| `wal.checkpoint_unknown` | `reason` (status) | which frames a checkpoint copied isn't known |
| `wal.checkpoint_frames` | `frames` | frames 1..`frames` are copied into the database file |
| `wal.checkpoint_none` | | no frame is copied into the database file |
| `wal.states_unverified` | `reason` (status) | earlier states are read as if nothing was checkpointed |
| `wal.table_map_failed` | detail | sqlite_master can't be read through the connection |
| `wal.table_map_no_file` | detail | the database file behind the connection can't be read |

B-trees, layouts, states (`btree.*`):

| Code | Params | Meaning |
|---|---|---|
| `btree.without_rowid_unknown` | detail | PRAGMA `table_list` isn't available (SQLite before 3.37): WITHOUT ROWID tables not known |
| `btree.without_rowid_unknown_state` | `states`, detail | an earlier state's schema can't be parsed |
| `btree.page_type_unexpected` | `page`, `type`, `table`, `kind` | a page of the table's b-tree has a type that doesn't belong to it |
| `btree.page_type_unexpected_state` | `page`, `type`, `table`, `kind`, `states` | the same, in earlier states |
| `btree.pages_lost_checkpoint_state` | `pages`, `states` | a checkpoint overwrote these pages of earlier states |
| `btree.layout_generated_columns` | `table` | the table has generated columns: no record layout |
| `btree.layout_unsettled` | `table` | the WITHOUT ROWID record order can't be settled |
| `btree.record_field_count` | `fields`, `stored`, `pk` | the record's field count doesn't fit the table |
| `btree.rows_not_mapped` | `page`, `count`, `table`, `reason` (status) | records of one page that can't be placed into the table's columns |
| `btree.state_wal_base` | | label: the database file before the WAL |
| `btree.state_wal_base_checkpointed` | `pages` | label: the same, with the pages a checkpoint overwrote |
| `btree.state_wal_tx` | `tx` | label: after WAL transaction `tx` |
| `btree.state_wal_txs` | `txs` | label: after WAL transactions `txs` (ranges) |
| `btree.state_wal_uncommitted` | `tx` | label: with the uncommitted frames of transaction `tx` |
| `btree.state_journal` | | label: as the rollback journal restores it |

`states` is a list of the state label statuses.

Pages (`page.*`):

| Code | Params | Meaning |
|---|---|---|
| `page.cells_skipped` | `page`, `count`, `total` | cells of the page that can't be decoded, left out |

## Heuristics

None. Every value is decoded from the format or the declared schema.
`wal_frame_tables()` gives a frame whose page an incomplete earlier state
doesn't reach the table its page has in the current map, and names that
frame in `from_current`: a marked fallback, never shown as the earlier
state's table.

## Not covered

The rollback journal, the freelist, freeblocks, unallocated space and the
file structure listing, and a command line.

## License

Apache-2.0.
