# SQLite decoder

Reads SQLite database files, write-ahead logs and rollback journals at the
byte level: records, b-tree pages, which page belongs to which table, the
record layout of each table, WAL frames and the WAL-index, the earlier
database states a WAL gives and database copies of them, the rollback
journal and the database after its rollback, the freelist and the cells
left on its pages, freeblocks, unallocated space, and the exact byte ranges
of a row. A command line lists them. Pure Python, standard library only.

## Source

Written from the SQLite file format documentation
(<https://www.sqlite.org/fileformat2.html>; section 4, "The Rollback
Journal", for the journal) and the WAL-index format documentation
(<https://www.sqlite.org/walformat.html>). The WAL-index header checks
follow SQLite's `walIndexTryHdr()` / `walIndexReadHdr()`; the journal's
segment offsets and checksum follow SQLite's `pager.c`
(`journalHdrOffset()`, `pager_cksum()`).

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
- **State list and state copies**: `list_states()` lists, newest first, the
  state with the uncommitted frames (if the log ends with frames after its
  last commit), the current state, the state after each earlier committed
  transaction and the database file before the WAL. A state is unavailable,
  with a status: an earlier committed state or the database before the WAL
  when no usable `-shm` says what a checkpoint overwrote (the uncommitted
  frames lie beyond every frame a checkpoint copies); any state when page 1
  or a page of the schema (sqlite_master's b-tree and the `sqlite_stat*`
  tables) is lost or absent, or when its size can't be known (page 1's
  database size, valid only while the change counter at offset 24 matches
  version-valid-for at offset 92 -- file format 1.3.7; a transaction's
  commit frame size, which must agree with it). For an encrypted database
  (SQLCipher) page 1 can't be read: a state is available only when no
  checkpoint overwrote any of its pages, its size is recorded (a commit
  frame's size, or the file's for the database before the WAL) and every
  page beyond the database file is in the WAL. `write_state_copy()` writes a state's pages 1..n as a database
  file; lost pages (a checkpoint overwrote them) and absent ones (in no
  file) are written as zeros. `StateCopy` says what of a copy can be read:
  a table whose b-tree or an index's b-tree on it (interior, leaf and
  overflow pages) reaches a lost or absent page is refused, with those
  pages; so is a query reading such a table, a virtual table (an eponymous
  one such as `dbstat` too: it may read any page), or a PRAGMA not in
  `PAGE_SAFE_PRAGMAS`. Page-safe PRAGMAs read only the schema or page 1's
  header: `table_info`, `table_xinfo`, `table_list`, `index_list`,
  `index_info`, `index_xinfo`, `foreign_key_list`, `user_version`,
  `application_id`, `schema_version`, `page_size`, `page_count`,
  `freelist_count`, `encoding` (also as `pragma_<name>` table-valued
  functions); page-safe functions: `json_each`, `json_tree`. The schema
  tables (`sqlite_master`, `sqlite_schema`, `sqlite_temp_master`,
  `sqlite_temp_schema`) are always readable. A query's reads are found
  while SQLite prepares it (`EXPLAIN` with an authorizer); `install_guard()`
  makes the connection refuse those reads whoever runs a statement. A copy
  with no lost or absent page refuses nothing.
- **Rollback journal**: the header (magic `d9 d5 05 f9 20 a1 63 d7`, record
  count -- `0xFFFFFFFF`: read until the next header or the end --, checksum
  nonce, the database size before the transaction, sector size, page
  size), padded to the sector size; a page size that isn't a power of two
  from 512 to 65536 isn't a header. Then page records: page number, the
  page's content before the transaction, checksum. The checksum is the
  nonce plus every 200th byte of the page, counted from the end (`pager.c`
  `pager_cksum()`); it covers the page content, not the page number. A
  journal may hold several segments: the next header starts at the next
  multiple of the sector size after the previous records. A segment is
  fully valid when it has records, every checksum matches and, with a
  record count, exactly that many were read; the journal is mergeable when
  every segment is. The bytes after the last record are kept, not decoded.
  `build_journal_page_overlay()` gives each journaled page's earliest image
  (what rolling all the way back restores), only for a mergeable journal.
  `reconstruct_post_rollback_image()` builds the database after the
  rollback in memory: the database bytes, then the committed WAL pages (if
  given), then the journal's pages, truncated to the size before the
  transaction; the header's WAL version bytes (18/19) are set to rollback
  mode and its database size (offset 28) to the image's pages. `None` --
  never a partial image -- when the journal isn't mergeable, its page size
  isn't the database's, or a record names a page beyond the size before
  the transaction. `extract_journal_rows()` reads each page record as a
  database page: live cells (table leaf) or index cells (record order),
  freeblocks and unallocated space, each with its offset in the journal
  file. Page 1's records (journal page number 1) are read with the b-tree
  header at byte 100, as in a database.
- **Page 1**: the b-tree header of page 1 starts at byte 100, after the
  database header (file format 1.6); on every other page at byte 0. Every
  function here that reads a b-tree header takes the page number and reads
  it there: page decoding, b-tree walks, freeblocks, unallocated space, the
  rollback journal's page records, state copies (`get_btree_page_type()`
  too; `get_page_type()` returns byte 0 of the bytes it is given, whatever
  the page). Offsets inside a page
  (cell pointers, freeblock pointers, the cell content area) count from the
  start of the page, on page 1 too. Page 1 is `sqlite_master`'s root page:
  when it is a leaf, its freeblocks and unallocated space can hold the
  `sqlite_master` rows of dropped tables, indexes, views and triggers,
  with their `CREATE` texts.
- **Freelist**: the trunk chain from the database header (first trunk page
  at offset 32, page count at offset 36 -- file format 1.5): each trunk
  page holds the next trunk's number, a leaf count and the leaf page
  numbers. The walk stops, with a status, at a trunk page met twice, an
  unreadable trunk page, or once more pages are walked than the header
  counts (plus one); a leaf count larger than the page can hold is cut to
  what it holds, with a status; a leaf page met twice is skipped, with a
  status. A page's latest committed WAL version is read where the caller
  passes one, the header too. `carve_freelist_rows()` reads every freelist
  page that is still a table-leaf page (rowid cells) or an index page, leaf
  or interior (cells in record order: a WITHOUT ROWID table's rows or an
  index's entries; the page doesn't say which), with the b-tree header at
  byte 0 (page 1 is never on the freelist). An overflow chain is followed
  only through freelist leaf pages: any other page has been reused since,
  and a trunk page holds the freelist's own numbers; where the chain leaves
  them, the value is `"<OVERFLOW>"`. `freelist.summary` counts what every
  walked page held. Data is left only where `secure_delete` was off when
  the page was freed.
- **Freeblocks**: the chain of a page holding records (table leaf, index
  leaf, index interior) from the first-freeblock pointer at b-tree header
  offset 1; each freeblock is a 2-byte next pointer, a 2-byte size, and
  content. The chain stops, with a status, at a pointer whose 4-byte header
  lies beyond the page or a size below 4; a freeblock reaching past the
  page end is cut at the page end, with a status. A pointer met twice ends
  the chain. The content is returned as bytes: its first 4 bytes were the
  deleted cell's start, overwritten by the freeblock header, so it isn't
  decoded as a record.
- **Unallocated space**: on a page holding records, the bytes between the
  end of the cell pointer array (it follows the b-tree header: 8 bytes, 12
  on an index interior page, plus 2 bytes per cell) and the start of the
  cell content area (b-tree header offset 5; 0 means 65536). Returned as
  bytes when any is non-zero; a content-area start beyond the page is a
  status. No claim is made about what the bytes are.
- **Database scans**: `scan_database_freeblocks()` and
  `scan_database_unallocated()` read every full page of a database file (a
  page's WAL version where the caller passes one), live and freelist pages
  alike; an unreadable file, a read error and a short last page are
  statuses.
- **Byte ranges**: a row's (and a column's) ranges in the file its page
  currently lives in (`"base"`: the database file, `"wal"`: the -wal file),
  and back from an offset to the row and column. `None` where a row can't
  be resolved, never a nearby row.

## The caller opens the database

`build_page_table_map()`, `read_table_layouts()`,
`without_rowid_tables()` and `carve_targets()` read the schema through a
`sqlite3.Connection` the caller opened; so do `StateCopy.query_refusals()` and
`install_guard()`, on the caller's connection to a state copy. The package
never opens a database through sqlite3 itself: how evidence is opened (on a
copy, read-only, with a SQLCipher key) is the caller's decision. Database
files, state copies, the freelist's and the scans' database files are read
directly (opened `rb`) only to read pages. The one connection the package opens is an empty
in-memory database, to let SQLite parse an earlier state's `CREATE TABLE`
texts.

The package writes one file: `write_state_copy()` writes the state copy to
the path the caller gives, nothing else and nowhere else. The rollback
journal is read from bytes the caller passes; `reconstruct_post_rollback_image()`
returns the image as bytes, for the caller to open in memory
(`sqlite3.Connection.deserialize()`) -- never as a file next to the
evidence, where SQLite would find the journal and roll back against it.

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
- State copies: `list_states()` -> `StateEntry` (`kind`, `end_frame`, `tx`,
  `unavailable`, `page_count`, `lost`, `absent`, `label()`, `title()`,
  `file_tag()`), `write_state_copy()`, `StateCopy` (`complete`,
  `table_refusals()`, `query_refusals()`, `install_guard()`),
  `PAGE_SAFE_PRAGMAS`.
- Rollback journal: `parse_rollback_journal()` -> `JournalParseResult`
  (`segments` of `JournalSegment` with `JournalHeader` and
  `JournalPageRecord`s, `trailing_data`, `trailing_offset`, `page_size`,
  `mergeable`, `error`), `build_journal_page_overlay()`,
  `reconstruct_post_rollback_image()`, `read_db_header_page_size()`,
  `extract_journal_rows()` -> `JournalRow`, `JOURNAL_MAGIC`.
- Freelist: `walk_freelist_pages()` -> `{"page", "kind"}` (`"trunk"` /
  `"leaf"`), `carve_freelist_rows()` -> `{"page", "kind", "btree", "rows"}`
  (`btree`: `"table"` / `"index"`; rows: `(rowid or None, values)`),
  `read_raw_page()`; the heuristic origin of a carved cell:
  `carve_targets()` -> `CarveTarget` (`name`, `kind`, `fields`,
  `affinities`, `table`, `issue`, `btree`), `candidate_tiers()`,
  `unmatched_targets()`, `column_affinity()`, `value_matches_affinity()`,
  `target_columns()`, `cell_as_target()`.
- Freeblocks and unallocated space: `extract_freeblocks()`,
  `scan_database_freeblocks()`, `extract_unallocated_space()`,
  `scan_database_unallocated()`, `iter_database_pages()`,
  `RECORD_PAGE_TYPES`. `extract_freeblocks()` and
  `extract_unallocated_space()` take the page number: page 1's b-tree
  header is read at byte 100.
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
`ListedCell.issue`, `WalCheckpoint.reason`, `StateEntry.unavailable`,
`JournalParseResult.error`, `CarveTarget.issue`, and the return values of
`wal_log_end()`, `WalCheckpoint.status()` / `header_values()`,
`placement_issue()`, `rows_not_mapped_issue()`, `StateEntry.label()` /
`title()`, `StateCopy.table_refusals()` / `query_refusals()` and
`unmatched_targets()`.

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

State list and state copies (`state.*`):

| Code | Params | Meaning |
|---|---|---|
| `state.label_current` | | label: the current state |
| `state.label_tx` | `tx` | label: after WAL transaction `tx` |
| `state.label_base` | | label: the database file before the WAL |
| `state.label_uncommitted` | | label: with the uncommitted frames |
| `state.title_tx` | `tx`, `frame` | title: after WAL transaction `tx`, with its commit frame (other states: their label) |
| `state.unavailable_no_shm` | | without a usable `-shm` it can't be known whether a checkpoint overwrote part of the state |
| `state.unavailable_checkpoint` | | a checkpoint overwrote page 1 or a page of the schema |
| `state.unavailable_absent` | | page 1 or a page of the schema is in no file |
| `state.unavailable_size` | | the state's size isn't known |
| `state.unavailable_size_mismatch` | | page 1's database size isn't the commit frame's |
| `state.unavailable_checkpoint_encrypted` | | encrypted: a checkpoint overwrote pages of the state |
| `state.unavailable_size_encrypted` | | encrypted: the state's size isn't recorded |
| `state.table_lost` | `table`, `pages` (ranges) | the table's (or an index's on it) b-tree reaches pages a checkpoint overwrote |
| `state.table_absent` | `table`, `pages` (ranges) | the same, pages in no file |
| `state.table_virtual` | `table` | a virtual table: it may read any page |
| `state.pragma_refused` | `pragma` | a PRAGMA that may read any page |

Rollback journal (`journal.*`):

| Code | Params | Meaning |
|---|---|---|
| `journal.no_valid_header` | | no journal header at the start of the bytes: no segment |

Database scans (`scan.*`):

| Code | Params | Meaning |
|---|---|---|
| `scan.file_unreadable` | detail | the database file can't be read (scans, freelist) |
| `scan.page_short` | `page`, `size`, `page_size` | the page is shorter than the page size: not read |
| `scan.read_stopped` | `page`, detail | a read error stopped the scan at this page |

Freelist (`freelist.*`):

| Code | Params | Meaning |
|---|---|---|
| `freelist.header_unreadable` | | page 1 (the database header) can't be read |
| `freelist.none` | | the header records no freelist (first trunk page or page count 0) |
| `freelist.trunk_unreadable` | `page` | a trunk page can't be read: the walk stops |
| `freelist.cycle` | `page` | a page met twice: a trunk ends the walk, a leaf is skipped |
| `freelist.over_count` | `declared` | more pages than the header counts (plus one): the walk stops |
| `freelist.leaf_count_clamped` | `page`, `declared`, `fits` | the trunk's leaf count exceeds what the page holds: cut to `fits` |
| `freelist.summary` | `pages`, `trunks`, `leaves`, `carved`, `empty`, `not_leaf`, `unreadable` | what the walked pages held: cells carved, a b-tree page without cells, no table-leaf or index page, unreadable |
| `freelist.tables_not_matched` | `tables` | tables without a record layout: `candidate_tiers()` never names them |

Freeblocks (`freeblock.*`):

| Code | Params | Meaning |
|---|---|---|
| `freeblock.ptr_outside` | `page`, `offset` | a freeblock pointer whose 4-byte header lies beyond the page: the chain stops |
| `freeblock.too_small` | `page`, `offset`, `size` | a freeblock size below 4: the chain stops |
| `freeblock.overruns_page` | `page`, `offset`, `size`, `available` | the freeblock reaches past the page end: cut at the end |

Unallocated space (`unallocated.*`):

| Code | Params | Meaning |
|---|---|---|
| `unallocated.bad_content_start` | `page`, `start` | the cell content area starts beyond the page |

## Heuristics

Every value is decoded from the format or the declared schema. One result
is a heuristic, and it is named as one: which table or index a cell carved
from a freelist page came from. A freed page belongs to no b-tree any more,
so the page doesn't say. `candidate_tiers()` compares the cell with every
`carve_targets()` entry of the same b-tree kind (a table-leaf cell: rowid
tables; an index cell: WITHOUT ROWID tables and indexes) and returns every
match in two tiers, never one guess:

- *field count and storage classes*: the cell has as many fields as the
  target's record and every value's storage class is possible for its
  column's type affinity. The affinity is taken from the declared type by
  the rules of <https://www.sqlite.org/datatype3.html> (section 3.1). Only
  TEXT affinity rules a storage class out: numbers stored into a TEXT
  column become text, so an INTEGER or REAL value doesn't fit there. Every
  other affinity, and NULL, fits any value.
- *field count only*: the same number of fields, a storage class that
  doesn't fit.

Tables with the same field count are all named; a cell may come from a
table dropped since, which no target lists. Tables without a record layout
are never named (`freelist.tables_not_matched`). An index's fields that are
an expression (`<expression>`) and its stored rowid (`rowid`, INTEGER) are
compared like columns.

`wal_frame_tables()` gives a frame whose page an incomplete earlier state
doesn't reach the table its page has in the current map, and names that
frame in `from_current`: a marked fallback, never shown as the earlier
state's table.

## Command line

```
python -m crush.formats.sqlite DB COMMAND [--wal WAL] [--shm SHM] [--journal JOURNAL] [--json]
```

| Command | Output |
|---|---|
| `frames` | every WAL frame (number, page, offset, database size, commit, salts, transaction, status and reason), the log end, the WAL-index's checkpoint status, whether it is usable and its decoded header values |
| `states` | the state list (`list_states()`): tag, label, pages, lost and absent pages, why a state is unavailable |
| `state-copy --state TAG --out PATH` | writes the state with that tag (as `states` lists it) as a database file to PATH, then names its lost and absent pages, written as zeros |
| `journal` | the rollback journal's segments (header fields, whether fully valid), each page record (page, the byte range of its content, stored and computed checksum), the bytes after the last record, and every row `extract_journal_rows()` gives |
| `freelist` | the freelist pages, the carved cells and, per cell, the heuristic candidates in both tiers |
| `freeblocks`, `unallocated` | every freeblock / non-zero unallocated space, with page, page type, offset, size and bytes |

DB's `-wal`, `-shm` and `-journal` are the files named DB-wal, DB-shm and
DB-journal next to it, or the ones given. `freelist`, `freeblocks` and
`unallocated` read each page's latest committed WAL version when there is a
`-wal`, as Crush does. Without `--json` a listing on stdout and the
statuses on stderr; with `--json` everything as JSON on stdout: statuses as
`code` / `params` / `detail`, bytes as hex (a record value's bytes as
`{"bytes": hex}`, to tell them from text), ranges as `[start, end)`.
Nothing is left out: page record contents are given as their byte range in
the journal, where they are decoded into rows. Exit code 0 when the files
were read, also when a status says something is damaged; 1 when a file
can't be read, also a `-wal` or `-journal` the command needs that isn't
there; 2 for wrong arguments and what isn't supported: a database without
the SQLite header (an encrypted database -- SQLCipher -- or not a SQLite
database), a state that isn't there or isn't available (with its status),
an `--out` that exists or names DB or one of its `-wal`, `-shm`,
`-journal`.

The command line is a caller as described above, and opens nothing through
sqlite3 but a copy:

- It reads every file `rb`, the `-shm` first.
- For the freelist's candidates, which need the schema, it copies DB and
  its `-wal` into a new temporary directory, opens the copy read-only, and
  deletes the directory at the end. When the copy's schema can't be read,
  the candidates are not given and the error says why.
- It writes nothing next to DB, and nothing but the temporary directory and
  `state-copy`'s `--out`, which it never overwrites.

## Not covered

- Crush's views built on this package: the File Structure tree and the
  strings view.
- Encrypted databases (SQLCipher): their pages are ciphertext. The state
  list handles them (`encrypted`); nothing here decrypts a page, and the
  command line refuses them.
- The WAL-index's hash tables: only its header is read.
- The command line's `frames`, `freeblocks` and `unallocated` don't name
  the table of a frame's or a page's; `wal_frame_tables()` and
  `build_page_table_map()` give it to a caller with a connection.

## License

Apache-2.0.
