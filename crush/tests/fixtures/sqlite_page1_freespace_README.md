# sqlite_page1_freespace.tar.gz

SQLite databases whose page 1 -- the root page of `sqlite_master`, a table-leaf page whose b-tree
header starts at byte 100, after the database header -- holds the remains of two dropped tables:
one table's `sqlite_master` row in a freeblock, the other's in the unallocated space. Used by
`crush/tests/test_sqlite_format.py` and `test_sqlite_page1_freespace.py`.

Made with the sqlite3 command-line tool 3.46.1 (2024-08-13, Debian 13 package `sqlite3`)
by `generate_sqlite_page1_freespace.py`:

```
python crush/tests/fixtures/generate_sqlite_page1_freespace.py OUT_DIR
cp OUT_DIR/sqlite_page1_freespace.tar.gz crush/tests/fixtures/
```

Setup of both databases, in one sqlite3 process (autocommit): `page_size = 4096`,
`journal_mode = DELETE`, `secure_delete = OFF`; `CREATE TABLE` `keep_first (id INTEGER PRIMARY
KEY, a TEXT)`, `dropped_middle (id INTEGER PRIMARY KEY, secret_middle TEXT)`, `keep_last (id
INTEGER PRIMARY KEY, b TEXT)`, `dropped_tail (id INTEGER PRIMARY KEY, secret_tail TEXT)`, in this
order; one row each into `keep_first` and `keep_last`; `DROP TABLE dropped_middle`; `DROP TABLE
dropped_tail`.

SQLite adds cells from the end of a page towards its start and, when a deleted cell starts the
cell content area, moves the start of that area instead of making a freeblock (btree.c
`freeSpace()`). So on page 1 `dropped_middle`'s row is in a freeblock, and `dropped_tail`'s row
(the last one added) is in the unallocated space, after the two cell pointers the pointer array no
longer uses.

| File | State |
|---|---|
| `schema/dropped.db` | The database after the setup. Page 1: one freeblock holding `CREATE TABLE dropped_middle ...`; unallocated space (from byte 112) holding `CREATE TABLE dropped_tail ...`. |
| `journal/crash.db`, `-journal` | The setup, then in a second sqlite3 process: `secure_delete = OFF`, `cache_size = 10`; `BEGIN`; `user_version = 7` (page 1 is journaled); 300 rows `'filler-<i>'` repeated 50 times (i = 0..299) into `keep_first`; the process killed with SIGKILL before `COMMIT`. Hot journal, header stamped; its record of page 1 is page 1 as committed after the setup, with the same freeblock and unallocated space. |

The script checks each state before packing (page 1 read by hand from the file format) and stops
if a capture is not in it. Journal nonces are random, so regenerating gives different bytes (the
archive itself is packed reproducibly: fixed order, owner, mode and mtime). After regenerating,
update `checksums.json`.
