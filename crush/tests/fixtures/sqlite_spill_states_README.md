# sqlite_spill_states.tar.gz

SQLite databases frozen in the middle of a transaction: dirty pages spilled to disk (rollback
journal synced and stamped, pages written to the database file, or WAL frames without a commit
frame), then the writing process killed before `COMMIT`. These are the files a crashed process
leaves behind. Used by `crush/tests/test_sqlite_journal.py`, `test_sqlite_strings.py`,
`test_table_viewer.py` (rollback journal) and `test_sqlite_wal_validity.py` (uncommitted WAL
tail).

Made with the sqlite3 command-line tool 3.46.1 (2024-08-13, Debian 13 package `sqlite3`)
by `generate_sqlite_spill_states.py`:

```
python crush/tests/fixtures/generate_sqlite_spill_states.py OUT_DIR
cp OUT_DIR/sqlite_spill_states.tar.gz crush/tests/fixtures/
```

Each scenario runs its setup in one sqlite3 process (autocommit, every statement its own
transaction), then the transaction in a second sqlite3 process (`wal_uncommitted`: everything in
one process). After the last statement of the transaction, the process is killed with SIGKILL;
the files are packed as they are on disk then. The script checks each state before packing and
stops if a capture is not in it.

| Folder | Setup (committed) | Transaction (killed before `COMMIT`) | State |
|---|---|---|---|
| `journal_4k/crash.db`, `-journal` | `page_size = 4096`, `journal_mode = DELETE`; `CREATE TABLE messages (id INTEGER PRIMARY KEY, body TEXT)`; row 1 `'before-crash'`; rows 2-401 `'pre-<i>'` repeated 50 times (i = 0..399). | `cache_size = 10`; `BEGIN`; row 1 set to `'during-crash-txn'`; `'-x'` appended to rows 2-401. | Hot journal, header stamped; it holds row 1's page with `'before-crash'`. The database file already holds `'during-crash-txn'`. |
| `journal_1k/crash.db`, `-journal` | As `journal_4k`, with `page_size = 1024` and `'pre-<i>'` repeated 20 times. | As `journal_4k`. | As `journal_4k`. |
| `journal_freeblock/crash.db`, `-journal` | `page_size = 4096`, `journal_mode = DELETE`, `secure_delete = OFF`; same table; rows `(1, 'will-be-deleted-then-crash')`, `(2, 'stays-alive')`; row 1 deleted (a freeblock on the only leaf page). | `secure_delete = OFF`, `cache_size = 10`; `BEGIN`; row 2 set to `'touched-during-crash'`; 300 rows `'filler-<i>'` repeated 50 times (i = 0..299). | Hot journal, header stamped; it holds the leaf page as committed: row 2 `'stays-alive'` live, row 1's bytes in a freeblock. |
| `wal_uncommitted/live.db`, `-wal` | `page_size = 512`, `journal_mode = WAL`, `wal_autocheckpoint = 0`; tables `messages (id INTEGER PRIMARY KEY, body TEXT)` and `filler` (same columns); `wal_checkpoint(TRUNCATE)` (schema in the database file); row 1 `'committed-v1'` into `messages`. | `cache_size = 1`; `BEGIN`; row 1 set to `'uncommitted-v2'`; 200 rows `'x'` × 200 into `filler`. | The WAL ends with a commit frame holding `'committed-v1'`, followed by spilled frames without a commit frame, one of which holds `'uncommitted-v2'`. The `-shm` is not packed. |

Journal nonces and WAL salts are random, so regenerating gives different bytes (the archive itself
is packed reproducibly: fixed order, owner, mode and mtime). After regenerating, update
`checksums.json`.
