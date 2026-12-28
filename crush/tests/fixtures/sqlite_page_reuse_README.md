# sqlite_page_reuse.tar.gz

Two SQLite databases in which pages of table `a` are freed and then used by table `b`.
Used by `crush/tests/test_sqlite_wal_attribution.py` (which table a WAL frame or journal
record belongs to) and `crush/tests/test_sqlite_journal.py` (journals with several segments).

Made with the sqlite3 command-line tool 3.46.1 (2024-08-13, Debian 13 package `sqlite3`)
by `generate_sqlite_page_reuse.py`:

```
python crush/tests/fixtures/generate_sqlite_page_reuse.py OUT_DIR
cp OUT_DIR/sqlite_page_reuse.tar.gz crush/tests/fixtures/
```

| File | What it holds |
|---|---|
| `sqlite_wal_page_reuse.db`, `-wal` | WAL mode, every statement its own transaction, no checkpoint. 200 rows into `a`, rows with id > 20 deleted, 150 rows into `b`. The WAL holds `a`'s pages from before the delete and `b`'s versions of the same page numbers. |
| `sqlite_journal_page_reuse.db`, `-journal` | Rollback journal. 2000 rows into `a` committed; then, in one transaction with `cache_size = 1`, rows with id > 200 deleted and 1500 rows into `b`; the sqlite3 process killed before `COMMIT`. A hot journal of 70 segments (one per sync before dirty pages spilled to the database file) holds `a`'s pages as they were. |

The archive is reproducible (fixed order, owner, mode and mtime). After regenerating, update
`checksums.json`.
