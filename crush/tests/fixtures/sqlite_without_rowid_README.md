# sqlite_without_rowid.tar.gz

Two SQLite databases with a WITHOUT ROWID table next to a rowid table and an ordinary index.
Used by `crush/tests/test_sqlite_without_rowid.py` (WAL history, WAL Frames, Freelist
Recovery, Freeblocks, journal rows, Locate in Hex, File Structure, standalone WAL parser).

Made with the sqlite3 command-line tool 3.46.1 (2024-08-13, Debian 13 package `sqlite3`)
by `generate_sqlite_without_rowid.py`:

```
python crush/tests/fixtures/generate_sqlite_without_rowid.py OUT_DIR
cp OUT_DIR/sqlite_without_rowid.tar.gz crush/tests/fixtures/
```

Schema (both databases), page size 4096, `secure_delete = OFF`:

```sql
CREATE TABLE wr(note TEXT, seq INTEGER, payload BLOB, grp TEXT, PRIMARY KEY(grp, seq)) WITHOUT ROWID;
CREATE TABLE plain(id INTEGER PRIMARY KEY, note TEXT, payload BLOB);
CREATE INDEX plain_note ON plain(note);
CREATE TABLE wr_gen(k TEXT PRIMARY KEY, v INTEGER, g INTEGER GENERATED ALWAYS AS (v * 2) STORED) WITHOUT ROWID;
```

`wr` holds groups `alpha` and `beta`, `seq` 1-150 each; `plain` holds `id` 1-300. Notes are
`<grp>-<seq:04d>-v1-` (`plain-<id:04d>-v1-`) plus 150 filler characters. Every 25th row has a
3000-byte payload (overflow pages), the others a short blob. `wr_gen` holds one row.

| File | What it holds |
|---|---|
| `sqlite_without_rowid_wal.db`, `-wal` | WAL mode, every statement its own transaction, no checkpoint: fill; `alpha` 1-10 and `plain` 1-10 updated to `v2`; `alpha` 20-22 and `plain` 20-22 deleted (freeblocks); `beta` 40-120 and `plain` 150-260 deleted (freed pages); then `beta` updated to `v9` with `cache_size = 1` and the sqlite3 process killed before `COMMIT` (uncommitted frames). |
| `sqlite_without_rowid_journal.db`, `-journal` | Rollback journal; filled and committed, then in one transaction with `cache_size = 1`: `beta` rows with `seq` > 100 deleted, `alpha` updated to `v5`, `plain` updated to `v5`; the sqlite3 process killed before `COMMIT`. A hot journal of several segments (one per sync before dirty pages spilled to the database file); its first segment holds `wr` pages, leaf and interior. |

The archive is packed reproducibly (fixed order, owner, mode and mtime); WAL salts and journal
nonces differ on every run. After regenerating, update `checksums.json`.
