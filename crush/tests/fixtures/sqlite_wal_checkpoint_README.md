# sqlite_wal_checkpoint.tar.gz

SQLite databases in WAL mode with their `-wal` and `-shm`, captured after no checkpoint, a
checkpoint of every frame, and a checkpoint of part of the frames. Used by
`crush/tests/test_sqlite_wal_checkpoint.py` (the WAL-index header in the `-shm`, and which
table a WAL frame belongs to after a checkpoint).

Made with the sqlite3 command-line tool 3.46.1 (2024-08-13, Debian 13 package `sqlite3`) by
`generate_sqlite_wal_checkpoint.py`:

```
python crush/tests/fixtures/generate_sqlite_wal_checkpoint.py OUT_DIR
cp OUT_DIR/sqlite_wal_checkpoint.tar.gz crush/tests/fixtures/
```

## Statements

Page size 1024, `journal_mode = WAL`, `wal_autocheckpoint = 0`, every connection with
`no_ckpt_on_close`, so the `-wal` and `-shm` stay as the last statement left them.

Into the database file (then `PRAGMA wal_checkpoint(TRUNCATE)` ends that WAL generation):

```sql
CREATE TABLE a(id INTEGER PRIMARY KEY, txt TEXT);
CREATE TABLE b(id INTEGER PRIMARY KEY, txt TEXT);
-- 200 rows into a: 'a-row-NNN-' + 140 x 'a'  (page 2 interior root, leaf pages 4-37)
-- 3 rows into b:   'b-row-00N-v0-'           (page 3, one root leaf page)
```

In the WAL generation the fixture keeps, each statement its own transaction:

| Tx | Statement | Frames |
|---|---|---|
| 1 | `CREATE TABLE c(x)` | 1-2 |
| 2 | `UPDATE a SET txt = replace(txt, 'a-row', 'A-row')` (every leaf page of `a`, in place) | 3-36 |
| 3 | `UPDATE b SET txt = replace(txt, '-v0-', '-v3-')` | 37 |
| 4 | `DELETE FROM a WHERE id > 20` (`a`'s leaf pages go on the freelist) | 38-71 |
| 5 | `UPDATE b SET txt = replace(txt, '-v3-', '-v5-')` | 72 |
| 6 | 150 rows into `b`: `'b-new-NNN-'` + 140 x `'b'` (takes the freed pages of `a`) | 73-100 |

## Files

| File | What it holds |
|---|---|
| `ckpt_none.db`, `-wal`, `-shm` | No checkpoint after tx 6: `nBackfill` 0, `mxFrame` 100. |
| `ckpt_full.db`, `-wal`, `-shm` | `PRAGMA wal_checkpoint` after tx 6 with no other reader: every frame copied into the database file, `nBackfill` = `mxFrame` = 100. |
| `ckpt_partial.db`, `-wal`, `-shm` | A second connection holds a read transaction begun after tx 3; `PRAGMA wal_checkpoint` after tx 6 copies frames 1-37 (through tx 3's commit) only: `nBackfill` 37, `mxFrame` 100. |
| `ckpt_full.db-shm.gen1` | `ckpt_full.db`'s `-shm` copied before the checkpoint that ended the previous WAL generation: other salts than `ckpt_full.db-wal`. |
| `ckpt_full.db-shm.tx5` | `ckpt_full.db`'s `-shm` copied after tx 5: same salts, `mxFrame` 72 (tx 5's commit frame), not 100. |
| `ckpt_full.db-shm.badsum` | `ckpt_full.db-shm` with byte 16 (`mxFrame`) of both header copies changed: the copies match, the header checksum doesn't. |

The tests copy a database, its `-wal` and one of the `-shm` files (or none) into a folder of
their own.

## Expected tables

Every row text names its table (`a-row`/`A-row`: `a`; `b-row`/`b-new`: `b`). Frames 3-36
(tx 2) hold rows of `a`; after tx 6 most of their pages belong to `b`. In `ckpt_full.db` the
database file holds page 2 (`a`'s root) as tx 4 left it and page 3 (`b`'s root) as tx 6 left
it (an interior page pointing to the pages `b` took from `a`), so the state after tx 2 can't be
rebuilt from the files: the versions of pages 2 and 3 from then are in neither file. Read as
"database file plus the frames up to tx 2", that state attributes `a`'s rows to `b`.

The archive is reproducible (fixed order, owner, mode and mtime). After regenerating, update
`checksums.json`.
