# sqlite_wal_sqlcipher.tar.gz

A SQLCipher-encrypted database in WAL mode with its `-wal` and `-shm`, captured after a
checkpoint of part of the frames. Used by `crush/tests/test_sqlite_wal_state_view.py` (the
SQL bar on an encrypted database, and which of its earlier database states can be shown).

Made with sqlcipher3 (SQLCipher's SQLite 3.54.1) by `generate_sqlite_wal_sqlcipher.py`:

```
python crush/tests/fixtures/generate_sqlite_wal_sqlcipher.py OUT_DIR
cp OUT_DIR/sqlite_wal_sqlcipher.tar.gz crush/tests/fixtures/
```

SQLCipher salts every database with random bytes: a new run gives other bytes with the same
structure.

## Statements

Key `crush-test`, SQLCipher's default parameters (page size 4096), `journal_mode = WAL`,
`wal_autocheckpoint = 0`.

Into the database file (then `PRAGMA wal_checkpoint(TRUNCATE)` ends that WAL generation):

```sql
CREATE TABLE a(id INTEGER PRIMARY KEY, txt TEXT);
CREATE TABLE b(id INTEGER PRIMARY KEY, txt TEXT);
-- 200 rows into a: 'a-row-NNN-' + 140 x 'a'
-- 3 rows into b:   'b-row-00N-v0-'
```

In the WAL generation the fixture keeps, each statement its own transaction:

| Tx | Statement | Commit frame |
|---|---|---|
| 1 | `CREATE TABLE c(x)` | 2 |
| 2 | `UPDATE a SET txt = replace(txt, 'a-row', 'A-row')` | 10 |
| 3 | `UPDATE b SET txt = replace(txt, '-v0-', '-v3-')` | 11 |
| 4 | `UPDATE b SET txt = replace(txt, '-v3-', '-v5-')` | 12 |
| 5 | `UPDATE a SET txt = replace(txt, 'A-row', 'Z-row') WHERE id <= 50` | 14 |

A second connection holds a read transaction begun after tx 3; `PRAGMA wal_checkpoint` after
tx 5 copies frames 1-11 (through tx 3's commit): `nBackfill` 11, `mxFrame` 14. The files are
copied while both connections are open.

## Expected states

The states after tx 3 and tx 4 hold no page a checkpoint overwrote (`b` reads `-v3-` and
`-v5-`). The states after tx 1 and tx 2 and the database file before the WAL do: the
checkpoint copied later versions of their pages into the database file.

The archive is packed reproducibly (fixed order, owner, mode and mtime). After regenerating,
update `checksums.json`.
