# sqlite_virtual_table_unknown_module.sqlite

An ordinary SQLite database that also declares a virtual table whose module no SQLite build
has, as an application that registers its own module leaves it behind. Used by
`crush/tests/test_indexeddb_crush.py` (IndexedDB detection must not fail on such a table).

Made with the sqlite3 command-line tool 3.46.1 (2024-08-13, Debian 13 package `sqlite3`) by
`generate_sqlite_virtual_table.py`:

```
python crush/tests/fixtures/generate_sqlite_virtual_table.py OUT_DIR
cp OUT_DIR/sqlite_virtual_table_unknown_module.sqlite crush/tests/fixtures/
```

| Table | What it holds |
|---|---|
| `notes` | ordinary table, rows `(1, 'first note')` and `(2, 'second note')` |
| `vt` | virtual table of module `crush_unknown_module` (columns `a`, `b`): a `sqlite_master` row with rootpage 0 and `CREATE VIRTUAL TABLE vt USING crush_unknown_module(a, b)`, written through `PRAGMA writable_schema` because `CREATE VIRTUAL TABLE` needs the module |

After regenerating, update `checksums.json`.
