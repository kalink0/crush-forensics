# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Dev-only: makes sqlite_virtual_table_unknown_module.sqlite with the
sqlite3 command-line tool (see sqlite_virtual_table_README.md). Not run by
the tests.

    python generate_sqlite_virtual_table.py OUT_DIR

An ordinary database (table "notes", two rows) that also declares a virtual
table "vt" of the module "crush_unknown_module", which no SQLite build has:
the state an application leaves behind that registers its own module (a
custom full-text tokenizer, an app-specific table function). The schema row
is written as SQLite writes one for CREATE VIRTUAL TABLE (type "table",
rootpage 0, the statement as sql), through PRAGMA writable_schema (the
CLI's defensive mode off), because CREATE VIRTUAL TABLE needs the module to
be loaded.
"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

SQLITE3 = "sqlite3"
NAME = "sqlite_virtual_table_unknown_module.sqlite"
SCRIPT = """
.dbconfig defensive off
PRAGMA page_size = 4096;
PRAGMA journal_mode = DELETE;
CREATE TABLE notes(id INTEGER PRIMARY KEY, txt TEXT);
INSERT INTO notes VALUES (1, 'first note'), (2, 'second note');
PRAGMA writable_schema = ON;
INSERT INTO sqlite_master(type, name, tbl_name, rootpage, sql)
    VALUES ('table', 'vt', 'vt', 0, 'CREATE VIRTUAL TABLE vt USING crush_unknown_module(a, b)');
PRAGMA writable_schema = OFF;
"""


def main() -> int:
    out = Path(sys.argv[1])
    out.mkdir(parents=True, exist_ok=True)
    db = out / NAME
    db.unlink(missing_ok=True)
    print(subprocess.run([SQLITE3, "--version"], capture_output=True, text=True, check=True).stdout.strip())
    subprocess.run([SQLITE3, str(db)], input=SCRIPT, text=True, check=True)
    print(db)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
