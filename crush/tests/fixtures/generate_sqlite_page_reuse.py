# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Dev-only: makes the page-reuse fixtures with the sqlite3 command-line tool
(see sqlite_page_reuse_README.md). Not run by the tests.

    python generate_sqlite_page_reuse.py OUT_DIR

writes the files and packs them into OUT_DIR/sqlite_page_reuse.tar.gz (the
committed fixture).

Both databases have tables a and b. Rows go into a (several leaf pages),
most of them are deleted (their pages go on the freelist), then rows go
into b, which takes pages from the freelist.

    sqlite_wal_page_reuse.db (+ -wal)       WAL mode, every statement its own
        transaction, no checkpoint (wal_autocheckpoint 0, no checkpoint on
        close): the WAL holds a's old pages and b's new versions of them.
    sqlite_journal_page_reuse.db (+ -journal)  rollback journal; a and b
        committed, then delete + insert in one transaction with a tiny page
        cache (dirty pages spill to the database file), the sqlite3 process
        killed before COMMIT: a hot journal holds a's pages as they were.
"""
from __future__ import annotations

import gzip
import io
import os
import signal
import tarfile
import subprocess
import sys
from pathlib import Path

SQLITE3 = "sqlite3"

SCHEMA = """
CREATE TABLE a(id INTEGER PRIMARY KEY, txt TEXT);
CREATE TABLE b(id INTEGER PRIMARY KEY, txt TEXT);
"""
FILL_A = """
WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 200)
INSERT INTO a SELECT i, printf('a-row-%03d-', i) || replace(hex(zeroblob(140)), '00', 'aa') FROM n;
"""
DELETE_A = "DELETE FROM a WHERE id > 20;"
FILL_B = """
WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 150)
INSERT INTO b SELECT i, printf('b-row-%03d-', i) || replace(hex(zeroblob(140)), '00', 'bb') FROM n;
"""


def _run(db: Path, script: str) -> None:
    subprocess.run([SQLITE3, str(db)], input=script, text=True, check=True)


def wal(out: Path) -> None:
    db = out / "sqlite_wal_page_reuse.db"
    for p in (db, Path(f"{db}-wal"), Path(f"{db}-shm")):
        p.unlink(missing_ok=True)
    _run(db, "\n".join([
        ".dbconfig no_ckpt_on_close on",
        "PRAGMA page_size = 4096;",
        "PRAGMA journal_mode = WAL;",
        "PRAGMA wal_autocheckpoint = 0;",
        SCHEMA, FILL_A, DELETE_A, FILL_B,
    ]))
    Path(f"{db}-shm").unlink(missing_ok=True)  # rebuilt by any reader; not evidence here


def journal(out: Path) -> None:
    db = out / "sqlite_journal_page_reuse.db"
    for p in (db, Path(f"{db}-journal")):
        p.unlink(missing_ok=True)
    # Ten times the rows: more dirty pages than the cache holds, so pages
    # spill to the database file (the journal is synced first).
    _run(db, "\n".join(["PRAGMA page_size = 4096;", "PRAGMA journal_mode = DELETE;", SCHEMA,
                        FILL_A.replace("i < 200", "i < 2000")]))
    proc = subprocess.Popen([SQLITE3, str(db)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    assert proc.stdin is not None and proc.stdout is not None
    proc.stdin.write("\n".join([
        "PRAGMA cache_size = 1;", "BEGIN;", DELETE_A.replace("20", "200"), FILL_B.replace("i < 150", "i < 1500"),
        "SELECT 'written';", "",
    ]))
    proc.stdin.flush()
    if proc.stdout.readline().strip() != "written":
        raise SystemExit("sqlite3 didn't finish the writes")
    os.kill(proc.pid, signal.SIGKILL)  # before COMMIT: the journal stays hot
    proc.wait()
    if not Path(f"{db}-journal").is_file():
        raise SystemExit("no -journal left behind")


MEMBERS = ("sqlite_wal_page_reuse.db", "sqlite_wal_page_reuse.db-wal",
           "sqlite_journal_page_reuse.db", "sqlite_journal_page_reuse.db-journal")


def pack(out: Path) -> Path:
    """The four files as sqlite_page_reuse.tar.gz: sorted, fixed owner,
    mode and mtime (reproducible)."""
    archive = out / "sqlite_page_reuse.tar.gz"
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.PAX_FORMAT) as tar:
        for name in MEMBERS:
            data = (out / name).read_bytes()
            info = tarfile.TarInfo(name)
            info.size, info.mode, info.mtime = len(data), 0o644, MTIME
            tar.addfile(info, io.BytesIO(data))
    with archive.open("wb") as fh, gzip.GzipFile(filename="", mode="wb", fileobj=fh, mtime=MTIME) as gz:
        gz.write(raw.getvalue())
    return archive


MTIME = 1_798_416_000  # 2026-12-28T00:00:00Z


def main() -> int:
    out = Path(sys.argv[1])
    out.mkdir(parents=True, exist_ok=True)
    print(subprocess.run([SQLITE3, "--version"], capture_output=True, text=True, check=True).stdout.strip())
    wal(out)
    journal(out)
    print(pack(out))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
