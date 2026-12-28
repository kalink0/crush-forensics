# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Dev-only: makes the WITHOUT ROWID fixtures with the sqlite3 command-line
tool (see sqlite_without_rowid_README.md). Not run by the tests.

    python generate_sqlite_without_rowid.py OUT_DIR

writes the files and packs them into OUT_DIR/sqlite_without_rowid.tar.gz (the
committed fixture).

Both databases have the same schema: a WITHOUT ROWID table ``wr`` (composite
primary key declared after the data columns, so the record order differs
from the declared order), a rowid table ``plain`` with an ordinary index
``plain_note``, a WITHOUT ROWID table ``wr_gen`` with a STORED generated
column and a rowid table ``gen_rowid`` with a STORED and a VIRTUAL one.
Every 25th row of ``wr`` and ``plain`` has a payload large enough for
overflow pages. secure_delete is OFF, so freed space keeps its bytes.

    sqlite_without_rowid_wal.db (+ -wal)   WAL mode, every statement its own
        transaction, no checkpoint: fill, update (v1 -> v2, gen_rowid.v),
        delete single rows (freeblocks), delete a range (freed pages), a
        new 2-column table ``reuse`` that takes freed ``plain`` pages; then
        a transaction that updates ``beta`` rows (v1 -> v9) with a tiny page
        cache, the sqlite3 process killed before COMMIT: an uncommitted tail.
    sqlite_without_rowid_journal.db (+ -journal)   rollback journal; filled
        and committed, then update + delete + update in one transaction with
        a small page cache, the sqlite3 process killed before COMMIT: a hot
        journal.
"""
from __future__ import annotations

import gzip
import io
import os
import signal
import subprocess
import sys
import tarfile
from pathlib import Path

SQLITE3 = "sqlite3"

SCHEMA = """
CREATE TABLE wr(note TEXT, seq INTEGER, payload BLOB, grp TEXT, PRIMARY KEY(grp, seq)) WITHOUT ROWID;
CREATE TABLE plain(id INTEGER PRIMARY KEY, note TEXT, payload BLOB);
CREATE INDEX plain_note ON plain(note);
CREATE TABLE wr_gen(k TEXT PRIMARY KEY, v INTEGER, g INTEGER GENERATED ALWAYS AS (v * 2) STORED) WITHOUT ROWID;
INSERT INTO wr_gen(k, v) VALUES ('gen-key', 21);
CREATE TABLE gen_rowid(id INTEGER PRIMARY KEY, v INTEGER, s INTEGER GENERATED ALWAYS AS (v * 3) STORED, w INTEGER GENERATED ALWAYS AS (v + 1) VIRTUAL);
INSERT INTO gen_rowid(id, v) VALUES (1, 10), (2, 20), (3, 30);
"""
UPDATE_GEN = "UPDATE gen_rowid SET v = v + 100;"
# After DELETE_RANGE: a table with fewer columns than plain takes freed
# pages, so older WAL frames of those pages hold plain's 3-field records
# while the current b-trees attribute the page to reuse (2 columns).
REUSE = """
CREATE TABLE reuse(id INTEGER PRIMARY KEY, x TEXT);
WITH RECURSIVE s(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM s WHERE i < 60)
INSERT INTO reuse SELECT i, printf('reuse-%04d-', i) || replace(hex(zeroblob(75)), '00', 'rr') FROM s;
"""


def _fill(rows_per_group: int) -> str:
    """wr: groups alpha/beta, seq 1..N; plain: id 1..2N. note ends in 150
    filler characters; payload is a small blob, or 3000 bytes for every
    25th row (overflow pages)."""
    n = rows_per_group
    return f"""
WITH RECURSIVE s(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM s WHERE i < {n}),
g(grp) AS (VALUES ('alpha'), ('beta'))
INSERT INTO wr(note, seq, payload, grp)
SELECT printf('%s-%04d-v1-', grp, i) || replace(hex(zeroblob(75)), '00', 'nn'), i,
       CASE WHEN i % 25 = 0
            THEN CAST(printf('big-%s-%04d:', grp, i) || replace(hex(zeroblob(1490)), '00', 'BB') AS BLOB)
            ELSE CAST(printf('blob-%s-%04d', grp, i) AS BLOB) END,
       grp
FROM g, s;
WITH RECURSIVE s(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM s WHERE i < {2 * n})
INSERT INTO plain(id, note, payload)
SELECT i, printf('plain-%04d-v1-', i) || replace(hex(zeroblob(75)), '00', 'pp'),
       CASE WHEN i % 25 = 0
            THEN CAST(printf('big-plain-%04d:', i) || replace(hex(zeroblob(1490)), '00', 'PP') AS BLOB)
            ELSE CAST(printf('blob-plain-%04d', i) AS BLOB) END
FROM s;
"""


UPDATE = """
UPDATE wr SET note = replace(note, '-v1-', '-v2-') WHERE grp = 'alpha' AND seq BETWEEN 1 AND 10;
UPDATE plain SET note = replace(note, '-v1-', '-v2-') WHERE id BETWEEN 1 AND 10;
"""
DELETE_SINGLE = """
DELETE FROM wr WHERE grp = 'alpha' AND seq IN (20, 21, 22);
DELETE FROM plain WHERE id IN (20, 21, 22);
"""
DELETE_RANGE = """
DELETE FROM wr WHERE grp = 'beta' AND seq BETWEEN 40 AND 120;
DELETE FROM plain WHERE id BETWEEN 150 AND 260;
"""


def _run(db: Path, script: str) -> None:
    subprocess.run([SQLITE3, str(db)], input=script, text=True, check=True)


def _run_killed(db: Path, lines: list[str]) -> None:
    """Run *lines* in an open transaction, then SIGKILL sqlite3 before COMMIT."""
    proc = subprocess.Popen([SQLITE3, str(db)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    assert proc.stdin is not None and proc.stdout is not None
    proc.stdin.write("\n".join([*lines, "SELECT 'written';", ""]))
    proc.stdin.flush()
    for line in proc.stdout:  # dot-commands and PRAGMAs echo their settings first
        if line.strip() == "written":
            break
    else:
        raise SystemExit("sqlite3 didn't finish the writes")
    os.kill(proc.pid, signal.SIGKILL)
    proc.wait()


def wal(out: Path) -> None:
    db = out / "sqlite_without_rowid_wal.db"
    for p in (db, Path(f"{db}-wal"), Path(f"{db}-shm")):
        p.unlink(missing_ok=True)
    _run(db, "\n".join([
        ".dbconfig no_ckpt_on_close on",
        "PRAGMA page_size = 4096;",
        "PRAGMA secure_delete = OFF;",
        "PRAGMA journal_mode = WAL;",
        "PRAGMA wal_autocheckpoint = 0;",
        SCHEMA, _fill(150), UPDATE, UPDATE_GEN, DELETE_SINGLE, DELETE_RANGE, REUSE,
    ]))
    _run_killed(db, [
        ".dbconfig no_ckpt_on_close on",
        "PRAGMA secure_delete = OFF;",
        "PRAGMA wal_autocheckpoint = 0;",
        "PRAGMA cache_size = 1;",
        "BEGIN;",
        "UPDATE wr SET note = replace(note, '-v1-', '-v9-') WHERE grp = 'beta';",
    ])
    Path(f"{db}-shm").unlink(missing_ok=True)  # rebuilt by any reader; not evidence here


def journal(out: Path) -> None:
    db = out / "sqlite_without_rowid_journal.db"
    for p in (db, Path(f"{db}-journal")):
        p.unlink(missing_ok=True)
    _run(db, "\n".join([
        "PRAGMA page_size = 4096;", "PRAGMA secure_delete = OFF;", "PRAGMA journal_mode = DELETE;",
        SCHEMA, _fill(150),
    ]))
    # A tiny cache: dirty pages spill to the database file (the journal is
    # synced first), so the database file holds what the transaction wrote.
    _run_killed(db, [
        "PRAGMA secure_delete = OFF;",
        "PRAGMA cache_size = 8;",
        "BEGIN;",
        "UPDATE wr_gen SET v = v + 1;",
        "DELETE FROM wr WHERE grp = 'beta' AND seq > 100;",
        "UPDATE wr SET note = replace(note, '-v1-', '-v5-') WHERE grp = 'alpha';",
        "UPDATE plain SET note = replace(note, '-v1-', '-v5-');",
    ])
    if not Path(f"{db}-journal").is_file():
        raise SystemExit("no -journal left behind")


MEMBERS = ("sqlite_without_rowid_wal.db", "sqlite_without_rowid_wal.db-wal",
           "sqlite_without_rowid_journal.db", "sqlite_without_rowid_journal.db-journal")
MTIME = 1_798_416_000  # 2026-12-28T00:00:00Z


def pack(out: Path) -> Path:
    """The four files as sqlite_without_rowid.tar.gz: sorted, fixed owner,
    mode and mtime (reproducible)."""
    archive = out / "sqlite_without_rowid.tar.gz"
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
