# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Dev-only: makes the mid-transaction SQLite fixtures with the sqlite3
command-line tool (see sqlite_spill_states_README.md). Not run by the tests.

    python generate_sqlite_spill_states.py OUT_DIR

writes the files and packs them into OUT_DIR/sqlite_spill_states.tar.gz (the
committed fixture).

Each scenario commits some rows, then opens a transaction with a tiny page
cache so dirty pages spill (rollback journal: the journal header is synced
and stamped, then pages are written to the database file; WAL: frames
without a commit frame), and kills the sqlite3 process before COMMIT. The
files are what a crashed process leaves on disk. Every state is checked
before packing; a capture not in the intended state stops the script.
"""
from __future__ import annotations

import gzip
import io
import os
import signal
import struct
import subprocess
import sys
import tarfile
from pathlib import Path

SQLITE3 = "sqlite3"
JOURNAL_MAGIC = bytes.fromhex("d9d505f920a163d7")
MTIME = 1_798_588_800  # 2026-12-30T00:00:00Z


def _run(db: Path, script: str) -> None:
    subprocess.run([SQLITE3, str(db)], input=script, text=True, check=True)


def _kill_before_commit(db: Path, script: str) -> None:
    """Run *script* (an open transaction) in a sqlite3 process and kill it
    once the statements are done, before any COMMIT."""
    proc = subprocess.Popen([SQLITE3, str(db)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    assert proc.stdin is not None and proc.stdout is not None
    proc.stdin.write(script + "\nSELECT 'written';\n")
    proc.stdin.flush()
    while (line := proc.stdout.readline()) and line.strip() != "written":
        pass  # PRAGMA results printed before the marker
    if not line:
        raise SystemExit(f"{db}: sqlite3 didn't finish the writes")
    os.kill(proc.pid, signal.SIGKILL)
    proc.wait()


def _fresh(db: Path) -> None:
    db.parent.mkdir(parents=True, exist_ok=True)
    for suffix in ("", "-journal", "-wal", "-shm"):
        Path(f"{db}{suffix}").unlink(missing_ok=True)


def _check(ok: bool, what: str) -> None:
    if not ok:
        raise SystemExit(f"capture not in the intended state: {what}")


def crash_journal(db: Path, page_size: int, repeat: int) -> None:
    """'before-crash' plus 400 rows 'pre-<i>' * repeat (i = 0..399)
    committed; then row 1 set to 'during-crash-txn' and '-x' appended to
    every other row in one transaction with cache_size 10."""
    _fresh(db)
    _run(db, "\n".join([
        f"PRAGMA page_size = {page_size};",
        "PRAGMA journal_mode = DELETE;",
        "CREATE TABLE messages (id INTEGER PRIMARY KEY, body TEXT);",
        "INSERT INTO messages (body) VALUES ('before-crash');",
        "WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i < 399)",
        f"INSERT INTO messages (body) SELECT replace(hex(zeroblob({repeat})), '00', 'pre-' || i) FROM n;",
    ]))
    _kill_before_commit(db, "\n".join([
        "PRAGMA cache_size = 10;",
        "BEGIN;",
        "UPDATE messages SET body = 'during-crash-txn' WHERE id = 1;",
        "UPDATE messages SET body = body || '-x' WHERE id > 1;",
    ]))
    journal = Path(f"{db}-journal").read_bytes()
    _check(journal[:8] == JOURNAL_MAGIC, f"{db}: journal header not stamped")
    _check(b"before-crash" in journal, f"{db}: journal lacks row 1's old content")
    _check(b"during-crash-txn" in db.read_bytes(), f"{db}: database file lacks the interrupted write")


def freeblock_journal(db: Path) -> None:
    """Row 1 deleted and committed (a freeblock on the only leaf page); then
    row 2 updated and 300 rows 'filler-<i>' * 50 inserted in one
    transaction with cache_size 10."""
    _fresh(db)
    _run(db, "\n".join([
        "PRAGMA page_size = 4096;",
        "PRAGMA journal_mode = DELETE;",
        "PRAGMA secure_delete = OFF;",
        "CREATE TABLE messages (id INTEGER PRIMARY KEY, body TEXT);",
        "INSERT INTO messages (id, body) VALUES (1, 'will-be-deleted-then-crash');",
        "INSERT INTO messages (id, body) VALUES (2, 'stays-alive');",
        "DELETE FROM messages WHERE id = 1;",
    ]))
    _kill_before_commit(db, "\n".join([
        "PRAGMA secure_delete = OFF;",
        "PRAGMA cache_size = 10;",
        "BEGIN;",
        "UPDATE messages SET body = 'touched-during-crash' WHERE id = 2;",
        "WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i < 299)",
        "INSERT INTO messages (body) SELECT replace(hex(zeroblob(50)), '00', 'filler-' || i) FROM n;",
    ]))
    journal = Path(f"{db}-journal").read_bytes()
    _check(journal[:8] == JOURNAL_MAGIC, f"{db}: journal header not stamped")
    _check(b"will-be-deleted-then-crash" in journal, f"{db}: journal lacks the freeblock's bytes")
    _check(b"stays-alive" in journal, f"{db}: journal lacks row 2's old content")


def uncommitted_wal(db: Path) -> None:
    """WAL mode, page size 512, schema checkpointed into the database file,
    'committed-v1' committed into the WAL; then row 1 set to
    'uncommitted-v2' and 200 rows 'x' * 200 inserted into another table in
    one transaction with cache_size 1. One sqlite3 process throughout."""
    _fresh(db)
    _kill_before_commit(db, "\n".join([
        "PRAGMA page_size = 512;",
        "PRAGMA journal_mode = WAL;",
        "PRAGMA wal_autocheckpoint = 0;",
        "CREATE TABLE messages (id INTEGER PRIMARY KEY, body TEXT);",
        "CREATE TABLE filler (id INTEGER PRIMARY KEY, body TEXT);",
        "PRAGMA wal_checkpoint(TRUNCATE);",
        "INSERT INTO messages (body) VALUES ('committed-v1');",
        "PRAGMA cache_size = 1;",
        "BEGIN;",
        "UPDATE messages SET body = 'uncommitted-v2' WHERE id = 1;",
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 200)",
        "INSERT INTO filler (body) SELECT replace(hex(zeroblob(200)), '00', 'x') FROM n;",
    ]))
    Path(f"{db}-shm").unlink(missing_ok=True)  # rebuilt by any reader; not evidence here
    wal = Path(f"{db}-wal").read_bytes()
    page_size = struct.unpack(">I", wal[8:12])[0]
    frame = 24 + page_size
    frames = [wal[o:o + frame] for o in range(32, len(wal) - frame + 1, frame)]
    commits = [i for i, f in enumerate(frames) if struct.unpack(">I", f[4:8])[0]]
    _check(bool(commits), f"{db}: no commit frame for 'committed-v1'")
    _check(any(b"committed-v1" in f for f in frames[:commits[-1] + 1]), f"{db}: 'committed-v1' not committed")
    _check(any(b"uncommitted-v2" in f for f in frames[commits[-1] + 1:]),
           f"{db}: no spilled frame with 'uncommitted-v2' after the last commit frame")


MEMBERS = (
    "journal_4k/crash.db", "journal_4k/crash.db-journal",
    "journal_1k/crash.db", "journal_1k/crash.db-journal",
    "journal_freeblock/crash.db", "journal_freeblock/crash.db-journal",
    "wal_uncommitted/live.db", "wal_uncommitted/live.db-wal",
)


def pack(out: Path) -> Path:
    """The files as sqlite_spill_states.tar.gz: fixed order, owner, mode and
    mtime (the archive is reproducible from the same files)."""
    archive = out / "sqlite_spill_states.tar.gz"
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
    crash_journal(out / "journal_4k" / "crash.db", 4096, 50)
    crash_journal(out / "journal_1k" / "crash.db", 1024, 20)
    freeblock_journal(out / "journal_freeblock" / "crash.db")
    uncommitted_wal(out / "wal_uncommitted" / "live.db")
    print(pack(out))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
