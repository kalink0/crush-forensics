# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Dev-only: makes the WAL checkpoint fixtures with the sqlite3 command-line
tool (see sqlite_wal_checkpoint_README.md). Not run by the tests.

    python generate_sqlite_wal_checkpoint.py OUT_DIR

writes the files and packs them into OUT_DIR/sqlite_wal_checkpoint.tar.gz
(the committed fixture).

Three databases run the same statements. The database file holds tables a
(200 rows, several leaf pages under an interior root) and b (3 rows, one
root leaf page) before the WAL generation the fixture keeps; then, each
statement its own transaction:

    tx1  CREATE TABLE c(x)
    tx2  UPDATE a: 'a-row' -> 'A-row' (every leaf page of a, in place)
    tx3  UPDATE b: '-v0-' -> '-v3-'
    tx4  DELETE FROM a WHERE id > 20 (a's leaf pages go on the freelist)
    tx5  UPDATE b: '-v3-' -> '-v5-'
    tx6  150 rows into b (takes the freed pages of a)

    ckpt_none.db     no checkpoint after tx6 (nBackfill 0)
    ckpt_full.db     PRAGMA wal_checkpoint after tx6, no reader: every frame
                     is copied into the database file (nBackfill = mxFrame)
    ckpt_partial.db  a second connection holds a read transaction from after
                     tx3; PRAGMA wal_checkpoint after tx6 copies the frames up
                     to tx3's commit only

Every connection sets no_ckpt_on_close, so the -wal and -shm stay as the
last statement left them. Two more -shm files of ckpt_full.db:

    ckpt_full.db-shm.gen1    copied before the checkpoint that ended the
                             previous WAL generation (other salts)
    ckpt_full.db-shm.tx5     copied after tx5 (same generation, mxFrame at
                             tx5's commit frame)
    ckpt_full.db-shm.badsum  ckpt_full.db-shm with byte 16 (mxFrame) of both
                             header copies changed: the copies still match,
                             the header checksum doesn't
"""
from __future__ import annotations

import gzip
import io
import subprocess
import sys
import tarfile
from pathlib import Path

SQLITE3 = "sqlite3"

SETUP = """
PRAGMA page_size = 1024;
PRAGMA journal_mode = WAL;
PRAGMA wal_autocheckpoint = 0;
CREATE TABLE a(id INTEGER PRIMARY KEY, txt TEXT);
CREATE TABLE b(id INTEGER PRIMARY KEY, txt TEXT);
WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 200)
INSERT INTO a SELECT i, printf('a-row-%03d-', i) || replace(hex(zeroblob(70)), '00', 'aa') FROM n;
INSERT INTO b VALUES (1, 'b-row-001-v0-'), (2, 'b-row-002-v0-'), (3, 'b-row-003-v0-');
"""
TX1_3 = """
CREATE TABLE c(x);
UPDATE a SET txt = replace(txt, 'a-row', 'A-row');
UPDATE b SET txt = replace(txt, '-v0-', '-v3-');
"""
TX4_5 = """
DELETE FROM a WHERE id > 20;
UPDATE b SET txt = replace(txt, '-v3-', '-v5-');
"""
TX6 = """
WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 150)
INSERT INTO b SELECT 100 + i, printf('b-new-%03d-', i) || replace(hex(zeroblob(70)), '00', 'bb') FROM n;
"""


def _run(cwd: Path, script: str) -> None:
    subprocess.run([SQLITE3], input=script, text=True, check=True, cwd=cwd)


def _clean(out: Path, name: str) -> None:
    for suffix in ("", "-wal", "-shm", "-shm.gen1", "-shm.tx5", "-shm.badsum"):
        (out / f"{name}{suffix}").unlink(missing_ok=True)


def _start(name: str) -> list[str]:
    """Open *name*, fill the database file, end that WAL generation."""
    return [
        f".open {name}", ".dbconfig no_ckpt_on_close on", SETUP,
        f".shell cp {name}-shm {name}-shm.gen1",
        "PRAGMA wal_checkpoint(TRUNCATE);",
    ]


def none(out: Path) -> None:
    _clean(out, "ckpt_none.db")
    _run(out, "\n".join([*_start("ckpt_none.db"), TX1_3, TX4_5, TX6]))
    (out / "ckpt_none.db-shm.gen1").unlink()


def full(out: Path) -> None:
    _clean(out, "ckpt_full.db")
    _run(out, "\n".join([
        *_start("ckpt_full.db"), TX1_3, TX4_5,
        ".shell cp ckpt_full.db-shm ckpt_full.db-shm.tx5",
        TX6, "PRAGMA wal_checkpoint;",
    ]))
    shm = bytearray((out / "ckpt_full.db-shm").read_bytes())
    shm[16] ^= 0x01
    shm[48 + 16] ^= 0x01
    (out / "ckpt_full.db-shm.badsum").write_bytes(bytes(shm))


def partial(out: Path) -> None:
    _clean(out, "ckpt_partial.db")
    _run(out, "\n".join([
        *_start("ckpt_partial.db"), TX1_3,
        ".connection 1", ".open ckpt_partial.db", ".dbconfig no_ckpt_on_close on",
        "BEGIN;", "SELECT count(*) FROM a;",
        ".connection 0", TX4_5, TX6, "PRAGMA wal_checkpoint;",
    ]))
    (out / "ckpt_partial.db-shm.gen1").unlink()


MEMBERS = (
    "ckpt_none.db", "ckpt_none.db-wal", "ckpt_none.db-shm",
    "ckpt_full.db", "ckpt_full.db-wal", "ckpt_full.db-shm",
    "ckpt_full.db-shm.gen1", "ckpt_full.db-shm.tx5", "ckpt_full.db-shm.badsum",
    "ckpt_partial.db", "ckpt_partial.db-wal", "ckpt_partial.db-shm",
)
MTIME = 1_798_588_800  # 2026-12-30T00:00:00Z


def pack(out: Path) -> Path:
    """The files as sqlite_wal_checkpoint.tar.gz: fixed order, owner, mode
    and mtime (reproducible)."""
    archive = out / "sqlite_wal_checkpoint.tar.gz"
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
    out = Path(sys.argv[1]).resolve()
    out.mkdir(parents=True, exist_ok=True)
    print(subprocess.run([SQLITE3, "--version"], capture_output=True, text=True, check=True).stdout.strip())
    none(out)
    full(out)
    partial(out)
    print(pack(out))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
