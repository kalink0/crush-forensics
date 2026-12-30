# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Dev-only: makes the SQLCipher WAL fixture with sqlcipher3 (see
sqlite_wal_sqlcipher_README.md). Not run by the tests.

    python generate_sqlite_wal_sqlcipher.py OUT_DIR

writes enc.db, enc.db-wal and enc.db-shm and packs them into
OUT_DIR/sqlite_wal_sqlcipher.tar.gz (the committed fixture). SQLCipher salts
every database with random bytes, so a new run gives other bytes with the
same structure.

Key "crush-test", SQLCipher's default parameters. The database file holds tables a
(200 rows, several leaf pages under an interior root) and b (3 rows, one
root leaf page) before the WAL generation the fixture keeps; then, each
statement its own transaction:

    tx1  CREATE TABLE c(x)
    tx2  UPDATE a: 'a-row' -> 'A-row' (every leaf page of a, in place)
    tx3  UPDATE b: '-v0-' -> '-v3-'
    tx4  UPDATE b: '-v3-' -> '-v5-'
    tx5  UPDATE a: 'A-row' -> 'Z-row' WHERE id <= 50

A second connection holds a read transaction begun after tx3, so PRAGMA
wal_checkpoint after tx5 copies the frames through tx3's commit only. The
three files are copied while both connections are still open (closing would
checkpoint the rest and remove the -wal).
"""
from __future__ import annotations

import gzip
import io
import shutil
import sys
import tarfile
from pathlib import Path

from sqlcipher3 import dbapi2 as sqlcipher

KEY = "crush-test"
MEMBERS = ("enc.db", "enc.db-wal", "enc.db-shm")
MTIME = 1_798_588_800  # 2026-12-30T00:00:00Z


def _open(path: Path) -> sqlcipher.Connection:
    conn = sqlcipher.connect(str(path), isolation_level=None)
    conn.execute(f"PRAGMA key = '{KEY}'")
    return conn


def make(out: Path) -> None:
    work = out / "work"
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir()
    db = work / "enc.db"
    conn = _open(db)
    conn.execute("PRAGMA journal_mode = WAL")
    conn.execute("PRAGMA wal_autocheckpoint = 0")
    conn.execute("BEGIN")
    conn.execute("CREATE TABLE a(id INTEGER PRIMARY KEY, txt TEXT)")
    conn.execute("CREATE TABLE b(id INTEGER PRIMARY KEY, txt TEXT)")
    conn.executemany("INSERT INTO a VALUES (?, ?)",
                     [(i, f"a-row-{i:03d}-" + "a" * 140) for i in range(1, 201)])
    conn.executemany("INSERT INTO b VALUES (?, ?)", [(i, f"b-row-{i:03d}-v0-") for i in range(1, 4)])
    conn.execute("COMMIT")
    conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    conn.execute("CREATE TABLE c(x)")
    conn.execute("UPDATE a SET txt = replace(txt, 'a-row', 'A-row')")
    conn.execute("UPDATE b SET txt = replace(txt, '-v0-', '-v3-')")
    reader = _open(db)
    reader.execute("BEGIN")
    reader.execute("SELECT count(*) FROM b").fetchall()
    conn.execute("UPDATE b SET txt = replace(txt, '-v3-', '-v5-')")
    conn.execute("UPDATE a SET txt = replace(txt, 'A-row', 'Z-row') WHERE id <= 50")
    print("wal_checkpoint:", conn.execute("PRAGMA wal_checkpoint").fetchall())
    for name in MEMBERS:
        shutil.copy(work / name, out / name)
    reader.execute("ROLLBACK")
    reader.close()
    conn.close()
    shutil.rmtree(work)


def pack(out: Path) -> Path:
    """The files as sqlite_wal_sqlcipher.tar.gz: fixed order, owner, mode and mtime."""
    archive = out / "sqlite_wal_sqlcipher.tar.gz"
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
    print("SQLCipher's SQLite", sqlcipher.sqlite_version)
    make(out)
    print(pack(out))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
