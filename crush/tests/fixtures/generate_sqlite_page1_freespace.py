# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Dev-only: makes the SQLite fixtures whose page 1 (sqlite_master's root,
a leaf) holds the remains of dropped tables, with the sqlite3 command-line
tool (see sqlite_page1_freespace_README.md). Not run by the tests.

    python generate_sqlite_page1_freespace.py OUT_DIR

writes the files and packs them into OUT_DIR/sqlite_page1_freespace.tar.gz
(the committed fixture). Made with sqlite3 3.46.1.

Both databases: page size 4096, rollback journal (journal_mode DELETE),
secure_delete OFF, four tables created in this order -- keep_first,
dropped_middle, keep_last, dropped_tail -- then dropped_middle and
dropped_tail dropped and committed. Deleting a cell from a page links its
space into the page's freeblock list, unless the cell starts the cell
content area: then the content area just starts later and the cell's bytes
become unallocated space (SQLite btree.c freeSpace()). Cells are added
from the end of the page towards its start, so on page 1 dropped_middle's
sqlite_master row is left in a freeblock and dropped_tail's (the last one
added) in the unallocated space, together with the two cell pointers the
pointer array no longer uses.

- ``schema/dropped.db``: the database after the drops.
- ``journal/crash.db`` + ``crash.db-journal``: the same, then in one
  transaction with cache_size 10 user_version set to 7 (page 1 is
  journaled) and 300 rows 'filler-<i>' * 50 inserted into keep_first (dirty
  pages spill: the journal header is synced and stamped); the sqlite3
  process is killed before COMMIT. The journal's record of page 1 is page 1
  as committed after the drops.

Every file is checked before packing (page 1 read here by hand from the
file format, section 1.6); a capture not in the intended state stops the
script.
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
MTIME = 1_798_675_200  # 2026-12-31T00:00:00Z
PAGE_SIZE = 4096

SETUP = "\n".join([
    f"PRAGMA page_size = {PAGE_SIZE};",
    "PRAGMA journal_mode = DELETE;",
    "PRAGMA secure_delete = OFF;",
    "CREATE TABLE keep_first (id INTEGER PRIMARY KEY, a TEXT);",
    "CREATE TABLE dropped_middle (id INTEGER PRIMARY KEY, secret_middle TEXT);",
    "CREATE TABLE keep_last (id INTEGER PRIMARY KEY, b TEXT);",
    "CREATE TABLE dropped_tail (id INTEGER PRIMARY KEY, secret_tail TEXT);",
    "INSERT INTO keep_first (a) VALUES ('first-row');",
    "INSERT INTO keep_last (b) VALUES ('last-row');",
    "DROP TABLE dropped_middle;",
    "DROP TABLE dropped_tail;",
])
MIDDLE = b"CREATE TABLE dropped_middle"
TAIL = b"CREATE TABLE dropped_tail"


def _run(db: Path, script: str) -> None:
    subprocess.run([SQLITE3, str(db)], input=script, text=True, check=True, capture_output=True)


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


def _page1_free_space(page: bytes) -> tuple[list[bytes], bytes]:
    """Page 1's freeblocks (whole, header included) and unallocated space:
    the b-tree header at byte 100, a table-leaf page (0x0D)."""
    _check(page[100] == 0x0D, "page 1 isn't a table-leaf page")
    first, cells, content = struct.unpack_from(">HHH", page, 101)
    blocks = []
    ptr = first
    while ptr:
        nxt, size = struct.unpack_from(">HH", page, ptr)
        blocks.append(page[ptr:ptr + size])
        ptr = nxt
    return blocks, page[108 + 2 * cells:content or 65536]


def _check_page1(page: bytes, what: str) -> None:
    blocks, gap = _page1_free_space(page)
    _check(any(MIDDLE in b for b in blocks), f"{what}: no page-1 freeblock with {MIDDLE!r}")
    _check(TAIL in gap, f"{what}: page 1's unallocated space lacks {TAIL!r}")


def dropped(db: Path) -> None:
    _fresh(db)
    _run(db, SETUP)
    _check_page1(db.read_bytes()[:PAGE_SIZE], str(db))


def crash_journal(db: Path) -> None:
    _fresh(db)
    _run(db, SETUP)
    committed_page1 = db.read_bytes()[:PAGE_SIZE]
    _kill_before_commit(db, "\n".join([
        "PRAGMA secure_delete = OFF;",
        "PRAGMA cache_size = 10;",
        "BEGIN;",
        "PRAGMA user_version = 7;",
        "WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i < 299)",
        "INSERT INTO keep_first (a) SELECT replace(hex(zeroblob(50)), '00', 'filler-' || i) FROM n;",
    ]))
    journal = Path(f"{db}-journal").read_bytes()
    _check(journal[:8] == JOURNAL_MAGIC, f"{db}: journal header not stamped")
    sector = struct.unpack_from(">I", journal, 20)[0]
    pos = sector
    page1 = None
    while pos + 4 + PAGE_SIZE + 4 <= len(journal):
        if struct.unpack_from(">I", journal, pos)[0] == 1:
            page1 = journal[pos + 4:pos + 4 + PAGE_SIZE]
            break
        pos += 4 + PAGE_SIZE + 4
    _check(page1 == committed_page1, f"{db}: the journal lacks page 1 as committed")
    assert page1 is not None
    _check_page1(page1, f"{db}-journal")


MEMBERS = (
    "schema/dropped.db",
    "journal/crash.db", "journal/crash.db-journal",
)


def pack(out: Path) -> Path:
    """The files as sqlite_page1_freespace.tar.gz: fixed order, owner, mode
    and mtime (the archive is reproducible from the same files)."""
    archive = out / "sqlite_page1_freespace.tar.gz"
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
    dropped(out / "schema" / "dropped.db")
    crash_journal(out / "journal" / "crash.db")
    print(pack(out))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
