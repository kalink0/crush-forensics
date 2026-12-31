# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Dev-only: writes a SQLite database and a rollback journal whose page 2
holds a freeblock that declares more bytes than the page has left, to
``sqlite_pages/``. Not run by the tests.

    python crush/tests/fixtures/generate_sqlite_freeblock_overrun.py

Then update ``checksums.json`` with the new files' SHA-256 digests.

- ``freeblock_overrun.db``: made with Python's sqlite3 module (SQLite
  3.46.1): page size 512, journal_mode DELETE, secure_delete OFF;
  ``CREATE TABLE t (id INTEGER PRIMARY KEY, body TEXT)``; rows 1-3 with
  bodies ``'row-<i>-' || 40 x <letter>``; row 2 deleted, so page 2 (the
  table's only page, a table leaf) has one freeblock where row 2's cell was
  (rows are added from the page end towards its start: row 2's cell lies
  between rows 1 and 3, so it becomes a freeblock). Then the freeblock's
  size field (freeblock offset + 2) is overwritten with a size 100 bytes
  larger than what is left of the page -- the damage the file stands for.
- ``freeblock_overrun.journal``: a rollback journal built by hand from the
  file format documentation (section 4): one segment, header padded to 512
  bytes (record count 1, nonce 0x12345678, database size 2, sector size
  512, page size 512), one record: page number 2, the patched page 2, its
  checksum (the nonce plus every 200th byte of the page from the end,
  pager.c pager_cksum()). Not named ``-journal``, so SQLite never takes it
  for the database's hot journal.
"""
from __future__ import annotations

import sqlite3
import struct
from pathlib import Path

OUT_DIR = Path(__file__).resolve().parent / "sqlite_pages"
PAGE_SIZE = 512
OVERRUN = 100
NONCE = 0x12345678
JOURNAL_MAGIC = bytes.fromhex("d9d505f920a163d7")


def _checksum(page: bytes) -> int:
    cksum = NONCE
    i = PAGE_SIZE - 200
    while i > 0:
        cksum = (cksum + page[i]) & 0xFFFFFFFF
        i -= 200
    return cksum


def main() -> int:
    OUT_DIR.mkdir(exist_ok=True)
    db = OUT_DIR / "freeblock_overrun.db"
    db.unlink(missing_ok=True)
    conn = sqlite3.connect(db)
    conn.execute(f"PRAGMA page_size = {PAGE_SIZE}")
    conn.execute("PRAGMA journal_mode = DELETE")
    conn.execute("PRAGMA secure_delete = OFF")
    conn.execute("CREATE TABLE t (id INTEGER PRIMARY KEY, body TEXT)")
    for i, letter in ((1, "a"), (2, "b"), (3, "c")):
        conn.execute("INSERT INTO t VALUES (?, ?)", (i, f"row-{i}-" + letter * 40))
    conn.commit()
    conn.execute("DELETE FROM t WHERE id = 2")
    conn.commit()
    conn.close()

    data = bytearray(db.read_bytes())
    page = data[PAGE_SIZE:2 * PAGE_SIZE]
    if page[0] != 0x0D:
        raise SystemExit("page 2 isn't a table-leaf page")
    ptr = struct.unpack_from(">H", page, 1)[0]
    if not ptr or b"row-2-" not in page[ptr:ptr + 60]:
        raise SystemExit("page 2 has no freeblock holding row 2")
    struct.pack_into(">H", data, PAGE_SIZE + ptr + 2, PAGE_SIZE - ptr + OVERRUN)
    db.write_bytes(bytes(data))
    page = bytes(data[PAGE_SIZE:2 * PAGE_SIZE])

    header = JOURNAL_MAGIC + struct.pack(">IIIII", 1, NONCE, 2, 512, PAGE_SIZE)
    journal = header.ljust(512, b"\x00") + struct.pack(">I", 2) + page + struct.pack(">I", _checksum(page))
    (OUT_DIR / "freeblock_overrun.journal").write_bytes(journal)
    print(db, f"freeblock at {ptr}, size {PAGE_SIZE - ptr + OVERRUN}")
    print(OUT_DIR / "freeblock_overrun.journal")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
