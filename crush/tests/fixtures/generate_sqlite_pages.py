# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Dev-only: writes single SQLite b-tree pages (not whole databases) to
``sqlite_pages/``, built by hand from the SQLite file format documentation
(section "B-tree Pages"). Not run by the tests.

    python crush/tests/fixtures/generate_sqlite_pages.py

Then update ``checksums.json`` with the new files' SHA-256 digests.

- ``zero_page.bin``: 512 zero bytes. Page type 0x00 is none of the four
  b-tree page types (0x02, 0x05, 0x0A, 0x0D); a page that SQLite has never
  written, or one a wipe left behind, looks like this.
- ``table_leaf_bad_pointer.bin``: 16 bytes. An 8-byte table-leaf header
  (type 0x0D, first freeblock 0, cell count 1, cell content start 0,
  fragmented free bytes 0), then one cell pointer 0xFFFF, then 6 zero bytes.
  The one cell pointer points past the end of the page.
"""
from __future__ import annotations

import struct
from pathlib import Path

OUT_DIR = Path(__file__).resolve().parent / "sqlite_pages"

PAGES = {
    "zero_page.bin": b"\x00" * 512,
    "table_leaf_bad_pointer.bin": (
        struct.pack(">BHHHB", 0x0D, 0, 1, 0, 0)  # table-leaf header, 1 cell
        + struct.pack(">H", 0xFFFF)              # cell pointer outside the page
        + b"\x00" * 6
    ),
}


def main() -> int:
    OUT_DIR.mkdir(exist_ok=True)
    for name, data in PAGES.items():
        path = OUT_DIR / name
        path.write_bytes(data)
        print(path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
