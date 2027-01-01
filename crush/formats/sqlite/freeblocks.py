# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Freeblocks of SQLite b-tree pages (file format 1.6), and reading every
page of a database file for a scan.

Deleting a single row rarely frees a whole page -- SQLite instead splices
the cell into the page's freeblock list (a linked list threaded through the
page itself, starting at the 2-byte pointer at header offset 1) and only
reclaims the space on a later compaction. The deleted cell's payload is
still sitting in that freeblock, byte-for-byte, until something overwrites
it.

The freeblock's own 4-byte header (next-pointer + size) overwrites the first
4 bytes of whatever cell used to start there, so the leftover bytes can't be
re-parsed as a structured record (payload-size/rowid varints, serial-type
header) -- the raw bytes are returned instead.
"""
from __future__ import annotations

import struct
from pathlib import Path
from typing import Any, Iterator

from .page import PAGE_TYPE_INDEX_INTERIOR, PAGE_TYPE_INDEX_LEAF, PAGE_TYPE_TABLE_LEAF
from .status import Status

_MIN_FREEBLOCK_SIZE = 4  # next-pointer (2) + size (2)

# B-tree pages whose cells hold records: table-leaf pages (rowid tables'
# rows) and index b-tree pages, leaf and interior (WITHOUT ROWID tables'
# rows and ordinary indexes' entries -- SQLite file format, sections 1.6,
# 2.4 and 2.5). Table-interior cells hold only a child pointer and a rowid.
RECORD_PAGE_TYPES = (PAGE_TYPE_TABLE_LEAF, PAGE_TYPE_INDEX_LEAF, PAGE_TYPE_INDEX_INTERIOR)


def extract_freeblocks(
    page: bytes, problems: list[Status] | None = None, page_num: int = 0,
) -> list[dict[str, Any]]:
    """Return every freeblock on a page that holds records as ``{"offset",
    "size", "data", "page_type"}``.

    Only RECORD_PAGE_TYPES pages are scanned -- that's where deleted row
    payloads live. The b-tree header is read at the page's b-tree offset:
    byte 100 on page 1 (*page_num* 1, after the database header), byte 0 on
    every other page. Freeblock offsets are from the start of the page, on
    page 1 too (file format 1.6). A corrupt or cyclic freeblock chain is
    stopped (bounded by page size / minimum freeblock size) rather than
    looping forever; pass *problems* to learn where and why it stopped, and
    about a freeblock that declares more bytes than the page has left.
    """
    def note(status: Status) -> None:
        if problems is not None:
            problems.append(status)

    btree_offset = 100 if page_num == 1 else 0
    if len(page) < btree_offset + 8 or page[btree_offset] not in RECORD_PAGE_TYPES:
        return []
    page_type = page[btree_offset]

    freeblocks: list[dict[str, Any]] = []
    visited: set[int] = set()
    ptr = struct.unpack_from(">H", page, btree_offset + 1)[0]
    budget = len(page) // _MIN_FREEBLOCK_SIZE + 1

    while ptr and ptr not in visited and budget > 0:
        if ptr + _MIN_FREEBLOCK_SIZE > len(page):
            note(Status("freeblock.ptr_outside", {"page": page_num, "offset": ptr}))
            break
        visited.add(ptr)
        budget -= 1

        next_ptr = struct.unpack_from(">H", page, ptr)[0]
        size = struct.unpack_from(">H", page, ptr + 2)[0]
        if size < _MIN_FREEBLOCK_SIZE:
            note(Status("freeblock.too_small", {"page": page_num, "offset": ptr, "size": size}))
            break

        if ptr + size > len(page):
            note(Status("freeblock.overruns_page", {
                "page": page_num, "offset": ptr, "size": size, "available": len(page) - ptr,
            }))
        end = min(ptr + size, len(page))
        content = bytes(page[ptr + _MIN_FREEBLOCK_SIZE:end])
        freeblocks.append({"offset": ptr, "size": size, "data": content, "page_type": page_type})

        ptr = next_ptr

    return freeblocks


def scan_database_freeblocks(
    db_path: Path,
    page_size: int,
    wal_pages: dict[int, bytes] | None = None,
    problems: list[Status] | None = None,
) -> list[dict[str, Any]]:
    """Scan every page in *db_path* for freeblocks.

    Returns one entry per freeblock: ``{"page": int, "offset": int, "size":
    int, "data": bytes, "page_type": int}``. Pages that hold records
    (RECORD_PAGE_TYPES) are checked regardless of whether they currently
    belong to a live table or sit on the freelist -- a freelist leaf page
    can still carry both intact cells and, separately, its own freeblock
    leftovers from before it was freed.

    *wal_pages* (build_wal_page_overlay()) is checked before the base file
    for each page number -- on a live WAL-mode database, a page's most
    recent freeblock layout can sit only in a not-yet-checkpointed -wal
    frame, and scanning the base file alone would show a stale (or entirely
    wrong) freeblock list for that page.

    Pass *problems* to learn why the result may be empty or partial.
    """
    results: list[dict[str, Any]] = []
    for page_num, page in iter_database_pages(db_path, page_size, wal_pages, problems):
        for fb in extract_freeblocks(page, problems, page_num):
            results.append({"page": page_num, **fb})
    return results


def iter_database_pages(
    db_path: Path,
    page_size: int,
    wal_pages: dict[int, bytes] | None = None,
    problems: list[Status] | None = None,
) -> Iterator[tuple[int, bytes]]:
    """Every full page of *db_path* (opened ``rb``; a -wal frame's copy
    where *wal_pages* has one), as (page_num, bytes). An unreadable file, a
    read error part-way and a short last page end up in *problems* instead
    of just ending the scan."""
    def note(status: Status) -> None:
        if problems is not None:
            problems.append(status)

    try:
        page_count = db_path.stat().st_size // page_size if page_size else 0
        partial = db_path.stat().st_size % page_size if page_size else 0
    except OSError as exc:
        note(Status("scan.file_unreadable", detail=str(exc)))
        return
    if wal_pages:
        page_count = max(page_count, max(wal_pages, default=0))
    page_num = 0
    try:
        with open(db_path, "rb") as fh:
            for page_num in range(1, page_count + 1):
                if wal_pages and page_num in wal_pages:
                    page = wal_pages[page_num]
                else:
                    fh.seek((page_num - 1) * page_size)
                    page = fh.read(page_size)
                if len(page) != page_size:
                    note(Status("scan.page_short", {
                        "page": page_num, "size": len(page), "page_size": page_size,
                    }))
                    continue
                yield page_num, page
    except OSError as exc:
        note(Status("scan.read_stopped", {"page": max(page_num, 1)}, detail=str(exc)))
        return
    if partial and page_count * page_size < db_path.stat().st_size:
        note(Status("scan.page_short", {
            "page": page_count + 1, "size": partial, "page_size": page_size,
        }))
