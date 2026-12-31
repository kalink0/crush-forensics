# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Unallocated space of SQLite b-tree pages: the gap between the cell
pointer array and the cell content area (file format 1.6).

Every page that holds records -- table-leaf pages, and index b-tree pages,
where WITHOUT ROWID tables keep their rows -- has this gap. It shrinks as
cells are added and can grow again: when a cell is deleted (its pointer slot
is dropped, shrinking the array) and when the page is compacted (SQLite
consolidates scattered freeblocks into one run, which can move the
content-area boundary and expose previously-live space).

This space isn't a maintained structure with guaranteed content -- it is
whatever bytes are there; often all-zero or leftover 2-byte pointer values
from a shrunk cell pointer array. No claim is made about what's in the gap:
the raw bytes are returned when any of them is non-zero.
"""
from __future__ import annotations

import struct
from pathlib import Path
from typing import Any

from .freeblocks import RECORD_PAGE_TYPES, iter_database_pages
from .page import PAGE_TYPE_INDEX_INTERIOR
from .status import Status


def extract_unallocated_space(
    page: bytes, problems: list[Status] | None = None, page_num: int = 0,
) -> dict[str, Any] | None:
    """Return the gap between a page's pointer array and its cell-content
    area as ``{"offset", "size", "data", "page_type"}``, or None if the
    page holds no records (see RECORD_PAGE_TYPES: table-leaf and index
    b-tree pages), has no such gap, or the gap is all-zero. The b-tree
    header is read at the page's b-tree offset: byte 100 on page 1
    (*page_num* 1, after the database header), byte 0 on every other page;
    the cell pointer array follows it. The content-area start and the
    returned offset are from the start of the page (file format 1.6). A
    header whose content-area start lies beyond the page is reported in
    *problems* rather than taken as "no gap".
    """
    btree_offset = 100 if page_num == 1 else 0
    if len(page) < btree_offset + 8 or page[btree_offset] not in RECORD_PAGE_TYPES:
        return None
    page_type = page[btree_offset]
    header_size = 12 if page_type == PAGE_TYPE_INDEX_INTERIOR else 8
    if len(page) < btree_offset + header_size:
        return None

    cell_count = struct.unpack_from(">H", page, btree_offset + 3)[0]
    content_start_raw = struct.unpack_from(">H", page, btree_offset + 5)[0]
    content_start = content_start_raw if content_start_raw != 0 else 65536
    pointer_array_end = btree_offset + header_size + cell_count * 2

    if content_start > len(page):
        if problems is not None:
            problems.append(Status("unallocated.bad_content_start", {
                "page": page_num, "start": content_start,
            }))
        return None
    if pointer_array_end >= content_start:
        return None

    data = bytes(page[pointer_array_end:content_start])
    if not any(data):
        return None

    return {"offset": pointer_array_end, "size": len(data), "data": data, "page_type": page_type}


def scan_database_unallocated(
    db_path: Path,
    page_size: int,
    wal_pages: dict[int, bytes] | None = None,
    problems: list[Status] | None = None,
) -> list[dict[str, Any]]:
    """Scan every page that holds records (table-leaf and index b-tree
    pages) in *db_path* for non-empty unallocated gaps.

    Returns one entry per page with a non-zero gap: ``{"page", "offset",
    "size", "data", "page_type"}``. Applies to live-allocated and freelist
    pages alike, as scan_database_freeblocks() does.

    *wal_pages* (build_wal_page_overlay()) is checked before the base file
    for each page number, for the same reason as in
    scan_database_freeblocks(): a page's current gap can exist only in a
    not-yet-checkpointed -wal frame on a live WAL-mode database.

    Pass *problems* to learn why the result may be empty or partial.
    """
    results: list[dict[str, Any]] = []
    for page_num, page in iter_database_pages(db_path, page_size, wal_pages, problems):
        entry = extract_unallocated_space(page, problems, page_num)
        if entry is not None:
            results.append({"page": page_num, **entry})
    return results
