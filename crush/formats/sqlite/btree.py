# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Page -> table attribution: every page reachable from a table's b-tree
root (a table b-tree for a rowid table, an index b-tree for a WITHOUT
ROWID table; SQLite file format, sections 1.6 and 2.4)."""
from __future__ import annotations

import sqlite3
import struct
from pathlib import Path
from typing import Any, Callable, Literal

from .layout import without_rowid_tables
from .page import (
    PAGE_TYPE_INDEX_INTERIOR,
    PAGE_TYPE_INDEX_LEAF,
    PAGE_TYPE_TABLE_INTERIOR,
    PAGE_TYPE_TABLE_LEAF,
)
from .status import Status
from .wal import build_wal_page_overlay


def build_page_table_map(
    conn: sqlite3.Connection,
    wal_data: bytes | None = None,
    page_size: int = 0,
    problems: list[Status] | None = None,
) -> dict[int, str]:
    """Return a mapping of {page_number: table_name} for every page reachable
    from a table's B-tree root.

    *conn* is a connection the caller opened on the database. Works by
    reading sqlite_master root pages through it, then walking interior
    pages (from the file *conn* has open -- PRAGMA database_list -- read
    directly, or from WAL frames) to collect all child page numbers. A rowid
    table's b-tree is a table b-tree; a WITHOUT ROWID table's is an index
    b-tree (SQLite file format, section 2.4) -- which one is taken from the
    declared schema (see without_rowid_tables()), not from the page type.
    Ordinary indexes and non-table objects are excluded. Pass *problems* to
    learn why the mapping is empty or incomplete.
    """
    mapping: dict[int, str] = {}
    wal_pages = build_wal_page_overlay(wal_data, page_size)

    # Read sqlite_master for table root pages and schemas
    try:
        rows = conn.execute(
            "SELECT name, rootpage FROM sqlite_master WHERE type='table'"
        ).fetchall()
    except Exception as exc:
        if problems is not None:
            problems.append(Status("wal.table_map_failed", detail=str(exc)))
        return mapping
    without_rowid = without_rowid_tables(conn, problems)

    # Resolve the DB file path and page count once up front, and keep a single
    # file handle open for the whole walk: one read per page visited, no
    # per-page query.
    db_file: Any = None
    page_count = 0
    try:
        db_path_row = conn.execute("PRAGMA database_list").fetchone()
        if db_path_row is not None and page_size:
            db_path = Path(db_path_row[2])
            if db_path.is_file():
                page_count = db_path.stat().st_size // page_size
                db_file = open(db_path, "rb")
            elif problems is not None:
                problems.append(Status(
                    "wal.table_map_no_file", detail=f"no file at {db_path_row[2]!r}",
                ))
    except Exception as exc:
        db_file = None
        if problems is not None:
            problems.append(Status("wal.table_map_no_file", detail=str(exc)))

    def read_page(page_num: int) -> bytes | None:
        return _read_page(page_num, wal_pages, page_size, db_file, page_count)

    try:
        for name, rootpage in rows:
            if rootpage is None:
                continue
            kind: Literal["table", "index"] = "index" if name in without_rowid else "table"
            for page_num in walk_btree(rootpage, read_page, kind, problems, owner=name):
                mapping.setdefault(page_num, name)
    finally:
        if db_file is not None:
            db_file.close()

    return mapping


def walk_btree(
    root: int,
    read_page: Callable[[int], bytes | None],
    kind: Literal["table", "index"],
    problems: list[Status] | None = None,
    owner: str = "",
    page_type: Callable[[int], int | None] | None = None,
    interior_pages: set[int] | None = None,
) -> list[int]:
    """Every page of the one b-tree rooted at *root*: the root and each
    page an interior page points to (left-child pointers of every cell plus
    the right-most pointer), in walk order.

    *kind* is the b-tree type the schema declares: "table" (interior 0x05,
    leaf 0x0D) or "index" (interior 0x02, leaf 0x0A). Both interior cell
    formats start with the 4-byte left-child page number (SQLite file
    format, section 1.6). A page is listed because its parent points to it;
    only interior pages of *kind* are descended into. A page whose type
    doesn't belong to *kind* is listed but not followed, with one
    btree.page_type_unexpected status naming *owner*. Overflow pages are
    not listed. A page reached twice (corrupt tree) is followed once.

    *page_type* (the b-tree page type byte of a page alone) spares reading
    leaf pages in full: only interior pages are read. *interior_pages*
    collects the interior pages walked.
    """
    interior, leaf = (
        (PAGE_TYPE_TABLE_INTERIOR, PAGE_TYPE_TABLE_LEAF)
        if kind == "table"
        else (PAGE_TYPE_INDEX_INTERIOR, PAGE_TYPE_INDEX_LEAF)
    )
    pages: list[int] = []
    seen: set[int] = set()
    stack = [root]
    while stack:
        page_num = stack.pop()
        if page_num < 1 or page_num in seen:
            continue
        seen.add(page_num)
        pages.append(page_num)
        btree_offset = 100 if page_num == 1 else 0
        if page_type is not None:
            type_byte = page_type(page_num)
            if type_byte is None or type_byte == leaf:
                continue
        page = read_page(page_num)
        if page is None or len(page) <= btree_offset:
            continue
        type_byte = page[btree_offset]
        if type_byte == leaf:
            continue
        if type_byte != interior:
            if problems is not None:
                problems.append(Status("btree.page_type_unexpected", {
                    "page": page_num, "type": f"0x{type_byte:02X}", "table": owner,
                    "kind": kind,
                }))
            continue
        if interior_pages is not None:
            interior_pages.add(page_num)
        # Interior page header: type(1) + freeblock(2) + cell_count(2) +
        # content_start(2) + fragmented(1) + rightmost(4) = 12
        if len(page) < btree_offset + 12:
            continue
        cell_count = struct.unpack_from(">H", page, btree_offset + 3)[0]
        children = [struct.unpack_from(">I", page, btree_offset + 8)[0]]
        ptr_area_start = btree_offset + 12
        for i in range(cell_count):
            ptr_off = ptr_area_start + i * 2
            if ptr_off + 2 > len(page):
                break
            cell_offset = struct.unpack_from(">H", page, ptr_off)[0]
            if cell_offset + 4 > len(page):
                continue
            children.append(struct.unpack_from(">I", page, cell_offset)[0])
        stack.extend(reversed(children))
    return pages


def _read_page(
    page_num: int,
    wal_pages: dict[int, bytes],
    page_size: int,
    db_file: Any,
    page_count: int,
) -> bytes | None:
    """Return raw page bytes for *page_num*, preferring WAL over DB file."""
    if page_num in wal_pages:
        return wal_pages[page_num]
    if db_file is None or page_size == 0 or not (1 <= page_num <= page_count):
        return None
    try:
        db_file.seek((page_num - 1) * page_size)
        data = db_file.read(page_size)
        return data if len(data) == page_size else None
    except Exception:
        return None
