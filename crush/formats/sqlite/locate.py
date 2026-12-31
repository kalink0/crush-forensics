# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""A live row/cell -> its exact on-disk byte ranges, and back: a byte
offset in the database file or the -wal file -> the row (and column) it
belongs to. Ranges are given against the file the page currently lives in
("base": the database file, "wal": the -wal file), never guessed against
the other one; None where a row can't be resolved."""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from .layout import TableRecordLayout, decode_table_page
from .page import PAGE_TYPE_TABLE_LEAF, RowByteLayout, get_btree_page_type, parse_table_leaf_page
from .wal import build_wal_page_index


@dataclass
class CellRanges:
    """Where a row (and, if asked for, one of its columns) currently lives:
    *file_kind* "base" (the database file) or "wal" (the -wal file), the
    row's byte ranges and the column's (None when no column was asked for,
    or the column has no field in the record), absolute in that file."""
    file_kind: str
    row_ranges: list[tuple[int, int]]
    column_ranges: list[tuple[int, int]] | None


def _read_db_page(db_path: Path, page_num: int, page_size: int) -> bytes | None:
    """Read one page directly from the base file."""
    if page_num < 1 or page_size <= 0:
        return None
    try:
        with open(db_path, "rb") as fh:
            fh.seek((page_num - 1) * page_size)
            data = fh.read(page_size)
    except OSError:
        return None
    return data if len(data) == page_size else None


def _decompose_logical_range(
    start: int, end: int, inline_size: int, overflow_segments: list[tuple[int, int]]
) -> list[tuple[str, int, int, int]]:
    """Split a payload-logical [start, end) range into physical pieces.

    Each piece is either ("page", local_start, local_end, 0) -- bytes in the
    inline portion, at the given offset *within the inline payload itself*
    (callers add RowByteLayout.payload_start_in_page) -- or ("overflow",
    local_start, local_end, page_num) -- bytes on one overflow page, local to
    that page's own content area (i.e. already past its 4-byte next-pointer
    header).
    """
    pieces: list[tuple[str, int, int, int]] = []
    if start < end and start < inline_size:
        seg_end = min(end, inline_size)
        pieces.append(("page", start, seg_end, 0))
    cursor = inline_size
    for page_num, taken in overflow_segments:
        seg_start = max(start, cursor)
        seg_end = min(end, cursor + taken)
        if seg_start < seg_end:
            pieces.append(("overflow", seg_start - cursor, seg_end - cursor, page_num))
        cursor += taken
    return pieces


def _resolve_pieces(
    pieces: list[tuple[str, int, int, int]],
    *,
    payload_start_in_page: int,
    page_file_offset: int,
    home_file_kind: str,
    page_locator: Callable[[int], tuple[str, int] | None],
) -> list[tuple[int, int]]:
    """Resolve decomposed pieces (see _decompose_logical_range) to absolute
    file byte ranges, dropping any overflow piece that lives in a different
    file (base vs -wal) than *home_file_kind* -- never splice bytes from the
    wrong file into a single highlighted view.
    """
    out: list[tuple[int, int]] = []
    for kind, seg_start, seg_end, page_num in pieces:
        if kind == "page":
            base = page_file_offset + payload_start_in_page
            out.append((base + seg_start, base + seg_end))
        else:
            located = page_locator(page_num)
            if located is None:
                continue
            file_kind, overflow_page_offset = located
            if file_kind != home_file_kind:
                continue
            base = overflow_page_offset + 4  # skip the overflow page's next-pointer header
            out.append((base + seg_start, base + seg_end))
    return out


def page_accessors(
    db_path: Path, page_size: int, wal_index: dict[int, tuple[int, bytes]]
) -> tuple[Callable[[int], tuple[str, int] | None], Callable[[int], bytes | None]]:
    """Shared (page_locator, read_page) pair, preferring a page's -wal
    version when one exists (i.e. resolving each page's *current* content)
    -- used by locate_cell(), by locate_offset()'s "wal" mode, and by
    callers resolving a WAL-history row's own column byte ranges (its page
    is already known, unlike locate_cell()'s page_table_map search).
    *wal_index* is build_wal_page_index()'s result."""

    def page_locator(page_num: int) -> tuple[str, int] | None:
        if page_num in wal_index:
            offset, _data = wal_index[page_num]
            return "wal", offset
        if page_num >= 1:
            return "base", (page_num - 1) * page_size
        return None

    def read_page(page_num: int) -> bytes | None:
        if page_num in wal_index:
            return wal_index[page_num][1]
        return _read_db_page(db_path, page_num, page_size)

    return page_locator, read_page


def _raw_base_accessors(
    db_path: Path, page_size: int
) -> tuple[Callable[[int], tuple[str, int] | None], Callable[[int], bytes | None]]:
    """Like page_accessors(), but never consults the -wal file at all --
    for locate_offset()'s "base" mode, where the caller (a view of the base
    file's own raw bytes, unmerged with any WAL frame) needs ranges decoded
    strictly from what's actually at those offsets in the base file, not
    from whichever version SQLite would currently prefer.
    """

    def page_locator(page_num: int) -> tuple[str, int] | None:
        if page_num >= 1:
            return "base", (page_num - 1) * page_size
        return None

    def read_page(page_num: int) -> bytes | None:
        return _read_db_page(db_path, page_num, page_size)

    return page_locator, read_page


def row_ranges_from_layout(
    layout: RowByteLayout,
    page_file_offset: int,
    home_file_kind: str,
    page_locator: Callable[[int], tuple[str, int] | None],
) -> list[tuple[int, int]]:
    """A cell's absolute byte ranges: the cell on its page, then the part of
    each overflow page it uses that lives in *home_file_kind*."""
    cell_start, cell_end = layout.page_local_range
    row_ranges = [(page_file_offset + cell_start, page_file_offset + cell_end)]
    for seg_page_num, seg_len in layout.overflow_segments:
        seg_located = page_locator(seg_page_num)
        if seg_located is None:
            continue
        seg_file_kind, seg_file_offset = seg_located
        if seg_file_kind != home_file_kind:
            continue
        row_ranges.append((seg_file_offset + 4, seg_file_offset + 4 + seg_len))
    return row_ranges


def column_ranges_from_layout(
    layout: RowByteLayout,
    column_index: int,
    page_file_offset: int,
    home_file_kind: str,
    page_locator: Callable[[int], tuple[str, int] | None],
) -> list[tuple[int, int]] | None:
    """Record field *column_index*'s absolute byte ranges (inline and
    overflow parts in *home_file_kind*), None if the record has no such
    field."""
    if not (0 <= column_index < len(layout.column_logical_ranges)):
        return None
    lstart, lend = layout.column_logical_ranges[column_index]
    pieces = _decompose_logical_range(
        lstart, lend, layout.inline_payload_size, layout.overflow_segments
    )
    return _resolve_pieces(
        pieces,
        payload_start_in_page=layout.payload_start_in_page,
        page_file_offset=page_file_offset,
        home_file_kind=home_file_kind,
        page_locator=page_locator,
    )


def _locate_without_rowid_cell(
    table: TableRecordLayout,
    key: tuple[Any, ...],
    column_index: int | None,
    table_pages: list[int],
    page_size: int,
    page_locator: Callable[[int], tuple[str, int] | None],
    read_page: Callable[[int], bytes | None],
) -> CellRanges | None:
    """locate_cell() for a WITHOUT ROWID table: the row whose PRIMARY KEY
    values equal *key*, on the index b-tree pages (leaf or interior) of
    *table_pages*; *column_index* is a declared column."""
    for page_num in table_pages:
        page = read_page(page_num)
        located = page_locator(page_num)
        if page is None or located is None:
            continue
        home_file_kind, page_file_offset = located
        rows = decode_table_page(
            page, table, page_size=page_size, overflow_reader=read_page,
            btree_offset=100 if page_num == 1 else 0,
        )
        for row in rows or ():
            if row.issue is not None or tuple(row.values[i] for i in table.pk_columns) != key:
                continue
            field = (
                row.column_fields[column_index]
                if column_index is not None and 0 <= column_index < len(row.column_fields)
                else None
            )
            return CellRanges(
                file_kind=home_file_kind,
                row_ranges=row_ranges_from_layout(
                    row.layout, page_file_offset, home_file_kind, page_locator
                ),
                column_ranges=(
                    column_ranges_from_layout(
                        row.layout, field, page_file_offset, home_file_kind, page_locator
                    )
                    if field is not None else None
                ),
            )
    return None


def locate_cell(
    db_path: Path,
    table_name: str,
    rowid: Any,
    column_index: int | None,
    page_size: int,
    page_table_map: dict[int, str],
    wal_data: bytes | None,
    table: TableRecordLayout | None = None,
) -> CellRanges | None:
    """Find a live row's (and optionally one column's) exact on-disk byte
    range(s).

    The row may currently live in the base file or, if not yet
    checkpointed, only in a committed -wal frame; whichever it is, ranges
    are returned against *that* file (CellRanges.file_kind), never
    guessed against the other one. Returns None if the row can't be found
    on any page *page_table_map* attributes to *table_name* (e.g. the map
    is stale).

    *rowid* is the row's rowid; for a WITHOUT ROWID table (*table*, its
    record layout) it is the tuple of the row's PRIMARY KEY values in
    PRIMARY KEY order, and *column_index* a declared column.
    """
    if db_path is None or page_size <= 0:
        return None

    wal_index = build_wal_page_index(wal_data, page_size)
    page_locator, read_page = page_accessors(db_path, page_size, wal_index)

    table_pages = [pn for pn, name in page_table_map.items() if name == table_name]

    if table is not None and table.without_rowid:
        if not isinstance(rowid, tuple):
            return None
        return _locate_without_rowid_cell(
            table, rowid, column_index, table_pages, page_size, page_locator, read_page
        )

    for page_num in table_pages:
        page = read_page(page_num)
        if page is None or get_btree_page_type(page, page_num) != PAGE_TYPE_TABLE_LEAF:
            continue
        located = page_locator(page_num)
        if located is None:
            continue
        home_file_kind, page_file_offset = located

        parsed = parse_table_leaf_page(
            page,
            page_size=page_size,
            overflow_reader=read_page,
            btree_offset=100 if page_num == 1 else 0,
            want_ranges=True,
        )
        if not parsed:
            continue

        for entry_rowid, _values, layout in parsed:
            if entry_rowid != rowid:
                continue

            row_ranges = row_ranges_from_layout(layout, page_file_offset, home_file_kind, page_locator)
            column_ranges = (
                column_ranges_from_layout(
                    layout, column_index, page_file_offset, home_file_kind, page_locator
                )
                if column_index is not None
                else None
            )

            return CellRanges(
                file_kind=home_file_kind, row_ranges=row_ranges, column_ranges=column_ranges
            )

    return None


def locate_offset(
    db_path: Path,
    table_name: str,
    offset: int,
    file_kind: str,
    page_size: int,
    page_table_map: dict[int, str],
    wal_data: bytes | None,
    table: TableRecordLayout | None = None,
) -> tuple[Any, int | None] | None:
    """Reverse of locate_cell(): given a byte *offset* the caller knows is
    relative to *file_kind* ("base" or "wal" -- whichever file's raw,
    unmerged bytes the caller is looking at), find which row -- and, if the
    offset falls inside one specific column's own bytes, which column -- of
    *table_name* it belongs to.

    Cheaper than locate_cell(): resolves the one page the offset falls on
    directly, rather than scanning every page of the table. Returns None if
    the offset doesn't land on a table-leaf page *page_table_map*
    attributes to *table_name* -- never guesses a nearby/likely row.

    "base" mode reads strictly from the base file (see _raw_base_accessors)
    -- the caller is looking at the base file's own bytes, so decoding must
    never silently substitute a -wal-overridden version of a page, which
    could have different field lengths and shift every range. "wal" mode
    resolves the specific frame *offset* falls in (a page can have multiple
    frames across a WAL file's history; only the latest is resolvable here,
    same "current version" semantics as locate_cell()) and otherwise reads
    like locate_cell() (preferring -wal versions of any overflow pages
    visited too), since a WAL frame's payload can legitimately reference
    not-yet-superseded overflow pages either way.

    For a WITHOUT ROWID table (*table*, its record layout) the row key
    returned is the tuple of its PRIMARY KEY values and the column a
    declared column, as locate_cell() takes them.
    """
    if db_path is None or page_size <= 0:
        return None

    wal_index = build_wal_page_index(wal_data, page_size)

    page_num: int | None = None
    page_file_offset = 0
    if file_kind == "wal":
        for pn, (frame_offset, _data) in wal_index.items():
            if frame_offset <= offset < frame_offset + page_size:
                page_num = pn
                page_file_offset = frame_offset
                break
        page_locator, read_page = page_accessors(db_path, page_size, wal_index)
    else:
        candidate = offset // page_size + 1
        page_num = candidate
        page_file_offset = (candidate - 1) * page_size
        page_locator, read_page = _raw_base_accessors(db_path, page_size)

    if page_num is None or page_table_map.get(page_num) != table_name:
        return None

    page = read_page(page_num)
    if page is not None and table is not None and table.without_rowid:
        rows = decode_table_page(
            page, table, page_size=page_size, overflow_reader=read_page,
            btree_offset=100 if page_num == 1 else 0,
        )
        for row in rows or ():
            if row.issue is not None or not any(
                start <= offset < end
                for start, end in row_ranges_from_layout(row.layout, page_file_offset, file_kind, page_locator)
            ):
                continue
            hit: int | None = None
            for col, field in enumerate(row.column_fields):
                if field is None:
                    continue
                col_ranges = column_ranges_from_layout(
                    row.layout, field, page_file_offset, file_kind, page_locator
                )
                if col_ranges and any(s <= offset < e for s, e in col_ranges):
                    hit = col
                    break
            return tuple(row.values[i] for i in table.pk_columns), hit
        return None
    if page is None or get_btree_page_type(page, page_num) != PAGE_TYPE_TABLE_LEAF:
        return None

    parsed = parse_table_leaf_page(
        page,
        page_size=page_size,
        overflow_reader=read_page,
        btree_offset=100 if page_num == 1 else 0,
        want_ranges=True,
    )
    if not parsed:
        return None

    for entry_rowid, _values, layout in parsed:
        row_ranges = row_ranges_from_layout(layout, page_file_offset, file_kind, page_locator)
        if not any(start <= offset < end for start, end in row_ranges):
            continue

        column_index: int | None = None
        for idx in range(len(layout.column_logical_ranges)):
            col_ranges = column_ranges_from_layout(
                layout, idx, page_file_offset, file_kind, page_locator
            )
            if col_ranges and any(s <= offset < e for s, e in col_ranges):
                column_index = idx
                break

        return entry_rowid, column_index

    return None
