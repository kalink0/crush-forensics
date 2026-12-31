# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""SQLite b-tree pages: table-leaf pages (0x0D), index pages (leaf 0x0A,
interior 0x02 -- where WITHOUT ROWID tables keep their rows), overflow
chains and each cell's byte layout. Per
https://www.sqlite.org/fileformat2.html, sections 1.5 and 1.6."""
from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Any, Callable, Literal, overload

from .record import _decode_record, _read_varint, _record_field_ranges
from .status import Status

PAGE_TYPE_TABLE_LEAF     = 0x0D
PAGE_TYPE_TABLE_INTERIOR = 0x05
PAGE_TYPE_INDEX_LEAF     = 0x0A
PAGE_TYPE_INDEX_INTERIOR = 0x02


def _payload_inline_size(payload_size: int, usable_size: int) -> int:
    """Return how many payload bytes SQLite stores inline on the leaf page
    itself; any remainder spills into the overflow page chain. Formula per
    the SQLite file format spec (section 1.5), same as SQLite's own
    `btreeParseCellPtr()`.
    """
    U = usable_size
    P = payload_size
    X = U - 35
    if P <= X:
        return P
    M = ((U - 12) * 32) // 255 - 23
    K = M + (P - M) % (U - 4)
    return K if K <= X else M


def _follow_overflow_chain_ex(
    first_page: int,
    remaining: int,
    usable_size: int,
    overflow_reader: Callable[[int], bytes | None],
) -> tuple[bytes, list[tuple[int, int]]]:
    """Like _follow_overflow_chain(), but also returns the (page_num,
    bytes_taken) for each overflow page actually visited, in chain order --
    needed to map a reconstructed payload's logical byte positions back to
    their physical page/offset (see locate_cell()).

    The walk ends when *remaining* is collected, the chain ends or breaks,
    or a page repeats (cycle); each page gives at most usable_size - 4
    bytes, so a chain can't be longer than the payload needs -- no fixed
    page cap.
    """
    collected = bytearray()
    segments: list[tuple[int, int]] = []
    page_num = first_page
    visited: set[int] = set()
    per_page_capacity = usable_size - 4

    while page_num and remaining > 0 and page_num not in visited:
        visited.add(page_num)
        page = overflow_reader(page_num)
        if page is None or len(page) < 4:
            break
        next_page = struct.unpack_from(">I", page, 0)[0]
        take = min(remaining, per_page_capacity, len(page) - 4)
        collected.extend(page[4:4 + take])
        segments.append((page_num, take))
        remaining -= take
        page_num = next_page

    return bytes(collected), segments


def _follow_overflow_chain(
    first_page: int,
    remaining: int,
    usable_size: int,
    overflow_reader: Callable[[int], bytes | None],
) -> bytes:
    """Follow an overflow page chain, collecting up to *remaining* bytes.

    Stops early — returning whatever was collected so far — if the chain
    breaks: a page can't be read, or a cycle is detected. *overflow_reader*
    decides what counts as "readable"; callers that can only trust specific
    pages (e.g. other pages still confirmed on the freelist) should return
    None for anything else rather than risk splicing in unrelated live data.
    """
    data, _segments = _follow_overflow_chain_ex(
        first_page, remaining, usable_size, overflow_reader
    )
    return data


@dataclass
class RowByteLayout:
    """Physical layout of one table-leaf cell, describing where its bytes
    actually live so a decoded row/column can be mapped back to exact
    on-disk ranges (see locate_cell()). All positions except
    *overflow_segments* (page_num, bytes_taken) are relative to the page
    passed to parse_table_leaf_page(); overflow pages are looked up
    separately by the caller, which is the only one that knows whether a
    given page number currently lives in the base file or a -wal frame.
    """
    page_local_range: tuple[int, int]        # (cell_offset, end-of-inline-payload) within `page`
    payload_size: int
    payload_size_range: tuple[int, int]      # varint bytes for payload size, page-relative
    rowid_range: tuple[int, int] | None      # varint bytes for rowid, page-relative; None: index b-tree cell
    payload_start_in_page: int               # where the inline payload itself begins, within `page`
    inline_payload_size: int
    overflow_segments: list[tuple[int, int]]  # (overflow_page_num, bytes_taken), in chain order
    column_logical_ranges: list[tuple[int, int]]  # per record field, within the logical (inline+overflow) payload
    child_page_range: tuple[int, int] | None = None  # index interior cell: its 4-byte left-child pointer


@overload
def parse_table_leaf_page(
    page: bytes,
    *,
    page_size: int = 0,
    overflow_reader: Callable[[int], bytes | None] | None = None,
    btree_offset: int = 0,
    want_ranges: Literal[False] = False,
    problems: list[Status] | None = None,
    page_num: int | str | None = None,
) -> list[tuple[int, list[Any]]] | None: ...
@overload
def parse_table_leaf_page(
    page: bytes,
    *,
    page_size: int = 0,
    overflow_reader: Callable[[int], bytes | None] | None = None,
    btree_offset: int = 0,
    want_ranges: Literal[True],
    problems: list[Status] | None = None,
    page_num: int | str | None = None,
) -> list[tuple[int, list[Any], RowByteLayout]] | None: ...
def parse_table_leaf_page(
    page: bytes,
    *,
    page_size: int = 0,
    overflow_reader: Callable[[int], bytes | None] | None = None,
    btree_offset: int = 0,
    want_ranges: bool = False,
    problems: list[Status] | None = None,
    page_num: int | str | None = None,
) -> list[tuple[int, list[Any]]] | list[tuple[int, list[Any], RowByteLayout]] | None:
    """Parse a SQLite table-leaf page (type 0x0D).

    Returns a list of (rowid, [values]) tuples, or None if the page is not a
    table-leaf page or is corrupt. Values whose payload extends beyond what
    could be recovered are returned as the string '<OVERFLOW>'. By default
    overflow pages are not followed; pass *page_size* and *overflow_reader*
    to reconstruct values that spill onto overflow pages --
    *overflow_reader(page_num)* should return that page's raw bytes, or None
    if it can't be trusted/read.

    Pass *want_ranges=True* to additionally get each row's on-disk byte
    layout back — returns (rowid, values, RowByteLayout) tuples instead.

    Cells that can't be decoded (pointer outside the page, malformed
    record) are left out of the result; pass *problems* to get one
    page.cells_skipped status (naming *page_num*) when that happens, so a
    caller never shows fewer rows than the page holds without saying so.
    """
    if btree_offset < 0 or len(page) < btree_offset + 8:
        return None
    page_type = page[btree_offset]
    if page_type != PAGE_TYPE_TABLE_LEAF:
        return None

    # cell_count at offset 3 (2 bytes)
    cell_count = struct.unpack_from(">H", page, btree_offset + 3)[0]
    if cell_count == 0:
        return []

    # Cell pointer array starts at offset 8 (table-leaf has no rightmost-pointer)
    ptr_area_start = btree_offset + 8
    rows: list[tuple[int, list[Any]]] = []
    row_layouts: list[RowByteLayout] = []
    usable_size = page_size or len(page)
    skipped = 0

    for i in range(cell_count):
        ptr_off = ptr_area_start + i * 2
        if ptr_off + 2 > len(page):
            skipped += cell_count - i  # the pointer array runs past the page
            break
        cell_offset = struct.unpack_from(">H", page, ptr_off)[0]
        if cell_offset == 0 or cell_offset >= len(page):
            skipped += 1
            continue
        try:
            pos = cell_offset
            payload_size_start = pos
            payload_size, n = _read_varint(page, pos)
            pos += n
            rowid_start = pos
            rowid, n = _read_varint(page, pos)
            pos += n
            # A rowid is SQLite's one signed varint: _read_varint returns
            # the raw accumulated bit pattern (up to 64 unsigned bits, for
            # the full 9-byte encoding), but the on-disk format defines the
            # rowid itself as a signed 64-bit integer -- reinterpret the top
            # half of that range as negative, the same (i64)(u64)x cast
            # SQLite's own btreeParseCellPtr does, instead of surfacing a
            # value larger than any real 64-bit integer.
            if rowid >= 1 << 63:
                rowid -= 1 << 64

            inline_size = _payload_inline_size(payload_size, usable_size)
            inline_size = min(inline_size, len(page) - pos)  # never read past the page
            payload = bytearray(page[pos:pos + inline_size])

            remaining = payload_size - inline_size
            overflow_segments: list[tuple[int, int]] = []
            if remaining > 0 and overflow_reader is not None:
                overflow_ptr_off = pos + inline_size
                if overflow_ptr_off + 4 <= len(page):
                    next_page = struct.unpack_from(">I", page, overflow_ptr_off)[0]
                    overflow_bytes, overflow_segments = _follow_overflow_chain_ex(
                        next_page, remaining, usable_size, overflow_reader
                    )
                    payload.extend(overflow_bytes)

            values = _decode_record(bytes(payload))
            rows.append((rowid, values))
            if want_ranges:
                row_layouts.append(RowByteLayout(
                    page_local_range=(cell_offset, pos + inline_size),
                    payload_size=payload_size,
                    payload_size_range=(payload_size_start, rowid_start),
                    rowid_range=(rowid_start, pos),
                    payload_start_in_page=pos,
                    inline_payload_size=inline_size,
                    overflow_segments=overflow_segments,
                    column_logical_ranges=_record_field_ranges(bytes(payload)),
                ))
        except Exception:
            skipped += 1
            continue

    if skipped and problems is not None:
        problems.append(Status("page.cells_skipped", {
            "page": "?" if page_num is None else page_num,
            "count": skipped, "total": cell_count,
        }))

    if want_ranges:
        return [
            (row_rowid, row_values, layout)
            for (row_rowid, row_values), layout in zip(rows, row_layouts)
        ]
    return rows


def _index_payload_inline_size(payload_size: int, usable_size: int) -> int:
    """How many payload bytes an index b-tree cell (leaf or interior) keeps
    on its own page. Per the SQLite file format, section 1.6 ("Index B-Tree
    Leaf Or Interior Cell"): X = ((U-12)*64/255)-23 -- larger than the
    table-leaf X of U-35 -- with M and K as for table-leaf cells."""
    U = usable_size
    P = payload_size
    X = ((U - 12) * 64) // 255 - 23
    if P <= X:
        return P
    M = ((U - 12) * 32) // 255 - 23
    K = M + (P - M) % (U - 4)
    return K if K <= X else M


def parse_index_page(
    page: bytes,
    *,
    page_size: int = 0,
    overflow_reader: Callable[[int], bytes | None] | None = None,
    btree_offset: int = 0,
    problems: list[Status] | None = None,
    page_num: int | str | None = None,
) -> list[tuple[list[Any], RowByteLayout]] | None:
    """Parse an index b-tree page, leaf (type 0x0A) or interior (0x02).

    Returns one (values, RowByteLayout) per cell, the values in the order
    the record stores them, or None if the page is not an index b-tree page.
    Cell layouts per the SQLite file format, section 1.6: "Index B-Tree Leaf
    Cell" = payload-size varint, inline payload, 4-byte first overflow page
    (only if the payload spills); "Index B-Tree Interior Cell" = the same
    after a 4-byte left-child page number.

    Interior cells are decoded too: an index b-tree keeps each key exactly
    once, in an interior or a leaf cell (section 1.6, "Index b-trees use
    arbitrary keys"; interior pages hold K keys), so for a WITHOUT ROWID
    table (section 2.4: its rows are the keys) an interior cell is a row.

    Overflow chains are followed when *page_size* and *overflow_reader* are
    given, as in parse_table_leaf_page(). Cells that can't be decoded are
    left out and counted in one page.cells_skipped status.
    """
    if btree_offset < 0 or len(page) < btree_offset + 8:
        return None
    page_type = page[btree_offset]
    if page_type == PAGE_TYPE_INDEX_LEAF:
        header_size, has_child = 8, False
    elif page_type == PAGE_TYPE_INDEX_INTERIOR:
        header_size, has_child = 12, True
    else:
        return None
    if len(page) < btree_offset + header_size:
        return None

    cell_count = struct.unpack_from(">H", page, btree_offset + 3)[0]
    ptr_area_start = btree_offset + header_size
    usable_size = page_size or len(page)
    cells: list[tuple[list[Any], RowByteLayout]] = []
    skipped = 0

    for i in range(cell_count):
        ptr_off = ptr_area_start + i * 2
        if ptr_off + 2 > len(page):
            skipped += cell_count - i
            break
        cell_offset = struct.unpack_from(">H", page, ptr_off)[0]
        if cell_offset == 0 or cell_offset >= len(page):
            skipped += 1
            continue
        try:
            pos = cell_offset
            child_range: tuple[int, int] | None = None
            if has_child:
                if pos + 4 > len(page):
                    skipped += 1
                    continue
                child_range = (pos, pos + 4)
                pos += 4
            payload_size_start = pos
            payload_size, n = _read_varint(page, pos)
            pos += n
            inline_size = min(_index_payload_inline_size(payload_size, usable_size), len(page) - pos)
            payload = bytearray(page[pos:pos + inline_size])
            remaining = payload_size - inline_size
            overflow_segments: list[tuple[int, int]] = []
            if remaining > 0 and overflow_reader is not None:
                overflow_ptr_off = pos + inline_size
                if overflow_ptr_off + 4 <= len(page):
                    next_page = struct.unpack_from(">I", page, overflow_ptr_off)[0]
                    overflow_bytes, overflow_segments = _follow_overflow_chain_ex(
                        next_page, remaining, usable_size, overflow_reader
                    )
                    payload.extend(overflow_bytes)
            values = _decode_record(bytes(payload))
            cells.append((values, RowByteLayout(
                page_local_range=(cell_offset, pos + inline_size),
                payload_size=payload_size,
                payload_size_range=(payload_size_start, pos),
                rowid_range=None,
                payload_start_in_page=pos,
                inline_payload_size=inline_size,
                overflow_segments=overflow_segments,
                column_logical_ranges=_record_field_ranges(bytes(payload)),
                child_page_range=child_range,
            )))
        except Exception:
            skipped += 1
            continue

    if skipped and problems is not None:
        problems.append(Status("page.cells_skipped", {
            "page": "?" if page_num is None else page_num,
            "count": skipped, "total": cell_count,
        }))
    return cells


def get_page_type(page: bytes) -> int | None:
    """Return the page-type byte, or None if the page is too short."""
    return page[0] if page else None


def get_btree_page_type(page: bytes, page_num: int) -> int | None:
    """Return the SQLite b-tree page-type byte for a database page.

    Page 1 begins with the 100-byte database header, so its b-tree page header
    starts at byte 100. All other pages start their b-tree header at byte 0.
    """
    offset = 100 if page_num == 1 else 0
    return page[offset] if len(page) > offset else None


# ---------------------------------------------------------------------------
# B-tree page header, cell pointers and a cell's overflow head, read without
# decoding records (file format 1.6): for walks that only need which pages a
# b-tree reaches.
# ---------------------------------------------------------------------------

_BTREE_PAGE_TYPES = frozenset({
    PAGE_TYPE_TABLE_LEAF, PAGE_TYPE_TABLE_INTERIOR, PAGE_TYPE_INDEX_LEAF, PAGE_TYPE_INDEX_INTERIOR,
})
_INTERIOR_PAGE_TYPES = (PAGE_TYPE_TABLE_INTERIOR, PAGE_TYPE_INDEX_INTERIOR)


def _u16(data: Any, offset: int) -> int:
    return int(struct.unpack_from(">H", data, offset)[0])


def _u32(data: Any, offset: int) -> int:
    return int(struct.unpack_from(">I", data, offset)[0])


def _varint(data: Any, offset: int, limit: int) -> tuple[int, int] | None:
    """(value, length) of the varint at *offset*, None if it runs past *limit*."""
    value = 0
    for i in range(9):
        if offset + i >= limit:
            return None
        byte = data[offset + i]
        if i == 8:
            return (value << 8) | byte, 9
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            return value, i + 1
    return None


def _local_payload(payload: int, usable: int, page_type: int) -> int:
    """Bytes of a cell's payload stored on the page itself (file format 1.6)."""
    if page_type == PAGE_TYPE_TABLE_LEAF:
        max_local = usable - 35
    else:
        max_local = ((usable - 12) * 64) // 255 - 23
    if payload <= max_local:
        return payload
    min_local = ((usable - 12) * 32) // 255 - 23
    k = min_local + (payload - min_local) % (usable - 4)
    return k if k <= max_local else min_local


def _cell_overflow_head(
    page: bytes, cell: int, page_type: int, usable: int,
) -> tuple[int, int] | None:
    """(first overflow page, overflow byte count) of the cell at *cell*, or
    None if it has no overflow or the cell can't be read."""
    if page_type == PAGE_TYPE_TABLE_INTERIOR:
        return None
    pos = cell + (4 if page_type == PAGE_TYPE_INDEX_INTERIOR else 0)
    vi = _varint(page, pos, usable)
    if vi is None:
        return None
    payload, n = vi
    pos += n
    if page_type == PAGE_TYPE_TABLE_LEAF:
        vi = _varint(page, pos, usable)
        if vi is None:
            return None
        pos += vi[1]
    local = _local_payload(payload, usable, page_type)
    if local >= payload or pos + local + 4 > usable:
        return None
    return _u32(page, pos + local), payload - local


def _btree_header(page: bytes, btree_offset: int) -> tuple[int, int, int] | None:
    """(type, header size, cell count) of a b-tree page, None if not one."""
    if len(page) < btree_offset + 8:
        return None
    page_type = page[btree_offset]
    if page_type not in _BTREE_PAGE_TYPES:
        return None
    header_size = 12 if page_type in _INTERIOR_PAGE_TYPES else 8
    if len(page) < btree_offset + header_size:
        return None
    return page_type, header_size, _u16(page, btree_offset + 3)


def _cell_offsets(page: bytes, btree_offset: int, header_size: int, count: int, usable: int) -> list[int]:
    """The cell pointers of a b-tree page that point inside its usable area."""
    start = btree_offset + header_size
    if start + count * 2 > usable:
        return []
    offsets = []
    for i in range(count):
        cell = _u16(page, start + i * 2)
        if 0 < cell < usable:
            offsets.append(cell)
    return offsets
