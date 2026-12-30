# SPDX-License-Identifier: Apache-2.0
"""SQLite WAL page parser and B-tree attribution utilities.

Implements:
  - SQLite varint decoder
  - Record-format row extractor (serial-type decoder, optional overflow chasing)
  - Table-leaf page parser (page type 0x0D) and index b-tree page parser
    (0x0A leaf, 0x02 interior -- where WITHOUT ROWID tables keep their rows)
  - Page→table attribution map built by walking each table's b-tree
    (table b-tree for rowid tables, index b-tree for WITHOUT ROWID tables)
  - Record layout from the declared schema: which record field is which
    column (a WITHOUT ROWID table stores its PRIMARY KEY columns first)
"""
from __future__ import annotations

import bisect
import sqlite3
import struct
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any, Callable, Literal, overload

from crush.core.cell_locator import CellLocation
from crush.core.issues import ParseIssue
from crush.core.sql_ident import quote_ident


# ---------------------------------------------------------------------------
# Varint
# ---------------------------------------------------------------------------

def _read_varint(data: bytes, offset: int) -> tuple[int, int]:
    """Return (value, bytes_consumed) for the SQLite varint at *offset*."""
    result = 0
    for i in range(9):
        byte = data[offset + i]
        if i < 8:
            result = (result << 7) | (byte & 0x7F)
            if not (byte & 0x80):
                return result, i + 1
        else:
            # 9th byte: all 8 bits contribute
            result = (result << 8) | byte
            return result, 9
    return result, 9  # unreachable but satisfies type checker


# ---------------------------------------------------------------------------
# Record format
# ---------------------------------------------------------------------------

_NULL    = object()  # sentinel for NULL cells


def _decode_record(payload: bytes) -> list[Any]:
    """Decode a SQLite record payload into a list of Python values.

    Overflow payloads are not followed — values that would require an
    overflow page are returned as the sentinel string '<OVERFLOW>'. A TEXT
    value that isn't valid UTF-8 is returned as its exact stored bytes, as
    the live grid reads it (sqlite_parser._lenient_text_factory): an
    application can bind arbitrary bytes as TEXT (WebKit's IndexedDB keys),
    and a lossy decode would lose them.
    """
    if not payload:
        return []

    hdr_size, consumed = _read_varint(payload, 0)
    pos = consumed
    serial_types: list[int] = []
    while pos < hdr_size:
        stype, n = _read_varint(payload, pos)
        serial_types.append(stype)
        pos += n

    values: list[Any] = []
    body_pos = hdr_size
    for stype in serial_types:
        if stype == 0:
            values.append(None)
        elif stype == 1:
            if body_pos + 1 > len(payload):
                values.append("<TRUNCATED>")
            else:
                values.append(struct.unpack_from(">b", payload, body_pos)[0])
            body_pos += 1
        elif stype == 2:
            if body_pos + 2 > len(payload):
                values.append("<TRUNCATED>")
            else:
                values.append(struct.unpack_from(">h", payload, body_pos)[0])
            body_pos += 2
        elif stype == 3:
            if body_pos + 3 > len(payload):
                values.append("<TRUNCATED>")
            else:
                raw = payload[body_pos:body_pos + 3]
                v = int.from_bytes(raw, "big", signed=True)
                values.append(v)
            body_pos += 3
        elif stype == 4:
            if body_pos + 4 > len(payload):
                values.append("<TRUNCATED>")
            else:
                values.append(struct.unpack_from(">i", payload, body_pos)[0])
            body_pos += 4
        elif stype == 5:
            if body_pos + 6 > len(payload):
                values.append("<TRUNCATED>")
            else:
                raw = payload[body_pos:body_pos + 6]
                v = int.from_bytes(raw, "big", signed=True)
                values.append(v)
            body_pos += 6
        elif stype == 6:
            if body_pos + 8 > len(payload):
                values.append("<TRUNCATED>")
            else:
                values.append(struct.unpack_from(">q", payload, body_pos)[0])
            body_pos += 8
        elif stype == 7:
            if body_pos + 8 > len(payload):
                values.append("<TRUNCATED>")
            else:
                values.append(struct.unpack_from(">d", payload, body_pos)[0])
            body_pos += 8
        elif stype == 8:
            values.append(0)
        elif stype == 9:
            values.append(1)
        elif stype >= 12 and stype % 2 == 0:
            length = (stype - 12) // 2
            if length == 0:
                values.append(b"")
            elif body_pos + length > len(payload):
                values.append("<OVERFLOW>")
            else:
                values.append(bytes(payload[body_pos:body_pos + length]))
            body_pos += length
        elif stype >= 13 and stype % 2 == 1:
            length = (stype - 13) // 2
            if length == 0:
                values.append("")
            elif body_pos + length > len(payload):
                values.append("<OVERFLOW>")
            else:
                raw_text = bytes(payload[body_pos:body_pos + length])
                try:
                    values.append(raw_text.decode("utf-8"))
                except UnicodeDecodeError:
                    values.append(raw_text)
            body_pos += length
        else:
            values.append(None)  # reserved serial types 10, 11

    return values


def _serial_type_len(stype: int) -> int:
    """Return the on-disk byte length of a SQLite record serial type.

    A standalone length table, not reused *by* _decode_record() itself (that
    function's per-branch unpacking is left untouched to avoid any risk of
    changing its already-shipped decoding behavior) -- kept here purely so
    _record_field_ranges() below can locate each column's bytes without
    re-decoding its value. Must stay in sync with _decode_record()'s branches
    (see https://www.sqlite.org/fileformat2.html#record_format).
    """
    if stype in (0, 8, 9):
        return 0
    if stype == 1:
        return 1
    if stype == 2:
        return 2
    if stype == 3:
        return 3
    if stype == 4:
        return 4
    if stype == 5:
        return 6
    if stype in (6, 7):
        return 8
    if stype >= 12 and stype % 2 == 0:
        return (stype - 12) // 2
    if stype >= 13 and stype % 2 == 1:
        return (stype - 13) // 2
    return 0  # reserved serial types 10, 11


def _record_field_ranges(payload: bytes) -> list[tuple[int, int]]:
    """Return each column's (start, end) byte range *within payload* --
    companion to _decode_record(), which returns values but discards where
    each field's bytes actually live. Used by locate_cell() (below) to
    highlight one specific column's on-disk bytes.
    """
    if not payload:
        return []

    hdr_size, consumed = _read_varint(payload, 0)
    pos = consumed
    serial_types: list[int] = []
    while pos < hdr_size:
        stype, n = _read_varint(payload, pos)
        serial_types.append(stype)
        pos += n

    ranges: list[tuple[int, int]] = []
    body_pos = hdr_size
    for stype in serial_types:
        length = _serial_type_len(stype)
        ranges.append((body_pos, body_pos + length))
        body_pos += length
    return ranges


# ---------------------------------------------------------------------------
# Table leaf page parser
# ---------------------------------------------------------------------------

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
    problems: list[ParseIssue] | None = None,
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
    problems: list[ParseIssue] | None = None,
    page_num: int | str | None = None,
) -> list[tuple[int, list[Any], RowByteLayout]] | None: ...
def parse_table_leaf_page(
    page: bytes,
    *,
    page_size: int = 0,
    overflow_reader: Callable[[int], bytes | None] | None = None,
    btree_offset: int = 0,
    want_ranges: bool = False,
    problems: list[ParseIssue] | None = None,
    page_num: int | str | None = None,
) -> list[tuple[int, list[Any]]] | list[tuple[int, list[Any], RowByteLayout]] | None:
    """Parse a SQLite table-leaf page (type 0x0D).

    Returns a list of (rowid, [values]) tuples, or None if the page is not a
    table-leaf page or is corrupt. Values whose payload extends beyond what
    could be recovered are returned as the string '<OVERFLOW>'. By default
    overflow pages are not followed (matching prior behavior); pass
    *page_size* and *overflow_reader* to reconstruct values that spill onto
    overflow pages — *overflow_reader(page_num)* should return that page's
    raw bytes, or None if it can't be trusted/read.

    Pass *want_ranges=True* to additionally get each row's on-disk byte
    layout back — returns (rowid, values, RowByteLayout) tuples instead.
    Existing callers that don't pass it are unaffected.

    Cells that can't be decoded (pointer outside the page, malformed
    record) are left out of the result; pass *problems* to get one
    sqlite_page.cells_skipped issue (naming *page_num*) when that happens,
    so a caller never shows fewer rows than the page holds without saying so.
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
        problems.append(ParseIssue("sqlite_page.cells_skipped", {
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
    problems: list[ParseIssue] | None = None,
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
    left out and counted in one sqlite_page.cells_skipped issue.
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
        problems.append(ParseIssue("sqlite_page.cells_skipped", {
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
# Page → table attribution
# ---------------------------------------------------------------------------

_WAL_MAGIC = (0x377F0682, 0x377F0683)
_WAL_HEADER_SIZE = 32
_WAL_FRAME_HEADER_SIZE = 24
_U32 = 0xFFFFFFFF


def _wal_checksum(
    buf: bytes, s0: int, s1: int, word_fmt: str
) -> tuple[int, int]:
    """SQLite's WAL checksum over *buf* (a multiple of 8 bytes), continuing
    from (s0, s1): for each pair of 32-bit words, s0 += x0 + s1 and
    s1 += x1 + s0, mod 2**32 (https://www.sqlite.org/fileformat2.html#walformat).
    *word_fmt* is "<II" or ">II", the word byte order the magic declares."""
    for x0, x1 in struct.iter_unpack(word_fmt, buf):
        s0 = (s0 + x0 + s1) & _U32
        s1 = (s1 + x1 + s0) & _U32
    return s0, s1


@lru_cache(maxsize=2)
def _wal_log_extent(data: bytes) -> tuple[bool, int, str, int]:
    """Where the log SQLite reads from *data* ends, by the spec's frame
    validity rules: a frame is valid only if its salts match the header's
    and its checksum matches the cumulative checksum over the header's
    first 24 bytes and every frame up to and including it. SQLite stops
    reading at the first invalid frame, and ignores the whole file if the
    header's own checksum doesn't match or its page size isn't a power of
    two from 512 to 65536 (as SQLite's own WAL recovery checks).

    Returns (header_ok, valid_frames, cause, cause_frame): if not
    *header_ok*, *cause* is "page_size" or "checksum" and nothing is valid.
    Otherwise *valid_frames* is the length of the valid prefix; *cause* is
    why the next frame is invalid ("salt" / "checksum", "" if the file
    simply ends) and *cause_frame* its 1-based number (0 if none). Cached
    because callers rebuild the page index per hex-sync lookup and the
    checksum covers every byte of the file. *data* must start with a valid
    magic and hold a full header.
    """
    magic, _version, page_size = struct.unpack_from(">III", data, 0)
    if not (512 <= page_size <= 65536 and page_size & (page_size - 1) == 0):
        return False, 0, "page_size", 0
    word_fmt = ">II" if magic & 1 else "<II"
    salts = data[16:24]
    s0, s1 = _wal_checksum(data[:24], 0, 0, word_fmt)
    if (s0, s1) != struct.unpack_from(">II", data, 24):
        return False, 0, "checksum", 0

    frame_size = _WAL_FRAME_HEADER_SIZE + page_size
    offset = _WAL_HEADER_SIZE
    valid = 0
    while offset + frame_size <= len(data):
        if data[offset + 8:offset + 16] != salts:
            return True, valid, "salt", valid + 1
        s0, s1 = _wal_checksum(data[offset:offset + 8], s0, s1, word_fmt)
        page_start = offset + _WAL_FRAME_HEADER_SIZE
        s0, s1 = _wal_checksum(data[page_start:page_start + page_size], s0, s1, word_fmt)
        if (s0, s1) != struct.unpack_from(">II", data, offset + 16):
            return True, valid, "checksum", valid + 1
        valid += 1
        offset += frame_size
    return True, valid, "", 0


def classify_wal_frames(
    data: bytes, problems: list[ParseIssue] | None = None
) -> tuple[int, list[dict[str, Any]]] | None:
    """Parse a -wal file's raw bytes into a full, classified frame list.

    Returns (page_size, frames), or None if *data* is too short or its
    magic doesn't match. Each frame dict: frame (1-based index), page,
    db_size, is_commit, salt_ok, offset (absolute, in *data*), tx
    (transaction number within the log SQLite reads, None outside it),
    status -- one of:
      "Active"      in the log, within the committed range, newest for its page
      "Superseded"  in the log, within the committed range, an older version
                    of a page a later frame also covers
      "Uncommitted" in the log but past its last commit frame -- captured
                    mid-transaction
      "Invalid"     salt-valid, but outside the log SQLite reads (its own
                    checksum, an earlier frame's or the header's doesn't
                    match, or an earlier frame's salts don't)
      "WAL slack"   salt-mismatch -- reused space from a previous WAL cycle
    -- and reason: a ParseIssue saying why an "Invalid" frame is outside the
    log, None for every other status.

    The log is the valid frame prefix per the spec (see _wal_log_extent()).
    Pass *problems* to get one issue when the header checksum or page size
    is not valid, i.e. SQLite ignores the whole file and no frame is Active.

    Shared by table_viewer.py's WAL Frames tab (against a -wal opened
    alongside its .db) and sqlite_wal_parser.py's standalone parser (a -wal
    opened on its own, no companion database) -- identical classification
    either way, since it only ever depends on the -wal file's own bytes.
    """
    if len(data) < _WAL_HEADER_SIZE:
        return None
    magic = struct.unpack_from(">I", data, 0)[0]
    if magic not in _WAL_MAGIC:
        return None

    page_size = struct.unpack_from(">I", data, 8)[0]
    salt1 = struct.unpack_from(">I", data, 16)[0]
    salt2 = struct.unpack_from(">I", data, 20)[0]
    header_ok, valid_frames, cause, cause_frame = _wal_log_extent(bytes(data))
    if not header_ok and problems is not None:
        problems.append(
            ParseIssue("sqlite_wal.header_page_size_invalid", {"page_size": page_size})
            if cause == "page_size"
            else ParseIssue("sqlite_wal.header_checksum_mismatch")
        )

    frame_size = _WAL_FRAME_HEADER_SIZE + page_size
    offset = _WAL_HEADER_SIZE
    raw: list[dict[str, Any]] = []

    while page_size and offset + frame_size <= len(data):
        page_num = struct.unpack_from(">I", data, offset)[0]
        db_size  = struct.unpack_from(">I", data, offset + 4)[0]
        f_salt1  = struct.unpack_from(">I", data, offset + 8)[0]
        f_salt2  = struct.unpack_from(">I", data, offset + 12)[0]
        raw.append({
            "frame":     len(raw) + 1,
            "page":      page_num,
            "db_size":   db_size,
            "is_commit": db_size > 0,
            "salt_ok":   f_salt1 == salt1 and f_salt2 == salt2,
            "offset":    offset,
            "tx":        None,
            "status":    "",
            "reason":    None,
        })
        offset += frame_size

    log = raw[:valid_frames]

    # Transaction numbers, within the log only
    tx = 0
    for f in log:
        f["tx"] = tx + 1
        if f["is_commit"]:
            tx += 1

    # Last commit frame of the log
    last_commit_idx = -1
    for i, f in enumerate(log):
        if f["is_commit"]:
            last_commit_idx = i

    # For committed range: track last occurrence of each page → active
    page_latest: dict[int, int] = {}
    for i, f in enumerate(log[:last_commit_idx + 1]):
        page_latest[f["page"]] = i

    # Why a salt-valid frame past the log is not read
    if not header_ok:
        outside_reason = ParseIssue("sqlite_wal.frame_after_header_mismatch")
    elif cause == "checksum":
        outside_reason = ParseIssue("sqlite_wal.frame_after_checksum_mismatch", {"frame": cause_frame})
    else:
        outside_reason = ParseIssue("sqlite_wal.frame_after_salt_mismatch", {"frame": cause_frame})

    # Classify
    for i, f in enumerate(raw):
        if not f["salt_ok"]:
            f["status"] = "WAL slack"
        elif i >= valid_frames:
            f["status"] = "Invalid"
            f["reason"] = (
                ParseIssue("sqlite_wal.frame_checksum_mismatch")
                if header_ok and cause == "checksum" and f["frame"] == cause_frame
                else outside_reason
            )
        elif i > last_commit_idx:
            f["status"] = "Uncommitted"
        elif page_latest.get(f["page"]) == i:
            f["status"] = "Active"
        else:
            f["status"] = "Superseded"

    return page_size, raw


def wal_log_end(data: bytes) -> ParseIssue | None:
    """Where the log SQLite reads from a -wal file ends: at the frame whose
    salts or checksum don't match (that frame itself, not one after it),
    before frame 1 if the header isn't valid, or at the last full frame.
    None only if *data* isn't a WAL (see classify_wal_frames())."""
    if len(data) < _WAL_HEADER_SIZE or struct.unpack_from(">I", data, 0)[0] not in _WAL_MAGIC:
        return None
    header_ok, _valid, cause, cause_frame = _wal_log_extent(bytes(data))
    if not header_ok:
        return ParseIssue("sqlite_wal.log_end_header")
    if cause == "salt":
        return ParseIssue("sqlite_wal.log_end_salt", {"frame": cause_frame})
    if cause == "checksum":
        return ParseIssue("sqlite_wal.log_end_checksum", {"frame": cause_frame})
    return ParseIssue("sqlite_wal.log_end_file")


# The WAL-index header at the start of a -shm file (SQLite's wal.c, not part
# of the documented file format): WalIndexHdr (48 bytes) twice, at 0 and 48,
# then WalCkptInfo at 96. Every field is in the byte order of the device that
# wrote it.
_WALINDEX_VERSION = 3007000
_WALINDEX_HDR_SIZE = 48
_WALINDEX_CKPT_OFFSET = 96
_WALINDEX_MIN_SIZE = 132  # through WalCkptInfo.nBackfillAttempted


@dataclass(frozen=True)
class WalCheckpoint:
    """What a -shm file's WAL-index header says about the WAL read with it.

    *usable*: the header passed every check SQLite makes before using it
    (both copies identical, isInit set, version 3007000, header checksum),
    its salts are the WAL header's (same WAL generation), nBackfill doesn't
    exceed mxFrame and mxFrame is the last commit frame of the log SQLite
    reads from the WAL. Otherwise *reason* says which check failed. The
    header values are kept whenever the header could be decoded (also when
    it belongs to another WAL generation): they are bytes of the artifact.

    nBackfill: frames 1..nBackfill of the WAL are already copied into the
    database file by a checkpoint. Frames are counted from the start of the
    WAL file, 1-based -- the numbering classify_wal_frames() uses.
    """
    usable: bool
    reason: ParseIssue | None = None
    mx_frame: int | None = None
    n_backfill: int | None = None
    n_backfill_attempted: int | None = None
    big_endian: bool | None = None

    @property
    def backfilled(self) -> int:
        """The frames known to be in the database file (0 when not known)."""
        return (self.n_backfill or 0) if self.usable else 0

    def status(self) -> ParseIssue:
        """One sentence for the analyst."""
        if not self.usable:
            return ParseIssue("sqlite_wal.checkpoint_unknown", {"reason": self.reason})
        if self.backfilled:
            return ParseIssue("sqlite_wal.checkpoint_frames", {"frames": self.backfilled})
        return ParseIssue("sqlite_wal.checkpoint_none")

    def header_values(self) -> ParseIssue | None:
        """The decoded header values, None if the header couldn't be decoded."""
        if self.mx_frame is None:
            return None
        return ParseIssue("sqlite_wal.shm_header_values", {
            "mx_frame": self.mx_frame, "n_backfill": self.n_backfill,
            "attempted": self.n_backfill_attempted,
            "order": "big-endian" if self.big_endian else "little-endian",
        })


def read_wal_index(shm: bytes | None, wal: bytes) -> WalCheckpoint:
    """Decode the WAL-index header of *shm* (a -shm file's bytes as
    acquired, None if there is none) and check it against *wal* (the -wal
    file's bytes), as SQLite's walIndexTryHdr() and walIndexReadHdr() do.
    Read it before any sqlite3 connection opens a copy: SQLite's WAL-index
    recovery rewrites the -shm (and resets nBackfill)."""
    def unusable(code: str, params: dict[str, Any] | None = None, **values: Any) -> WalCheckpoint:
        return WalCheckpoint(False, ParseIssue(code, params or {}), **values)

    if shm is None:
        return unusable("sqlite_wal.shm_missing")
    if len(shm) < _WALINDEX_MIN_SIZE:
        return unusable("sqlite_wal.shm_too_short", {"size": len(shm), "needed": _WALINDEX_MIN_SIZE})
    if shm[:_WALINDEX_HDR_SIZE] != shm[_WALINDEX_HDR_SIZE:2 * _WALINDEX_HDR_SIZE]:
        return unusable("sqlite_wal.shm_copies_differ")
    if shm[12] == 0:
        return unusable("sqlite_wal.shm_not_init")
    if struct.unpack_from("<I", shm, 0)[0] == _WALINDEX_VERSION:
        order = "<"
    elif struct.unpack_from(">I", shm, 0)[0] == _WALINDEX_VERSION:
        order = ">"
    else:
        return unusable("sqlite_wal.shm_version", {"version": struct.unpack_from("<I", shm, 0)[0]})
    # walChecksumBytes() with nativeCksum: words in the writer's byte order
    if _wal_checksum(shm[:40], 0, 0, order + "II") != struct.unpack_from(order + "II", shm, 40):
        return unusable("sqlite_wal.shm_checksum")
    mx_frame = struct.unpack_from(order + "I", shm, 16)[0]
    n_backfill = struct.unpack_from(order + "I", shm, _WALINDEX_CKPT_OFFSET)[0]
    attempted = struct.unpack_from(order + "I", shm, _WALINDEX_CKPT_OFFSET + 32)[0]
    values: dict[str, Any] = {
        "mx_frame": mx_frame, "n_backfill": n_backfill, "n_backfill_attempted": attempted,
        "big_endian": order == ">",
    }
    # aSalt holds the WAL header's bytes 16..24 as they are (no byte swap)
    if len(wal) < _WAL_HEADER_SIZE or shm[32:40] != wal[16:24]:
        return unusable("sqlite_wal.shm_other_generation", **values)
    if n_backfill > mx_frame:
        return unusable("sqlite_wal.shm_backfill_beyond", {"n_backfill": n_backfill, "mx_frame": mx_frame},
                        **values)
    classified = classify_wal_frames(wal)
    last_commit = max(
        (f["frame"] for f in (classified[1] if classified else []) if f["tx"] is not None and f["is_commit"]),
        default=0,
    )
    if mx_frame != last_commit:
        return unusable("sqlite_wal.shm_mx_frame_mismatch", {"mx_frame": mx_frame, "last_commit": last_commit},
                        **values)
    return WalCheckpoint(True, None, **values)


def build_wal_page_index(wal_data: bytes | None, page_size: int) -> dict[int, tuple[int, bytes]]:
    """Return {page_num: (data_offset, page bytes)} for every "Active"
    frame of classify_wal_frames() -- each page's latest version up to the
    last commit frame of the log SQLite reads (uncommitted, invalid and
    slack frames never go in). Like build_wal_page_overlay() below, but
    also keeps each page's absolute byte offset *within wal_data* (the
    frame's data section, right after its 24-byte header). locate_cell()
    needs that offset to open the -wal file's own Hex view at the right
    spot, not just to know a page's current content.

    Frames are laid out by the page size the WAL header declares; *page_size*
    (the database's) only gates whether there is anything to resolve.
    """
    index: dict[int, tuple[int, bytes]] = {}
    if not wal_data or not page_size:
        return index
    classified = classify_wal_frames(wal_data)
    if classified is None:
        return index
    wal_page_size, frames = classified
    for f in frames:
        if f["status"] == "Active":
            data_offset = f["offset"] + _WAL_FRAME_HEADER_SIZE
            index[f["page"]] = (data_offset, wal_data[data_offset: data_offset + wal_page_size])
    return index


def build_wal_page_overlay(wal_data: bytes | None, page_size: int) -> dict[int, bytes]:
    """Return {page_num: page bytes} for every "Active" WAL frame (see
    build_wal_page_index()) -- each page's latest committed version.

    A page's *logical* current content is its base-file copy unless a later,
    not-yet-checkpointed WAL frame overrides it -- which is exactly what a
    live SQLite connection already returns transparently for any query, WAL
    or no WAL. Any code that instead reads a database file's raw bytes
    directly (as every recovery scanner in sqlite_freelist.py,
    sqlite_freeblocks.py and sqlite_unallocated.py does, since none of them
    go through sqlite3) sees only the frozen base-file state and silently
    misses -- or reports as still-live -- whatever the WAL has since
    changed. Passing this overlay's bytes for a page number, falling back to
    the base file otherwise, closes that gap without needing sqlite3 at all.
    """
    return {pn: data for pn, (_offset, data) in build_wal_page_index(wal_data, page_size).items()}


def build_page_table_map(
    conn: sqlite3.Connection,
    wal_data: bytes | None = None,
    page_size: int = 0,
    problems: list[ParseIssue] | None = None,
) -> dict[int, str]:
    """Return a mapping of {page_number: table_name} for every page reachable
    from a table's B-tree root.

    Works by reading sqlite_master root pages, then walking interior pages
    (from the DB connection or from WAL frames) to collect all child page
    numbers. A rowid table's b-tree is a table b-tree; a WITHOUT ROWID
    table's is an index b-tree (SQLite file format, section 2.4) -- which
    one is taken from the declared schema (see without_rowid_tables()), not
    from the page type. Ordinary indexes and non-table objects are
    excluded. Pass *problems* to learn why the mapping is empty or
    incomplete.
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
            problems.append(ParseIssue("sqlite_wal.table_map_failed", detail=str(exc)))
        return mapping
    without_rowid = without_rowid_tables(conn, problems)

    # Resolve the DB file path and page count once up front, and keep a single
    # file handle open for the whole walk — _read_page used to run a
    # `SELECT ... FROM dbstat` (a full B-tree scan of the whole database) and
    # re-open the file, per page visited, which made this walk cost
    # O(pages x interior_pages) on any real-sized database.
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
                problems.append(ParseIssue(
                    "sqlite_wal.table_map_no_file", detail=f"no file at {db_path_row[2]!r}",
                ))
    except Exception as exc:
        db_file = None
        if problems is not None:
            problems.append(ParseIssue("sqlite_wal.table_map_no_file", detail=str(exc)))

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
    problems: list[ParseIssue] | None = None,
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
    sqlite_btree.page_type_unexpected issue naming *owner*. Overflow pages
    are not listed. A page reached twice (corrupt tree) is followed once.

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
                problems.append(ParseIssue("sqlite_btree.page_type_unexpected", {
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


# ---------------------------------------------------------------------------
# Declared schema → record layout (rowid and WITHOUT ROWID tables)
# ---------------------------------------------------------------------------

def without_rowid_tables(
    conn: sqlite3.Connection, problems: list[ParseIssue] | None = None
) -> set[str]:
    """Names of the WITHOUT ROWID tables the schema declares (PRAGMA
    table_list, column "wr" -- SQLite's own parse of each CREATE TABLE).
    The PRAGMA exists from SQLite 3.37; with an older library the set is
    empty and one sqlite_btree.without_rowid_unknown issue says so."""
    try:
        rows = conn.execute("PRAGMA main.table_list").fetchall()
    except Exception as exc:
        if problems is not None:
            problems.append(ParseIssue("sqlite_btree.without_rowid_unknown", detail=str(exc)))
        return set()
    return {str(r[1]) for r in rows if r[2] == "table" and r[4]}


@dataclass(frozen=True)
class TableRecordLayout:
    """How one table's rows are stored, from its declared schema.

    *columns*/*declared_types* are in CREATE TABLE order (PRAGMA
    table_xinfo). *record_columns[i]* is the declared column index of
    record field i, or None if the order isn't defined (*issue* says why).
    A rowid table's record holds the columns in declared order. A WITHOUT
    ROWID table's record holds the PRIMARY KEY columns in PRIMARY KEY
    order, then the remaining columns in declared order, a column repeated
    in the PRIMARY KEY with the same collation stored once (SQLite file
    format, sections 2.4 and 2.4.1). *pk_columns* are the declared indexes
    of the PRIMARY KEY columns in that order (WITHOUT ROWID only).
    """
    name: str
    columns: tuple[str, ...]
    declared_types: tuple[str, ...]
    without_rowid: bool
    record_columns: tuple[int, ...] | None
    pk_columns: tuple[int, ...] = ()
    issue: ParseIssue | None = None


def read_table_layouts(
    conn: sqlite3.Connection, problems: list[ParseIssue] | None = None
) -> dict[str, TableRecordLayout]:
    """TableRecordLayout of every table in sqlite_master.

    For a WITHOUT ROWID table the order is derived from the column list
    and PRIMARY KEY positions (PRAGMA table_xinfo) by the file-format rule
    above and checked against the column list of the table's PRIMARY KEY
    index (PRAGMA index_xinfo), which SQLite builds from the same CREATE
    TABLE. Not mapped, with an issue, when the two differ (e.g. a column in
    the PRIMARY KEY twice with different collations, which table_xinfo can't
    express). A table of either kind with generated columns is not mapped
    either: the file format document doesn't say whether or where those are
    stored in a record.
    """
    layouts: dict[str, TableRecordLayout] = {}
    try:
        names = [
            str(r[0]) for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        ]
    except Exception as exc:
        if problems is not None:
            problems.append(ParseIssue("sqlite_wal.table_map_failed", detail=str(exc)))
        return layouts
    without_rowid = without_rowid_tables(conn, problems)
    for name in names:
        try:
            xinfo = conn.execute(f"PRAGMA main.table_xinfo({quote_ident(name)})").fetchall()
        except Exception:
            continue
        columns = tuple(str(r[1]) for r in xinfo)
        types = tuple(str(r[2] or "") for r in xinfo)
        generated = any(r[6] in (2, 3) for r in xinfo)
        generated_issue = ParseIssue("sqlite_btree.layout_generated_columns", {"table": name})
        if name not in without_rowid:
            layouts[name] = (
                TableRecordLayout(name, columns, types, False, None, issue=generated_issue)
                if generated
                else TableRecordLayout(name, columns, types, False, tuple(range(len(columns))))
            )
            continue
        pk = tuple(cid for _pos, cid in sorted((int(r[5]), int(r[0])) for r in xinfo if r[5]))
        issue: ParseIssue | None = None
        order: tuple[int, ...] | None = pk + tuple(i for i in range(len(columns)) if i not in pk)
        if generated:
            issue = generated_issue
            order = None
        elif _pk_index_order(conn, name) != order:
            issue = ParseIssue("sqlite_btree.layout_unsettled", {"table": name})
            order = None
        layouts[name] = TableRecordLayout(name, columns, types, True, order, pk, issue)
    return layouts


def _pk_index_order(conn: sqlite3.Connection, table: str) -> tuple[int, ...] | None:
    """Column indexes of a WITHOUT ROWID table's PRIMARY KEY index, in
    index order (PRAGMA index_xinfo), or None if it can't be read."""
    try:
        for row in conn.execute(f"PRAGMA main.index_list({quote_ident(table)})").fetchall():
            if row[3] == "pk":
                info = conn.execute(f"PRAGMA main.index_xinfo({quote_ident(str(row[1]))})").fetchall()
                return tuple(int(r[1]) for r in info)
    except Exception:
        return None
    return None


def record_to_columns(
    table: TableRecordLayout, values: list[Any]
) -> tuple[list[Any], list[int | None]] | None:
    """Place a decoded record's *values* (record order) into *table*'s
    declared columns. Returns (values in declared order, record field index
    per declared column), or None if they can't be placed: the order isn't
    defined, the record has more fields than the table stores, or (WITHOUT
    ROWID) fewer fields than its PRIMARY KEY. Columns past the end of a
    shorter record are None, as for a row written before ALTER TABLE ADD
    COLUMN (SQLite file format, section 2.1: missing trailing fields take
    the column default)."""
    order = table.record_columns
    if order is None or len(values) > len(order) or len(values) < len(table.pk_columns):
        return None
    out: list[Any] = [None] * len(table.columns)
    fields: list[int | None] = [None] * len(table.columns)
    for i, value in enumerate(values):
        out[order[i]] = value
        fields[order[i]] = i
    return out, fields


def record_field_names(table: TableRecordLayout) -> list[str]:
    """*table*'s column names in record order ([] if that order isn't
    defined -- fields are then only numbered)."""
    if table.record_columns is None:
        return []
    return [table.columns[c] for c in table.record_columns]


@dataclass
class ListedCell:
    """One cell of a page, for listings (WAL Frames): *values* in the
    table's declared column order with *names*, or -- *names* None -- as
    stored in the record, fields only numbered (no table, or a record that
    can't be placed into the table's columns; *issue* then says why)."""
    rowid: int | None
    values: list[Any]
    names: tuple[str, ...] | None
    layout: RowByteLayout
    issue: ParseIssue | None = None


# list_page_cells() states besides "rows"
PAGE_NO_RECORDS = "no_records"        # page type holds no records (interior table page, overflow, ...)
PAGE_EMPTY = "empty"                  # a record page without cells
PAGE_INDEX_NOT_TABLE = "index_not_table"  # index b-tree page outside every table's b-tree


def list_page_cells(
    page: bytes,
    table: TableRecordLayout | None,
    *,
    page_size: int = 0,
    overflow_reader: Callable[[int], bytes | None] | None = None,
    btree_offset: int = 0,
    problems: list[ParseIssue] | None = None,
    page_num: int | str | None = None,
) -> tuple[list[ListedCell], str]:
    """Every cell of one page as a listing shows it, and the page state:
    "rows", PAGE_NO_RECORDS, PAGE_EMPTY or PAGE_INDEX_NOT_TABLE.

    *table* is the table the page belongs to (None: not part of any
    table's b-tree). Its rows are decoded with decode_table_page(); a
    record that doesn't fit its columns is listed as stored, with its issue.
    A table-leaf page outside every table's b-tree is listed as stored. An
    index b-tree page outside every table's b-tree is an ordinary index's
    page or no longer in use; its cells are not listed as rows.
    """
    if len(page) <= btree_offset:
        return [], PAGE_NO_RECORDS
    page_type = page[btree_offset]
    cells: list[ListedCell] = []
    if table is not None:
        rows = decode_table_page(
            page, table, page_size=page_size, overflow_reader=overflow_reader,
            btree_offset=btree_offset, problems=problems, page_num=page_num,
        )
        if rows is None:
            return [], PAGE_NO_RECORDS
        cells = [
            ListedCell(
                r.rowid, r.values, table.columns if r.issue is None else None, r.layout, r.issue,
            )
            for r in rows
        ]
    elif page_type in (PAGE_TYPE_INDEX_LEAF, PAGE_TYPE_INDEX_INTERIOR):
        return [], PAGE_INDEX_NOT_TABLE
    else:
        parsed_table = parse_table_leaf_page(
            page, page_size=page_size, overflow_reader=overflow_reader,
            btree_offset=btree_offset, want_ranges=True, problems=problems, page_num=page_num,
        )
        if parsed_table is None:
            return [], PAGE_NO_RECORDS
        cells = [ListedCell(rowid, values, None, layout) for rowid, values, layout in parsed_table]
    return cells, ("rows" if cells else PAGE_EMPTY)


@dataclass
class DecodedRow:
    """One row of a table, decoded from a b-tree page: *rowid* (None for a
    WITHOUT ROWID table, whose rows the PRIMARY KEY columns identify),
    *values* in the table's declared column order, *column_fields[i]* the
    record field index behind declared column i (None: not in the record),
    *record_values* the record's fields as stored, and the cell's layout.

    A record that can't be placed into the table's columns has *issue*
    set (why, see placement_issue()); its *values* are then the record's
    fields as stored and *column_fields* is empty."""
    rowid: int | None
    values: list[Any]
    column_fields: list[int | None]
    record_values: list[Any]
    layout: RowByteLayout
    issue: ParseIssue | None = None


def decode_table_page(
    page: bytes,
    table: TableRecordLayout,
    *,
    page_size: int = 0,
    overflow_reader: Callable[[int], bytes | None] | None = None,
    btree_offset: int = 0,
    problems: list[ParseIssue] | None = None,
    page_num: int | str | None = None,
) -> list[DecodedRow] | None:
    """Decode the rows *table* keeps on one page of its b-tree.

    A rowid table's rows are on table-leaf pages (parse_table_leaf_page());
    a WITHOUT ROWID table's on index pages, leaf and interior
    (parse_index_page()). Returns None if *page* isn't a page of that kind
    that holds rows. Every decoded record is returned: one that can't be
    placed into the table's columns (see record_to_columns()) as stored,
    with its issue, and counted in one sqlite_btree.rows_not_mapped issue
    for the page.
    """
    cells: list[tuple[int | None, list[Any], RowByteLayout]]
    if table.without_rowid:
        parsed_index = parse_index_page(
            page, page_size=page_size, overflow_reader=overflow_reader,
            btree_offset=btree_offset, problems=problems, page_num=page_num,
        )
        if parsed_index is None:
            return None
        cells = [(None, values, layout) for values, layout in parsed_index]
    else:
        parsed_table = parse_table_leaf_page(
            page, page_size=page_size, overflow_reader=overflow_reader,
            btree_offset=btree_offset, want_ranges=True, problems=problems, page_num=page_num,
        )
        if parsed_table is None:
            return None
        cells = list(parsed_table)

    rows: list[DecodedRow] = []
    not_placed: list[list[Any]] = []
    for rowid, values, layout in cells:
        placed = record_to_columns(table, values)
        if placed is None:
            not_placed.append(values)
            rows.append(DecodedRow(
                rowid, list(values), [], values, layout, placement_issue(table, values),
            ))
            continue
        rows.append(DecodedRow(rowid, placed[0], placed[1], values, layout))
    if not_placed and problems is not None:
        problems.append(rows_not_mapped_issue(table, page_num, not_placed))
    return rows


def placement_issue(table: TableRecordLayout, values: list[Any]) -> ParseIssue:
    """Why record_to_columns() can't place *values* into *table*'s
    columns: the table's own layout issue, or the record's field count."""
    return table.issue or ParseIssue("sqlite_btree.record_field_count", {
        "fields": len(values),
        "stored": len(table.record_columns or ()),
        "pk": len(table.pk_columns),
    })


def rows_not_mapped_issue(
    table: TableRecordLayout, page_num: int | str | None, records: list[list[Any]]
) -> ParseIssue:
    """sqlite_btree.rows_not_mapped for *records* (record order) of one
    page that record_to_columns() couldn't place into *table*'s columns,
    with the first record's reason (placement_issue())."""
    reason = placement_issue(table, records[0] if records else [])
    return ParseIssue("sqlite_btree.rows_not_mapped", {
        "page": "?" if page_num is None else page_num, "count": len(records),
        "table": table.name, "reason": reason,
    })


def _is_interior(page_num: int, page: bytes, index_too: bool) -> bool:
    offset = 100 if page_num == 1 else 0
    if len(page) <= offset:
        return False
    return page[offset] == PAGE_TYPE_TABLE_INTERIOR or (index_too and page[offset] == PAGE_TYPE_INDEX_INTERIOR)


SchemaCache = dict[tuple[tuple[str, str], ...], tuple[set[str], str | None]]


def _without_rowid_of_schema(
    schema: tuple[tuple[str, str], ...], cache: SchemaCache,
) -> tuple[set[str], str | None]:
    """The WITHOUT ROWID tables among *schema* (table name, CREATE TABLE
    text, as one database state's sqlite_master stores them), decided by
    SQLite's own parse of that text: the rows are loaded as the schema of an
    empty in-memory database -- placeholder tables whose sqlite_master rows
    are rewritten to the stored name and text -- and PRAGMA table_list
    ("wr") read, as without_rowid_tables() does for the open database.
    Loading a schema, unlike running CREATE TABLE, accepts what an opened
    file accepts (reserved sqlite_ names, collations and functions this
    process doesn't define). Returns (tables, None), or (empty set, SQLite's
    message) when the schema can't be loaded."""
    if schema in cache:
        return cache[schema]
    result: set[str] = set()
    error: str | None = None
    conn = sqlite3.connect(":memory:")
    try:
        for i in range(len(schema)):
            conn.execute(f"CREATE TABLE crush_placeholder_{i}(x)")
        rowids = [r[0] for r in conn.execute("SELECT rowid FROM sqlite_master ORDER BY rowid")]
        conn.execute("PRAGMA writable_schema=ON")
        for rowid, (name, sql) in zip(rowids, schema):
            conn.execute("UPDATE sqlite_master SET name=?, tbl_name=?, sql=? WHERE rowid=?", (name, name, sql, rowid))
        version = conn.execute("PRAGMA schema_version").fetchone()[0]
        conn.execute(f"PRAGMA schema_version={int(version) + 1}")
        conn.execute("PRAGMA writable_schema=OFF")
        rows = conn.execute("PRAGMA main.table_list").fetchall()
        result = {str(r[1]) for r in rows if r[2] == "table" and r[4]}
    except sqlite3.Error as exc:
        error = str(exc)
    finally:
        conn.close()
    cache[schema] = (result, error)
    return result, error


@dataclass(frozen=True)
class _State:
    """One earlier database state: "base" (the database file without the
    WAL's frames), "tx" (after committed WAL transaction *tx*),
    "uncommitted" (with the uncommitted WAL frames of transaction *tx*) or
    "journal" (as the rollback journal restores it). *lost*: for the base
    state, the pages a checkpoint overwrote in the database file (as
    ranges, "" if none)."""
    kind: Literal["base", "tx", "uncommitted", "journal"]
    tx: int = 0
    lost: str = ""


def _tx_ranges(txs: list[int]) -> str:
    """Sorted transaction numbers as ranges: [3, 4, 5, 60] -> "3–5, 60"."""
    def piece(a: int, b: int) -> str:
        return str(a) if a == b else f"{a}–{b}"

    parts: list[str] = []
    start = prev = txs[0]
    for n in txs[1:]:
        if n != prev + 1:
            parts.append(piece(start, prev))
            start = n
        prev = n
    parts.append(piece(start, prev))
    return ", ".join(parts)


def _state_labels(states: list[_State]) -> list[ParseIssue]:
    """Every state of *states*, compactly: the base file, the committed WAL
    transactions as ranges, the uncommitted tail, the journal's state."""
    kinds = {s.kind for s in states}
    out: list[ParseIssue] = []
    for base in sorted({s for s in states if s.kind == "base"}, key=lambda s: s.lost):
        out.append(
            ParseIssue("sqlite_btree.state_wal_base_checkpointed", {"pages": base.lost}) if base.lost
            else ParseIssue("sqlite_btree.state_wal_base")
        )
    txs = sorted({s.tx for s in states if s.kind == "tx"})
    if len(txs) == 1:
        out.append(ParseIssue("sqlite_btree.state_wal_tx", {"tx": txs[0]}))
    elif txs:
        out.append(ParseIssue("sqlite_btree.state_wal_txs", {"txs": _tx_ranges(txs)}))
    for tx in sorted({s.tx for s in states if s.kind == "uncommitted"}):
        out.append(ParseIssue("sqlite_btree.state_wal_uncommitted", {"tx": tx}))
    if "journal" in kinds:
        out.append(ParseIssue("sqlite_btree.state_journal"))
    return out


class _StateFindings:
    """Issues found in earlier database states (WAL transactions, the
    state a rollback journal restores), each under a code of its own. One
    finding repeated in several states (e.g. every transaction rebuild
    meets the same page) is one issue naming every state it holds in."""

    def __init__(self) -> None:
        self._found: dict[tuple[Any, ...], list[Any]] = {}

    def add(self, code: str, params: dict[str, Any], state: _State, detail: str = "") -> None:
        key = (code, tuple(sorted((k, repr(v)) for k, v in params.items())), detail)
        entry = self._found.get(key)
        if entry is None:
            self._found[key] = [code, dict(params), {state}, detail]
        else:
            entry[2].add(state)

    def emit(self, problems: list[ParseIssue] | None) -> None:
        if problems is None:
            return
        for code, params, states, detail in self._found.values():
            problems.append(ParseIssue(code, {**params, "states": _state_labels(list(states))}, detail=detail))


def _wal_state(tx: int | None, committed: bool) -> _State:
    """A database state the WAL gives: the database file without the
    WAL's frames (tx None), after committed transaction *tx*, or with the
    uncommitted frames of transaction *tx*."""
    if tx is None:
        return _State("base")
    return _State("tx" if committed else "uncommitted", tx)


def _snapshot_tables(
    read: Callable[[int], bytes | None], page_size: int,
    page_type: Callable[[int], int | None] | None = None,
    schema_cache: SchemaCache | None = None,
    found: list[tuple[str, dict[str, Any], str]] | None = None,
) -> tuple[dict[int, str], set[int], bool]:
    """The page -> table map of one database state, read through *read*
    alone (no sqlite3 on the file): sqlite_master's b-tree from page 1 gives
    every table's root page and CREATE TABLE text, each table's b-tree is
    walked from its root (walk_btree) -- a table b-tree for a rowid table,
    an index b-tree for a WITHOUT ROWID table (see
    _without_rowid_of_schema(); ordinary indexes stay out of the map, as in
    build_page_table_map()). Returns (map, structure pages, has WITHOUT
    ROWID tables): the structure pages are every page whose change can
    change the map -- sqlite_master's own pages, every interior page of a
    table's b-tree and every page whose type doesn't fit its b-tree.
    *page_type* (the b-tree page type byte alone) spares reading every leaf
    page in full; only interior pages are read. What doesn't hold in that
    state goes to *found* as (code, params, detail):
    sqlite_btree.without_rowid_unknown_state, page_type_unexpected_state --
    a finding stays as long as no structure page changes."""
    structure: set[int] = set()
    roots: list[tuple[str, int, str | None]] = []
    pending = [1]
    seen: set[int] = set()
    while pending:
        num = pending.pop()
        if num in seen:
            continue
        seen.add(num)
        structure.add(num)
        page = read(num)
        offset = 100 if num == 1 else 0
        if page is None or len(page) < offset + 8:
            continue
        kind = page[offset]
        if kind == PAGE_TYPE_TABLE_LEAF:
            for _rowid, values in parse_table_leaf_page(
                page, page_size=page_size, btree_offset=offset, overflow_reader=read,
            ) or []:
                if len(values) >= 4 and values[0] == "table" and isinstance(values[3], int) and values[3] > 0:
                    sql = values[4] if len(values) >= 5 and isinstance(values[4], str) else None
                    roots.append((str(values[1]), values[3], sql))
        elif kind == PAGE_TYPE_TABLE_INTERIOR and len(page) >= offset + 12:
            pending.extend(_child_pages(page, offset))
    schema = tuple((name, sql) for name, _root, sql in roots if sql is not None)
    without_rowid, error = _without_rowid_of_schema(schema, {} if schema_cache is None else schema_cache)
    if error is not None and found is not None:
        found.append(("sqlite_btree.without_rowid_unknown_state", {}, error))
    walked: list[ParseIssue] = []
    mapping: dict[int, str] = {}
    for name, root, _sql in roots:
        kind_name: Literal["table", "index"] = "index" if name in without_rowid else "table"
        for num in walk_btree(root, read, kind_name, walked, owner=name, page_type=page_type,
                              interior_pages=structure):
            mapping.setdefault(num, name)
    for issue in walked:
        if isinstance(issue.params.get("page"), int):
            structure.add(issue.params["page"])
        if found is not None:
            # walk_btree reports in the terms of the current file; here it is
            # a fact of this earlier state
            code = "sqlite_btree.page_type_unexpected_state" if issue.code == "sqlite_btree.page_type_unexpected" \
                else issue.code
            found.append((code, dict(issue.params), ""))
    return mapping, structure, bool(without_rowid)


def _child_pages(page: bytes, offset: int) -> list[int]:
    """The child page numbers of a table-interior page (cells + rightmost)."""
    cell_count = struct.unpack_from(">H", page, offset + 3)[0]
    out = [struct.unpack_from(">I", page, offset + 8)[0]]
    for i in range(cell_count):
        ptr = offset + 12 + i * 2
        if ptr + 2 > len(page):
            break
        cell = struct.unpack_from(">H", page, ptr)[0]
        if cell + 4 <= len(page):
            out.append(struct.unpack_from(">I", page, cell)[0])
    return [c for c in out if c]


def page_tables_of_state(
    db_path: Path, page_size: int, overlay: dict[int, bytes],
    problems: list[ParseIssue] | None = None,
) -> dict[int, str]:
    """The page -> table map of the database state the base file gives
    with *overlay* (page number -> bytes) laid over it -- e.g. the state a
    rollback journal restores. Read without sqlite3 on the file (see
    _snapshot_tables); *problems* receives why attribution may be missing."""
    if not page_size:
        return {}
    try:
        db_file: Any = open(db_path, "rb")
        page_count = db_path.stat().st_size // page_size
    except OSError:
        db_file, page_count = None, 0

    def read(num: int) -> bytes | None:
        return _read_page(num, overlay, page_size, db_file, page_count)

    findings = _StateFindings()
    found: list[tuple[str, dict[str, Any], str]] = []
    try:
        return _snapshot_tables(read, page_size, found=found)[0]
    finally:
        if db_file is not None:
            db_file.close()
        for code, params, detail in found:
            findings.add(code, params, _State("journal"), detail)
        findings.emit(problems)


@dataclass(frozen=True)
class DbState:
    """One database state the WAL gives (see WalStates.state()): *read* a
    page's bytes and *page_type* its b-tree page type byte as they are in
    that state, None for a page not in the files or in *lost*. *lost*: the
    pages whose content in this state no file holds any more -- a checkpoint
    copied a later frame of the page into the database file, and the WAL
    only holds that later version."""
    end_frame: int
    read: Callable[[int], bytes | None]
    page_type: Callable[[int], int | None]
    lost: frozenset[int]


class WalStates:
    """The pages of every database state a WAL gives: the database file
    before the WAL, the state after each committed transaction, and the
    state with the uncommitted frames at the end of the log.

    For the state ending at log frame E, page p is:
      1. the last log frame <= E that writes p, if any;
      2. otherwise lost, if a log frame in (E, n_backfill] writes p: a
         checkpoint copied that later frame into the database file, over the
         version state E had, and the WAL doesn't hold the earlier one;
      3. otherwise the database file's page.
    With n_backfill 0 (nothing checkpointed, or not known) this is the
    database file plus the log frames up to E.

    *frames* is classify_wal_frames()'s list: frame numbers count from the
    start of the WAL file, 1-based, as nBackfill in the -shm does (see
    WalCheckpoint), so n_backfill compares with them directly. Only frames of
    the log SQLite reads (tx not None) are used. Close the database file
    with close()."""

    def __init__(
        self, db_path: Path, wal_data: bytes, frames: list[dict[str, Any]], page_size: int,
        n_backfill: int = 0,
    ) -> None:
        self._wal = wal_data
        self._page_size = page_size
        self.n_backfill = n_backfill
        self._writes: dict[int, list[int]] = {}
        self._data_offset: dict[int, int] = {}
        for f in frames:
            if f["tx"] is not None:
                self._writes.setdefault(f["page"], []).append(f["frame"])
                self._data_offset[f["frame"]] = f["offset"] + _WAL_FRAME_HEADER_SIZE
        try:
            self._db_file: Any = open(db_path, "rb")
            self._page_count = db_path.stat().st_size // page_size if page_size else 0
        except OSError:
            self._db_file, self._page_count = None, 0

    def close(self) -> None:
        if self._db_file is not None:
            self._db_file.close()
            self._db_file = None

    def _file_bytes(self, num: int, offset: int, size: int) -> bytes | None:
        if self._db_file is None or not (1 <= num <= self._page_count):
            return None
        self._db_file.seek((num - 1) * self._page_size + offset)
        data = self._db_file.read(size)
        return data if len(data) == size else None

    def state(self, end_frame: int) -> DbState:
        """The state after log frame *end_frame* (0: the database file
        before the WAL; a commit frame: after its transaction)."""
        latest: dict[int, int] = {}
        lost: set[int] = set()
        for page, writes in self._writes.items():
            idx = bisect.bisect_right(writes, end_frame)
            if idx:
                latest[page] = writes[idx - 1]
            elif writes[0] <= self.n_backfill:
                lost.add(page)
        page_size = self._page_size

        def read(num: int) -> bytes | None:
            frame = latest.get(num)
            if frame is not None:
                start = self._data_offset[frame]
                return self._wal[start:start + page_size]
            if num in lost:
                return None
            return self._file_bytes(num, 0, page_size)

        def page_type(num: int) -> int | None:
            offset = 100 if num == 1 else 0
            frame = latest.get(num)
            if frame is not None:
                start = self._data_offset[frame] + offset
                return self._wal[start] if start < len(self._wal) else None
            if num in lost:
                return None
            byte = self._file_bytes(num, offset, 1)
            return byte[0] if byte else None

        return DbState(end_frame, read, page_type, frozenset(lost))


def wal_frame_tables(
    db_path: Path,
    wal_data: bytes,
    frames: list[dict[str, Any]],
    page_size: int,
    current_map: dict[int, str],
    problems: list[ParseIssue] | None = None,
    checkpoint: WalCheckpoint | None = None,
    from_current: set[int] | None = None,
) -> dict[int, str]:
    """The table each WAL frame's page belonged to when the frame was
    written: {frame number: table name}, for frames of a page of a table's
    b-tree (table b-tree of a rowid table, index b-tree of a WITHOUT ROWID
    table). *problems* receives why attribution may be missing.

    A committed frame belongs to the database state its transaction
    committed, an uncommitted frame to the state of the whole log SQLite
    reads; each state's pages come from WalStates, with *checkpoint*'s
    nBackfill (the -shm's WAL-index header; not usable or None: as if
    nothing was checkpointed, and *problems* says the earlier states are not
    verified). The table is the one whose b-tree reaches the page in that
    state -- a page freed or reused later keeps the table it had. Frames
    outside the log (Invalid, WAL slack: no state they belong to can be
    rebuilt from the files) and Active frames (the current state) get
    *current_map*. The map is rebuilt only for a transaction that writes a
    structure page (see _snapshot_tables); any other write leaves every
    table's pages as they were.

    A state whose walk meets a page a checkpoint overwrote (WalStates' lost
    pages) has an incomplete map: a frame whose page is reached through
    known pages keeps its exact table; a frame whose page isn't reached gets
    the table its page has in *current_map*, and its number goes to
    *from_current*. That is a marked fallback, not a reconstruction: the
    page's table in its own state can't be read from the files, the current
    table is the only candidate there is, and the mark travels with the
    frame so it is never shown as the earlier state's table. A page with no
    table in *current_map* stays unattributed; the state's finding names the
    lost pages."""
    out: dict[int, str] = {}
    if not frames or not page_size:
        return out
    if checkpoint is None or not checkpoint.usable:
        if problems is not None and any(f["status"] in ("Superseded", "Uncommitted") for f in frames):
            reason = checkpoint.reason if checkpoint is not None else ParseIssue("sqlite_wal.shm_not_read")
            problems.append(ParseIssue("sqlite_wal.states_unverified", {"reason": reason}))
    n_backfill = checkpoint.backfilled if checkpoint is not None else 0
    states = WalStates(db_path, wal_data, frames, page_size, n_backfill)
    current = [states.state(0)]
    # Lost pages the walk of the state last rebuilt met.
    met_lost: set[int] = set()

    def read(num: int) -> bytes | None:
        if num in current[0].lost:
            met_lost.add(num)
            return None
        return current[0].read(num)

    def page_type(num: int) -> int | None:
        if num in current[0].lost:
            met_lost.add(num)
            return None
        return current[0].page_type(num)

    schema_cache: SchemaCache = {}
    findings = _StateFindings()
    # What doesn't hold in the state last rebuilt; it holds in every later
    # state until a structure page changes (then the map is rebuilt).
    state_found: list[tuple[str, dict[str, Any], str]] = []

    def rebuild() -> tuple[dict[int, str], set[int], bool]:
        state_found.clear()
        met_lost.clear()
        snapshot, structure, index_too = _snapshot_tables(read, page_size, page_type, schema_cache, state_found)
        # A lost page met may be a structure page: when a frame writes it,
        # the map is rebuilt. Lost pages only become known by being written.
        structure |= met_lost
        if met_lost:
            state_found.append(("sqlite_btree.pages_lost_checkpoint_state",
                                {"pages": _tx_ranges(sorted(met_lost))}, ""))
        return snapshot, structure, index_too

    def record(state: _State) -> None:
        for code, params, detail in state_found:
            findings.add(code, params, state, detail)

    try:
        # A page that becomes an interior page (a root leaf split) can
        # change the map although it was no structure page: a table-interior
        # page always, an index-interior page when the state has WITHOUT
        # ROWID tables (ordinary indexes are not in the map).
        snapshot, structure, index_too = rebuild()
        incomplete = bool(met_lost)
        base_lost = current[0].lost
        record(_State("base", lost=_tx_ranges(sorted(base_lost)) if base_lost else ""))
        log = [f for f in frames if f["tx"] is not None]
        pending: list[dict[str, Any]] = []
        for f in log:
            pending.append(f)
            if not (f["is_commit"] or f is log[-1]):
                continue
            current[0] = states.state(f["frame"])
            if any(p["page"] in structure or _is_interior(p["page"], current[0].read(p["page"]) or b"", index_too)
                   for p in pending):
                snapshot, structure, index_too = rebuild()
                incomplete = bool(met_lost)
            record(_wal_state(f["tx"], f["is_commit"]))
            for p in pending:
                if p["status"] not in ("Superseded", "Uncommitted"):
                    continue
                if p["page"] in snapshot:
                    out[p["frame"]] = snapshot[p["page"]]
                elif incomplete and p["page"] in current_map:
                    out[p["frame"]] = current_map[p["page"]]
                    if from_current is not None:
                        from_current.add(p["frame"])
            pending = []
    finally:
        states.close()
        findings.emit(problems)
    for f in frames:
        if f["frame"] not in out and f["status"] not in ("Superseded", "Uncommitted"):
            table = current_map.get(f["page"])
            if table is not None:
                out[f["frame"]] = table
    return out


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


# ---------------------------------------------------------------------------
# Live row/cell → exact on-disk byte range ("Locate in Hex")
# ---------------------------------------------------------------------------

def _read_db_page(db_path: Path, page_num: int, page_size: int) -> bytes | None:
    """Read one page directly from the base file. A small local copy of
    sqlite_freelist.read_raw_page()'s logic rather than importing it --
    sqlite_freelist.py already imports from this module, so importing back
    would be circular.
    """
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
    table_viewer.py's _inject_wal_rows() to resolve a WAL-history row's own
    column byte ranges (its page is already known, unlike locate_cell()'s
    page_table_map search)."""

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
    for locate_offset()'s "base" mode, where the caller (a Hex pane showing
    the base file's own raw bytes, unmerged with any WAL frame) needs
    ranges decoded strictly from what's actually at those offsets in the
    base file, not from whichever version SQLite would currently prefer.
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
) -> CellLocation | None:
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
            return CellLocation(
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
) -> CellLocation | None:
    """Find a live row's (and optionally one column's) exact on-disk byte
    range(s).

    The row may currently live in the base file or, if not yet
    checkpointed, only in a committed -wal frame; whichever it is, ranges
    are returned against *that* file (CellLocation.file_kind), never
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

            return CellLocation(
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
    relative to *file_kind* ("base" or "wal" -- whichever file a Hex pane
    is currently displaying raw, unmerged bytes of), find which row -- and,
    if the offset falls inside one specific column's own bytes, which
    column -- of *table_name* it belongs to.

    Cheaper than locate_cell(): resolves the one page the offset falls on
    directly, rather than scanning every page of the table. Returns None if
    the offset doesn't land on a table-leaf page *page_table_map*
    attributes to *table_name* -- never guesses a nearby/likely row.

    "base" mode reads strictly from the base file (see _raw_base_accessors)
    -- what the Hex pane shows there is the base file's own bytes, so
    decoding must never silently substitute a -wal-overridden version of a
    page, which could have different field lengths and shift every range.
    "wal" mode resolves the specific frame *offset* falls in (a page can
    have multiple frames across a WAL file's history; only the latest is
    resolvable here, same "current version" semantics as locate_cell()) and
    otherwise reads like locate_cell() (preferring -wal versions of any
    overflow pages visited too), since a WAL frame's payload can legitimately
    reference not-yet-superseded overflow pages either way.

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


@dataclass
class SqliteCellLocator:
    """CellLocator (crush/core/cell_locator.py) implementation for a real
    SQLite file, backing TableViewer's embedded Hex pane.

    Wraps locate_cell()/locate_offset() with the page_size/page_table_map/
    wal_data they need. Those are supplied as callables rather than plain
    values so this can be constructed once, eagerly, in TableViewer.__init__
    without forcing an early sqlite3 connection or B-tree walk -- the
    callables are TableViewer's own already-lazy, already-cached
    _get_page_size()/_ensure_page_table_map()/_get_wal_data(), so nothing
    about their timing or caching changes versus calling locate_cell()/
    locate_offset() directly the way the hex-pane methods used to.
    """
    db_path: Path
    page_size_provider: Callable[[], int]
    page_table_map_provider: Callable[[], dict[int, str]]
    wal_data_provider: Callable[[], bytes | None]
    # Record layouts (read_table_layouts()): a WITHOUT ROWID table's rows
    # are keyed by their PRIMARY KEY tuple instead of a rowid.
    table_layouts_provider: Callable[[], dict[str, TableRecordLayout]] | None = None

    def _layout(self, table_name: str) -> TableRecordLayout | None:
        if self.table_layouts_provider is None:
            return None
        return self.table_layouts_provider().get(table_name)

    def default_file_kind(self) -> str:
        return "base"

    def read_file(self, file_kind: str) -> bytes | None:
        path = Path(str(self.db_path) + "-wal") if file_kind == "wal" else self.db_path
        try:
            return path.read_bytes()
        except OSError:
            return None

    def label_for(self, file_kind: str) -> str:
        return "-wal file" if file_kind == "wal" else "db file"

    def locate_cell(
        self, table_name: str, row_key: Any, col_idx: int | None
    ) -> CellLocation | None:
        page_size = self.page_size_provider()
        if page_size == 0:
            return None
        layout = self._layout(table_name)
        key = row_key if layout is not None and layout.without_rowid else int(row_key)
        return locate_cell(
            self.db_path, table_name, key, col_idx, page_size,
            self.page_table_map_provider(), self.wal_data_provider(), layout,
        )

    def locate_offset(
        self, table_name: str, file_kind: str, offset: int
    ) -> tuple[Any, int | None] | None:
        page_size = self.page_size_provider()
        if page_size == 0:
            return None
        return locate_offset(
            self.db_path, table_name, offset, file_kind, page_size,
            self.page_table_map_provider(), self.wal_data_provider(),
            self._layout(table_name),
        )
