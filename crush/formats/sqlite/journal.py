# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""SQLite rollback journal (`-journal`) and the database image after a
rollback, built in memory.

A rollback journal holds the *pre-transaction* image of every page a
still-open (or crash-interrupted) transaction has touched, so SQLite can
undo an incomplete write on next open. Unlike a `-wal`, where every
committed frame is part of the database's *current* state, a rollback
journal's page images are the *old*, pre-write content.

Nothing here applies anything to a file. Every function is a read-only
transform over bytes already in memory: parsing the journal into (header,
page-record) structures, and -- only for a journal whose magic and every
page checksum validate (JournalParseResult.mergeable) -- building the image
SQLite's own hot-journal rollback would produce, in memory, for the caller
to open via sqlite3.Connection.deserialize() (never via a file path SQLite's
own engine could detect a hot journal next to and roll back against).

Journal layout (SQLite file format documentation, section 4 "The Rollback
Journal"; SQLite's pager.c):

    Offset 0-7:   Magic: d9 d5 05 f9 20 a1 63 d7
    Offset 8-11:  Page-record count (nRec), big-endian u32.
                  0xFFFFFFFF means "unknown" -- read until the next header
                  or EOF instead of trusting a count.
    Offset 12-15: Checksum nonce (cksumInit), big-endian u32.
    Offset 16-19: Original database size in pages (dbOrigSize), big-endian
                  u32 -- the size to truncate back to on rollback.
    Offset 20-23: Sector size the writer used, big-endian u32. The header is
                  zero-padded out to this many bytes.
    Offset 24-27: Database page size, big-endian u32.
    ... zero padding up to `sector size` bytes ...
    Then, repeated `nRec` times (or until EOF/next header if nRec unknown):
        4 bytes  page number, big-endian
        N bytes  page's pre-transaction content (N = page size)
        4 bytes  checksum, big-endian (see _pager_checksum)

A single journal file can hold several such header+records segments (SQLite
starts a new header whenever it syncs mid-transaction, e.g. before dirty
pages spill to the database file), each with its own magic and checksums. A
segment's header starts at the first multiple of the sector size at or
after the end of the previous segment's records (pager.c
journalHdrOffset()).
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Any

from .freeblocks import RECORD_PAGE_TYPES, extract_freeblocks
from .page import PAGE_TYPE_TABLE_LEAF, RowByteLayout, parse_index_page, parse_table_leaf_page
from .status import Status
from .unallocated import extract_unallocated_space

JOURNAL_MAGIC = bytes((0xD9, 0xD5, 0x05, 0xF9, 0x20, 0xA1, 0x63, 0xD7))

_HEADER_FIELDS_SIZE = 28  # magic(8) + nRec(4) + nonce(4) + dbOrigSize(4) + sectorSize(4) + pageSize(4)
_NO_RECORD_COUNT = 0xFFFFFFFF
_MIN_PAGE_SIZE = 512
_MAX_PAGE_SIZE = 65536


def _pager_checksum(nonce: int, page: bytes, page_size: int) -> int:
    """SQLite pager.c's pager_cksum(): the journal header's nonce plus every
    200th byte of the page, counted from the end. A weak, non-cryptographic
    checksum: SQLite only needs it to detect a page half-written by a crash.
    A valid checksum shows the page wasn't cut off by that crash, not that
    it wasn't otherwise changed.
    """
    cksum = nonce
    i = page_size - 200
    while i > 0:
        cksum = (cksum + page[i]) & 0xFFFFFFFF
        i -= 200
    return cksum


@dataclass
class JournalHeader:
    offset: int             # absolute file offset this header starts at
    n_rec: int               # 0xFFFFFFFF = unknown, must scan
    nonce: int
    db_orig_size: int        # pages, pre-transaction database size
    sector_size: int
    page_size: int
    records_start: int       # absolute offset of the first page record


@dataclass
class JournalPageRecord:
    segment_index: int
    record_index: int
    page_num: int
    page_offset: int         # absolute offset of this record's page DATA (not its page-number field)
    page_size: int
    data: bytes
    checksum_offset: int     # absolute offset of this record's 4-byte checksum
    checksum_stored: int
    checksum_computed: int
    checksum_valid: bool


@dataclass
class JournalSegment:
    index: int
    header: JournalHeader
    records: list[JournalPageRecord]
    # True only if every record in this segment checksums correctly and, when
    # the header declared a record count, exactly that many were found --
    # i.e. this segment is not the tail end of a journal that a crash cut off
    # mid-write. A segment failing this never contributes to a rollback
    # reconstruction (JournalParseResult.mergeable /
    # reconstruct_post_rollback_image()), only to the record inventory.
    fully_valid: bool


@dataclass
class JournalParseResult:
    segments: list[JournalSegment] = field(default_factory=list)
    trailing_data: bytes | None = None  # unparsed tail (e.g. a super-journal name pointer); not decoded
    trailing_offset: int = 0
    page_size: int = 0
    # True only if there is at least one segment and every segment is
    # fully_valid -- the gate reconstruct_post_rollback_image() and every
    # caller that would merge journal content into a "current" view checks.
    mergeable: bool = False
    error: Status | None = None


def parse_rollback_journal(data: bytes) -> JournalParseResult:
    """Parse a rollback-journal file's bytes into header+record segments.

    Never raises on malformed input -- an unparseable file yields no
    segments and JournalParseResult.error (`journal.no_valid_header`) says
    so (e.g. a zeroed header, which is what a *stale* PERSIST-mode journal
    looks like: SQLite keeps the file after every commit but zeroes its
    header so it's recognized as "not hot" on next open).
    """
    segments: list[JournalSegment] = []
    offset = 0
    seg_index = 0

    while offset + 8 <= len(data) and data[offset:offset + 8] == JOURNAL_MAGIC:
        header = _parse_header(data, offset)
        if header is None:
            break

        records: list[JournalPageRecord] = []
        pos = header.records_start
        record_size = 4 + header.page_size + 4
        want = None if header.n_rec == _NO_RECORD_COUNT else header.n_rec
        rec_index = 0

        while pos + record_size <= len(data):
            if want is not None and rec_index >= want:
                break
            if want is None and data[pos:pos + 8] == JOURNAL_MAGIC:
                break  # next header segment starts here

            page_num = struct.unpack_from(">I", data, pos)[0]
            page_data_start = pos + 4
            page_data = bytes(data[page_data_start:page_data_start + header.page_size])
            checksum_off = page_data_start + header.page_size
            checksum_stored = struct.unpack_from(">I", data, checksum_off)[0]
            checksum_computed = _pager_checksum(header.nonce, page_data, header.page_size)

            records.append(JournalPageRecord(
                segment_index=seg_index,
                record_index=rec_index,
                page_num=page_num,
                page_offset=page_data_start,
                page_size=header.page_size,
                data=page_data,
                checksum_offset=checksum_off,
                checksum_stored=checksum_stored,
                checksum_computed=checksum_computed,
                checksum_valid=checksum_computed == checksum_stored,
            ))
            pos += record_size
            rec_index += 1

        fully_valid = (
            bool(records)
            and all(r.checksum_valid for r in records)
            and (want is None or len(records) == want)
        )
        segments.append(JournalSegment(
            index=seg_index, header=header, records=records, fully_valid=fully_valid,
        ))
        seg_index += 1
        # A following header starts at the next multiple of the header size
        # (the writer's sector size) from the start of the file, not right
        # after the last record (pager.c journalHdrOffset()). Only when one
        # is there does reading move to it; otherwise the tail starts right
        # after the last record (the bytes up to the boundary are part of it).
        header_size = header.records_start - header.offset
        boundary = ((pos - 1) // header_size + 1) * header_size if pos else 0
        if data[pos:pos + 8] == JOURNAL_MAGIC:
            offset = pos  # a header right after the records (found while reading them)
        elif data[boundary:boundary + 8] == JOURNAL_MAGIC:
            offset = boundary
        else:
            offset = pos
            break

    trailing = data[offset:] if offset < len(data) else None
    page_size = segments[0].header.page_size if segments else 0
    mergeable = bool(segments) and all(s.fully_valid for s in segments)
    error = None
    if not segments:
        error = Status("journal.no_valid_header")

    return JournalParseResult(
        segments=segments,
        trailing_data=trailing,
        trailing_offset=offset,
        page_size=page_size,
        mergeable=mergeable,
        error=error,
    )


def _parse_header(data: bytes, offset: int) -> JournalHeader | None:
    if offset + _HEADER_FIELDS_SIZE > len(data) or data[offset:offset + 8] != JOURNAL_MAGIC:
        return None

    n_rec        = struct.unpack_from(">I", data, offset + 8)[0]
    nonce        = struct.unpack_from(">I", data, offset + 12)[0]
    db_orig_size = struct.unpack_from(">I", data, offset + 16)[0]
    sector_size  = struct.unpack_from(">I", data, offset + 20)[0]
    page_size    = struct.unpack_from(">I", data, offset + 24)[0]

    if page_size < _MIN_PAGE_SIZE or page_size > _MAX_PAGE_SIZE or (page_size & (page_size - 1)) != 0:
        return None  # not a power-of-two SQLite page size: not a header

    # The header is zero-padded out to the sector size on disk. A sector
    # size below the header fields or beyond the file falls back to the
    # unpadded field size.
    header_size = sector_size if _HEADER_FIELDS_SIZE <= sector_size <= len(data) - offset else _HEADER_FIELDS_SIZE

    return JournalHeader(
        offset=offset,
        n_rec=n_rec,
        nonce=nonce,
        db_orig_size=db_orig_size,
        sector_size=sector_size,
        page_size=page_size,
        records_start=offset + header_size,
    )


def build_journal_page_overlay(result: JournalParseResult) -> dict[int, bytes]:
    """Return {page_num: pre-transaction page bytes}, first record wins.

    A page journaled more than once (a later header segment re-journals a
    page a savepoint first dirtied) keeps its *earliest* recorded image --
    the state before any of this transaction's writes, which is what
    rolling all the way back restores. Returns {} unless every segment
    validated (result.mergeable): a partly valid journal never contributes a
    subset of pages.
    """
    if not result.mergeable:
        return {}
    overlay: dict[int, bytes] = {}
    for segment in result.segments:
        for rec in segment.records:
            overlay.setdefault(rec.page_num, rec.data)
    return overlay


def read_db_header_page_size(data: bytes) -> int:
    """Return the page size declared in a SQLite database file's own
    100-byte header (offset 16-17, big-endian u16; the special value 1
    means 65536), or 0 if *data* is too short to contain one.
    """
    if len(data) < 18:
        return 0
    raw = struct.unpack_from(">H", data, 16)[0]
    return 65536 if raw == 1 else raw


def reconstruct_post_rollback_image(
    base_data: bytes,
    page_size: int,
    result: JournalParseResult,
    wal_overlay: dict[int, bytes] | None = None,
) -> bytes | None:
    """Build the database image SQLite's own hot-journal rollback would
    produce, in memory -- never writes anything, never reads anything beyond
    the bytes passed in.

    Layers applied in order (each overriding the previous for any page it
    touches): the base file as given, then *wal_overlay* (committed -wal
    frames, build_wal_page_overlay()), then the journal's own
    pre-transaction pages. Returns None if *result* isn't mergeable, its
    page size isn't *page_size*, *page_size* is invalid, or a record names a
    page beyond the pre-transaction size -- never a partial reconstruction.
    """
    if not result.mergeable or page_size <= 0 or not result.segments:
        return None

    # The journal's own declared page size (result.page_size, from its
    # header) must agree with the base database's -- a mismatch means this
    # -journal doesn't belong to this database, and applying its records at
    # the wrong stride would misalign every page.
    if result.page_size != page_size:
        return None

    # A rollback journal only records the pre-transaction content of a page
    # that existed before the write -- a page the transaction newly
    # allocated is rolled back by truncation alone (see below). page_num
    # isn't covered by the page checksum (only the page content is), so a
    # record naming a page beyond the pre-transaction size is corrupt or
    # crafted: the whole reconstruction is refused rather than grown to
    # that page.
    orig_pages = result.segments[0].header.db_orig_size or (len(base_data) // page_size)
    for segment in result.segments:
        for rec in segment.records:
            if rec.page_num < 1 or rec.page_num > orig_pages:
                return None

    image = bytearray(base_data)

    def _apply(pn: int, page_bytes: bytes) -> None:
        start = (pn - 1) * page_size
        end = start + page_size
        if end > len(image):
            image.extend(b"\x00" * (end - len(image)))
        image[start:end] = page_bytes

    if wal_overlay:
        for pn, page_bytes in wal_overlay.items():
            if pn >= 1 and len(page_bytes) == page_size:
                _apply(pn, page_bytes)

    for pn, page_bytes in build_journal_page_overlay(result).items():
        if pn >= 1:
            _apply(pn, page_bytes)

    # Truncate back to the size the database had before this transaction
    # began, if the transaction had grown the file (dbOrigSize is 0 when a
    # transaction never changed the page count).
    orig_pages = result.segments[0].header.db_orig_size
    if orig_pages > 0:
        target_len = orig_pages * page_size
        if target_len < len(image):
            del image[target_len:]

    # The image is complete on its own -- clear the WAL-mode version bytes
    # (header offsets 18/19) so nothing that opens it looks for a -wal, and
    # set the header's database size (offset 28) to the image's pages.
    if len(image) >= 20 and image[18] == 2 and image[19] == 2:
        image[18] = 1
        image[19] = 1
    if len(image) >= 32 and page_size:
        struct.pack_into(">I", image, 28, len(image) // page_size)

    return bytes(image)


@dataclass
class JournalRow:
    """One entry from a journal page image -- a live table-leaf cell, an
    index b-tree cell (a WITHOUT ROWID table's row or an ordinary index's
    entry; *values* in record order), a deleted row's bytes in a freeblock,
    or non-zero unallocated space. *file_offset*/*byte_length* locate the
    entry's own bytes within the journal file (not the database), whether
    or not the journal is mergeable.
    """
    segment_index: int
    record_index: int
    page_num: int
    kind: str  # "Live cell" | "Index cell" | "Freeblock (deleted)" | "Unallocated slack"
    rowid: int | None
    values: list[Any] | None
    raw: bytes | None
    file_offset: int
    byte_length: int
    checksum_valid: bool


def extract_journal_rows(
    result: JournalParseResult, problems: list[Status] | None = None,
) -> list[JournalRow]:
    """Every live cell, freeblock and non-zero unallocated gap of every page
    record in *result*, with the same page decoders as for database pages (a
    journal page record is a database page). Each page image stands on its
    own (no overflow chain followed across records, no database needed), so
    this works for a journal read without its database as well. Pass
    *problems* to learn about cells that couldn't be decoded and broken
    freeblock chains.
    """
    rows: list[JournalRow] = []
    for segment in result.segments:
        for rec in segment.records:
            page = rec.data
            btree_offset = 100 if rec.page_num == 1 else 0
            if len(page) <= btree_offset or page[btree_offset] not in RECORD_PAGE_TYPES:
                continue

            cells: list[tuple[str, int | None, list[Any], RowByteLayout]]
            if page[btree_offset] == PAGE_TYPE_TABLE_LEAF:
                parsed = parse_table_leaf_page(
                    page, page_size=rec.page_size, btree_offset=btree_offset, want_ranges=True,
                    problems=problems, page_num=rec.page_num,
                )
                cells = [("Live cell", rowid, values, layout) for rowid, values, layout in parsed or ()]
            else:
                # An index b-tree page: a WITHOUT ROWID table's rows or an
                # ordinary index's entries -- the page alone doesn't say
                # which; values in record order.
                index_cells = parse_index_page(
                    page, page_size=rec.page_size, btree_offset=btree_offset,
                    problems=problems, page_num=rec.page_num,
                )
                cells = [("Index cell", None, values, layout) for values, layout in index_cells or ()]
            for kind, rowid, values, layout in cells:
                cell_start, cell_end = layout.page_local_range
                rows.append(JournalRow(
                    segment_index=rec.segment_index, record_index=rec.record_index,
                    page_num=rec.page_num, kind=kind, rowid=rowid, values=values,
                    raw=None,
                    file_offset=rec.page_offset + cell_start,
                    byte_length=cell_end - cell_start,
                    checksum_valid=rec.checksum_valid,
                ))

            # Freeblocks and unallocated space are read with the b-tree
            # header at offset 0 (extract_freeblocks(),
            # extract_unallocated_space()); page 1's is at offset 100, so
            # page 1 gets none -- as when scanning a database's own page 1.
            for fb in extract_freeblocks(page, problems, rec.page_num):
                # fb["offset"]/["size"] describe the whole freeblock
                # (including its own 4-byte next-pointer+size header);
                # fb["data"] is only the content after that header -- the
                # range is moved to match, so it covers the content, not the
                # freeblock's own 4 bytes.
                content_offset = fb["offset"] + (fb["size"] - len(fb["data"]))
                rows.append(JournalRow(
                    segment_index=rec.segment_index, record_index=rec.record_index,
                    page_num=rec.page_num, kind="Freeblock (deleted)", rowid=None, values=None,
                    raw=fb["data"],
                    file_offset=rec.page_offset + content_offset,
                    byte_length=len(fb["data"]),
                    checksum_valid=rec.checksum_valid,
                ))

            slack = extract_unallocated_space(page, problems, rec.page_num)
            if slack is not None:
                rows.append(JournalRow(
                    segment_index=rec.segment_index, record_index=rec.record_index,
                    page_num=rec.page_num, kind="Unallocated slack", rowid=None, values=None,
                    raw=slack["data"],
                    file_offset=rec.page_offset + slack["offset"],
                    byte_length=slack["size"],
                    checksum_valid=rec.checksum_valid,
                ))

    return rows
