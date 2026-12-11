# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Every IFD and entry of an image's EXIF TIFF block, with offsets.

exif_metadata() in crush/parsers/exif_reader.py picks a few fields for the
Properties panel; this walks the whole structure for a full listing:
the main IFD chain (IFD0, IFD1 -- in a JPEG the thumbnail's, in a TIFF
file the next page --, ...), and the IFDs its pointer tags lead to (Exif,
GPS, Interoperability, SubIFDs), in the order a depth-first walk from
IFD0 reaches them. Every entry is kept, also one whose tag number none of
the specs in crush/parsers/exif_tags.py names, with its value bytes as
stored. A MakerNote is one UNDEFINED value like any other: its vendor
format is not decoded.

A file can hold more than one EXIF block; each is read on its own, with
its own status, and one that can't be read is listed with the reason.

Offsets are relative to the start of the TIFF block (its byte-order mark);
ExifBlock.tiff_offset is where that block starts in the image bytes, None
where it isn't known (HEIF: pillow-heif hands over a copy).

An entry or IFD that can't be read is listed with the reason, never
dropped; a value that is unreadable keeps its entry. An IFD that more than
one pointer leads to is read once, the other pointers name it.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Any

from crush.core.issues import ParseIssue, ParseIssueError, issue_from_exception
from crush.parsers.exif_containers import LocatedBlock
from crush.parsers.exif_reader import counted_status, locate_exif, shown_block
from crush.parsers.exif_tags import GPS_TAGS, INTEROP_TAGS, TIFF_TAGS

# TIFF type -> byte size of one value: TIFF 6.0 types 1-12, IFD (13, Adobe
# TIFF Technical Note 1) and UTF-8 (129, Exif 3.0).
TYPE_SIZES: dict[int, int] = {
    1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 6: 1, 7: 1, 8: 2, 9: 4, 10: 8, 11: 4, 12: 8,
    13: 4, 129: 1,
}

TYPE_NAMES: dict[int, str] = {
    1: "BYTE", 2: "ASCII", 3: "SHORT", 4: "LONG", 5: "RATIONAL", 6: "SBYTE",
    7: "UNDEFINED", 8: "SSHORT", 9: "SLONG", 10: "SRATIONAL", 11: "FLOAT",
    12: "DOUBLE", 13: "IFD", 129: "UTF-8",
}

_NUMERIC_FORMATS: dict[int, str] = {
    1: "B", 3: "H", 4: "I", 6: "b", 8: "h", 9: "i", 11: "f", 12: "d", 13: "I",
}

# Values decoded per entry (numbers; bytes of ASCII, UTF-8, UNDEFINED);
# ExifBlock.value_bytes() gives all of them.
DECODE_LIMIT = 4096
# A crafted chain can make IFDs overlap and point at each other: past
# these (all EXIF blocks of a file together), the walk stops and says so.
IFD_LIMIT = 10_000
ENTRY_LIMIT = 200_000

# Pointer tag -> kind of the IFD it leads to.
_POINTERS: dict[int, str] = {
    0x8769: "exif",
    0x8825: "gps",
    0xA005: "interop",
    0x014A: "subifd",
}

_TAG_TABLES: dict[str, dict[int, str]] = {
    "gps": GPS_TAGS,
    "interop": INTEROP_TAGS,
}


@dataclass(frozen=True)
class ExifEntry:
    """One 12-byte IFD entry."""

    tag: int
    name: str | None  # None: no spec in exif_tags names this tag here
    type: int
    count: int
    offset: int  # of the entry's 12 bytes
    # Where the value bytes are (inside the entry when they fit in 4
    # bytes) and how many, None when they can't be located (unknown
    # type, out of range).
    value_offset: int | None
    size: int | None
    # Decoded from the first DECODE_LIMIT values: str (ASCII, UTF-8),
    # bytes (UNDEFINED), otherwise a tuple of numbers ((numerator,
    # denominator) for rationals); None when the value is not located.
    value: Any
    # Why the value is not located, or that *value* holds only the first
    # DECODE_LIMIT values.
    issue: ParseIssue | None = None

    def label(self) -> str:
        return self.name or f"0x{self.tag:04X}"

    @property
    def complete(self) -> bool:
        """Whether *value* holds every value of the entry."""
        return self.value is not None and self.count <= DECODE_LIMIT


@dataclass(frozen=True)
class ExifIfd:
    """One IFD: *kind* is "ifd" (the main chain, IFD<index>), "exif",
    "gps", "interop" or "subifd" (SubIFD <index> of *parent*)."""

    kind: str
    index: int
    offset: int
    declared: int  # entry count as stored
    entries: tuple[ExifEntry, ...]
    # The next-IFD offset after the entries; None when it lies outside
    # the data (the IFD is then cut short, see ExifBlock.issues).
    next_offset: int | None
    parent: int | None = None  # index into ExifBlock.ifds
    via_tag: int | None = None  # the parent's pointer tag

    def label(self) -> str:
        return _label(self.kind, self.index)


@dataclass(frozen=True)
class ExifBlock:
    """One EXIF block of a file."""

    # "exif.present", or why it can't be read: "exif.parse_failed",
    # "exif.compressed".
    status: ParseIssue
    # Of the chunk, box or segment holding the block, in the image bytes
    # (0 for a TIFF file, None where it isn't known).
    offset: int | None = None
    tiff_offset: int | None = None
    byte_order: str = ""  # "II" (little-endian) or "MM" (big-endian)
    ifds: tuple[ExifIfd, ...] = ()
    issues: tuple[ParseIssue, ...] = field(default=())
    data: bytes = field(default=b"", repr=False)  # the TIFF block

    def value_bytes(self, entry: ExifEntry) -> bytes:
        """The entry's value bytes as stored, b"" when not located."""
        if entry.value_offset is None or entry.size is None:
            return b""
        return self.data[entry.value_offset:entry.value_offset + entry.size]


@dataclass(frozen=True)
class ExifStructure:
    # As exif_metadata()'s "EXIF" row, which also says when none of the
    # fields it lists is set.
    status: ParseIssue
    blocks: tuple[ExifBlock, ...] = ()  # every one, in stored order
    # What the search for EXIF did not cover: where the file's structure
    # ended early, data outside it.
    issues: tuple[ParseIssue, ...] = ()


def read_exif_structure(raw: bytes) -> ExifStructure:
    """The EXIF structure of image bytes *raw*, by content."""
    try:
        located, status, issues = locate_exif(raw)
    except Exception as exc:
        return ExifStructure(ParseIssue("exif.parse_failed", {"reason": issue_from_exception(exc)}))
    budget = _Budget()
    blocks = tuple(_read_block(block, budget) for block in located)
    if blocks:
        shown = blocks[located.index(shown_block(located))]
        status = counted_status(located, shown.status)
    return ExifStructure(status, blocks, tuple(issues))


@dataclass
class _Budget:
    """IFDs and entries read so far, over all blocks of a file."""

    ifds: int = 0
    entries: int = 0


def _read_block(block: LocatedBlock, budget: _Budget) -> ExifBlock:
    status = block.failure
    if status is None:
        try:
            return _walk(block, budget)
        except Exception as exc:
            status = ParseIssue("exif.parse_failed", {"reason": issue_from_exception(exc)})
    return ExifBlock(status, block.offset, block.tiff_offset, issues=block.notes, data=block.data)


# An IFD still to read: (offset, kind, index, parent, via_tag).
_Pending = tuple[int, str, int, int | None, int | None]


def _walk(block: LocatedBlock, budget: _Budget) -> ExifBlock:
    data = block.data
    if len(data) < 8 or data[:2] not in (b"II", b"MM"):
        raise ParseIssueError(ParseIssue("exif.bad_tiff_header"))
    endian = "<" if data[:2] == b"II" else ">"
    if struct.unpack_from(f"{endian}H", data, 2)[0] != 42:
        raise ParseIssueError(ParseIssue("exif.bad_tiff_header"))

    ifds: list[ExifIfd] = []
    issues: list[ParseIssue] = list(block.notes)
    read_at: dict[int, str] = {}  # IFD offset -> label it was read as
    # Depth-first with an explicit stack (a crafted chain can be deep).
    stack: list[_Pending] = [(struct.unpack_from(f"{endian}I", data, 4)[0], "ifd", 0, None, None)]
    while stack:
        offset, kind, index, parent, via_tag = stack.pop()
        label = _label(kind, index)
        if offset in read_at:
            issues.append(ParseIssue("exif.ifd_loop", {
                "ifd": label, "offset": offset, "first": read_at[offset],
            }))
            continue
        if offset + 2 > len(data):
            issues.append(ParseIssue("exif.ifd_out_of_range", {"offset": offset}))
            continue
        if budget.ifds >= IFD_LIMIT or budget.entries >= ENTRY_LIMIT:
            issues.append(ParseIssue("exif.walk_limit", {
                "ifds": IFD_LIMIT, "entries": ENTRY_LIMIT, "offset": offset,
            }))
            break
        ifd = _read_ifd(data, offset, endian, kind, index, parent, via_tag, issues)
        budget.ifds += 1
        budget.entries += len(ifd.entries)
        read_at[offset] = label
        position = len(ifds)
        ifds.append(ifd)

        pointed: list[_Pending] = []
        sub = 0
        for entry in ifd.entries:
            target = _POINTERS.get(entry.tag)
            if target is None or kind in ("gps", "interop"):
                continue  # the pointer tags are TIFF-registry tags
            if entry.type not in (4, 13):
                issues.append(ParseIssue("exif.pointer_type", {
                    "tag": entry.label(), "dtype": entry.type,
                }))
                continue
            if not isinstance(entry.value, tuple):
                continue  # not located; the entry carries the reason
            if not entry.complete:
                issues.append(ParseIssue("exif.pointer_limit", {
                    "tag": entry.label(), "count": entry.count, "limit": DECODE_LIMIT,
                }))
            for value in entry.value:
                if value:  # 0 is the TIFF header, no IFD
                    pointed.append((value, target, sub, position, entry.tag))
                    sub += target == "subifd"
        if ifd.next_offset and kind == "ifd":
            # After everything this IFD points to.
            stack.append((ifd.next_offset, "ifd", index + 1, None, None))
        elif ifd.next_offset:
            issues.append(ParseIssue("exif.next_ifd_not_followed", {
                "ifd": label, "offset": ifd.next_offset,
            }))
        stack.extend(reversed(pointed))

    return ExifBlock(
        status=ParseIssue("exif.present"),
        offset=block.offset,
        tiff_offset=block.tiff_offset,
        byte_order=data[:2].decode("ascii"),
        ifds=tuple(ifds),
        issues=tuple(issues),
        data=data,
    )


def _label(kind: str, index: int) -> str:
    if kind == "ifd":
        return f"IFD{index}"
    if kind == "subifd":
        return f"SubIFD {index}"
    return {"exif": "Exif IFD", "gps": "GPS IFD", "interop": "Interoperability IFD"}[kind]


def _read_ifd(
    data: bytes, offset: int, endian: str, kind: str, index: int,
    parent: int | None, via_tag: int | None, issues: list[ParseIssue],
) -> ExifIfd:
    names = _TAG_TABLES.get(kind, TIFF_TAGS)
    declared = struct.unpack_from(f"{endian}H", data, offset)[0]
    entries: list[ExifEntry] = []
    pos = offset + 2
    for read in range(declared):
        if pos + 12 > len(data):
            issues.append(ParseIssue("exif.ifd_truncated", {
                "offset": offset, "count": declared, "read": read,
            }))
            break
        entries.append(_read_entry(data, pos, endian, names))
        pos += 12
    next_offset: int | None = None
    if len(entries) == declared:
        if pos + 4 <= len(data):
            next_offset = struct.unpack_from(f"{endian}I", data, pos)[0]
        else:
            issues.append(ParseIssue("exif.next_offset_truncated", {
                "ifd": _label(kind, index), "offset": pos,
            }))
    return ExifIfd(kind, index, offset, declared, tuple(entries), next_offset, parent, via_tag)


def _read_entry(data: bytes, pos: int, endian: str, names: dict[int, str]) -> ExifEntry:
    tag, dtype, count = struct.unpack_from(f"{endian}HHI", data, pos)
    name = names.get(tag)
    label = name or f"0x{tag:04X}"
    unit = TYPE_SIZES.get(dtype)
    if unit is None:
        return ExifEntry(tag, name, dtype, count, pos, None, None, None,
                         ParseIssue("exif.unknown_type", {"tag": label, "dtype": dtype}))
    size = unit * count
    if size <= 4:
        value_offset = pos + 8
    else:
        value_offset = struct.unpack_from(f"{endian}I", data, pos + 8)[0]
        if value_offset + size > len(data):
            return ExifEntry(tag, name, dtype, count, pos, None, None, None,
                             ParseIssue("exif.value_out_of_range", {
                                 "tag": label, "offset": value_offset,
                             }))
    shown = min(count, DECODE_LIMIT)
    value = decode_value(data[value_offset:value_offset + unit * shown], dtype, shown, endian)
    issue = None
    if shown < count:
        issue = ParseIssue("exif.value_limit", {"tag": label, "count": count, "limit": shown})
    return ExifEntry(tag, name, dtype, count, pos, value_offset, size, value, issue)


def decode_value(data: bytes, dtype: int, count: int, endian: str) -> Any:
    """*data*, *count* values of TIFF type *dtype*, decoded as described
    for ExifEntry.value.

    ASCII and UTF-8 lose only the NUL bytes that end the value; a NUL
    inside it stays (TIFF 6.0 allows several NUL-terminated strings in one
    value). ASCII bytes above 0x7F and invalid UTF-8 come out as U+FFFD;
    ExifBlock.value_bytes() has the bytes as stored.
    """
    if dtype in (2, 129):
        return data.rstrip(b"\x00").decode("ascii" if dtype == 2 else "utf-8", errors="replace")
    if dtype == 7:
        return data
    if dtype in (5, 10):
        # TIFF 6.0: SRATIONAL is two SLONGs, numerator and denominator.
        fmt = f"{endian}II" if dtype == 5 else f"{endian}ii"
        return tuple(struct.unpack_from(fmt, data, i * 8) for i in range(count))
    fmt = f"{endian}{_NUMERIC_FORMATS[dtype]}"
    step = TYPE_SIZES[dtype]
    return tuple(struct.unpack_from(fmt, data, i * step)[0] for i in range(count))
