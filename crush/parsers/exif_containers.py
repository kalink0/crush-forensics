# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Where the EXIF TIFF block is in a PNG, WebP or box-form JPEG XL file.

  - PNG: the eXIf chunk (PNG Specification, Third Edition, 11.3.6), its
    data the TIFF block. The specification allows one; every one is
    counted.
  - WebP: the 'EXIF' chunk of the RIFF container (WebP Container
    Specification, "Extended File Format").
  - JPEG XL: the 'Exif' box (ISO/IEC 18181-2, 9.1): a 4-byte big-endian
    offset, then the data, the TIFF header at that offset into the data.
    A 'brob' box holding a Brotli-compressed 'Exif' box is reported, not
    decompressed.
Some writers put the JPEG APP1 identifier "Exif\\0\\0" in front of the TIFF
block in a PNG or WebP chunk, which neither specification has; when the
data starts with it, the TIFF block starts after it and the block's notes
say so.

Each scan reads the container's own chunk/box structure to its end and
says where it stopped when the structure ends early, so "no EXIF" is only
said for a structure read whole.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from crush.core.issues import ParseIssue
from crush.parsers.jumbf import box_runs_past_end, read_box_header

PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
JXL_CONTAINER_SIGNATURE = bytes.fromhex("0000000c4a584c200d0a870a")
_APP1_IDENTIFIER = b"Exif\x00\x00"


@dataclass(frozen=True)
class LocatedBlock:
    """One EXIF item of a file: the TIFF block in it, or why there is none
    to read."""

    # Of the chunk, box or segment holding it, in the file; 0 for a TIFF
    # file, None where it isn't known (HEIF).
    offset: int | None
    data: bytes = field(default=b"", repr=False)  # the TIFF block
    tiff_offset: int | None = None  # of the TIFF block in the file, as known
    # Why the item holds no TIFF block that can be read: "exif.compressed"
    # or "exif.parse_failed"; None when *data* is the block.
    failure: ParseIssue | None = None
    notes: tuple[ParseIssue, ...] = ()

    @property
    def compressed(self) -> bool:
        return self.failure is not None and self.failure.code == "exif.compressed"


@dataclass
class ContainerScan:
    blocks: list[LocatedBlock] = field(default_factory=list)  # in stored order
    stopped_at: int | None = None  # where the structure ended early
    truncated: bool = False  # True: ran past the end; False: not valid
    notes: list[ParseIssue] = field(default_factory=list)

    def stop(self, offset: int, truncated: bool) -> None:
        self.stopped_at = offset
        self.truncated = truncated

    def add_chunk(self, raw: bytes, offset: int, size: int, container: str) -> None:
        """The EXIF chunk at *offset* (PNG and WebP: 8 bytes of length and
        type, then *size* data bytes)."""
        start, end = offset + 8, offset + 8 + size
        notes: tuple[ParseIssue, ...] = ()
        if raw[start:min(start + 6, end)] == _APP1_IDENTIFIER:
            notes = (ParseIssue("exif.app1_identifier", {
                "offset": start, "container": container,
            }),)
            start += 6
        self.blocks.append(LocatedBlock(offset, raw[start:end], start, notes=notes))

    def issues(self) -> list[ParseIssue]:
        """What the scan did not cover. Where the structure ended early is
        only here when there are blocks: without any, the status says it."""
        out = list(self.notes)
        if self.blocks and self.stopped_at is not None:
            code = "exif.scan_truncated" if self.truncated else "exif.scan_invalid"
            out.insert(0, ParseIssue(code, {"offset": self.stopped_at}))
        return out

    def status_without_blocks(self) -> ParseIssue:
        if self.stopped_at is None:
            return ParseIssue("exif.not_present")
        code = "exif.not_found_truncated" if self.truncated else "exif.not_found_invalid"
        return ParseIssue(code, {"offset": self.stopped_at})


def is_webp(raw: bytes) -> bool:
    return len(raw) >= 12 and raw[:4] == b"RIFF" and raw[8:12] == b"WEBP"


def scan_png(raw: bytes) -> ContainerScan:
    result = ContainerScan()
    pos = 8
    while True:
        if pos + 12 > len(raw):  # also: the data ends without an IEND chunk
            result.stop(pos, True)
            break
        length = int.from_bytes(raw[pos:pos + 4], "big")
        chunk_type = raw[pos + 4:pos + 8]
        if pos + 12 + length > len(raw):  # length + type + data + CRC
            result.stop(pos, True)
            break
        if chunk_type == b"eXIf":
            result.add_chunk(raw, pos, length, "PNG")
        elif chunk_type == b"IEND":
            break
        pos += 12 + length
    return result


def scan_webp(raw: bytes) -> ContainerScan:
    result = ContainerScan()
    riff_size = int.from_bytes(raw[4:8], "little")
    riff_end = 8 + riff_size
    if riff_end < 12:
        result.stop(4, False)
        return result
    pos = 12
    while pos < riff_end:
        if pos + 8 > len(raw):
            result.stop(pos, True)
            break
        size = int.from_bytes(raw[pos + 4:pos + 8], "little")
        if pos + 8 + size > len(raw):
            result.stop(pos, True)
            break
        if pos + 8 + size > riff_end:
            result.stop(pos, False)
            break
        if raw[pos:pos + 4] == b"EXIF":
            result.add_chunk(raw, pos, size, "WebP")
        pos += 8 + size + (size & 1)  # chunks are padded to an even length
    data_end = riff_end + (riff_size & 1)
    if result.stopped_at is None and len(raw) > data_end:
        result.notes.append(ParseIssue("exif.riff_trailing_data", {
            "count": len(raw) - data_end, "offset": data_end,
        }))
    return result


def scan_jpeg_xl(raw: bytes) -> ContainerScan:
    """A box-form JPEG XL file (starts with JXL_CONTAINER_SIGNATURE)."""
    result = ContainerScan()
    pos = 12
    while pos < len(raw):
        box = read_box_header(raw, pos)
        if box is None:
            result.stop(pos, box_runs_past_end(raw, pos))
            break
        if box.box_type == b"Exif":
            result.blocks.append(_jxl_exif_block(raw, pos, box.content_start, box.content_end))
        elif box.box_type == b"brob" and raw[box.content_start:box.content_start + 4] == b"Exif":
            result.blocks.append(LocatedBlock(
                pos, failure=ParseIssue("exif.compressed", {"offset": pos}),
            ))
        pos = box.content_end
    return result


def _jxl_exif_block(raw: bytes, box: int, start: int, end: int) -> LocatedBlock:
    if start + 4 > end:
        reason = ParseIssue("exif.jxl_box_short", {"offset": box})
        return LocatedBlock(box, failure=ParseIssue("exif.parse_failed", {"reason": reason}))
    tiff = start + 4 + int.from_bytes(raw[start:start + 4], "big")
    if tiff >= end:
        reason = ParseIssue("exif.jxl_tiff_offset", {
            "offset": box, "value": tiff - start - 4,
        })
        return LocatedBlock(box, failure=ParseIssue("exif.parse_failed", {"reason": reason}))
    return LocatedBlock(box, raw[tiff:end], tiff)
