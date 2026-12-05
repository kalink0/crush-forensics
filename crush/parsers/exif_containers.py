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
data starts with it, the TIFF block starts after it.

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


@dataclass
class ContainerScan:
    # Each EXIF item in stored order: the (start, end) of its TIFF block in
    # the file, or why the block can't be located inside the item.
    blocks: list[tuple[int, int] | ParseIssue] = field(default_factory=list)
    compressed: list[int] = field(default_factory=list)  # 'brob' box offsets
    stopped_at: int | None = None  # where the structure ended early
    truncated: bool = False  # True: ran past the end; False: not valid

    def stop(self, offset: int, truncated: bool) -> None:
        self.stopped_at = offset
        self.truncated = truncated

    def add_chunk_data(self, raw: bytes, start: int, end: int) -> None:
        if start + 6 <= end and raw[start:start + 6] == _APP1_IDENTIFIER:
            start += 6
        self.blocks.append((start, end))


def is_webp(raw: bytes) -> bool:
    return len(raw) >= 12 and raw[:4] == b"RIFF" and raw[8:12] == b"WEBP"


def scan_png(raw: bytes) -> ContainerScan:
    result = ContainerScan()
    pos = 8
    while pos < len(raw):
        if pos + 12 > len(raw):
            result.stop(pos, True)
            break
        length = int.from_bytes(raw[pos:pos + 4], "big")
        chunk_type = raw[pos + 4:pos + 8]
        if pos + 12 + length > len(raw):  # length + type + data + CRC
            result.stop(pos, True)
            break
        if chunk_type == b"eXIf":
            result.add_chunk_data(raw, pos + 8, pos + 8 + length)
        elif chunk_type == b"IEND":
            break
        pos += 12 + length
    return result


def scan_webp(raw: bytes) -> ContainerScan:
    result = ContainerScan()
    riff_end = 8 + int.from_bytes(raw[4:8], "little")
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
            result.add_chunk_data(raw, pos + 8, pos + 8 + size)
        pos += 8 + size + (size & 1)  # chunks are padded to an even length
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
            result.compressed.append(pos)
        pos = box.content_end
    return result


def _jxl_exif_block(raw: bytes, box: int, start: int, end: int) -> tuple[int, int] | ParseIssue:
    if start + 4 > end:
        return ParseIssue("exif.jxl_box_short", {"offset": box})
    tiff = start + 4 + int.from_bytes(raw[start:start + 4], "big")
    if tiff >= end:
        return ParseIssue("exif.jxl_tiff_offset", {
            "offset": box, "value": tiff - start - 4,
        })
    return tiff, end


def scan_status(scan: ContainerScan) -> ParseIssue:
    """The "EXIF" row's status after a scan: found (once or more often),
    found only compressed, or not found -- with where the structure ended
    when it ended early."""
    if scan.blocks:
        first = scan.blocks[0]
        if isinstance(first, ParseIssue):
            return ParseIssue("exif.parse_failed", {"reason": first})
        if len(scan.blocks) > 1:
            return ParseIssue("exif.present_multiple", {
                "count": len(scan.blocks), "offset": first[0],
            })
        return ParseIssue("exif.present")
    if scan.compressed:
        return ParseIssue("exif.compressed", {"offset": scan.compressed[0]})
    if scan.stopped_at is not None:
        code = "exif.not_found_truncated" if scan.truncated else "exif.not_found_invalid"
        return ParseIssue(code, {"offset": scan.stopped_at})
    return ParseIssue("exif.not_present")
