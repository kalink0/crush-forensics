"""The full EXIF IFD walk (crush/parsers/exif_structure.py): every IFD and
entry, with offsets, values as stored, and the reason for anything that
can't be read. All TIFF data here is hand-made."""
from __future__ import annotations

import io
import struct

import pytest

from crush.core.issues import ParseIssue
from crush.parsers import exif_structure
from crush.parsers.exif_structure import DECODE_LIMIT, ExifBlock, read_exif_structure

PIL_Image = pytest.importorskip("PIL.Image")


# -- hand-made TIFF blocks ----------------------------------------------------

Entry = tuple[int, int, int, bytes]  # tag, type, count, 4-byte value field


def _ifd(entries: list[Entry], next_offset: int = 0, endian: str = "<") -> bytes:
    out = struct.pack(f"{endian}H", len(entries))
    for tag, dtype, count, value in entries:
        out += struct.pack(f"{endian}HHI", tag, dtype, count) + value.ljust(4, b"\x00")
    return out + struct.pack(f"{endian}I", next_offset)


def _tiff(parts: dict[int, bytes], size: int = 512, endian: str = "<") -> bytes:
    """A TIFF block of *size* bytes, IFD0 at offset 8, each part written
    at its offset (cut at *size*)."""
    buf = bytearray(size)
    buf[:8] = (b"II*\x00" if endian == "<" else b"MM\x00*") + struct.pack(f"{endian}I", 8)
    for offset, blob in parts.items():
        buf[offset:offset + len(blob)] = blob
    return bytes(buf[:size])


def _u32(value: int, endian: str = "<") -> bytes:
    return struct.pack(f"{endian}I", value)


def _block(raw: bytes) -> ExifBlock:
    """The file's only EXIF block."""
    blocks = read_exif_structure(raw).blocks
    assert len(blocks) == 1
    return blocks[0]


def _labels(raw: bytes) -> list[str]:
    return [ifd.label() for ifd in _block(raw).ifds]


# -- where the TIFF block is ----------------------------------------------------

def test_jpeg_offsets_point_at_the_stored_bytes() -> None:
    exif = PIL_Image.Exif()
    exif[0x010F] = "CrushCam"
    exif[0xC000] = 7  # no spec in exif_tags names it
    exif.get_ifd(0x8769)[0x9003] = "2026:01:02 03:04:05"
    out = io.BytesIO()
    PIL_Image.new("RGB", (4, 4)).save(out, "JPEG", exif=exif)
    raw = out.getvalue()

    result = _block(raw)

    assert result.status == ParseIssue("exif.present")
    assert result.tiff_offset == raw.index(b"Exif\x00\x00") + 6
    assert [ifd.kind for ifd in result.ifds] == ["ifd", "exif"]
    base = result.tiff_offset
    for ifd in result.ifds:
        for entry in ifd.entries:
            stored_tag = raw[base + entry.offset: base + entry.offset + 2]
            assert struct.unpack(f"{'<' if result.byte_order == 'II' else '>'}H",
                                 stored_tag)[0] == entry.tag
    make = next(e for e in result.ifds[0].entries if e.tag == 0x010F)
    assert make.name == "Make"
    assert make.value == "CrushCam"
    assert result.value_bytes(make) == b"CrushCam\x00"
    assert make.value_offset is not None
    assert raw[base + make.value_offset: base + make.value_offset + 9] == b"CrushCam\x00"
    unnamed = next(e for e in result.ifds[0].entries if e.tag == 0xC000)
    assert unnamed.name is None and unnamed.label() == "0xC000"
    original = next(e for e in result.ifds[1].entries if e.tag == 0x9003)
    assert original.name == "DateTimeOriginal"
    assert original.value == "2026:01:02 03:04:05"


def test_tiff_file_is_its_own_block() -> None:
    raw = _tiff({8: _ifd([(0x0100, 3, 1, struct.pack("<H", 4))])})
    result = _block(raw)
    assert result.tiff_offset == 0
    assert result.byte_order == "II"
    assert result.ifds[0].entries[0].name == "ImageWidth"
    assert result.ifds[0].entries[0].value == (4,)


@pytest.mark.parametrize(("fmt", "code"), [
    ("PNG", "exif.not_present"),
    ("GIF", "exif.not_defined"),
    ("WEBP", "exif.not_present"),
])
def test_status_without_exif_is_the_exif_rows_status(fmt: str, code: str) -> None:
    out = io.BytesIO()
    PIL_Image.new("RGB", (4, 4)).save(out, fmt)
    result = read_exif_structure(out.getvalue())
    assert result.status == ParseIssue(code)
    assert result.blocks == ()


def test_jpeg_without_exif_is_not_present() -> None:
    out = io.BytesIO()
    PIL_Image.new("RGB", (4, 4)).save(out, "JPEG")
    assert read_exif_structure(out.getvalue()).status == ParseIssue("exif.not_present")


def test_bad_tiff_header_is_a_parse_failure() -> None:
    raw = b"II\x2b\x00" + bytes(12)  # BigTIFF's 43, not 42
    status = read_exif_structure(raw).status
    assert status.code == "exif.parse_failed"
    assert status.params["reason"] == ParseIssue("exif.bad_tiff_header")


# -- the walk -------------------------------------------------------------------

def test_walk_order_is_depth_first_from_ifd0() -> None:
    # IFD0 -> Exif (-> Interop), GPS; then IFD1 (next of IFD0).
    raw = _tiff({
        8: _ifd([(0x8769, 4, 1, _u32(100)), (0x8825, 4, 1, _u32(200))], next_offset=300),
        100: _ifd([(0xA005, 4, 1, _u32(150))]),
        150: _ifd([(0x0001, 2, 4, b"R98\x00")]),
        200: _ifd([(0x0001, 2, 2, b"N\x00")]),
        300: _ifd([(0x0103, 3, 1, struct.pack("<H", 6))]),
    })
    result = _block(raw)
    assert [ifd.label() for ifd in result.ifds] == [
        "IFD0", "Exif IFD", "Interoperability IFD", "GPS IFD", "IFD1",
    ]
    assert result.issues == ()
    exif, interop, gps, ifd1 = result.ifds[1:]
    assert (exif.parent, exif.via_tag) == (0, 0x8769)
    assert (interop.parent, interop.via_tag) == (1, 0xA005)
    assert (gps.parent, gps.via_tag) == (0, 0x8825)
    assert ifd1.parent is None and ifd1.offset == 300
    # Tag 0x0001 means something else in each namespace.
    assert interop.entries[0].name == "InteroperabilityIndex"
    assert gps.entries[0].name == "GPSLatitudeRef"
    assert result.ifds[0].next_offset == 300
    assert ifd1.next_offset == 0


def test_subifds_are_each_read() -> None:
    raw = _tiff({
        8: _ifd([(0x014A, 4, 2, _u32(100))]),
        100: _u32(120) + _u32(160),
        120: _ifd([(0x00FE, 4, 1, _u32(1))]),
        160: _ifd([(0x00FE, 4, 1, _u32(1))]),
    })
    result = _block(raw)
    assert _labels(raw) == ["IFD0", "SubIFD 0", "SubIFD 1"]
    assert [ifd.offset for ifd in result.ifds] == [8, 120, 160]
    assert all(ifd.via_tag == 0x014A and ifd.parent == 0 for ifd in result.ifds[1:])


def test_an_ifd_reached_twice_is_read_once() -> None:
    # IFD0's next is itself; its Exif pointer leads to IFD0 too.
    raw = _tiff({8: _ifd([(0x8769, 4, 1, _u32(8))], next_offset=8)})
    result = _block(raw)
    assert _labels(raw) == ["IFD0"]
    assert result.issues == (
        ParseIssue("exif.ifd_loop", {"ifd": "Exif IFD", "offset": 8, "first": "IFD0"}),
        ParseIssue("exif.ifd_loop", {"ifd": "IFD1", "offset": 8, "first": "IFD0"}),
    )


def test_pointer_of_wrong_type_is_not_followed() -> None:
    raw = _tiff({8: _ifd([(0x8769, 3, 1, struct.pack("<H", 100))]), 100: _ifd([])})
    result = _block(raw)
    assert _labels(raw) == ["IFD0"]
    assert result.issues == (
        ParseIssue("exif.pointer_type", {"tag": "ExifIFDPointer", "dtype": 3}),
    )
    # The entry itself is still listed.
    assert result.ifds[0].entries[0].value == (100,)


def test_pointer_out_of_range_is_reported() -> None:
    raw = _tiff({8: _ifd([(0x8825, 4, 1, _u32(10_000))])})
    assert _block(raw).issues == (
        ParseIssue("exif.ifd_out_of_range", {"offset": 10_000}),
    )


def test_next_offset_of_a_sub_ifd_is_kept_not_followed() -> None:
    raw = _tiff({8: _ifd([(0x8769, 4, 1, _u32(100))]), 100: _ifd([], next_offset=200)})
    result = _block(raw)
    assert _labels(raw) == ["IFD0", "Exif IFD"]
    assert result.ifds[1].next_offset == 200
    assert result.issues == (
        ParseIssue("exif.next_ifd_not_followed", {"ifd": "Exif IFD", "offset": 200}),
    )


def test_truncated_ifd_keeps_the_entries_that_fit() -> None:
    ifd = _ifd([(0x010F, 2, 2, b"A\x00"), (0x0110, 2, 2, b"B\x00"), (0x0131, 2, 2, b"C\x00")])
    raw = _tiff({8: ifd}, size=8 + 2 + 12 + 5)  # one entry and 5 bytes of the next
    result = _block(raw)
    assert [e.name for e in result.ifds[0].entries] == ["Make"]
    assert result.ifds[0].declared == 3
    assert result.ifds[0].next_offset is None
    assert result.issues == (
        ParseIssue("exif.ifd_truncated", {"offset": 8, "count": 3, "read": 1}),
    )


def test_next_offset_outside_the_data_is_reported() -> None:
    ifd = _ifd([(0x010F, 2, 2, b"A\x00")])
    raw = _tiff({8: ifd}, size=8 + 2 + 12 + 2)
    result = _block(raw)
    assert len(result.ifds[0].entries) == 1
    assert result.ifds[0].next_offset is None
    assert result.issues == (
        ParseIssue("exif.next_offset_truncated", {"ifd": "IFD0", "offset": 22}),
    )


def test_walk_stops_at_its_limit_and_says_so(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(exif_structure, "IFD_LIMIT", 2)
    raw = _tiff({8: _ifd([], next_offset=100), 100: _ifd([], next_offset=200), 200: _ifd([])})
    result = _block(raw)
    assert _labels(raw) == ["IFD0", "IFD1"]
    assert result.issues == (
        ParseIssue("exif.walk_limit", {
            "ifds": 2, "entries": exif_structure.ENTRY_LIMIT, "offset": 200,
        }),
    )


# -- entries and values ---------------------------------------------------------

def test_every_type_is_decoded_as_stored_big_endian() -> None:
    e = ">"
    entries: list[Entry] = [
        (0x9000, 7, 4, b"0300"),                                   # UNDEFINED
        (0x0001, 1, 3, b"\x01\x02\xff"),                           # BYTE
        (0x0002, 6, 2, b"\xff\x01"),                               # SBYTE
        (0x0003, 3, 2, struct.pack(">HH", 1, 65535)),              # SHORT
        (0x0004, 8, 1, struct.pack(">h", -2)),                     # SSHORT
        (0x0005, 4, 1, struct.pack(">I", 4_000_000_000)),          # LONG
        (0x0006, 9, 1, struct.pack(">i", -5)),                     # SLONG
        (0x0007, 11, 1, struct.pack(">f", 1.5)),                   # FLOAT
        (0x0008, 5, 2, _u32(300, e)),                              # RATIONAL
        (0x0009, 10, 1, _u32(316, e)),                             # SRATIONAL
        (0x000A, 12, 1, _u32(324, e)),                             # DOUBLE
        (0x000B, 2, 8, _u32(332, e)),                              # ASCII
        (0x000C, 129, 7, _u32(340, e)),                            # UTF-8
    ]
    raw = _tiff({
        8: _ifd(entries, endian=e),
        300: struct.pack(">IIII", 1, 3, 7, 0),  # 1/3, and 7/0 kept as stored
        316: struct.pack(">ii", 5, -2),
        324: struct.pack(">d", -0.25),
        332: b"ab\x00cd\x00\x00\x00",  # inner NUL kept, trailing ones not
        340: "Größe".encode() + b"\x00\x00"[: 7 - len("Größe".encode())],
    }, endian=e)
    result = _block(raw)
    assert result.byte_order == "MM"
    values = {entry.tag: entry.value for entry in result.ifds[0].entries}
    assert values == {
        0x9000: b"0300",
        0x0001: (1, 2, 255),
        0x0002: (-1, 1),
        0x0003: (1, 65535),
        0x0004: (-2,),
        0x0005: (4_000_000_000,),
        0x0006: (-5,),
        0x0007: (1.5,),
        0x0008: ((1, 3), (7, 0)),
        0x0009: ((5, -2),),
        0x000A: (-0.25,),
        0x000B: "ab\x00cd",
        0x000C: "Größe",
    }
    ascii_entry = next(x for x in result.ifds[0].entries if x.tag == 0x000B)
    assert result.value_bytes(ascii_entry) == b"ab\x00cd\x00\x00\x00"
    assert all(entry.issue is None and entry.complete for entry in result.ifds[0].entries)


def test_unreadable_entries_are_listed_with_the_reason() -> None:
    raw = _tiff({8: _ifd([
        (0x010F, 99, 1, b"\x00\x00\x00\x00"),        # no TIFF type 99
        (0x0110, 2, 64, _u32(10_000)),               # value beyond the data
        (0x0131, 2, 4, b"App\x00"),
    ])})
    entries = _block(raw).ifds[0].entries
    assert [e.name for e in entries] == ["Make", "Model", "Software"]
    assert entries[0].issue == ParseIssue("exif.unknown_type", {"tag": "Make", "dtype": 99})
    assert entries[0].value is None and entries[0].value_offset is None
    assert entries[1].issue == ParseIssue(
        "exif.value_out_of_range", {"tag": "Model", "offset": 10_000},
    )
    assert entries[1].value is None and not entries[1].complete
    assert entries[2].value == "App"


def test_makernote_is_one_undecoded_value() -> None:
    note = b"VENDOR\x00\x01" + bytes(range(40))
    raw = _tiff({8: _ifd([(0x8769, 4, 1, _u32(100))]), 100: _ifd([(0x927C, 7, len(note), _u32(200))]),
                 200: note})
    result = _block(raw)
    entry = result.ifds[1].entries[0]
    assert entry.name == "MakerNote"
    assert entry.value == note
    assert (entry.value_offset, entry.size) == (200, len(note))
    assert len(result.ifds) == 2  # nothing inside it is walked


def test_long_value_decodes_up_to_the_limit_and_keeps_all_bytes() -> None:
    count = DECODE_LIMIT + 1
    values = struct.pack(f"<{count}H", *range(count))
    raw = _tiff({8: _ifd([(0x0111, 3, count, _u32(100))]), 100: values}, size=100 + len(values))
    result = _block(raw)
    entry = result.ifds[0].entries[0]
    assert entry.count == count
    assert entry.value == tuple(range(DECODE_LIMIT))
    assert not entry.complete
    assert entry.issue == ParseIssue("exif.value_limit", {
        "tag": "StripOffsets", "count": count, "limit": DECODE_LIMIT,
    })
    assert result.value_bytes(entry) == values


@pytest.mark.parametrize("dtype", [2, 7, 129])
def test_long_text_and_bytes_cut_at_the_limit_say_so(dtype: int) -> None:
    for count, issue in (
        (DECODE_LIMIT, None),
        (DECODE_LIMIT + 1, ParseIssue("exif.value_limit", {
            "tag": "ImageDescription", "count": DECODE_LIMIT + 1, "limit": DECODE_LIMIT,
        })),
    ):
        raw = _tiff({8: _ifd([(0x010E, dtype, count, _u32(100))]), 100: b"x" * count},
                    size=100 + count)
        entry = _block(raw).ifds[0].entries[0]
        assert len(entry.value) == DECODE_LIMIT
        assert entry.issue == issue


def test_subifd_pointer_beyond_the_decode_limit_says_so(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(exif_structure, "DECODE_LIMIT", 1)
    raw = _tiff({
        8: _ifd([(0x014A, 4, 2, _u32(100))]),
        100: _u32(120) + _u32(160),
        120: _ifd([]),
        160: _ifd([]),
    })
    result = _block(raw)
    assert _labels(raw) == ["IFD0", "SubIFD 0"]
    assert result.issues == (
        ParseIssue("exif.pointer_limit", {"tag": "SubIFDs", "count": 2, "limit": 1}),
    )


# -- several EXIF blocks ----------------------------------------------------------

def _jpeg(*payloads: bytes) -> bytes:
    segments = b"".join(
        b"\xff\xe1" + struct.pack(">H", 2 + 6 + len(p)) + b"Exif\x00\x00" + p for p in payloads
    )
    return b"\xff\xd8" + segments + b"\xff\xda\x00\x02" + bytes(8) + b"\xff\xd9"


def test_jpeg_with_two_exif_segments_returns_both() -> None:
    first = _tiff({8: _ifd([(0x010F, 2, 4, b"One\x00")])}, size=64)
    second = _tiff({8: _ifd([(0x010F, 2, 4, b"Two\x00")])}, size=64)
    result = read_exif_structure(_jpeg(first, second))
    assert [b.ifds[0].entries[0].value for b in result.blocks] == ["One", "Two"]
    assert [b.offset for b in result.blocks] == [2, 2 + 10 + 64]
    assert [b.tiff_offset for b in result.blocks] == [12, 12 + 10 + 64]
    assert result.status == ParseIssue("exif.present_multiple", {
        "count": 2, "offset": 2, "status": ParseIssue("exif.present"),
    })


def test_exif_after_the_jpegs_end_is_not_this_images() -> None:
    other = _jpeg(_tiff({8: _ifd([])}, size=32))
    raw = b"\xff\xd8\xff\xd9" + other
    assert read_exif_structure(raw).status == ParseIssue("exif.not_present")


def test_walk_limit_covers_all_blocks_together(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(exif_structure, "IFD_LIMIT", 1)
    block = _tiff({8: _ifd([])}, size=32)
    result = read_exif_structure(_jpeg(block, block))
    assert [len(b.ifds) for b in result.blocks] == [1, 0]
    assert [i.code for i in result.blocks[1].issues] == ["exif.walk_limit"]
