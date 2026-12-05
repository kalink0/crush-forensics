"""EXIF in PNG (eXIf), WebP (EXIF chunk) and box-form JPEG XL (Exif box),
and the PNG text chunks (tEXt, zTXt, iTXt). Files are hand-made or written
by Pillow in the test."""
from __future__ import annotations

import io
import struct
import zlib

import pytest

from crush.core.issues import ParseIssue
from crush.parsers import exif_reader
from crush.parsers.exif_containers import JXL_CONTAINER_SIGNATURE, PNG_SIGNATURE
from crush.parsers.exif_reader import exif_metadata
from crush.parsers.exif_structure import read_exif_structure

PIL_Image = pytest.importorskip("PIL.Image")

# A little-endian TIFF block: IFD0 with Make = "Cam".
TIFF = (
    b"II*\x00" + struct.pack("<I", 8) + struct.pack("<H", 1)
    + struct.pack("<HHI", 0x010F, 2, 4) + b"Cam\x00" + struct.pack("<I", 0)
)


def _chunk(chunk_type: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(chunk_type + data)
    return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)


IHDR = _chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 0, 0, 0, 0))
IEND = _chunk(b"IEND", b"")


def _png(*chunks: bytes) -> bytes:
    return PNG_SIGNATURE + IHDR + b"".join(chunks) + IEND


def _riff_chunk(chunk_id: bytes, data: bytes) -> bytes:
    return chunk_id + struct.pack("<I", len(data)) + data + b"\x00" * (len(data) & 1)


def _webp(*chunks: bytes, riff_size: int | None = None) -> bytes:
    body = b"WEBP" + b"".join(chunks)
    return b"RIFF" + struct.pack("<I", len(body) if riff_size is None else riff_size) + body


def _box(box_type: bytes, content: bytes) -> bytes:
    return struct.pack(">I", 8 + len(content)) + box_type + content


def _jxl(*boxes: bytes) -> bytes:
    return JXL_CONTAINER_SIGNATURE + _box(b"ftyp", b"jxl \x00\x00\x00\x00jxl ") + b"".join(boxes)


def _pillow(fmt: str, **save_args: object) -> bytes:
    out = io.BytesIO()
    PIL_Image.new("RGB", (4, 4)).save(out, fmt, **save_args)
    return out.getvalue()


# -- PNG eXIf -------------------------------------------------------------------

def test_png_exif_chunk_written_by_pillow_is_read() -> None:
    exif = PIL_Image.Exif()
    exif[0x010F] = "CrushCam"
    raw = _pillow("PNG", exif=exif)
    meta = exif_metadata(raw)
    assert meta["EXIF"] == ParseIssue("exif.present")
    assert meta["Make"] == "CrushCam"
    structure = read_exif_structure(raw)
    assert structure.tiff_offset == raw.index(b"eXIf") + 4


def test_png_exif_offset_is_the_chunk_data() -> None:
    raw = _png(_chunk(b"eXIf", TIFF))
    structure = read_exif_structure(raw)
    assert structure.tiff_offset == len(PNG_SIGNATURE) + len(IHDR) + 8
    assert raw[structure.tiff_offset:structure.tiff_offset + 4] == b"II*\x00"
    assert exif_metadata(raw)["Make"] == "Cam"


def test_png_exif_with_app1_identifier_in_front() -> None:
    raw = _png(_chunk(b"eXIf", b"Exif\x00\x00" + TIFF))
    assert exif_metadata(raw)["Make"] == "Cam"
    structure = read_exif_structure(raw)
    assert raw[structure.tiff_offset:structure.tiff_offset + 4] == b"II*\x00"


def test_png_with_two_exif_chunks_says_so_and_shows_the_first() -> None:
    second = TIFF.replace(b"Cam\x00", b"Two\x00")
    raw = _png(_chunk(b"eXIf", TIFF), _chunk(b"eXIf", second))
    first_offset = len(PNG_SIGNATURE) + len(IHDR) + 8
    meta = exif_metadata(raw)
    assert meta["EXIF"] == ParseIssue("exif.present_multiple", {"count": 2, "offset": first_offset})
    assert meta["Make"] == "Cam"


def test_png_cut_short_is_not_reported_as_without_exif() -> None:
    raw = (PNG_SIGNATURE + IHDR + _chunk(b"tEXt", b"k\x00v"))[:-3]
    stop = len(PNG_SIGNATURE) + len(IHDR)
    assert exif_metadata(raw)["EXIF"] == ParseIssue("exif.not_found_truncated", {"offset": stop})


def test_png_without_exif_is_not_present() -> None:
    assert exif_metadata(_png())["EXIF"] == ParseIssue("exif.not_present")


# -- WebP -----------------------------------------------------------------------

def test_webp_exif_chunk_written_by_pillow_is_read() -> None:
    exif = PIL_Image.Exif()
    exif[0x010F] = "CrushCam"
    raw = _pillow("WEBP", exif=exif)
    assert exif_metadata(raw)["Make"] == "CrushCam"
    assert read_exif_structure(raw).tiff_offset == raw.index(b"EXIF") + 8


def test_webp_odd_chunk_is_padded_before_the_exif_chunk() -> None:
    raw = _webp(_riff_chunk(b"ICCP", b"abc"), _riff_chunk(b"EXIF", b"Exif\x00\x00" + TIFF))
    meta = exif_metadata(raw)
    assert meta["EXIF"] == ParseIssue("exif.present")
    assert meta["Make"] == "Cam"
    offset = read_exif_structure(raw).tiff_offset
    assert offset == 12 + 8 + 4 + 8 + 6


def test_webp_chunk_past_the_riff_size_is_invalid_not_absent() -> None:
    chunk = _riff_chunk(b"VP8 ", b"\x00" * 10)
    raw = _webp(chunk, riff_size=4 + 8)  # RIFF ends inside the chunk
    assert exif_metadata(raw)["EXIF"] == ParseIssue("exif.not_found_invalid", {"offset": 12})


def test_webp_cut_short_is_truncated() -> None:
    raw = _webp(_riff_chunk(b"VP8 ", b"\x00" * 10))[:-4]
    assert exif_metadata(raw)["EXIF"] == ParseIssue("exif.not_found_truncated", {"offset": 12})


# -- JPEG XL --------------------------------------------------------------------

def test_jxl_exif_box_uses_its_tiff_header_offset() -> None:
    raw = _jxl(_box(b"Exif", struct.pack(">I", 6) + b"Exif\x00\x00" + TIFF), _box(b"jxlc", b"\xff\x0a"))
    meta = exif_metadata(raw)
    assert meta["EXIF"] == ParseIssue("exif.present")
    assert meta["Make"] == "Cam"
    offset = read_exif_structure(raw).tiff_offset
    assert offset is not None
    assert raw[offset:offset + 4] == b"II*\x00"
    assert offset == len(_jxl()) + 8 + 4 + 6


def test_jxl_tiff_header_offset_outside_the_box_is_a_parse_failure() -> None:
    box_offset = len(_jxl())
    raw = _jxl(_box(b"Exif", struct.pack(">I", 500) + TIFF))
    status = exif_metadata(raw)["EXIF"]
    assert status == ParseIssue("exif.parse_failed", {
        "reason": ParseIssue("exif.jxl_tiff_offset", {"offset": box_offset, "value": 500}),
    })


def test_jxl_exif_box_too_short_for_its_offset_field() -> None:
    box_offset = len(_jxl())
    status = exif_metadata(_jxl(_box(b"Exif", b"\x00\x00")))["EXIF"]
    assert status.params["reason"] == ParseIssue("exif.jxl_box_short", {"offset": box_offset})


def test_jxl_brotli_compressed_exif_is_reported_not_read() -> None:
    box_offset = len(_jxl())
    raw = _jxl(_box(b"brob", b"Exif" + b"\x8b\x00\x80"))
    assert exif_metadata(raw)["EXIF"] == ParseIssue("exif.compressed", {"offset": box_offset})


def test_jxl_box_running_past_the_end_is_truncated() -> None:
    box_offset = len(_jxl())
    raw = _jxl(struct.pack(">I", 100) + b"jxlc" + b"\x00" * 10)
    assert exif_metadata(raw)["EXIF"] == ParseIssue(
        "exif.not_found_truncated", {"offset": box_offset},
    )


def test_bare_jxl_codestream_still_has_no_exif_defined() -> None:
    assert exif_metadata(b"\xff\x0a" + bytes(20))["EXIF"] == ParseIssue("exif.not_defined")


# -- PNG text chunks ------------------------------------------------------------

def test_ztxt_and_itxt_are_shown_in_stored_order() -> None:
    from PIL import PngImagePlugin

    info = PngImagePlugin.PngInfo()
    info.add_text("Author", "Alice")
    info.add_text("Comment", "packed", zip=True)  # zTXt
    info.add_itxt("Title", "Größe", lang="de", tkey="Titel")  # iTXt, not compressed
    info.add_itxt("Description", "zipped ü", zip=True)  # iTXt, compressed
    meta = exif_metadata(_pillow("PNG", pnginfo=info))
    assert meta["PNG text"] == (
        "Author: Alice\n"
        "Comment (zTXt): packed\n"
        "Title (iTXt, de, Titel): Größe\n"
        "Description (iTXt): zipped ü"
    )
    assert "PNG text problems" not in meta


def test_unreadable_text_chunks_are_reported_with_their_offset() -> None:
    chunks = [
        _chunk(b"tEXt", b"no separator"),
        _chunk(b"zTXt", b"Method\x00\x01" + zlib.compress(b"x")),
        _chunk(b"zTXt", b"Broken\x00\x00not zlib"),
        _chunk(b"zTXt", b"Short\x00\x00" + zlib.compress(b"the whole text")[:-6]),
        _chunk(b"iTXt", b"Fields\x00\x00\x00only-language"),
        _chunk(b"tEXt", b"Kept\x00still shown"),
    ]
    offsets = []
    pos = len(PNG_SIGNATURE) + len(IHDR)
    for chunk in chunks:
        offsets.append(pos)
        pos += len(chunk)
    meta = exif_metadata(_png(*chunks))

    problems = meta["PNG text problems"]
    assert [p.code for p in problems] == [
        "png_text.malformed", "png_text.method", "png_text.inflate_failed",
        "png_text.inflate_incomplete", "png_text.malformed",
    ]
    assert problems[0].params == {"chunk": "tEXt", "offset": offsets[0]}
    assert problems[1].params == {
        "chunk": "zTXt", "offset": offsets[1], "keyword": "Method", "method": 1,
    }
    assert problems[2].params == {"chunk": "zTXt", "offset": offsets[2], "keyword": "Broken"}
    assert problems[2].detail  # zlib's own message
    assert problems[4].params == {"chunk": "iTXt", "offset": offsets[4]}
    # The incomplete one shows what its data holds.
    lines = meta["PNG text"].split("\n")
    assert lines[0].startswith("Short (zTXt): ")
    assert "the whole text".startswith(lines[0].removeprefix("Short (zTXt): "))
    assert lines[1] == "Kept: still shown"


def test_long_compressed_text_is_cut_and_says_so(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(exif_reader, "PNG_TEXT_LIMIT", 10)
    chunk = _chunk(b"zTXt", b"Long\x00\x00" + zlib.compress(b"0123456789abcdef"))
    meta = exif_metadata(_png(chunk))
    assert meta["PNG text"] == "Long (zTXt): 0123456789"
    assert meta["PNG text problems"] == [ParseIssue("png_text.cut", {
        "chunk": "zTXt", "offset": len(PNG_SIGNATURE) + len(IHDR), "keyword": "Long", "limit": 10,
    })]


def test_text_after_a_cut_off_chunk_is_reported_missing() -> None:
    good = _chunk(b"tEXt", b"A\x00one")
    raw = (PNG_SIGNATURE + IHDR + good + _chunk(b"tEXt", b"B\x00two"))[:-2]
    meta = exif_metadata(raw)
    assert meta["PNG text"] == "A: one"
    assert meta["PNG text problems"] == [
        ParseIssue("png_text.truncated", {"offset": len(PNG_SIGNATURE) + len(IHDR) + len(good)}),
    ]
