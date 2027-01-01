# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Generate synthetic ABX (Android Binary XML) fixtures for Crush tests.

The files are written token by token from the format as Android's
BinaryXmlSerializer writes it (magic, then one byte per token: token type in
the low nibble, value type in the high nibble), so every token's byte range
is known. Each `<name>.abx` gets a `<name>.expected.json` with the ranges of
the labelled tokens. No external sample data is used or copied.

To regenerate:

    python crush/tests/fixtures/generate_abx_fixtures.py

Then update ``checksums.json`` with the new files' SHA-256 digests.
"""
from __future__ import annotations

import json
import struct
from pathlib import Path
from typing import Any

OUT_DIR = Path(__file__).resolve().parent / "abx"

MAGIC = b"ABX\x00"

START_DOCUMENT, END_DOCUMENT, START_TAG, END_TAG, TEXT, CDSECT = 0, 1, 2, 3, 4, 5
ENTITY_REF, IGNORABLE_WHITESPACE, PROCESSING_INSTRUCTION, COMMENT, DOCDECL = 6, 7, 8, 9, 10
ATTRIBUTE = 15

NULL, STRING, INTERNED, BYTES_HEX, BYTES_BASE64 = 0x10, 0x20, 0x30, 0x40, 0x50
INT, INT_HEX, LONG, LONG_HEX, FLOAT, DOUBLE, TRUE, FALSE = (
    0x60, 0x70, 0x80, 0x90, 0xA0, 0xB0, 0xC0, 0xD0,
)


def modified_utf8(s: str) -> bytes:
    """*s* as DataOutput.writeUTF writes it: U+0000 as C0 80, every
    supplementary character as two three-byte surrogates."""
    out = bytearray()
    for unit in struct.unpack(f">{len(s.encode('utf-16-be')) // 2}H", s.encode("utf-16-be")):
        if 0 < unit < 0x80:
            out.append(unit)
        elif unit < 0x800:
            out += bytes([0xC0 | (unit >> 6), 0x80 | (unit & 0x3F)])
        else:
            out += bytes([0xE0 | (unit >> 12), 0x80 | ((unit >> 6) & 0x3F), 0x80 | (unit & 0x3F)])
    return bytes(out)


class Writer:
    """Writes ABX tokens and remembers where each labelled one is."""

    def __init__(self, magic: bytes = MAGIC) -> None:
        self.data = bytearray(magic)
        self._pool: list[str] = []
        self.at: dict[str, list[int]] = {}

    @staticmethod
    def utf(s: str | bytes) -> bytes:
        raw = s if isinstance(s, bytes) else modified_utf8(s)
        return struct.pack(">H", len(raw)) + raw

    def interned(self, s: str) -> bytes:
        if s in self._pool:
            return struct.pack(">H", self._pool.index(s))
        self._pool.append(s)
        return b"\xff\xff" + self.utf(s)

    def token(self, label: str | None, head: int, body: bytes = b"") -> None:
        start = len(self.data)
        self.data += bytes([head]) + body
        if label:
            self.at[label] = [start, len(self.data)]

    def start(self, name: str, label: str | None = None) -> None:
        self.token(label, INTERNED | START_TAG, self.interned(name))

    def end(self, name: str, label: str | None = None) -> None:
        self.token(label, INTERNED | END_TAG, self.interned(name))

    def attr(self, name: str, vtype: int, body: bytes = b"", label: str | None = None) -> None:
        self.token(label, vtype | ATTRIBUTE, self.interned(name) + body)

    def text(self, s: str | bytes, label: str | None = None, kind: int = TEXT) -> None:
        self.token(label, STRING | kind, self.utf(s))


def well_formed() -> Writer:
    """<map><!--written by test--><entry s=… i=… …>text<![CDATA[cdata]]></entry></map>
    with one attribute of every value type."""
    w = Writer()
    w.token(None, NULL | START_DOCUMENT)
    w.start("map", "map.start")
    w.text("written by test", "comment", kind=COMMENT)
    w.start("entry", "entry.start")
    w.attr("s", STRING, w.utf("plain"), "attr.string")
    w.attr("interned", INTERNED, w.interned("pooled"), "attr.interned")
    w.attr("i", INT, struct.pack(">i", -42), "attr.int")
    w.attr("ih", INT_HEX, struct.pack(">i", 255), "attr.int_hex")
    w.attr("l", LONG, struct.pack(">q", 1_700_000_000_000), "attr.long")
    w.attr("lh", LONG_HEX, struct.pack(">q", -16), "attr.long_hex")
    w.attr("f", FLOAT, struct.pack(">f", 1.5), "attr.float")
    w.attr("d", DOUBLE, struct.pack(">d", 2.25), "attr.double")
    w.attr("t", TRUE, label="attr.true")
    w.attr("fa", FALSE, label="attr.false")
    w.attr("bh", BYTES_HEX, struct.pack(">H", 3) + b"\x00\xab\xff", "attr.bytes_hex")
    w.attr("b64", BYTES_BASE64, struct.pack(">H", 3) + b"abc", "attr.bytes_base64")
    w.attr("n", NULL, label="attr.null")
    w.text("text", "entry.text")
    w.text("cdata", "entry.cdata", kind=CDSECT)
    w.end("entry", "entry.end")
    w.text(" ", kind=IGNORABLE_WHITESPACE)
    w.end("map", "map.end")
    w.token(None, NULL | END_DOCUMENT)
    return w


def multiple_roots() -> Writer:
    w = Writer()
    w.start("a", "a.start")
    w.end("a", "a.end")
    w.start("b", "b.start")
    w.attr("k", STRING, w.utf("v"), "b.k")
    w.end("b", "b.end")
    return w


def truncated_token() -> Writer:
    """<r><i v=…> whose INT attribute is cut after two of its four bytes."""
    w = Writer()
    w.start("r", "r.start")
    w.start("i", "i.start")
    w.attr("v", INT, struct.pack(">i", 7), "i.v")
    w.data = w.data[:-2]
    w.at["i.v"][1] -= 2
    return w


def truncated_string() -> Writer:
    """<r>… whose TEXT declares 10 bytes; the file ends after 3 of them."""
    w = Writer()
    w.start("r", "r.start")
    w.token("text", STRING | TEXT, struct.pack(">H", 10) + b"abc")
    return w


def unsupported_tokens() -> Writer:
    w = Writer()
    w.token("docdecl", STRING | DOCDECL, w.utf("root SYSTEM \"x.dtd\""))
    w.start("r", "r.start")
    w.token("entity_ref", STRING | ENTITY_REF, w.utf("amp"))
    w.token("pi", STRING | PROCESSING_INSTRUCTION, w.utf("target data"))
    w.text("real", "comment", kind=COMMENT)
    w.end("r", "r.end")
    return w


def control_char() -> Writer:
    w = Writer()
    w.start("r", "r.start")
    w.attr("v", STRING, w.utf("bad\x01char"), "r.v")
    w.text("tab\tand\x02", "r.text")
    w.end("r", "r.end")
    return w


def odd_tokens() -> Writer:
    """A start tag with an empty name, an ATTRIBUTE token outside a start
    tag, and token type 11 (not assigned)."""
    w = Writer()
    w.token("empty_start", STRING | START_TAG, w.utf(""))
    w.text("x", "text")
    w.token("dangling", STRING | ATTRIBUTE, w.interned("k") + w.utf("v"))
    w.token("unknown", NULL | 11)
    w.token("end", STRING | END_TAG, w.utf(""))
    return w


def no_magic() -> Writer:
    w = Writer(magic=b"XML\x00")
    w.start("r")
    w.end("r")
    return w


def invalid_utf8() -> Writer:
    """Three strings with one invalid sequence each: a bad continuation byte
    (E4 B8 41), a sequence cut off by the string's end (C3), a lone high
    surrogate (ED A0 80). Each is replaced; 'A' after the bad continuation
    stays."""
    w = Writer()
    w.start("r", "r.start")
    w.attr("bad_continuation", STRING, w.utf(b"x\xe4\xb8Ay"), "attr.bad_continuation")
    w.attr("cut_off", STRING, w.utf(b"ab\xc3"), "attr.cut_off")
    w.text(b"s\xed\xa0\x80t", "text.lone_surrogate")
    w.end("r", "r.end")
    return w


def supplementary() -> Writer:
    """U+1F600 written both ways Android writes it: as a four-byte UTF-8
    sequence (ArtFastDataOutput) and as two three-byte surrogates
    (DataOutput.writeUTF); plus U+0000 as C0 80."""
    w = Writer()
    w.start("r", "r.start")
    w.attr("four_byte", STRING, w.utf("\U0001F600".encode("utf-8")), "attr.four_byte")
    w.attr("surrogates", STRING, w.utf("\U0001F600"), "attr.surrogates")
    w.attr("nul", STRING, w.utf("a\x00b"), "attr.nul")
    w.end("r", "r.end")
    return w


FIXTURES = {
    "well_formed": well_formed,
    "multiple_roots": multiple_roots,
    "truncated_token": truncated_token,
    "truncated_string": truncated_string,
    "unsupported_tokens": unsupported_tokens,
    "control_char": control_char,
    "odd_tokens": odd_tokens,
    "no_magic": no_magic,
    "invalid_utf8": invalid_utf8,
    "supplementary": supplementary,
}


def write_fixture(name: str, w: Writer) -> None:
    raw = bytes(w.data)
    (OUT_DIR / f"{name}.abx").write_bytes(raw)
    expected: dict[str, Any] = {"fixture": f"{name}.abx", "size": len(raw), "tokens": w.at}
    (OUT_DIR / f"{name}.expected.json").write_text(
        json.dumps(expected, indent=2) + "\n", encoding="utf-8",
    )


def main() -> None:
    OUT_DIR.mkdir(exist_ok=True)
    for name, build in FIXTURES.items():
        write_fixture(name, build())


if __name__ == "__main__":
    main()
