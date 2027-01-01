# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""ABX (Android Binary XML) decoder: the tokens of a file written by
Android's BinaryXmlSerializer, reconstructed as XML text. See README.md for
what is read, every piece of text the decoder writes itself and every
status code."""
from __future__ import annotations

import base64
import re
import struct
from dataclasses import dataclass, field

from .status import Status

PROTOCOL_MAGIC_VERSION_0 = b"ABX\x00"

# Token types (lower nibble) match XmlPullParser constants.
START_DOCUMENT = 0
END_DOCUMENT = 1
START_TAG = 2
END_TAG = 3
TEXT = 4
CDSECT = 5
ENTITY_REF = 6
IGNORABLE_WHITESPACE = 7
PROCESSING_INSTRUCTION = 8
COMMENT = 9
DOCDECL = 10
ATTRIBUTE = 15

# Data types (upper nibble)
TYPE_NULL = 1 << 4
TYPE_STRING = 2 << 4
TYPE_STRING_INTERNED = 3 << 4
TYPE_BYTES_HEX = 4 << 4
TYPE_BYTES_BASE64 = 5 << 4
TYPE_INT = 6 << 4
TYPE_INT_HEX = 7 << 4
TYPE_LONG = 8 << 4
TYPE_LONG_HEX = 9 << 4
TYPE_FLOAT = 10 << 4
TYPE_DOUBLE = 11 << 4
TYPE_BOOLEAN_TRUE = 12 << 4
TYPE_BOOLEAN_FALSE = 13 << 4

# AbxNode.origin: the node is a token of the file, or text the decoder
# wrote in place of something it doesn't reconstruct as XML.
ORIGIN_FILE = "file"
ORIGIN_DECODER = "decoder"

# The element the decoder writes around several top-level elements, so the
# XML has one root. It is in no byte of the file.
WRAPPER_ELEMENT = "abx-root"

XML_DECLARATION = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n"

ByteRange = tuple[int, int]  # half-open file offsets


@dataclass
class AbxNode:
    """Where one element or comment of the reconstructed XML is in the
    file. *kind* is "element" or "comment"; *origin* says whether it is a
    token of the file (ORIGIN_FILE: every element, every COMMENT token) or
    a comment the decoder wrote (ORIGIN_DECODER: an unsupported token's
    value, the truncation marker)."""

    kind: str
    name: str  # the tag name as stored; "" for a comment
    start: ByteRange  # the START_TAG token, or the whole comment token
    end: ByteRange | None = None  # the END_TAG token, once read
    # Per attribute, in file order: (name as stored, its ATTRIBUTE token).
    attrs: list[tuple[str, ByteRange]] = field(default_factory=list)
    # TEXT / CDSECT tokens before the element's first child node: what an
    # XML parser makes the element's text.
    text: list[ByteRange] = field(default_factory=list)
    # TEXT / CDSECT tokens after this node, up to its parent's next child
    # node or end tag: what an XML parser makes the node's tail.
    tail: list[ByteRange] = field(default_factory=list)
    has_child: bool = False
    # The child node read last (while decoding: where a text token after
    # it belongs).
    last_child: AbxNode | None = field(default=None, repr=False, compare=False)
    # Outside every element: a comment before or after the root, or the
    # truncation marker after it. An XML parser keeps those out of the
    # root's subtree.
    top_level: bool = False
    origin: str = ORIGIN_FILE

    @property
    def span(self) -> ByteRange:
        """From its start tag to its end tag (or as far as it was read)."""
        ends = [self.start[1], *(r[1] for _, r in self.attrs), *(r[1] for r in self.text)]
        return (self.start[0], self.end[1] if self.end is not None else max(ends))


@dataclass
class AbxDecodeResult:
    xml: str
    warnings: list[Status]
    # Every element and comment written to *xml*, in document order.
    nodes: list[AbxNode] = field(default_factory=list)
    # WRAPPER_ELEMENT when the decoder wrapped several top-level elements
    # in it (status multiple_roots), else None.
    wrapper: str | None = None


def decode_abx(data: bytes) -> AbxDecodeResult:
    """Decode ABX bytes into XML. Where a token can't be read, decoding
    stops with status `truncated` and the XML so far plus a marker."""
    warnings: list[Status] = []
    if not data.startswith(PROTOCOL_MAGIC_VERSION_0):
        return AbxDecodeResult("", [Status("no_magic")])

    reader = _AbxReader(data)
    reader.pos = len(PROTOCOL_MAGIC_VERSION_0)

    out: list[str] = [XML_DECLARATION]
    tag_stack: list[str] = []
    open_tag = False
    nodes: list[AbxNode] = []
    node_stack: list[AbxNode] = []  # the open elements, as tag_stack

    def child_node(node: AbxNode) -> None:
        if node_stack:
            node_stack[-1].has_child = True
            node_stack[-1].last_child = node
        else:
            node.top_level = True
        nodes.append(node)

    def text_token() -> None:
        if not node_stack:
            return
        parent = node_stack[-1]
        token = (token_start_pos, reader.pos)
        if parent.last_child is None:
            parent.text.append(token)
        else:
            parent.last_child.tail.append(token)

    def comment_token(end: int, origin: str) -> None:
        child_node(AbxNode("comment", "", (token_start_pos, end), origin=origin))
    root_element_count = 0
    token_start_pos = reader.pos

    try:
        while reader.pos < len(data):
            token_start_pos = reader.pos
            token_byte = reader.read_u8()
            token = token_byte & 0x0F
            dtype = token_byte & 0xF0

            if token == START_DOCUMENT:
                continue
            if token == END_DOCUMENT:
                break

            if token == START_TAG:
                if open_tag:
                    out.append(">")
                    open_tag = False
                if not tag_stack:
                    root_element_count += 1
                name = _to_string(reader.read_value(dtype))
                if not name:
                    name = "unknown"
                    warnings.append(Status("empty_start_tag"))
                out.append(f"<{_xml_escape(name, warnings)}")
                open_tag = True
                tag_stack.append(name)
                element = AbxNode("element", name, (token_start_pos, reader.pos))
                child_node(element)
                node_stack.append(element)

                # Consume attributes immediately following start tag.
                while reader.pos < len(data):
                    next_byte = reader.peek_u8()
                    if (next_byte & 0x0F) != ATTRIBUTE:
                        break
                    attr_start = reader.pos
                    reader.read_u8()  # consume
                    attr_type = next_byte & 0xF0
                    attr_name = _to_string(reader.read_interned_utf())
                    attr_val = reader.read_value(attr_type)
                    attr_val_str = _to_string(attr_val)
                    element.attrs.append((attr_name, (attr_start, reader.pos)))
                    out.append(
                        f' {_xml_escape(attr_name, warnings)}="{_xml_escape(attr_val_str, warnings)}"'
                    )
                continue

            if token == END_TAG:
                name = _to_string(reader.read_value(dtype))
                if tag_stack:
                    node_stack[-1].end = (token_start_pos, reader.pos)
                if open_tag and tag_stack and tag_stack[-1] == name:
                    out.append("/>")
                    open_tag = False
                    tag_stack.pop()
                    node_stack.pop()
                    continue
                if open_tag:
                    out.append(">")
                    open_tag = False
                if tag_stack:
                    tag_stack.pop()
                    node_stack.pop()
                out.append(f"</{_xml_escape(name, warnings)}>")
                continue

            if token == TEXT:
                text = _to_string(reader.read_value(dtype))
                text_token()
                if open_tag:
                    out.append(">")
                    open_tag = False
                out.append(_xml_escape(text, warnings))
                continue

            if token == CDSECT:
                text = _to_string(reader.read_value(dtype))
                text_token()
                if open_tag:
                    out.append(">")
                    open_tag = False
                out.append(f"<![CDATA[{_sanitize_control_chars(text, warnings)}]]>")
                continue

            if token == COMMENT:
                text = _to_string(reader.read_value(dtype))
                comment_token(reader.pos, ORIGIN_FILE)
                if open_tag:
                    out.append(">")
                    open_tag = False
                out.append(f"<!--{_xml_escape(text, warnings)}-->")
                continue

            if token == IGNORABLE_WHITESPACE:
                # Per XmlPullParser semantics this is formatting whitespace
                # between structural elements — safe to discard, matches how
                # any XML serializer would treat it. Not a data loss.
                _ = reader.read_value(dtype)
                continue

            if token in (ENTITY_REF, PROCESSING_INSTRUCTION, DOCDECL):
                # These carry semantic content unlike IGNORABLE_WHITESPACE.
                # Android's BinaryXmlSerializer is not known to emit them, so
                # we don't guess at exact re-encoded syntax (would be a
                # heuristic) — surface the raw value visibly instead of
                # silently dropping it, and flag it so it gets a second look.
                token_name = {
                    ENTITY_REF: "ENTITY_REF",
                    PROCESSING_INSTRUCTION: "PROCESSING_INSTRUCTION",
                    DOCDECL: "DOCDECL",
                }[token]
                value = _to_string(reader.read_value(dtype))
                warnings.append(Status("unsupported_token", {"token": token_name}))
                comment_token(reader.pos, ORIGIN_DECODER)
                if open_tag:
                    out.append(">")
                    open_tag = False
                out.append(f"<!--{token_name}: {_xml_escape(value, warnings)}-->")
                continue

            if token == ATTRIBUTE:
                # Attribute outside of a start tag; best-effort skip.
                _ = reader.read_interned_utf()
                _ = reader.read_value(dtype)
                warnings.append(Status("dangling_attribute"))
                continue

            warnings.append(Status("unknown_token", {"token": token}))
            _ = reader.read_value(dtype)

        if open_tag:
            out.append(">")
    except Exception as exc:
        remaining = len(data) - token_start_pos
        warnings.insert(0, Status(
            "truncated",
            {"offset": token_start_pos, "remaining": remaining, "total": len(data)},
            detail=str(exc),
        ))
        if open_tag:
            out.append(">")
            open_tag = False
        comment_token(len(data), ORIGIN_DECODER)
        out.append(
            f"<!--ABX-DECODE-TRUNCATED at offset {token_start_pos}: "
            f"{remaining} bytes not decoded ({_xml_escape(str(exc), warnings)})-->"
        )

    if reader.invalid_utf8_count:
        warnings.append(Status("invalid_utf8", {
            "count": reader.invalid_utf8_count, "offset": reader.invalid_utf8_offset,
        }))

    wrapper: str | None = None
    if root_element_count > 1:
        warnings.append(Status("multiple_roots", {"count": root_element_count}))
        wrapper = WRAPPER_ELEMENT
        out.insert(1, f"<{WRAPPER_ELEMENT}>")
        out.append(f"</{WRAPPER_ELEMENT}>")

    return AbxDecodeResult("".join(out), warnings, nodes, wrapper)


class _AbxReader:
    def __init__(self, data: bytes) -> None:
        self.data = data
        self.pos = 0
        self._string_pool: list[str] = []
        # Every sequence of the file's strings replaced with U+FFFD, and
        # the file offset of the first one.
        self.invalid_utf8_count = 0
        self.invalid_utf8_offset = 0

    def read_u8(self) -> int:
        val = self.data[self.pos]
        self.pos += 1
        return val

    def peek_u8(self) -> int:
        return self.data[self.pos]

    def read_u16(self) -> int:
        val = (self.data[self.pos] << 8) | self.data[self.pos + 1]
        self.pos += 2
        return val

    def read_i32(self) -> int:
        val = int(struct.unpack(">i", self.data[self.pos : self.pos + 4])[0])
        self.pos += 4
        return val

    def read_i64(self) -> int:
        val = int(struct.unpack(">q", self.data[self.pos : self.pos + 8])[0])
        self.pos += 8
        return val

    def read_f32(self) -> float:
        val = float(struct.unpack(">f", self.data[self.pos : self.pos + 4])[0])
        self.pos += 4
        return val

    def read_f64(self) -> float:
        val = float(struct.unpack(">d", self.data[self.pos : self.pos + 8])[0])
        self.pos += 8
        return val

    def read_bytes(self, length: int) -> bytes:
        left = len(self.data) - self.pos
        if length > left:
            raise ValueError(
                f"ABX value runs past the end of the file: {length} bytes declared, {left} left"
            )
        val = self.data[self.pos : self.pos + length]
        self.pos += length
        return val

    def read_utf(self) -> str:
        length = self.read_u16()
        start = self.pos
        text, replaced = _decode_modified_utf8(self.read_bytes(length))
        if replaced:
            if not self.invalid_utf8_count:
                self.invalid_utf8_offset = start + replaced[0]
            self.invalid_utf8_count += len(replaced)
        return text

    def read_interned_utf(self) -> str:
        ref = self.read_u16()
        if ref == 0xFFFF:
            s = self.read_utf()
            if len(self._string_pool) < 0xFFFF:
                self._string_pool.append(s)
            return s
        if ref < len(self._string_pool):
            return self._string_pool[ref]
        raise ValueError(f"Invalid ABX string pool reference: {ref}")

    def read_value(self, dtype: int) -> object | None:
        if dtype == TYPE_NULL:
            return None
        if dtype == TYPE_STRING:
            return self.read_utf()
        if dtype == TYPE_STRING_INTERNED:
            return self.read_interned_utf()
        if dtype == TYPE_BYTES_HEX:
            size = self.read_u16()
            return self.read_bytes(size).hex()
        if dtype == TYPE_BYTES_BASE64:
            size = self.read_u16()
            raw = self.read_bytes(size)
            return base64.b64encode(raw).decode("ascii")
        if dtype == TYPE_INT:
            return self.read_i32()
        if dtype == TYPE_INT_HEX:
            return _int_to_hex(self.read_i32())
        if dtype == TYPE_LONG:
            return self.read_i64()
        if dtype == TYPE_LONG_HEX:
            return _int_to_hex(self.read_i64())
        if dtype == TYPE_FLOAT:
            return self.read_f32()
        if dtype == TYPE_DOUBLE:
            return self.read_f64()
        if dtype == TYPE_BOOLEAN_TRUE:
            return True
        if dtype == TYPE_BOOLEAN_FALSE:
            return False
        raise ValueError(f"Unknown ABX value type: 0x{dtype:02x}")


def _int_to_hex(value: int) -> str:
    if value < 0:
        return f"-{abs(value):x}"
    return f"{value:x}"


def _to_string(value: object | None) -> str:
    if value is None:
        return ""
    if value is True:
        return "true"
    if value is False:
        return "false"
    return str(value)


def _xml_escape(text: str, warnings: list[Status] | None = None) -> str:
    escaped = (
        text.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace("\"", "&quot;")
        .replace("'", "&apos;")
    )
    return _sanitize_control_chars(escaped, warnings)


# XML 1.0 only permits #x9 | #xA | #xD | [#x20-...]; raw control bytes below
# that (as can occur in real-world settings_secure.xml values) break any
# downstream well-formed-XML parse. Rather than silently stripping forensic
# byte content, re-encode each one visibly so it survives the round-trip.
_INVALID_XML_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")


def _sanitize_control_chars(text: str, warnings: list[Status] | None = None) -> str:
    if not _INVALID_XML_CHARS.search(text):
        return text
    control_char_warning = Status("control_chars")
    if warnings is not None and control_char_warning not in warnings:
        warnings.append(control_char_warning)
    return _INVALID_XML_CHARS.sub(lambda m: f"\\x{ord(m.group(0)):02x}", text)


_REPLACEMENT = 0xFFFD


def _decode_modified_utf8(data: bytes) -> tuple[str, list[int]]:
    """*data* decoded as Java's modified UTF-8 (DataInput.readUTF), plus the
    index in *data* of every sequence replaced with U+FFFD.

    One-, two- and three-byte sequences as DataInput specifies (C0 80 is
    U+0000); a three-byte high surrogate followed by a three-byte low
    surrogate is one supplementary character. Also a four-byte UTF-8
    sequence for U+10000 to U+10FFFF: Android's platform serializer
    (ArtFastDataOutput) writes supplementary characters that way.

    Replaced with one U+FFFD each: a sequence whose continuation byte isn't
    10xxxxxx or that the string's end cuts off (the lead byte and the
    continuation bytes read up to there), a byte that can't start a
    sequence (80-BF, F5-FF), a four-byte sequence outside U+10000 to
    U+10FFFF, and a surrogate without its partner.
    """
    units: list[tuple[int, int]] = []  # (UTF-16 unit or code point, index)
    replaced: list[int] = []
    i, n = 0, len(data)
    while i < n:
        b = data[i]
        if b < 0x80:
            units.append((b, i))
            i += 1
            continue
        if 0xC0 <= b <= 0xDF:
            need, cp = 1, b & 0x1F
        elif 0xE0 <= b <= 0xEF:
            need, cp = 2, b & 0x0F
        elif 0xF0 <= b <= 0xF4:
            need, cp = 3, b & 0x07
        else:
            replaced.append(i)
            units.append((_REPLACEMENT, i))
            i += 1
            continue
        j = i + 1
        while j < n and j - i <= need and (data[j] & 0xC0) == 0x80:
            cp = (cp << 6) | (data[j] & 0x3F)
            j += 1
        if j - i - 1 < need or (need == 3 and not 0x10000 <= cp <= 0x10FFFF):
            replaced.append(i)
            units.append((_REPLACEMENT, i))
        else:
            units.append((cp, i))
        i = j

    out: list[str] = []
    k = 0
    while k < len(units):
        cp, at = units[k]
        if 0xD800 <= cp <= 0xDBFF and k + 1 < len(units) and 0xDC00 <= units[k + 1][0] <= 0xDFFF:
            out.append(chr(0x10000 + ((cp - 0xD800) << 10) + (units[k + 1][0] - 0xDC00)))
            k += 2
            continue
        if 0xD800 <= cp <= 0xDFFF:
            replaced.append(at)
            cp = _REPLACEMENT
        out.append(chr(cp))
        k += 1
    replaced.sort()
    return "".join(out), replaced
