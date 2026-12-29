# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Firefox's IndexedDB key encoding (object_data.key, index_data.value, ...).

Format described by dom/indexedDB/Key.{h,cpp} (mozilla-firefox/firefox at
commit 75dd3802a34c6708624dc36b508ed5899d22d790, 2026-12-27; used as the
description of the format, not ported):

    type byte: 0x10 number, 0x20 Date, 0x30 string, 0x40 binary, 0x50
        array; 0 terminates a string, binary or array. An array adds 0x50
        to the type byte of its first element, up to three nested arrays
        in one byte (kMaxArrayCollapse); a deeper array starts a new byte.
    number / Date: 8 bytes big-endian, the double's bits made sortable
        (positive: sign bit set; negative: all bits inverted).
    string: UTF-16 code units, each 1 byte (unit + 1, up to 0x7E), 2
        bytes (unit - 0x7F + 0x8000) or 3 bytes (unit << 6 | 0xC00000).
    binary: bytes, each 1 byte (byte + 1, up to 0x7E) or 2 bytes.
    Trailing zero bytes are cut off the stored key (Key::TrimBuffer), so
    a number at the end can be shorter than 8 bytes and the last
    terminator can be missing; both read as zeros, as Key.cpp reads them.
    Nesting deeper than 64 (kMaxRecursionDepth) is refused.

API: decode_gecko_key(data) -> (IDBKey | None, Status | None).
"""
from __future__ import annotations

import struct

from crush.formats.indexeddb.chromium_keys import code_units_to_str
from crush.formats.indexeddb.model import IDBKey
from crush.formats.indexeddb.status import DecodeError, Status, invalid

FORMAT = "Firefox IndexedDB key"
T_TERMINATOR, T_FLOAT, T_DATE, T_STRING, T_BINARY, T_ARRAY = 0, 0x10, 0x20, 0x30, 0x40, 0x50
MAX_ARRAY_COLLAPSE = 3
MAX_RECURSION_DEPTH = 64
_SIGN = 1 << 63


class _Decoder:
    def __init__(self, data: bytes) -> None:
        self.data = data
        self.pos = 0
        self.end = len(data)

    def value(self, type_offset: int, depth: int) -> IDBKey:
        if depth == MAX_RECURSION_DEPTH:
            raise DecodeError(Status("decode.nesting_too_deep", {"format": FORMAT, "offset": self.pos}))
        if self.pos >= self.end:
            raise invalid(FORMAT, "key_ends", self.pos)
        t = self.data[self.pos] - type_offset
        if t >= T_ARRAY:
            type_offset += T_ARRAY
            if type_offset == T_ARRAY * MAX_ARRAY_COLLAPSE:
                self.pos += 1
                type_offset = 0
            items: list[IDBKey] = []
            while self.pos < self.end and self.data[self.pos] - type_offset != T_TERMINATOR:
                items.append(self.value(type_offset, depth + 1))
                type_offset = 0
            self.pos += 1  # the terminator (or past the trimmed end)
            return IDBKey("array", items)
        if t == T_STRING:
            return IDBKey("string", code_units_to_str(self._stringy(two_byte_units=True)))
        if t == T_BINARY:
            return IDBKey("binary", bytes(u & 0xFF for u in self._stringy(two_byte_units=False)))
        if t in (T_FLOAT, T_DATE):
            return IDBKey("number" if t == T_FLOAT else "date", self._number())
        raise DecodeError(Status("decode.unknown_tag", {
            "format": FORMAT, "tag": f"0x{self.data[self.pos]:02x}", "offset": self.pos}))

    def _number(self) -> float:
        self.pos += 1
        raw = self.data[self.pos:self.pos + 8]
        self.pos += 8
        number = int.from_bytes(raw.ljust(8, b"\x00"), "big")
        bits = (number & ~_SIGN) if number & _SIGN else (-number) & (2**64 - 1)
        return float(struct.unpack(">d", bits.to_bytes(8, "big"))[0])

    def _stringy(self, two_byte_units: bool) -> list[int]:
        """Key::DecodeAsStringy: code units (strings) or bytes (binary)."""
        units: list[int] = []
        i = self.pos + 1
        end = i
        while end < self.end and self.data[end] != T_TERMINATOR:
            b = self.data[end]
            if b & 0x80:
                end += 2 if (two_byte_units and b & 0x40) else 1
            end += 1
        end = min(end, self.end)
        while i < end:
            b = self.data[i]
            if not b & 0x80:
                units.append(b - 1)
                i += 1
            elif not two_byte_units or not b & 0x40:
                c = b << 8
                i += 1
                if i < end:
                    c |= self.data[i]
                    i += 1
                units.append((c + 0x7F - 0x8000) & 0xFFFF)
            else:
                c = b << 10
                i += 1
                if i < end:
                    c |= self.data[i] << 2
                    i += 1
                if i < end:
                    c |= self.data[i] >> 6
                    i += 1
                units.append(c & 0xFFFF)
        self.pos = end + 1
        return units


def decode_gecko_key(data: bytes) -> tuple[IDBKey | None, Status | None]:
    """A stored Firefox key. Status when it can't be read; a key followed by
    more bytes is returned with decode.trailing_bytes."""
    if not data:
        return None, invalid(FORMAT, "empty_key", 0).status
    dec = _Decoder(bytes(data))
    try:
        key = dec.value(0, 0)
    except DecodeError as exc:
        return None, exc.status
    except RecursionError:
        return None, Status("decode.nesting_too_deep", {"format": FORMAT, "offset": dec.pos})
    if dec.pos < dec.end:
        return key, Status("decode.trailing_bytes", {"format": FORMAT, "offset": dec.pos,
                                                     "count": dec.end - dec.pos})
    return key, None
