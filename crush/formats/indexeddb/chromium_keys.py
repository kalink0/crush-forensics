# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Chromium IndexedDB key and key-path encodings: the LevelDB backend's and
the SQLite backend's sortable one.

Source: chromium/chromium content/browser/indexed_db/indexed_db_leveldb_coding.cc
at commit 233df1df13641b359455682a695d477d97c282ee (2026-12-27).

LevelDB backend: EncodeIDBKey / DecodeIDBKeyRecursive, EncodeIDBKeyPath /
DecodeIDBKeyPath, EncodeInt / DecodeInt, EncodeVarInt, EncodeString
(UTF-16BE), EncodeStringWithLength, EncodeBinary, EncodeDouble (host order;
-0 written as +0 since that commit), blink::IndexedDBKey::kMaximumDepth = 2000.
Key type bytes (all decoded): 0 Null (invalid as a stored key), 1 String,
2 Date, 3 Number, 4 Array, 5 MinKey, 6 Binary. Any other byte:
decode.unknown_tag. Key path: 00 00 <type> with type 0 null, 1 string,
2 array; without the 00 00 prefix a raw UTF-16BE string (legacy).

SQLite backend: EncodeSortableIDBKey / DecodeSortableIDBKey. Type bytes
(all decoded): 0x10 Number, 0x20 Date (EncodeSortableDouble: big-endian
bits, sign bit flipped for positives, all bits flipped for negatives; -0
written as +0, so a decoded -0 or NaN is invalid), 0x30 String
(EncodeSortableVarChar16 per UTF-16 code unit: <= 0x7E as one byte +1,
<= 0x3FFF as two bytes with 0b10 prefix, else 0xFF + two bytes; 0x00
ends it), 0x40 Binary (0x00 for empty; else 0x09 + 8 bytes per chunk, the
last chunk zero-padded, then a byte 1-8 = payload bytes of the last chunk),
0x50 Array (elements, then 0x00). Any other byte: decode.unknown_tag.
Encodings a writer never produces (a two-byte char that fits one byte,
padding that isn't zero, bytes after the key) are decode.invalid, as
DecodeSortableIDBKey rejects them.

Strings keep lone surrogates (JS strings are UTF-16 code units).
"""
from __future__ import annotations

import math
import struct

from crush.formats.indexeddb.model import IDBKey, KeyPath
from crush.formats.indexeddb.reader import Reader
from crush.formats.indexeddb.status import DecodeError, Status, invalid

FORMAT = "Chromium IndexedDB key (LevelDB)"
MAXIMUM_DEPTH = 2000
KEY_TYPES = {0: "Null", 1: "String", 2: "Date", 3: "Number", 4: "Array", 5: "MinKey", 6: "Binary"}


def utf16be(data: bytes) -> str:
    return data.decode("utf-16-be", errors="surrogatepass")


def decode_int(data: bytes) -> int:
    """DecodeInt: little-endian over the whole slice (as int64)."""
    value = int.from_bytes(data, "little", signed=False)
    if len(data) >= 8 and value >= 1 << 63:
        value -= 1 << 64
    return value


def string_with_length(r: Reader) -> str:
    n = r.varint(64)
    return utf16be(r.take(n * 2))


def decode_idb_key(r: Reader) -> IDBKey:
    """One encoded key from *r* (iterative: arrays nest up to 2000 deep)."""
    # stack of (array node, remaining count)
    stack: list[tuple[IDBKey, int]] = []
    while True:
        off = r.pos
        t = r.byte()
        if t == 4:
            n = r.varint(64)
            node = IDBKey("array", [])
            if len(stack) >= MAXIMUM_DEPTH:
                raise invalid(FORMAT, "array_depth", off)
            if n:
                stack.append((node, n))
                continue
        elif t == 1:
            node = IDBKey("string", string_with_length(r))
        elif t == 2:
            node = IDBKey("date", struct.unpack("<d", r.take(8))[0])
        elif t == 3:
            node = IDBKey("number", struct.unpack("<d", r.take(8))[0])
        elif t == 6:
            n = r.varint(64)
            node = IDBKey("binary", r.take(n))
        elif t == 5:
            node = IDBKey("min")
        elif t == 0:
            raise invalid(FORMAT, "null_key", off)
        else:
            raise DecodeError(Status("decode.unknown_tag", {"format": FORMAT, "tag": f"0x{t:02x}", "offset": off}))
        # attach node to its parent arrays, closing the ones that are full
        while stack:
            parent, remaining = stack[-1]
            parent.value.append(node)
            remaining -= 1
            if remaining:
                stack[-1] = (parent, remaining)
                break
            stack.pop()
            node = parent
        else:
            return node


def decode_key_bytes(data: bytes) -> tuple[IDBKey | None, Status | None, int]:
    """A key from *data*: (key, status, end offset)."""
    r = Reader(data)
    try:
        return decode_idb_key(r), None, r.pos
    except DecodeError as exc:
        return None, exc.status, r.pos


SORTABLE_FORMAT = "Chromium IndexedDB key (SQLite)"
SORTABLE_TYPES = {0x10: "Number", 0x20: "Date", 0x30: "String", 0x40: "Binary", 0x50: "Array"}
_ONE_BYTE_MAX = 0x80 - 2
_TWO_BYTE_MAX = 0xFFFF >> 2
_CHUNK = 8
_MARKER = _CHUNK + 1


def code_units_to_str(units: list[int]) -> str:
    """UTF-16 code units as a str (lone surrogates kept)."""
    return struct.pack(f"<{len(units)}H", *units).decode("utf-16-le", errors="surrogatepass")


def _sortable_double(r: Reader, off: int) -> float:
    bits = int.from_bytes(r.take(8), "big")
    bits = bits ^ (1 << 63) if bits & (1 << 63) else bits ^ 0xFFFFFFFFFFFFFFFF
    (value,) = struct.unpack(">d", bits.to_bytes(8, "big"))
    if math.isnan(value) or (value == 0 and math.copysign(1.0, value) < 0):
        raise invalid(SORTABLE_FORMAT, "double", off)
    return float(value)


def _sortable_string(r: Reader) -> str:
    units: list[int] = []
    while True:
        off = r.pos
        first = r.byte()
        if first == 0:
            return code_units_to_str(units)
        if not first & 0x80:
            units.append((first & 0x7F) - 1)
            continue
        second = r.byte()
        if first & 0xC0 == 0x80:
            unit = second | ((first & 0x3F) << 8)
            if unit <= _ONE_BYTE_MAX:
                raise invalid(SORTABLE_FORMAT, "string_char", off)
            units.append(unit)
            continue
        if first != 0xFF:
            raise invalid(SORTABLE_FORMAT, "string_char", off)
        unit = r.byte() | (second << 8)
        if unit <= _TWO_BYTE_MAX:
            raise invalid(SORTABLE_FORMAT, "string_char", off)
        units.append(unit)


def _sortable_binary(r: Reader) -> bytes:
    if r.peek() == 0:
        r.byte()
        return b""
    out = bytearray()
    while True:
        off = r.pos
        b = r.byte()
        if b == _MARKER:
            out += r.take(_CHUNK)
            continue
        if 1 <= b <= _CHUNK and b <= len(out):
            padding = _CHUNK - b
            if padding and any(out[len(out) - padding:]):
                raise invalid(SORTABLE_FORMAT, "binary_padding", off)
            return bytes(out[: len(out) - padding])
        raise invalid(SORTABLE_FORMAT, "binary_marker", off)


def decode_sortable_key(data: bytes) -> tuple[IDBKey | None, Status | None]:
    """An SQLite-backend key (EncodeSortableIDBKey) from *data*, which must
    hold exactly one key: (key, None) or (None, status)."""
    r = Reader(data)
    stack: list[IDBKey] = []
    root: IDBKey | None = None
    try:
        if r.at_end():
            raise invalid(SORTABLE_FORMAT, "empty_key", 0)
        while not r.at_end():
            off = r.pos
            t = r.byte()
            if root is not None:
                raise DecodeError(Status("decode.trailing_bytes", {"offset": off, "count": len(data) - off}))
            node: IDBKey | None
            if t == 0x50:
                if len(stack) >= MAXIMUM_DEPTH:
                    raise invalid(SORTABLE_FORMAT, "array_depth", off)
                stack.append(IDBKey("array", []))
                continue
            if t == 0x00:
                if not stack:
                    raise invalid(SORTABLE_FORMAT, "array_end", off)
                node = stack.pop()
            elif t == 0x10:
                node = IDBKey("number", _sortable_double(r, off))
            elif t == 0x20:
                node = IDBKey("date", _sortable_double(r, off))
            elif t == 0x30:
                node = IDBKey("string", _sortable_string(r))
            elif t == 0x40:
                node = IDBKey("binary", _sortable_binary(r))
            else:
                raise DecodeError(Status("decode.unknown_tag", {
                    "format": SORTABLE_FORMAT, "tag": f"0x{t:02x}", "offset": off}))
            if stack:
                stack[-1].value.append(node)
            else:
                root = node
        if stack or root is None:
            raise invalid(SORTABLE_FORMAT, "array_unterminated", r.pos)
        return root, None
    except DecodeError as exc:
        return None, exc.status


def decode_sqlite_key_path(value: bytes | None) -> tuple[KeyPath | None, Status | None]:
    """A key path as the SQLite backend stores it (BindKeyPath /
    ColumnKeyPath in instance/sqlite/database_connection.cc): NULL = no key
    path; else UTF-16 in the host's byte order (little-endian on every
    platform Chromium ships for), an array joined with U+0020 (identifiers
    never contain a space). An empty BLOB is the empty string key path."""
    if value is None:
        return KeyPath("none"), None
    if len(value) % 2:
        return None, Status("decode.invalid", {"format": SORTABLE_FORMAT, "what": "key_path_size", "offset": 0})
    text = value.decode("utf-16-le", errors="surrogatepass")
    parts = text.split(" ")
    if len(parts) > 1:
        return KeyPath("array", parts), None
    return KeyPath("string", text), None


def decode_key_path(data: bytes) -> tuple[KeyPath | None, Status | None]:
    if len(data) < 3 or data[0] != 0 or data[1] != 0:
        if len(data) % 2:
            return None, Status("decode.invalid", {"format": FORMAT, "what": "key_path_string", "offset": 0})
        return KeyPath("string", utf16be(data)), None
    r = Reader(data, 3)
    t = data[2]
    try:
        if t == 0:
            kp = KeyPath("none")
        elif t == 1:
            kp = KeyPath("string", string_with_length(r))
        elif t == 2:
            n = r.varint(64)
            kp = KeyPath("array", [string_with_length(r) for _ in range(n)])
        else:
            return None, Status("decode.unknown_tag", {"format": f"{FORMAT} key path", "tag": f"0x{t:02x}", "offset": 2})
    except DecodeError as exc:
        return None, exc.status
    if not r.at_end():
        return kp, Status("decode.trailing_bytes", {"offset": r.pos, "count": r.remaining()})
    return kp, None
