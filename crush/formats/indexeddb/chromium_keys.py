# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Chromium IndexedDB key and key-path encoding (the LevelDB backend's).

Source: chromium/chromium content/browser/indexed_db/indexed_db_leveldb_coding.cc
at commit 233df1df13641b359455682a695d477d97c282ee (2026-12-27):
EncodeIDBKey / DecodeIDBKeyRecursive, EncodeIDBKeyPath / DecodeIDBKeyPath,
EncodeInt / DecodeInt, EncodeVarInt, EncodeString (UTF-16BE),
EncodeStringWithLength, EncodeBinary, EncodeDouble (host order; -0 written as
+0 since that commit), blink::IndexedDBKey::kMaximumDepth = 2000.

Key type bytes (all decoded): 0 Null (invalid as a stored key), 1 String,
2 Date, 3 Number, 4 Array, 5 MinKey, 6 Binary. Any other byte:
decode.unknown_tag. Key path: 00 00 <type> with type 0 null, 1 string,
2 array; without the 00 00 prefix a raw UTF-16BE string (legacy). Strings
keep lone surrogates (JS strings are UTF-16 code units).
"""
from __future__ import annotations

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
