# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""WebKit's IndexedDB key and key path encodings (Records.key,
IndexRecords.key/value, ObjectStoreInfo.keyPath, IndexInfo.keyPath).

Format described by (WebKit/WebKit at commit
3cf0e887a3fa676050bea0d98b87242b424dfe96; used as the description of the
format, not ported):
    Source/WebCore/Modules/indexeddb/server/IDBSerialization.cpp:
        a key is a version byte 0x00, then [type byte][data]: 0x00 Min,
        0x20 Number (double, little-endian), 0x40 Date (double ms,
        little-endian), 0x60 String (uint32 length, then that many UTF-16
        code units, little-endian), 0x80 Binary (uint64 size, bytes), 0xA0
        Array (uint64 count, then that many [type byte][data]), 0xFF Max.
        The key must use up all bytes. A key whose bytes are a binary
        property list ("b" first, Apple platforms) or a GVariant a{sv} in
        normal form (GLib platforms) is an older key (isLegacySerialized-
        IDBKeyData) and is read through KeyedDecoder. Key paths are always
        written through KeyedEncoder: "type" (0 null, 1 string, 2 array),
        "string", "array" (objects with "string").
    Source/WebCore/Modules/indexeddb/IDBKeyData.cpp (IDBKeyData::decode):
        an older key's fields: "null" (bool), "type" (IndexedDB::KeyType,
        IndexedDB.h: -1 Max, 0 Invalid, 1 Array, 2 Binary, 3 String, 4
        Date, 5 Number, 6 Min), "string", "number" (Number and Date),
        "hasBinary" + "binary", "array" (objects, each a key).
    Source/WebCore/platform/KeyedCoding.h (an enum is an int64),
    platform/cf/KeyedEncoderCF.cpp (a binary property list: dictionaries,
    arrays, CFNumber, CFString, CFData, CFBoolean),
    platform/glib/KeyedEncoderGlib.cpp (GVariant a{sv}: b, u, t, i, x, d,
    s, ay; an object a{sv}, an object array aa{sv}).

The GVariant reader below follows the GVariant serialisation format as
GLib's documentation specifies it (alignment, fixed sizes, framing offsets
of 0/1/2/4/8 bytes by container size, variants as value + NUL + type
string); it accepts only the normal form (zero padding, consistent
offsets, NUL-terminated UTF-8 strings), as the legacy-key check requires.
Binary property lists are read with the standard library's plistlib.

API:
    decode_webkit_key(data) -> (IDBKey | None, Status | None, encoding)
        encoding: "current", "legacy (property list)", "legacy (GVariant)"
    decode_webkit_key_path(data) -> (KeyPath | None, Status | None, encoding)
        encoding: "property list" (Apple), "GVariant" (GLib)
"""
from __future__ import annotations

import plistlib
import struct
from typing import Any

from crush.formats.indexeddb.chromium_keys import code_units_to_str
from crush.formats.indexeddb.model import IDBKey, KeyPath
from crush.formats.indexeddb.reader import Reader
from crush.formats.indexeddb.status import DecodeError, Status, invalid

FORMAT = "WebKit IndexedDB key"
LEGACY_FORMAT = "WebKit IndexedDB key (KeyedDecoder)"
KEY_PATH_FORMAT = "WebKit IndexedDB key path"
KEY_VERSION = 0x00
T_MIN, T_NUMBER, T_DATE, T_STRING, T_BINARY, T_ARRAY, T_MAX = 0x00, 0x20, 0x40, 0x60, 0x80, 0xA0, 0xFF
# IndexedDB::KeyType (IndexedDB.h)
LEGACY_KEY_TYPES = {-1: "max", 0: "invalid", 1: "array", 2: "binary", 3: "string", 4: "date", 5: "number", 6: "min"}
KEY_PATH_TYPES = {0: "none", 1: "string", 2: "array"}

ENCODING_CURRENT = "current"
# KeyedEncoder output (key paths; an older key is "legacy " + this)
ENCODING_PLIST = "property list"
ENCODING_GVARIANT = "GVariant"


# -- GVariant (normal form) -------------------------------------------------------

_FIXED_BASIC = {"b": 1, "y": 1, "n": 2, "q": 2, "i": 4, "u": 4, "h": 4, "x": 8, "t": 8, "d": 8}
_STRUCT = {"y": "<B", "n": "<h", "q": "<H", "i": "<i", "u": "<I", "h": "<i", "x": "<q", "t": "<Q", "d": "<d"}
_STRINGISH = "sog"
_MAX_DEPTH = 64


class GVariantError(ValueError):
    """The bytes aren't a GVariant of the given type in normal form."""


def _type_end(sig: str, i: int) -> int:
    """End index of the one complete type starting at sig[i]."""
    if i >= len(sig):
        raise GVariantError("type string ends")
    c = sig[i]
    if c in _FIXED_BASIC or c in _STRINGISH or c == "v":
        return i + 1
    if c in "am":
        return _type_end(sig, i + 1)
    if c == "(":
        j = i + 1
        while j < len(sig) and sig[j] != ")":
            j = _type_end(sig, j)
        if j >= len(sig):
            raise GVariantError("tuple type not closed")
        return j + 1
    if c == "{":
        if i + 1 >= len(sig) or not (sig[i + 1] in _FIXED_BASIC or sig[i + 1] in _STRINGISH):
            raise GVariantError("dict entry key must be a basic type")
        j = _type_end(sig, _type_end(sig, i + 1))
        if j >= len(sig) or sig[j] != "}":
            raise GVariantError("dict entry type not closed")
        return j + 1
    raise GVariantError(f"type character {c!r}")


def _members(sig: str) -> list[str]:
    out = []
    j = 1
    while j < len(sig) - 1:
        end = _type_end(sig, j)
        out.append(sig[j:end])
        j = end
    return out


def _alignment(sig: str) -> int:
    c = sig[0]
    if c in _FIXED_BASIC:
        return _FIXED_BASIC[c]
    if c in _STRINGISH:
        return 1
    if c == "v":
        return 8
    if c in "am":
        return _alignment(sig[1:])
    return max((_alignment(m) for m in _members(sig)), default=1)


def _fixed_size(sig: str) -> int | None:
    c = sig[0]
    if c in _FIXED_BASIC:
        return _FIXED_BASIC[c]
    if c in _STRINGISH or c in "vam":
        return None
    members = _members(sig)
    if not members:
        return 1  # the unit tuple
    pos = 0
    for m in members:
        size = _fixed_size(m)
        if size is None:
            return None
        pos = _round_up(pos, _alignment(m)) + size
    return _round_up(pos, _alignment(sig))


def _round_up(n: int, align: int) -> int:
    return (n + align - 1) // align * align


def _offset_size(size: int) -> int:
    if size == 0:
        return 0
    if size <= 0xFF:
        return 1
    if size <= 0xFFFF:
        return 2
    if size <= 0xFFFFFFFF:
        return 4
    return 8


def _padding(data: bytes, start: int, end: int) -> None:
    if any(data[start:end]):
        raise GVariantError("padding is not zero")


def parse_gvariant(sig: str, data: bytes, depth: int = 0) -> Any:
    """A GVariant of type *sig* in normal form. Values: bool / int / float /
    str; "ay" as bytes; an array as a list; a tuple or dict entry as a list
    of its members; a maybe as None or [value]; a variant as (type, value)."""
    if depth > _MAX_DEPTH:
        raise GVariantError("nested too deep")
    c = sig[0]
    if c in _FIXED_BASIC:
        if len(data) != _FIXED_BASIC[c]:
            raise GVariantError(f"{c} needs {_FIXED_BASIC[c]} bytes, has {len(data)}")
        if c == "b":
            if data[0] > 1:
                raise GVariantError("boolean not 0 or 1")
            return bool(data[0])
        return struct.unpack(_STRUCT[c], data)[0]
    if c in _STRINGISH:
        if not data or data[-1] != 0 or 0 in data[:-1]:
            raise GVariantError("string not NUL-terminated or holds NUL")
        try:
            return bytes(data[:-1]).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise GVariantError("string not UTF-8") from exc
    if c == "v":
        idx = data.rfind(b"\x00")
        if idx < 0:
            raise GVariantError("variant without type string")
        try:
            child_sig = bytes(data[idx + 1:]).decode("ascii")
        except UnicodeDecodeError as exc:
            raise GVariantError("variant type string not ASCII") from exc
        if not child_sig or _type_end(child_sig, 0) != len(child_sig):
            raise GVariantError("variant type string not one complete type")
        return (child_sig, parse_gvariant(child_sig, data[:idx], depth + 1))
    if c == "m":
        elem = sig[1:]
        if not data:
            return None
        size = _fixed_size(elem)
        if size is not None:
            return [parse_gvariant(elem, data, depth + 1)]
        if data[-1] != 0:
            raise GVariantError("maybe without trailing NUL")
        return [parse_gvariant(elem, data[:-1], depth + 1)]
    if c == "a":
        return _array(sig[1:], data, depth)
    return _tuple(sig, data, depth)


def _array(elem: str, data: bytes, depth: int) -> Any:
    size = _fixed_size(elem)
    if elem == "y":
        return bytes(data)
    if size is not None:
        if len(data) % size:
            raise GVariantError("array size not a multiple of its element size")
        return [parse_gvariant(elem, data[i:i + size], depth + 1) for i in range(0, len(data), size)]
    if not data:
        return []
    osz = _offset_size(len(data))
    last_end = int.from_bytes(data[len(data) - osz:], "little")
    if last_end > len(data) or (len(data) - last_end) % osz:
        raise GVariantError("array framing offsets don't fit")
    count = (len(data) - last_end) // osz
    if count == 0:
        raise GVariantError("array without elements has bytes")
    align = _alignment(elem)
    out = []
    pos = 0
    for k in range(count):
        end = int.from_bytes(data[last_end + k * osz:last_end + (k + 1) * osz], "little")
        start = _round_up(pos, align)
        if start > end or end > last_end:
            raise GVariantError("array element offsets out of order")
        _padding(data, pos, start)
        out.append(parse_gvariant(elem, data[start:end], depth + 1))
        pos = end
    if pos != last_end:
        raise GVariantError("array elements end before the offset table")
    return out


def _tuple(sig: str, data: bytes, depth: int) -> list[Any]:
    members = _members(sig)
    fixed = _fixed_size(sig)
    if fixed is not None and len(data) != fixed:
        raise GVariantError("tuple size doesn't match its fixed size")
    osz = _offset_size(len(data))
    off_end = len(data)
    pos = 0
    out = []
    for k, m in enumerate(members):
        start = _round_up(pos, _alignment(m))
        size = _fixed_size(m)
        if size is not None:
            end = start + size
        elif k == len(members) - 1:
            end = off_end
        else:
            if osz == 0:
                raise GVariantError("tuple needs framing offsets")
            off_end -= osz
            end = int.from_bytes(data[off_end:off_end + osz], "little")
        if start > end or end > off_end:
            raise GVariantError("tuple member out of range")
        _padding(data, pos, start)
        out.append(parse_gvariant(m, data[start:end], depth + 1))
        pos = end
    if fixed is not None:
        _padding(data, pos, len(data))
    elif pos != off_end:
        raise GVariantError("tuple has bytes after its last member")
    return out


# -- KeyedDecoder: property list / GVariant -> fields -------------------------------

Keyed = dict[str, tuple[str, Any]]  # field -> (kind, value)


def _keyed_from_gvariant(entries: list[Any]) -> Keyed:
    out: Keyed = {}
    for name, (sig, value) in entries:
        if sig == "b":
            out[name] = ("bool", value)
        elif sig in ("u", "t", "i", "x", "n", "q", "y"):
            out[name] = ("int", value)
        elif sig == "d":
            out[name] = ("double", value)
        elif sig == "s":
            out[name] = ("string", value)
        elif sig == "ay":
            out[name] = ("bytes", value)
        elif sig == "a{sv}":
            out[name] = ("object", _keyed_from_gvariant(value))
        elif sig == "aa{sv}":
            out[name] = ("objects", [_keyed_from_gvariant(v) for v in value])
        else:
            out[name] = (f"gvariant:{sig}", value)
    return out


def _keyed_from_plist(d: dict[str, Any]) -> Keyed:
    out: Keyed = {}
    for name, value in d.items():
        if isinstance(value, bool):
            out[name] = ("bool", value)
        elif isinstance(value, int):
            out[name] = ("int", value)
        elif isinstance(value, float):
            out[name] = ("double", value)
        elif isinstance(value, str):
            out[name] = ("string", value)
        elif isinstance(value, bytes):
            out[name] = ("bytes", value)
        elif isinstance(value, dict):
            out[name] = ("object", _keyed_from_plist(value))
        elif isinstance(value, list) and all(isinstance(v, dict) for v in value):
            out[name] = ("objects", [_keyed_from_plist(v) for v in value])
        else:
            out[name] = (f"plist:{type(value).__name__}", value)
    return out


def read_keyed(data: bytes) -> tuple[Keyed | None, str | None]:
    """KeyedEncoder output as fields: a binary property list (Apple) or a
    GVariant a{sv} in normal form (GLib). (None, None) when it is neither."""
    if data[:6] == b"bplist":
        try:
            root = plistlib.loads(data, fmt=plistlib.FMT_BINARY)
        except Exception:  # noqa: BLE001 -- not a property list: no legacy encoding
            return None, None
        return (_keyed_from_plist(root), ENCODING_PLIST) if isinstance(root, dict) else (None, None)
    try:
        entries = parse_gvariant("a{sv}", bytes(data))
    except (GVariantError, RecursionError):
        return None, None
    return _keyed_from_gvariant(entries), ENCODING_GVARIANT


def _field(keyed: Keyed, name: str, kind: str, fmt: str) -> Any:
    entry = keyed.get(name)
    if entry is None or entry[0] != kind:
        raise invalid(fmt, f"field_{name}", 0)
    return entry[1]


# -- keys ------------------------------------------------------------------------


def _decode_current(r: Reader, depth: int) -> IDBKey:
    if depth > _MAX_DEPTH * 16:
        raise DecodeError(Status("decode.nesting_too_deep", {"format": FORMAT, "offset": r.pos}))
    off = r.pos
    t = r.byte()
    if t == T_MIN:
        return IDBKey("min")
    if t == T_MAX:
        return IDBKey("max")
    if t in (T_NUMBER, T_DATE):
        return IDBKey("number" if t == T_NUMBER else "date", r.f64_le())
    if t == T_STRING:
        n = r.u32_le()
        raw = r.take(2 * n)
        return IDBKey("string", code_units_to_str(list(struct.unpack(f"<{n}H", raw))))
    if t == T_BINARY:
        return IDBKey("binary", r.take(r.u64_le()))
    if t == T_ARRAY:
        count = r.u64_le()
        if count > r.remaining():  # every element takes at least one byte
            raise invalid(FORMAT, "array_count", off)
        return IDBKey("array", [_decode_current(r, depth + 1) for _ in range(count)])
    raise DecodeError(Status("decode.unknown_tag", {"format": FORMAT, "tag": f"0x{t:02x}", "offset": off}))


def _decode_legacy(keyed: Keyed, depth: int = 0) -> IDBKey:
    if depth > _MAX_DEPTH:
        raise DecodeError(Status("decode.nesting_too_deep", {"format": LEGACY_FORMAT, "offset": 0}))
    if _field(keyed, "null", "bool", LEGACY_FORMAT):
        raise invalid(LEGACY_FORMAT, "null_key", 0)
    type_number = _field(keyed, "type", "int", LEGACY_FORMAT)
    kind = LEGACY_KEY_TYPES.get(type_number)
    if kind is None:
        raise DecodeError(Status("decode.unknown_tag", {"format": LEGACY_FORMAT, "tag": type_number, "offset": 0}))
    if kind == "invalid":
        raise invalid(LEGACY_FORMAT, "invalid_key", 0)
    if kind in ("min", "max"):
        return IDBKey(kind)
    if kind == "string":
        return IDBKey("string", _field(keyed, "string", "string", LEGACY_FORMAT))
    if kind in ("number", "date"):
        return IDBKey(kind, float(_field(keyed, "number", "double", LEGACY_FORMAT)))
    if kind == "binary":
        if not _field(keyed, "hasBinary", "bool", LEGACY_FORMAT):
            return IDBKey("binary", b"")
        return IDBKey("binary", bytes(_field(keyed, "binary", "bytes", LEGACY_FORMAT)))
    return IDBKey("array", [_decode_legacy(k, depth + 1) for k in _field(keyed, "array", "objects", LEGACY_FORMAT)])


def decode_webkit_key(data: bytes) -> tuple[IDBKey | None, Status | None, str | None]:
    """A stored WebKit key: (key, status, encoding). The legacy check comes
    first, as deserializeIDBKeyData does it."""
    data = bytes(data)
    if not data:
        return None, invalid(FORMAT, "empty_key", 0).status, None
    # Both platforms' checks: "b" first (CF), a normal-form a{sv} (GLib).
    keyed, encoding = read_keyed(data)
    if keyed is None and data[0] != KEY_VERSION:
        return None, Status("decode.version_unsupported", {
            "format": FORMAT, "version": data[0], "supported": "0, legacy property list / GVariant"}), None
    if keyed is not None:
        legacy = f"legacy ({encoding})"
        try:
            return _decode_legacy(keyed), None, legacy
        except DecodeError as exc:
            return None, exc.status, legacy
        except RecursionError:
            return None, Status("decode.nesting_too_deep", {"format": LEGACY_FORMAT, "offset": 0}), legacy
    r = Reader(data, 1)
    try:
        key = _decode_current(r, 0)
    except DecodeError as exc:
        return None, exc.status, ENCODING_CURRENT
    except RecursionError:
        return None, Status("decode.nesting_too_deep", {"format": FORMAT, "offset": r.pos}), ENCODING_CURRENT
    if not r.at_end():
        # deserializeIDBKeyData refuses a key that leaves bytes over
        return key, Status("decode.trailing_bytes", {"format": FORMAT, "offset": r.pos,
                                                     "count": r.remaining()}), ENCODING_CURRENT
    return key, None, ENCODING_CURRENT


def decode_webkit_key_path(data: Any) -> tuple[KeyPath | None, Status | None, str | None]:
    """ObjectStoreInfo.keyPath / IndexInfo.keyPath (deserializeIDBKeyPath)."""
    if not isinstance(data, (bytes, bytearray)) or not data:
        return None, invalid(KEY_PATH_FORMAT, "key_path_type", 0).status, None
    keyed, encoding = read_keyed(bytes(data))
    if keyed is None:
        return None, invalid(KEY_PATH_FORMAT, "not_property_list_or_gvariant", 0).status, None
    try:
        type_number = _field(keyed, "type", "int", KEY_PATH_FORMAT)
        kind = KEY_PATH_TYPES.get(type_number)
        if kind is None:
            return None, Status("decode.unknown_tag", {
                "format": KEY_PATH_FORMAT, "tag": type_number, "offset": 0}), encoding
        if kind == "none":
            return KeyPath("none"), None, encoding
        if kind == "string":
            return KeyPath("string", _field(keyed, "string", "string", KEY_PATH_FORMAT)), None, encoding
        items = [_field(o, "string", "string", KEY_PATH_FORMAT)
                 for o in _field(keyed, "array", "objects", KEY_PATH_FORMAT)]
        return KeyPath("array", items), None, encoding
    except DecodeError as exc:
        return None, exc.status, encoding
