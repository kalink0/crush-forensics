# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""V8 ValueSerializer decoder (the JS part of Chromium's serialized values).

Source: v8/v8 src/objects/value-serializer.cc at commit
3ec9e3af0049a23692ba72afd37751478dc95de5 (2026-12-27), format versions
0-16 (kLatestVersion = 16); RegExp flag bits from src/regexp/regexp-flags.h,
BigInt bitfield from src/objects/bigint.h (sign in bit 0, digit byte length
in bits 1-31) at the same commit.

Every tag value-serializer.cc defines is handled:
    decoded: kVersion, kPadding, kVerifyObjectCount, kTheHole (inside dense
        arrays), kUndefined, kNull, kTrue, kFalse, kInt32, kUint32, kDouble,
        kBigInt, kUtf8String, kOneByteString, kTwoByteString,
        kObjectReference, kBeginJSObject/kEndJSObject,
        kBeginSparseJSArray/kEndSparseJSArray,
        kBeginDenseJSArray/kEndDenseJSArray, kDate, kTrueObject,
        kFalseObject, kNumberObject, kBigIntObject, kStringObject, kRegExp,
        kBeginJSMap/kEndJSMap, kBeginJSSet/kEndJSSet, kArrayBuffer,
        kImmutableArrayBuffer, kResizableArrayBuffer, kArrayBufferView (all
        13 ArrayBufferViewTag sub-tags), kError (all ErrorTag sub-tags),
        kHostObject (handed to the host delegate, e.g. Blink), and before
        version 13 every unknown tag (also handed to the host, as V8 does).
    status decode.unsupported_tag (reason transfer_only -- the writer
        produces them only for postMessage, never for storage):
        kSharedImmutableArrayBuffer, kArrayBufferTransfer,
        kSharedArrayBuffer, kSharedObject, kWasmModuleTransfer,
        kWasmMemoryTransfer.
    from version 13 on, the legacy reserved Blink tags (kLegacyReserved*)
        and any other byte: decode.unknown_tag. A tag out of place (kTheHole
        outside a dense array, an end tag where a value is expected):
        decode.invalid.

Object ids follow V8 (next_id_ is taken where V8 takes it), so
kObjectReference resolves to the same object V8 would return; a container is
registered before its children are read, so cycles resolve.

When a value can't be decoded further, decoding of that value stops at the
offset with a status (every following byte would be misread otherwise); the
containers read so far are returned with status decode.stopped_inside and
the stop point in their `stopped` field.

API: V8Decoder(data, start, end, host).decode() -> V8Result.
"""
from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Protocol

from crush.formats.indexeddb.dates import js_ms_to_iso
from crush.formats.indexeddb.jsvalue import ELEMENT_SIZE, JSValue, js_number
from crush.formats.indexeddb.reader import Reader
from crush.formats.indexeddb.status import DecodeError, Status, invalid

FORMAT = "V8 ValueSerializer"
LATEST_VERSION = 16

# SerializationTag (value-serializer.cc)
TAGS: dict[int, str] = {
    0xFF: "kVersion", 0x00: "kPadding", ord("?"): "kVerifyObjectCount",
    ord("-"): "kTheHole", ord("_"): "kUndefined", ord("0"): "kNull",
    ord("T"): "kTrue", ord("F"): "kFalse", ord("I"): "kInt32", ord("U"): "kUint32",
    ord("N"): "kDouble", ord("Z"): "kBigInt", ord("S"): "kUtf8String",
    ord('"'): "kOneByteString", ord("c"): "kTwoByteString", ord("^"): "kObjectReference",
    ord("o"): "kBeginJSObject", ord("{"): "kEndJSObject", ord("a"): "kBeginSparseJSArray",
    ord("@"): "kEndSparseJSArray", ord("A"): "kBeginDenseJSArray", ord("$"): "kEndDenseJSArray",
    ord("D"): "kDate", ord("y"): "kTrueObject", ord("x"): "kFalseObject",
    ord("n"): "kNumberObject", ord("z"): "kBigIntObject", ord("s"): "kStringObject",
    ord("R"): "kRegExp", ord(";"): "kBeginJSMap", ord(":"): "kEndJSMap",
    ord("'"): "kBeginJSSet", ord(","): "kEndJSSet", ord("B"): "kArrayBuffer",
    ord("C"): "kImmutableArrayBuffer", ord("E"): "kSharedImmutableArrayBuffer",
    ord("~"): "kResizableArrayBuffer", ord("t"): "kArrayBufferTransfer",
    ord("V"): "kArrayBufferView", ord("u"): "kSharedArrayBuffer", ord("p"): "kSharedObject",
    ord("w"): "kWasmModuleTransfer", ord("\\"): "kHostObject", ord("m"): "kWasmMemoryTransfer",
    ord("r"): "kError",
    # Reserved for Blink's pre-v13 host objects (kLegacyReserved*).
    ord("M"): "kLegacyReservedMessagePort", ord("b"): "kLegacyReservedBlob",
    ord("i"): "kLegacyReservedBlobIndex", ord("f"): "kLegacyReservedFile",
    ord("e"): "kLegacyReservedFileIndex", ord("d"): "kLegacyReservedDOMFileSystem",
    ord("l"): "kLegacyReservedFileList", ord("L"): "kLegacyReservedFileListIndex",
    ord("#"): "kLegacyReservedImageData", ord("g"): "kLegacyReservedImageBitmap",
    ord("G"): "kLegacyReservedImageBitmapTransfer", ord("H"): "kLegacyReservedOffscreenCanvas",
    ord("K"): "kLegacyReservedCryptoKey", ord("k"): "kLegacyReservedRTCCertificate",
}
_TRANSFER_ONLY = {
    ord("E"), ord("t"), ord("u"), ord("p"), ord("w"), ord("m"),
}
_END_TAGS = {ord("{"), ord("@"), ord("$"), ord(":"), ord(",")}

# ArrayBufferViewTag
VIEW_TAGS: dict[int, str] = {
    ord("b"): "Int8Array", ord("B"): "Uint8Array", ord("C"): "Uint8ClampedArray",
    ord("w"): "Int16Array", ord("W"): "Uint16Array", ord("d"): "Int32Array",
    ord("D"): "Uint32Array", ord("h"): "Float16Array", ord("f"): "Float32Array",
    ord("F"): "Float64Array", ord("q"): "BigInt64Array", ord("Q"): "BigUint64Array",
    ord("?"): "DataView",
}
_VIEW_TAG_NAMES = {v: f"k{v}" for v in VIEW_TAGS.values()}

# ErrorTag
_ERROR_PROTOTYPES = {
    ord("E"): "EvalError", ord("R"): "RangeError", ord("F"): "ReferenceError",
    ord("S"): "SyntaxError", ord("T"): "TypeError", ord("U"): "URIError",
}
_ERR_MESSAGE, _ERR_CAUSE, _ERR_STACK, _ERR_END = ord("m"), ord("c"), ord("s"), ord(".")

# RegExp flags in the order JS's flags getter lists them (regexp-flags.h bits).
_REGEXP_FLAGS = (
    (7, "d"), (0, "g"), (1, "i"), (2, "m"), (5, "s"), (4, "u"), (8, "v"), (3, "y"),
)
_REGEXP_LINEAR = 6  # V8-only "l"
_REGEXP_FLAG_COUNT = 9


class HostDelegate(Protocol):
    """Reads a host object (kHostObject) from the decoder's reader."""

    def read_host_object(self, dec: V8Decoder) -> JSValue: ...


@dataclass
class V8Result:
    value: JSValue
    version: int
    end: int  # where the value ended in the data
    statuses: list[Status] = field(default_factory=list)


def _status_for_tag(tag: int, offset: int) -> Status:
    if tag in TAGS:
        return Status("decode.unsupported_tag", {
            "format": FORMAT, "tag": f"0x{tag:02x}", "name": TAGS[tag], "offset": offset,
            "reason": "transfer_only",
        })
    return Status("decode.unknown_tag", {"format": FORMAT, "tag": f"0x{tag:02x}", "offset": offset})


def regexp_flags(raw: int) -> str:
    text = "".join(ch for bit, ch in _REGEXP_FLAGS if raw & (1 << bit))
    if raw & (1 << _REGEXP_LINEAR):
        text += "l"
    return text


def property_key(key: JSValue) -> str | None:
    """A JS property key as its string form (V8 keys: strings or numbers)."""
    if key.kind == "string":
        return str(key.value)
    if key.kind == "number":
        v = float(key.value)
        return "0" if v == 0 else js_number(v)
    return None


def array_index(key: str) -> int | None:
    """The array index a property key names, or None (ECMAScript: a
    canonical numeric string below 2**32 - 1)."""
    if not key.isdigit() or (len(key) > 1 and key[0] == "0"):
        return None
    n = int(key)
    return n if n < 2**32 - 1 else None


class V8Decoder:
    def __init__(self, data: bytes, start: int = 0, end: int | None = None,
                 host: HostDelegate | None = None) -> None:
        self.r = Reader(data, start, end)
        self.version = 0
        self.host = host
        self._next_id = 0
        self._objects: dict[int, JSValue] = {}
        self._open: list[JSValue] = []

    # -- ids ----------------------------------------------------------------

    def take_id(self) -> int:
        i = self._next_id
        self._next_id += 1
        return i

    def register(self, node: JSValue, oid: int) -> None:
        node.id = oid
        self._objects[oid] = node

    def push_open(self, node: JSValue) -> None:
        self._open.append(node)

    def pop_open(self, node: JSValue) -> None:
        if self._open and self._open[-1] is node:
            self._open.pop()

    # -- tags ---------------------------------------------------------------

    def read_tag(self) -> tuple[int, int]:
        """(tag, offset), skipping kPadding as V8's ReadTag does."""
        while True:
            off = self.r.pos
            tag = self.r.byte()
            if tag != 0x00:
                return tag, off

    def peek_tag(self) -> int | None:
        pos = self.r.pos
        while pos < self.r.end:
            if self.r.data[pos] != 0x00:
                return self.r.data[pos]
            pos += 1
        return None

    # -- entry --------------------------------------------------------------

    def read_header(self) -> None:
        if self.r.peek() == 0xFF:
            self.r.byte()
            self.version = self.r.varint(32)
            if self.version > LATEST_VERSION:
                raise DecodeError(Status("decode.version_unsupported", {
                    "format": FORMAT, "version": self.version, "supported": f"0-{LATEST_VERSION}",
                }))

    def decode(self) -> V8Result:
        statuses: list[Status] = []
        try:
            self.read_header()
            root = self.read_value()
        except DecodeError as exc:
            root = self._stopped(exc.status)
            statuses.append(exc.status)
        except RecursionError:
            st = Status("decode.nesting_too_deep", {"format": FORMAT, "offset": self.r.pos})
            root = self._stopped(st)
            statuses.append(st)
        except Exception as exc:  # noqa: BLE001 -- a decoder bug must not crash the caller
            st = Status("decode.exception", {"detail": f"{type(exc).__name__}: {exc}", "offset": self.r.pos})
            root = self._stopped(st)
            statuses.append(st)
        return V8Result(root, self.version, self.r.pos, statuses)

    def _stopped(self, status: Status) -> JSValue:
        marker = JSValue("undecoded", status=status, offset=status.params.get("offset", self.r.pos))
        if not self._open:
            return marker
        self._open[-1].stopped = marker
        for node in self._open:
            if node.status is None:
                node.status = Status("decode.stopped_inside")
        return self._open[0]

    # -- values -------------------------------------------------------------

    def read_value(self) -> JSValue:
        """ReadObject: a value, and a view that follows an ArrayBuffer."""
        node = self._read_internal()
        if node.resolved().kind == "ArrayBuffer" and self.peek_tag() == ord("V"):
            _, off = self.read_tag()
            node = self._read_view(node, off)
        return node

    def read_string(self) -> JSValue:
        """V8 ReadString: before version 12 a raw UTF-8 string, else a
        value that must be a string."""
        if self.version < 12:
            off = self.r.pos
            return JSValue("string", self._utf8(), offset=off, wire="kUtf8String")
        node = self.read_value()
        if node.kind != "string":
            raise invalid(FORMAT, "string_expected", node.offset or self.r.pos)
        return node

    def _utf8(self) -> str:
        n = self.r.varint(32)
        return self.r.take(n).decode("utf-8", errors="replace")  # V8: kLossyUtf8

    def _read_internal(self) -> JSValue:
        tag, off = self.read_tag()
        name = TAGS.get(tag)

        def prim(kind: str, value: object = None) -> JSValue:
            return JSValue(kind, value, offset=off, wire=name)

        if tag == ord("?"):
            self.r.varint(32)
            return self.read_value()
        if tag == ord("_"):
            return prim("undefined")
        if tag == ord("0"):
            return prim("null")
        if tag == ord("T"):
            return prim("boolean", True)
        if tag == ord("F"):
            return prim("boolean", False)
        if tag == ord("I"):
            return prim("number", float(self.r.zigzag32()))
        if tag == ord("U"):
            return prim("number", float(self.r.varint(32)))
        if tag == ord("N"):
            return prim("number", self._double())
        if tag == ord("Z"):
            return prim("bigint", self._bigint())
        if tag == ord("S"):
            return prim("string", self._utf8())
        if tag == ord('"'):
            n = self.r.varint(32)
            return prim("string", self.r.take(n).decode("latin-1"))
        if tag == ord("c"):
            n = self.r.varint(32)
            if n % 2:
                raise invalid(FORMAT, "two_byte_string_odd_length", off)
            return prim("string", self.r.take(n).decode("utf-16-le", errors="surrogatepass"))
        if tag == ord("^"):
            oid = self.r.varint(32)
            target = self._objects.get(oid)
            if target is None:
                raise DecodeError(Status("decode.invalid_reference", {"format": FORMAT, "id": oid, "offset": off}))
            return JSValue("ref", attrs={"id": oid}, target=target, offset=off, wire=name)
        if tag == ord("o"):
            return self._read_object(off)
        if tag == ord("a"):
            return self._read_sparse_array(off)
        if tag == ord("A"):
            return self._read_dense_array(off)
        if tag == ord("D"):
            ms = self._double()
            node = prim("Date", ms)
            iso, st = js_ms_to_iso(ms)
            if iso is not None:
                node.attrs["iso"] = iso
            node.status = st
            self.register(node, self.take_id())
            return node
        if tag in (ord("y"), ord("x"), ord("n"), ord("z"), ord("s")):
            oid = self.take_id()
            if tag in (ord("y"), ord("x")):
                node = prim("Boolean", tag == ord("y"))
            elif tag == ord("n"):
                node = prim("Number", self._double())
            elif tag == ord("z"):
                node = prim("BigInt", self._bigint())
            else:
                node = prim("String", self.read_string().value)
            self.register(node, oid)
            return node
        if tag == ord("R"):
            oid = self.take_id()
            pattern = self.read_string()
            raw = self.r.varint(32)
            if raw >> _REGEXP_FLAG_COUNT:
                raise invalid(FORMAT, "regexp_flags", off)
            node = prim("RegExp")
            node.attrs.update({"source": pattern.value, "flags": regexp_flags(raw), "flagBits": raw})
            self.register(node, oid)
            return node
        if tag == ord(";"):
            return self._read_map(off)
        if tag == ord("'"):
            return self._read_set(off)
        if tag in (ord("B"), ord("~"), ord("C")):
            return self._read_array_buffer(tag, off)
        if tag == ord("r"):
            return self._read_error(off)
        if tag == ord("\\"):
            return self._read_host(off, legacy=False)
        if tag in _TRANSFER_ONLY:
            raise DecodeError(_status_for_tag(tag, off))
        if tag == ord("-") or tag in _END_TAGS or tag == ord("V") or tag == 0xFF:
            raise invalid(FORMAT, f"tag_out_of_place:{name}", off)
        if self.version < 13:
            # Before kHostObject, every unknown tag went to the host.
            self.r.pos = off
            return self._read_host(off, legacy=True)
        raise DecodeError(Status("decode.unknown_tag", {
            "format": FORMAT, "tag": f"0x{tag:02x}", "offset": off,
            **({"name": name} if name else {}),
        }))

    def _double(self) -> float:
        v = self.r.f64_le()
        return math.nan if math.isnan(v) else v  # V8 canonicalises NaN

    def _bigint(self) -> int:
        bitfield = self.r.varint(32)
        negative = bool(bitfield & 1)
        nbytes = (bitfield >> 1) & 0x7FFFFFFF
        magnitude = int.from_bytes(self.r.take(nbytes), "little", signed=False)
        return -magnitude if negative else magnitude

    def _read_properties(self, node: JSValue, end_tag: int, is_array: bool) -> int:
        count = 0
        while True:
            if self.peek_tag() is None:
                raise DecodeError(Status("decode.truncated", {"offset": self.r.pos, "need": 1}))
            if self.peek_tag() == end_tag:
                self.read_tag()
                return count
            key = self.read_value()
            text = property_key(key)
            if text is None:
                raise invalid(FORMAT, "property_key", key.offset or self.r.pos)
            value = self.read_value()
            idx = array_index(text) if is_array else None
            if idx is not None:
                assert node.items is not None
                node.items.append((idx, value))
            else:
                assert node.props is not None
                node.props.append((text, value))
            count += 1

    def _read_object(self, off: int) -> JSValue:
        node = JSValue("Object", props=[], offset=off, wire="kBeginJSObject")
        self.register(node, self.take_id())
        self.push_open(node)
        n = self._read_properties(node, ord("{"), is_array=False)
        if self.r.varint(32) != n:
            raise invalid(FORMAT, "object_property_count", self.r.pos)
        self.pop_open(node)
        return node

    def _read_sparse_array(self, off: int) -> JSValue:
        length = self.r.varint(32)
        node = JSValue("Array", attrs={"length": length}, items=[], props=[], offset=off,
                       wire="kBeginSparseJSArray")
        self.register(node, self.take_id())
        self.push_open(node)
        n = self._read_properties(node, ord("@"), is_array=True)
        if self.r.varint(32) != n or self.r.varint(32) != length:
            raise invalid(FORMAT, "sparse_array_counts", self.r.pos)
        node.items.sort(key=lambda kv: kv[0])  # type: ignore[union-attr]
        self.pop_open(node)
        return node

    def _read_dense_array(self, off: int) -> JSValue:
        length = self.r.varint(32)
        if length > self.r.remaining():
            raise invalid(FORMAT, "dense_array_length", off)
        node = JSValue("Array", attrs={"length": length}, items=[], props=[], offset=off,
                       wire="kBeginDenseJSArray")
        self.register(node, self.take_id())
        self.push_open(node)
        holes = 0
        for i in range(length):
            if self.peek_tag() == ord("-"):
                self.read_tag()
                holes += 1
                continue
            element = self.read_value()
            if self.version < 11 and element.kind == "undefined":
                holes += 1  # before v11 undefined encoded the hole
                continue
            node.items.append((i, element))  # type: ignore[union-attr]
        if holes:
            node.attrs["holes"] = holes
        n = self._read_properties(node, ord("$"), is_array=True)
        if self.r.varint(32) != n or self.r.varint(32) != length:
            raise invalid(FORMAT, "dense_array_counts", self.r.pos)
        node.items.sort(key=lambda kv: kv[0])  # type: ignore[union-attr]
        self.pop_open(node)
        return node

    def _read_map(self, off: int) -> JSValue:
        node = JSValue("Map", entries=[], offset=off, wire="kBeginJSMap")
        self.register(node, self.take_id())
        self.push_open(node)
        length = 0
        while True:
            t = self.peek_tag()
            if t is None:
                raise DecodeError(Status("decode.truncated", {"offset": self.r.pos, "need": 1}))
            if t == ord(":"):
                self.read_tag()
                break
            key = self.read_value()
            if key.kind == "number" and float(key.value) == 0 and math.copysign(1.0, float(key.value)) < 0:
                raise invalid(FORMAT, "map_key_negative_zero", key.offset or self.r.pos)
            value = self.read_value()
            node.entries.append((key, value))  # type: ignore[union-attr]
            length += 2
        if self.r.varint(32) != length:
            raise invalid(FORMAT, "map_length", self.r.pos)
        self.pop_open(node)
        return node

    def _read_set(self, off: int) -> JSValue:
        node = JSValue("Set", elements=[], offset=off, wire="kBeginJSSet")
        self.register(node, self.take_id())
        self.push_open(node)
        length = 0
        while True:
            t = self.peek_tag()
            if t is None:
                raise DecodeError(Status("decode.truncated", {"offset": self.r.pos, "need": 1}))
            if t == ord(","):
                self.read_tag()
                break
            node.elements.append(self.read_value())  # type: ignore[union-attr]
            length += 1
        if self.r.varint(32) != length:
            raise invalid(FORMAT, "set_length", self.r.pos)
        self.pop_open(node)
        return node

    def _read_array_buffer(self, tag: int, off: int) -> JSValue:
        oid = self.take_id()
        byte_length = self.r.varint(64)
        node = JSValue("ArrayBuffer", offset=off, wire=TAGS[tag])
        if tag == ord("~"):
            max_length = self.r.varint(64)
            if byte_length > max_length:
                raise invalid(FORMAT, "resizable_buffer_length", off)
            node.attrs.update({"resizable": True, "maxByteLength": max_length})
        if tag == ord("C"):
            node.attrs["immutable"] = True
        node.value = self.r.take(byte_length)
        self.register(node, oid)
        return node

    def _read_view(self, buffer: JSValue, off: int) -> JSValue:
        buf_len = len(buffer.resolved().value or b"")
        sub = self.r.varint(8)
        byte_offset = self.r.varint(64)
        byte_length = self.r.varint(64)
        if byte_offset > buf_len or byte_length > buf_len - byte_offset:
            raise invalid(FORMAT, "view_range", off)
        flags = self.r.varint(32) if self.version >= 14 else 0
        oid = self.take_id()
        kind = VIEW_TAGS.get(sub)
        if kind is None:
            raise DecodeError(Status("decode.unknown_tag", {
                "format": f"{FORMAT} ArrayBufferView", "tag": f"0x{sub:02x}", "offset": off,
            }))
        node = JSValue(kind, buffer=buffer, offset=off, wire=f"kArrayBufferView/{_VIEW_TAG_NAMES[kind]}")
        node.attrs.update({"byteOffset": byte_offset, "byteLength": byte_length})
        if kind != "DataView":
            size = ELEMENT_SIZE[kind]
            if byte_offset % size or byte_length % size:
                raise invalid(FORMAT, "view_alignment", off)
            node.attrs["length"] = byte_length // size
        if flags & 1:
            node.attrs["lengthTracking"] = True
        if flags & 2:
            node.attrs["backedByResizable"] = True
        self.register(node, oid)
        return node

    def _read_error(self, off: int) -> JSValue:
        oid = self.take_id()
        node = JSValue("Error", offset=off, wire="kError")
        sub = self.r.varint(8)
        node.attrs["name"] = _ERROR_PROTOTYPES.get(sub, "Error")
        if sub in _ERROR_PROTOTYPES:
            sub = self.r.varint(8)
        if sub == _ERR_MESSAGE:
            node.attrs["message"] = self.read_string().value
            sub = self.r.varint(8)
        if sub == _ERR_STACK:
            node.attrs["stack"] = self.read_string().value
            sub = self.r.varint(8)
        self.register(node, oid)
        if sub == _ERR_CAUSE:
            self.push_open(node)
            node.attrs["cause"] = self.read_value()
            self.pop_open(node)
            sub = self.r.varint(8)
        if sub != _ERR_END:
            raise invalid(FORMAT, "error_end", self.r.pos)
        return node

    def _read_host(self, off: int, legacy: bool) -> JSValue:
        if self.host is None:
            raise DecodeError(Status("decode.unsupported_tag", {
                "format": FORMAT, "tag": "0x5c", "name": "kHostObject", "offset": off, "reason": "no_host",
            }))
        oid = self.take_id()
        node = self.host.read_host_object(self)
        if node.offset is None:
            node.offset = off
        self.register(node, oid)
        if legacy and node.wire:
            node.wire = f"legacy:{node.wire}"
        return node
