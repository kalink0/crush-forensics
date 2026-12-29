# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""SpiderMonkey structured clone decoder (the values Firefox's IndexedDB
stores), with the DOM objects Gecko writes into it.

Format described by (mozilla-firefox/firefox at commit
75dd3802a34c6708624dc36b508ed5899d22d790, 2026-12-27; used as the
description of the format, not ported):
    js/src/vm/StructuredClone.cpp, js/public/StructuredClone.h
        (JS_STRUCTURED_CLONE_VERSION = 9): the stream is little-endian
        64-bit words; a word is a (tag, data) pair -- tag in the high 32
        bits -- or, for tags up to SCTAG_FLOAT_MAX, a double. Byte runs
        are padded to the next word. Objects are written header first; a
        container's children follow until SCTAG_END_OF_KEYS, completed
        from a stack (a Map entry's value children come before its key's).
        Back references index every object in read order.
    js/public/ScalarType.h (typed array element types),
    js/public/ErrorReport.h (JSExnType), js/public/RegExpFlags.h (flag
    bits), js/src/vm/BigIntType.h (Digit = uintptr_t).
    dom/base/StructuredCloneTags.h (DOM tags from JS_SCTAG_USER_MIN),
    dom/indexedDB/IndexedDatabase.cpp, IDBObjectStore.cpp (Blob, File,
    FileList, MutableFile, WasmModule as IndexedDB writes them: an index
    into the record's file_ids, each JS_WriteBytes run padded on its own),
    dom/bindings/Codegen.py (a [Serializable] object: its tag pair, data 0,
    then the class's own fields), dom/base/DOMPoint.cpp, DOMRect.cpp,
    DOMQuad.cpp, DOMMatrix.cpp, dom/canvas/ImageData.cpp (+ the
    PredefinedColorSpace enum, dom/webidl/WebGLRenderingContext.webidl),
    dom/crypto/CryptoKey.{h,cpp}, KeyAlgorithmProxy.{h,cpp},
    WebCryptoCommon.h, dom/media/webrtc/RTCCertificate.cpp (+ SSLKEAType,
    security/nss/lib/ssl/sslt.h), dom/base/DOMException.cpp,
    QuotaExceededError.cpp, dom/fs/api/FileSystemHandle.cpp
    (+ dom/webidl/FileSystemHandle.webidl), caps/nsJSPrincipals.cpp,
    dom/indexedDB/IndexedDatabase.cpp (URLSearchParams).

Handled:
    decoded: SCTAG_HEADER (version 0-9; a clone without header is an old
        one, as the reader takes it), doubles, NULL, UNDEFINED, BOOLEAN,
        INT32, STRING (Latin-1 / two-byte; lone surrogates kept), DATE,
        REGEXP, ARRAY, OBJECT, the BOOLEAN/STRING/NUMBER/BIGINT wrapper
        objects, BIGINT, BACK_REFERENCE, ARRAY_BUFFER (V2, current,
        resizable, immutable), TYPED_ARRAY (V1 per element type, V2,
        current), DATA_VIEW (V2, current), MAP, SET, ERROR (with cause,
        AggregateError errors and its stack), SAVED_FRAME (an Error's
        stack, with its principals), END_OF_KEYS; DOM: BLOB, FILE,
        FILE_WITHOUT_LASTMODIFIEDDATE, FILELIST, MUTABLEFILE, WASM_MODULE,
        IMAGEDATA, DOMPOINT(READONLY), DOMRECT(READONLY), DOMQUAD,
        DOMMATRIX(READONLY), CRYPTOKEY, RTCCERTIFICATE, DOMEXCEPTION,
        QUOTAEXCEEDEDERROR, FILESYSTEMHANDLE / FILE / DIRECTORYHANDLE,
        URLSEARCHPARAMS, NULL/SYSTEM/CONTENT/EXPANDED_PRINCIPAL.
    BigInt digits are read as 64-bit words: the clone doesn't record the
        digit width (BigInt::Digit is uintptr_t), every 64-bit build
        writes 64-bit digits, a 32-bit build 32-bit ones. Every BigInt
        names this in attrs["digitWidth"].
    decode.unsupported_tag reason same_process_only (shared memory and
        string buffers, only in a same-process clone, never stored):
        SHARED_ARRAY_BUFFER, GROWABLE_SHARED_ARRAY_BUFFER,
        SHARED_WASM_MEMORY, a string with the buffer flag, the transfer map.
    decode.unsupported_tag reason not_stored: the DOM tags Gecko marks as
        never written to disk (IMAGEBITMAP and after) and
        STRUCTUREDCLONETESTER (tests only).
    any other tag: decode.unknown_tag. A value the reader would reject
        (wrong tag where one is required, out-of-range length, bad
        reference) stops with decode.invalid / decode.invalid_reference.

When a value can't be decoded further, decoding stops at that offset with a
status (every later word would be misread); the containers read so far are
returned with decode.stopped_inside and the stop point in `stopped`.

API: decode_clone(data) -> SMResult (data: the clone after decompression).
"""
from __future__ import annotations

import math
import struct
from dataclasses import dataclass, field
from typing import Any

from crush.formats.indexeddb.dates import js_ms_to_iso
from crush.formats.indexeddb.jsvalue import ELEMENT_SIZE, JSValue
from crush.formats.indexeddb.status import DecodeError, Status, invalid, truncated

FORMAT = "SpiderMonkey structured clone"
CLONE_VERSION = 9

SCTAG_FLOAT_MAX = 0xFFF00000
SCTAG_HEADER = 0xFFF10000
_B = 0xFFFF0000
TAGS: dict[int, str] = {
    SCTAG_HEADER: "SCTAG_HEADER",
    _B + 0: "SCTAG_NULL", _B + 1: "SCTAG_UNDEFINED", _B + 2: "SCTAG_BOOLEAN", _B + 3: "SCTAG_INT32",
    _B + 4: "SCTAG_STRING", _B + 5: "SCTAG_DATE_OBJECT", _B + 6: "SCTAG_REGEXP_OBJECT",
    _B + 7: "SCTAG_ARRAY_OBJECT", _B + 8: "SCTAG_OBJECT_OBJECT", _B + 9: "SCTAG_ARRAY_BUFFER_OBJECT_V2",
    _B + 10: "SCTAG_BOOLEAN_OBJECT", _B + 11: "SCTAG_STRING_OBJECT", _B + 12: "SCTAG_NUMBER_OBJECT",
    _B + 13: "SCTAG_BACK_REFERENCE_OBJECT", _B + 14: "SCTAG_DO_NOT_USE_1", _B + 15: "SCTAG_DO_NOT_USE_2",
    _B + 16: "SCTAG_TYPED_ARRAY_OBJECT_V2", _B + 17: "SCTAG_MAP_OBJECT", _B + 18: "SCTAG_SET_OBJECT",
    _B + 19: "SCTAG_END_OF_KEYS", _B + 20: "SCTAG_DO_NOT_USE_3", _B + 21: "SCTAG_DATA_VIEW_OBJECT_V2",
    _B + 22: "SCTAG_SAVED_FRAME_OBJECT", _B + 23: "SCTAG_JSPRINCIPALS", _B + 24: "SCTAG_NULL_JSPRINCIPALS",
    _B + 25: "SCTAG_RECONSTRUCTED_SAVED_FRAME_PRINCIPALS_IS_SYSTEM",
    _B + 26: "SCTAG_RECONSTRUCTED_SAVED_FRAME_PRINCIPALS_IS_NOT_SYSTEM",
    _B + 27: "SCTAG_SHARED_ARRAY_BUFFER_OBJECT", _B + 28: "SCTAG_SHARED_WASM_MEMORY_OBJECT",
    _B + 29: "SCTAG_BIGINT", _B + 30: "SCTAG_BIGINT_OBJECT", _B + 31: "SCTAG_ARRAY_BUFFER_OBJECT",
    _B + 32: "SCTAG_TYPED_ARRAY_OBJECT", _B + 33: "SCTAG_DATA_VIEW_OBJECT", _B + 34: "SCTAG_ERROR_OBJECT",
    _B + 35: "SCTAG_RESIZABLE_ARRAY_BUFFER_OBJECT", _B + 36: "SCTAG_GROWABLE_SHARED_ARRAY_BUFFER_OBJECT",
    _B + 37: "SCTAG_IMMUTABLE_ARRAY_BUFFER_OBJECT",
    0xFFFF0200: "SCTAG_TRANSFER_MAP_HEADER", 0xFFFF0201: "SCTAG_TRANSFER_MAP_PENDING_ENTRY",
    0xFFFF0202: "SCTAG_TRANSFER_MAP_ARRAY_BUFFER", 0xFFFF0203: "SCTAG_TRANSFER_MAP_STORED_ARRAY_BUFFER",
}
T_NULL, T_UNDEFINED, T_BOOLEAN, T_INT32, T_STRING = _B, _B + 1, _B + 2, _B + 3, _B + 4
T_DATE, T_REGEXP, T_ARRAY, T_OBJECT, T_AB_V2 = _B + 5, _B + 6, _B + 7, _B + 8, _B + 9
T_BOOLEAN_OBJ, T_STRING_OBJ, T_NUMBER_OBJ, T_BACKREF = _B + 10, _B + 11, _B + 12, _B + 13
T_TA_V2, T_MAP, T_SET, T_END = _B + 16, _B + 17, _B + 18, _B + 19
T_DV_V2, T_SAVED_FRAME = _B + 21, _B + 22
T_JSPRINCIPALS, T_NULL_JSPRINCIPALS = _B + 23, _B + 24
T_PRIN_IS_SYSTEM, T_PRIN_IS_NOT_SYSTEM = _B + 25, _B + 26
T_SAB, T_SHARED_WASM, T_BIGINT, T_BIGINT_OBJ = _B + 27, _B + 28, _B + 29, _B + 30
T_AB, T_TA, T_DV, T_ERROR, T_AB_RESIZABLE, T_SAB_GROWABLE, T_AB_IMMUTABLE = (
    _B + 31, _B + 32, _B + 33, _B + 34, _B + 35, _B + 36, _B + 37)
T_TRANSFER_MAP_HEADER = 0xFFFF0200
TYPED_ARRAY_V1_MIN = 0xFFFF0100
JS_SCTAG_USER_MIN = 0xFFFF8000

# js/public/ScalarType.h
SCALAR_KINDS = ("Int8Array", "Uint8Array", "Int16Array", "Uint16Array", "Int32Array", "Uint32Array",
                "Float32Array", "Float64Array", "Uint8ClampedArray", "BigInt64Array", "BigUint64Array",
                "Float16Array")
_UINT8_CLAMPED = 8
_V1_ELEMENT_BYTES = {0: 1, 1: 1, 2: 2, 3: 2, 4: 4, 5: 4, 6: 4, 7: 8, 8: 1}
TYPED_ARRAY_V1_MAX = TYPED_ARRAY_V1_MIN + _UINT8_CLAMPED
for _i in range(_UINT8_CLAMPED + 1):
    TAGS[TYPED_ARRAY_V1_MIN + _i] = f"SCTAG_TYPED_ARRAY_V1_{SCALAR_KINDS[_i][:-5].upper()}"

# js/public/ErrorReport.h JSExnType, and which of them the reader accepts
ERROR_TYPES = ("Error", "InternalError", "AggregateError", "EvalError", "RangeError", "ReferenceError",
               "SuppressedError", "SyntaxError", "TypeError", "URIError")
_READABLE_ERRORS = {0, 2, 3, 4, 5, 7, 8, 9}
_AGGREGATE_ERROR = 2

# js/public/RegExpFlags.h, in the order JS's flags getter lists them
_REGEXP_FLAGS = ((0x40, "d"), (0x02, "g"), (0x01, "i"), (0x04, "m"), (0x20, "s"), (0x10, "u"),
                 (0x80, "v"), (0x08, "y"))
_REGEXP_UNICODE, _REGEXP_UNICODE_SETS = 0x10, 0x80

# dom/base/StructuredCloneTags.h (from JS_SCTAG_USER_MIN + 1)
DOM_TAGS = (
    "SCTAG_DOM_BLOB", "SCTAG_DOM_FILE_WITHOUT_LASTMODIFIEDDATE", "SCTAG_DOM_FILELIST",
    "SCTAG_DOM_MUTABLEFILE", "SCTAG_DOM_FILE", "SCTAG_DOM_WASM_MODULE", "SCTAG_DOM_IMAGEDATA",
    "SCTAG_DOM_DOMPOINT", "SCTAG_DOM_DOMPOINTREADONLY", "SCTAG_DOM_CRYPTOKEY",
    "SCTAG_DOM_NULL_PRINCIPAL", "SCTAG_DOM_SYSTEM_PRINCIPAL", "SCTAG_DOM_CONTENT_PRINCIPAL",
    "SCTAG_DOM_DOMQUAD", "SCTAG_DOM_RTCCERTIFICATE", "SCTAG_DOM_DOMRECT", "SCTAG_DOM_DOMRECTREADONLY",
    "SCTAG_DOM_EXPANDED_PRINCIPAL", "SCTAG_DOM_DOMMATRIX", "SCTAG_DOM_URLSEARCHPARAMS",
    "SCTAG_DOM_DOMMATRIXREADONLY", "SCTAG_DOM_DOMEXCEPTION", "SCTAG_DOM_QUOTAEXCEEDEDERROR",
    "SCTAG_DOM_STRUCTUREDCLONETESTER", "SCTAG_DOM_FILESYSTEMHANDLE", "SCTAG_DOM_FILESYSTEMFILEHANDLE",
    "SCTAG_DOM_FILESYSTEMDIRECTORYHANDLE",
    # Gecko: never written to disk
    "SCTAG_DOM_IMAGEBITMAP", "SCTAG_DOM_MAP_MESSAGEPORT", "SCTAG_DOM_FORMDATA", "SCTAG_DOM_CANVAS",
    "SCTAG_DOM_DIRECTORY", "SCTAG_DOM_INPUTSTREAM", "SCTAG_DOM_STRUCTURED_CLONE_HOLDER",
    "SCTAG_DOM_BROWSING_CONTEXT", "SCTAG_DOM_CLONED_ERROR_OBJECT", "SCTAG_DOM_READABLESTREAM",
    "SCTAG_DOM_WRITABLESTREAM", "SCTAG_DOM_TRANSFORMSTREAM", "SCTAG_DOM_VIDEOFRAME",
    "SCTAG_DOM_ENCODEDVIDEOCHUNK", "SCTAG_DOM_AUDIODATA", "SCTAG_DOM_ENCODEDAUDIOCHUNK",
    "SCTAG_DOM_RTCDATACHANNEL", "SCTAG_DOM_RTCENCODEDVIDEOFRAME", "SCTAG_DOM_RTCENCODEDAUDIOFRAME",
    "SCTAG_DOM_WEBTRANSPORTERROR",
)
for _i, _name in enumerate(DOM_TAGS):
    TAGS[JS_SCTAG_USER_MIN + 1 + _i] = _name
_DOM = {name: JS_SCTAG_USER_MIN + 1 + i for i, name in enumerate(DOM_TAGS)}
_DOM_NOT_STORED = {_DOM["SCTAG_DOM_STRUCTUREDCLONETESTER"]} | {
    _DOM[name] for name in DOM_TAGS[DOM_TAGS.index("SCTAG_DOM_IMAGEBITMAP"):]}
_PRINCIPAL_TAGS = {_DOM["SCTAG_DOM_NULL_PRINCIPAL"]: "null", _DOM["SCTAG_DOM_SYSTEM_PRINCIPAL"]: "system",
                   _DOM["SCTAG_DOM_CONTENT_PRINCIPAL"]: "content", _DOM["SCTAG_DOM_EXPANDED_PRINCIPAL"]: "expanded"}

PREDEFINED_COLOR_SPACES = ("srgb", "display-p3")
# dom/crypto/CryptoKey.h
CRYPTOKEY_SC_VERSION = 1
KEY_ALGORITHM_SC_VERSION = 1
_CRYPTO_TYPES = {0x100: "secret", 0x200: "public", 0x300: "private"}
_CRYPTO_TYPE_MASK = 0x300
_CRYPTO_USAGES = ((0x00010000, "encrypt"), (0x00020000, "decrypt"), (0x00040000, "sign"),
                  (0x00080000, "verify"), (0x00100000, "deriveKey"), (0x00200000, "deriveBits"),
                  (0x00400000, "wrapKey"), (0x00800000, "unwrapKey"), (0x01000000, "encapsulateKey"),
                  (0x02000000, "encapsulateBits"), (0x04000000, "decapsulateKey"),
                  (0x08000000, "decapsulateBits"))
_KEY_ALGORITHM_TYPES = ("AES", "HMAC", "RSA", "EC", "KDF", "OKP", "MLKEM", "MLDSA")
# security/nss/lib/ssl/sslt.h SSLKEAType
_SSL_KEA = ("ssl_kea_null", "ssl_kea_rsa", "ssl_kea_dh", "ssl_kea_fortezza", "ssl_kea_ecdh",
            "ssl_kea_ecdh_psk", "ssl_kea_dh_psk", "ssl_kea_tls13_any", "ssl_kea_ecdh_hybrid",
            "ssl_kea_ecdh_hybrid_psk", "ssl_kea_kem", "ssl_kea_kem_psk")
RTCCERTIFICATE_SC_VERSION = 1
FILE_SYSTEM_HANDLE_KINDS = ("file", "directory")
_NO_LAST_MODIFIED = 2**63 - 1  # INT64_MAX: SCTAG_DOM_FILE_WITHOUT_LASTMODIFIEDDATE
_CONTAINERS = ("Object", "Array", "Map", "Set", "Error", "SavedFrame")


@dataclass
class SMResult:
    """A decoded clone: the value tree, the clone version (0 when the clone
    has no header) and scope, facts, statuses."""

    value: JSValue
    version: int = 0
    scope: int | None = None
    facts: dict[str, Any] = field(default_factory=dict)
    statuses: list[Status] = field(default_factory=list)


def regexp_flags(bits: int) -> str:
    return "".join(ch for bit, ch in _REGEXP_FLAGS if bits & bit)


def _tag_name(tag: int) -> str:
    return TAGS.get(tag, f"0x{tag:08x}")


def _unsupported(tag: int, off: int, reason: str) -> DecodeError:
    return DecodeError(Status("decode.unsupported_tag", {
        "format": FORMAT, "tag": f"0x{tag:08x}", "name": _tag_name(tag), "offset": off, "reason": reason}))


def _bad(what: str, off: int) -> DecodeError:
    return invalid(FORMAT, what, off)


class SMDecoder:
    def __init__(self, data: bytes) -> None:
        self.data = data
        self.pos = 0
        self.end = len(data) - len(data) % 8
        self.version = 0
        self.scope: int | None = None
        self.all_objs: list[JSValue | None] = []  # None: an object still being read
        self.stack: list[JSValue] = []
        self._state: dict[int, bool] = {}  # Error / SavedFrame: child triple read

    # -- words --------------------------------------------------------------

    def word(self) -> int:
        if self.pos + 8 > self.end:
            raise truncated(self.pos, 8)
        (u,) = struct.unpack_from("<Q", self.data, self.pos)
        self.pos += 8
        return int(u)

    def peek_pair(self) -> tuple[int, int]:
        if self.pos + 8 > self.end:
            raise truncated(self.pos, 8)
        (u,) = struct.unpack_from("<Q", self.data, self.pos)
        return int(u) >> 32, int(u) & 0xFFFFFFFF

    def pair(self) -> tuple[int, int]:
        u = self.word()
        return u >> 32, u & 0xFFFFFFFF

    def double(self) -> float:
        v = float(struct.unpack("<d", struct.pack("<Q", self.word()))[0])
        return math.nan if math.isnan(v) else v  # CanonicalizeNaN

    def raw(self, n: int) -> bytes:
        """n bytes, then the padding to the next word (SCInput::readArray)."""
        padded = n + (-n) % 8
        if n < 0 or self.pos + padded > self.end:
            raise truncated(self.pos, padded)
        out = self.data[self.pos:self.pos + n]
        self.pos += padded
        return out

    def u32_bytes(self) -> int:
        """A uint32 written with JS_WriteBytes (4 bytes + padding)."""
        return int(struct.unpack("<I", self.raw(4))[0])

    # -- entry --------------------------------------------------------------

    def decode(self) -> SMResult:
        res = SMResult(JSValue("undecoded"))
        try:
            tag, data = self.peek_pair()
            if tag == SCTAG_HEADER:
                self.pair()
                self.scope = data & 0xFFFF
                self.version = data >> 16
                if self.version > CLONE_VERSION:
                    raise DecodeError(Status("decode.version_unsupported", {
                        "format": FORMAT, "version": self.version, "supported": f"0-{CLONE_VERSION}"}))
            else:
                res.facts["header"] = "none"  # an old clone: no header word
            if self.peek_pair()[0] == T_TRANSFER_MAP_HEADER:
                raise _unsupported(T_TRANSFER_MAP_HEADER, self.pos, "same_process_only")
            root = self.start_read()
            self.run()
            res.value = root
            if self.pos < len(self.data):
                res.statuses.append(Status("decode.trailing_bytes", {
                    "format": FORMAT, "offset": self.pos, "count": len(self.data) - self.pos}))
        except DecodeError as exc:
            res.value = self._stopped(exc.status)
            res.statuses.append(exc.status)
        except RecursionError:
            st = Status("decode.nesting_too_deep", {"format": FORMAT, "offset": self.pos})
            res.value = self._stopped(st)
            res.statuses.append(st)
        except Exception as exc:  # noqa: BLE001 -- a decoder bug must not crash the caller
            st = Status("decode.exception", {"detail": f"{type(exc).__name__}: {exc}", "offset": self.pos})
            res.value = self._stopped(st)
            res.statuses.append(st)
        res.version = self.version
        res.scope = self.scope
        return res

    def _stopped(self, status: Status) -> JSValue:
        marker = JSValue("undecoded", status=status, offset=status.params.get("offset", self.pos))
        if not self.stack:
            return marker
        self.stack[-1].stopped = marker
        for node in self.stack:
            if node.status is None:
                node.status = Status("decode.stopped_inside")
        return self.stack[0]

    # -- the reader's loop ----------------------------------------------------

    def run(self) -> None:
        """Fill every open container from the stream until its END_OF_KEYS
        (JSStructuredCloneReader::read)."""
        while self.stack:
            obj = self.stack[-1]
            tag, _ = self.peek_pair()
            if tag == T_END:
                self.pair()
                self.stack.pop()
                continue
            key_off = self.pos
            key = self.start_read()
            kind = obj.kind
            if kind == "Set":
                assert obj.elements is not None
                obj.elements.append(key)
            elif kind == "Map":
                value = self.start_read()
                assert obj.entries is not None
                obj.entries.append((key, value))
            elif kind == "SavedFrame":
                if self._state.get(id(obj)):
                    raise _bad("saved_frame_parents", key_off)
                self._state[id(obj)] = True
                if key.kind != "null" and key.resolved().kind != "SavedFrame":
                    raise _bad("saved_frame_parent", key_off)
                obj.elements = [key]
            elif kind == "Error":
                if self._state.get(id(obj)):
                    raise _bad("error_child", key_off)
                self._state[id(obj)] = True
                errors = self.start_read()
                stack = self.start_read()
                if obj.attrs.get("hasCause"):
                    obj.attrs["cause"] = key
                elif key.kind != "null":
                    raise _bad("error_cause", key_off)
                if obj.attrs.get("name") == "AggregateError":
                    if errors.resolved().kind != "Array":
                        raise _bad("aggregate_error_errors", key_off)
                    obj.props = [("errors", errors)]
                elif errors.kind != "null":
                    raise _bad("error_errors", key_off)
                if stack.kind != "null":
                    if stack.resolved().kind != "SavedFrame":
                        raise _bad("error_stack", key_off)
                    obj.elements = [stack]
            else:
                if key.kind == "null":
                    self.stack.pop()  # before properties had END_OF_KEYS
                    continue
                if key.kind == "string":
                    name = str(key.value)
                elif key.wire == "SCTAG_INT32":
                    name = str(int(key.value))
                else:
                    raise _bad("property_key", key_off)
                value = self.start_read()
                index = _array_index(name) if kind == "Array" else None
                if index is not None:
                    assert obj.items is not None
                    obj.items.append((index, value))
                else:
                    assert obj.props is not None
                    obj.props.append((name, value))

    def _open(self, node: JSValue) -> JSValue:
        self.all_objs.append(node)
        node.id = len(self.all_objs) - 1
        self.stack.append(node)
        return node

    def _register(self, node: JSValue) -> JSValue:
        self.all_objs.append(node)
        node.id = len(self.all_objs) - 1
        return node

    def _placeholder(self) -> int:
        self.all_objs.append(None)
        return len(self.all_objs) - 1

    def _fill(self, slot: int, node: JSValue) -> JSValue:
        self.all_objs[slot] = node
        node.id = slot
        return node

    # -- one value (startRead) --------------------------------------------------

    def start_read(self) -> JSValue:
        off = self.pos
        tag, data = self.pair()
        name = TAGS.get(tag)

        def prim(kind: str, value: object = None) -> JSValue:
            return JSValue(kind, value, offset=off, wire=name)

        if tag <= SCTAG_FLOAT_MAX:
            v = float(struct.unpack("<d", struct.pack("<Q", (tag << 32) | data))[0])
            return JSValue("number", math.nan if math.isnan(v) else v, offset=off, wire="double")
        if tag == T_NULL:
            return prim("null")
        if tag == T_UNDEFINED:
            return prim("undefined")
        if tag == T_INT32:
            return prim("number", float(data - (1 << 32) if data & 0x80000000 else data))
        if tag == T_BOOLEAN:
            return prim("boolean", bool(data))
        if tag == T_STRING:
            return prim("string", self._string(data, off))
        if tag == T_BOOLEAN_OBJ:
            return self._register(prim("Boolean", bool(data)))
        if tag == T_STRING_OBJ:
            return self._register(prim("String", self._string(data, off)))
        if tag == T_NUMBER_OBJ:
            return self._register(prim("Number", self.double()))
        if tag in (T_BIGINT, T_BIGINT_OBJ):
            node = prim("bigint" if tag == T_BIGINT else "BigInt", self._bigint(data))
            node.attrs["digitWidth"] = 64
            return self._register(node) if tag == T_BIGINT_OBJ else node
        if tag == T_DATE:
            ms = self.double()
            node = prim("Date", ms)
            iso, st = js_ms_to_iso(ms)
            if iso is not None:
                node.attrs["iso"] = iso
            node.status = st
            if st is None and not _time_clipped(ms):
                node.status = Status("value.date_not_time_clipped")
            return self._register(node)
        if tag == T_REGEXP:
            if (data & 0xFF) != data or (data & _REGEXP_UNICODE and data & _REGEXP_UNICODE_SETS):
                raise _bad("regexp_flags", off)
            s_off = self.pos
            tag2, sdata = self.pair()
            if tag2 != T_STRING:
                raise _bad("regexp_source", s_off)
            node = prim("RegExp")
            node.attrs.update({"source": self._string(sdata, s_off), "flags": regexp_flags(data), "flagBits": data})
            return self._register(node)
        if tag == T_ARRAY:
            return self._open(JSValue("Array", attrs={"length": data}, items=[], props=[], offset=off, wire=name))
        if tag == T_OBJECT:
            return self._open(JSValue("Object", props=[], offset=off, wire=name))
        if tag == T_MAP:
            return self._open(JSValue("Map", entries=[], offset=off, wire=name))
        if tag == T_SET:
            return self._open(JSValue("Set", elements=[], offset=off, wire=name))
        if tag == T_BACKREF:
            target = self.all_objs[data] if data < len(self.all_objs) else None
            if target is None:
                raise DecodeError(Status("decode.invalid_reference", {"format": FORMAT, "id": data, "offset": off}))
            return JSValue("ref", attrs={"id": data}, target=target, offset=off, wire=name)
        if tag in (T_AB_V2, T_AB, T_AB_RESIZABLE, T_AB_IMMUTABLE):
            return self._register(self._array_buffer(tag, data, off))
        if tag in (T_SAB, T_SAB_GROWABLE, T_SHARED_WASM):
            raise _unsupported(tag, off, "same_process_only")
        if tag == T_TA_V2:
            return self._typed_array(self.word(), data, off, name)
        if tag == T_TA:
            return self._typed_array(data, self.word(), off, name)
        if TYPED_ARRAY_V1_MIN <= tag <= TYPED_ARRAY_V1_MAX:
            return self._typed_array_v1(tag - TYPED_ARRAY_V1_MIN, data, off, name)
        if tag == T_DV_V2:
            return self._data_view(data, off, name)
        if tag == T_DV:
            return self._data_view(self.word(), off, name)
        if tag == T_SAVED_FRAME:
            return self._saved_frame(data, off)
        if tag == T_ERROR:
            return self._error(data, off)
        if tag >= JS_SCTAG_USER_MIN:
            return self._dom(tag, data, off)
        if tag in (T_END, T_TRANSFER_MAP_HEADER, T_TRANSFER_MAP_HEADER + 1):
            raise _bad(f"tag_out_of_place:{name}", off)
        raise DecodeError(Status("decode.unknown_tag", {
            "format": FORMAT, "tag": f"0x{tag:08x}", "offset": off, **({"name": name} if name else {})}))

    def _string(self, data: int, off: int) -> str:
        n = data & 0x3FFFFFFF
        if data & (1 << 30):
            raise DecodeError(Status("decode.unsupported_tag", {
                "format": FORMAT, "tag": "SCTAG_STRING", "name": "string buffer", "offset": off,
                "reason": "same_process_only"}))
        if data & (1 << 31):
            return self.raw(n).decode("latin-1")
        return self.raw(2 * n).decode("utf-16-le", errors="surrogatepass")

    def _bigint(self, data: int) -> int:
        n = data & 0x7FFFFFFF
        magnitude = int.from_bytes(self.raw(8 * n), "little", signed=False)
        return -magnitude if data & 0x80000000 else magnitude

    def _array_buffer(self, tag: int, data: int, off: int) -> JSValue:
        node = JSValue("ArrayBuffer", offset=off, wire=TAGS[tag])
        if tag == T_AB_V2:
            n = data
        else:
            n = self.word()
            if tag == T_AB_RESIZABLE:
                max_n = self.word()
                if n > max_n:
                    raise _bad("resizable_buffer_length", off)
                node.attrs.update({"resizable": True, "maxByteLength": max_n})
            elif tag == T_AB_IMMUTABLE:
                node.attrs["immutable"] = True
        node.value = self.raw(n)
        return node

    def _typed_array(self, array_type: int, nelems: int, off: int, name: str | None) -> JSValue:
        if array_type >= len(SCALAR_KINDS):
            raise _bad("typed_array_type", off)
        slot = self._placeholder()
        buffer = self.start_read()
        byte_offset = self.word()
        if buffer.resolved().kind != "ArrayBuffer":
            raise _bad("typed_array_buffer", off)
        kind = SCALAR_KINDS[array_type]
        size = ELEMENT_SIZE[kind]
        buf_len = len(buffer.resolved().value or b"")
        node = JSValue(kind, buffer=buffer, offset=off, wire=name)
        node.attrs["byteOffset"] = byte_offset
        if nelems == 2**64 - 1:
            node.attrs["lengthTracking"] = True
            length = (buf_len - byte_offset) // size if byte_offset <= buf_len else -1
        else:
            length = nelems
        if byte_offset % size or length < 0 or byte_offset + length * size > buf_len:
            raise _bad("typed_array_range", off)
        node.attrs.update({"length": length, "byteLength": length * size})
        return self._fill(slot, node)

    def _typed_array_v1(self, array_type: int, nelems: int, off: int, name: str | None) -> JSValue:
        slot = self._placeholder()
        size = _V1_ELEMENT_BYTES[array_type]
        buffer = JSValue("ArrayBuffer", self.raw(nelems * size), offset=off, wire=f"{name}/buffer")
        kind = SCALAR_KINDS[array_type]
        node = JSValue(kind, buffer=buffer, offset=off, wire=name)
        node.attrs.update({"byteOffset": 0, "length": nelems, "byteLength": nelems * size})
        return self._fill(slot, node)

    def _data_view(self, byte_length: int, off: int, name: str | None) -> JSValue:
        slot = self._placeholder()
        buffer = self.start_read()
        if buffer.resolved().kind != "ArrayBuffer":
            raise _bad("data_view_buffer", off)
        byte_offset = self.word()
        buf_len = len(buffer.resolved().value or b"")
        node = JSValue("DataView", buffer=buffer, offset=off, wire=name)
        node.attrs["byteOffset"] = byte_offset
        if byte_length == 2**64 - 1:
            node.attrs["lengthTracking"] = True
            byte_length = buf_len - byte_offset
        if byte_offset > buf_len or byte_length < 0 or byte_offset + byte_length > buf_len:
            raise _bad("data_view_range", off)
        node.attrs["byteLength"] = byte_length
        return self._fill(slot, node)

    def _read_int32(self, what: str) -> int:
        off = self.pos
        v = self.start_read()
        if v.wire != "SCTAG_INT32":
            raise _bad(f"{what}_integer_required", off)
        return int(v.value)

    def _error(self, error_type: int, off: int) -> JSValue:
        if error_type not in _READABLE_ERRORS:
            raise _bad("error_type", off)
        node = JSValue("Error", offset=off, wire="SCTAG_ERROR_OBJECT")
        node.attrs["name"] = ERROR_TYPES[error_type]
        m_off = self.pos
        message = self.start_read()
        if message.kind == "string":
            node.attrs["message"] = message.value
        elif message.kind != "null":
            raise _bad("error_message", m_off)
        h_off = self.pos
        has_cause = self.start_read()
        if has_cause.kind != "boolean":
            raise _bad("error_has_cause", h_off)
        node.attrs["hasCause"] = bool(has_cause.value)
        f_off = self.pos
        file_name = self.start_read()
        if file_name.kind != "string":
            raise _bad("error_file_name", f_off)
        node.attrs["fileName"] = file_name.value
        node.attrs["lineNumber"] = self._read_int32("error_line")
        node.attrs["columnNumber"] = self._read_int32("error_column") & 0xFFFFFFFF
        return self._open(node)

    def _saved_frame(self, principals_tag: int, off: int) -> JSValue:
        node = JSValue("SavedFrame", offset=off, wire="SCTAG_SAVED_FRAME_OBJECT")
        if principals_tag == T_JSPRINCIPALS:
            p_off = self.pos
            tag, _ = self.pair()
            if tag not in _PRINCIPAL_TAGS:
                raise _bad("saved_frame_principals", p_off)
            node.attrs["principals"] = self._principal_info(tag)
        elif principals_tag in (T_NULL_JSPRINCIPALS, T_PRIN_IS_SYSTEM, T_PRIN_IS_NOT_SYSTEM):
            node.attrs["principals"] = {
                T_NULL_JSPRINCIPALS: "null", T_PRIN_IS_SYSTEM: "reconstructed: system",
                T_PRIN_IS_NOT_SYSTEM: "reconstructed: not system"}[principals_tag]
        else:
            raise _bad("saved_frame_principals", off)
        m_off = self.pos
        muted = self.start_read()
        if muted.kind == "boolean":
            node.attrs["mutedErrors"] = bool(muted.value)
            s_off = self.pos
            source = self.start_read()
            if source.kind != "string":
                raise _bad("saved_frame_source", s_off)
        elif muted.kind == "string":  # before mutedErrors: just the source
            source = muted
        else:
            raise _bad("saved_frame_muted_errors", m_off)
        node.attrs["source"] = source.value
        node.attrs["line"] = self._read_int32("saved_frame_line") & 0xFFFFFFFF
        node.attrs["column"] = self._read_int32("saved_frame_column") & 0xFFFFFFFF
        for attr in ("functionDisplayName", "asyncCause"):
            a_off = self.pos
            v = self.start_read()
            if v.kind not in ("string", "null"):
                raise _bad(f"saved_frame_{attr}", a_off)
            node.attrs[attr] = v.value if v.kind == "string" else None
        return self._open(node)

    # -- DOM objects (Gecko's read callbacks) -----------------------------------

    def _cstring32(self) -> str:
        """StructuredCloneReadString: uint32 length (own padded run), bytes."""
        n = self.u32_bytes()
        return self.raw(n).decode("utf-8", errors="replace")

    def _tstring(self, char_size: int) -> str:
        """StructuredCloneHolder::ReadString / ReadCString: pair (length, 0), chars."""
        off = self.pos
        n, zero = self.pair()
        if zero != 0:
            raise _bad("string_pair", off)
        raw = self.raw(n * char_size)
        return raw.decode("utf-16-le", errors="surrogatepass") if char_size == 2 else raw.decode("latin-1")

    def _js_string(self) -> str:
        """JS_ReadString: an SCTAG_STRING value."""
        off = self.pos
        tag, data = self.pair()
        if tag != T_STRING:
            raise _bad("string_required", off)
        return self._string(data, off)

    def _buffer(self) -> bytes:
        """WebCryptoCommon.h ReadBuffer: pair (length, 0), bytes."""
        off = self.pos
        n, zero = self.pair()
        if zero != 0:
            raise _bad("buffer_pair", off)
        return self.raw(n) if n else b""

    def _pair_double(self) -> float:
        high, low = self.pair()
        return float(struct.unpack("<d", struct.pack("<Q", (high << 32) | low))[0])

    def _blob_or_file(self, tag: int, node: JSValue) -> None:
        node.attrs["size"] = int(struct.unpack("<Q", self.raw(8))[0])
        node.attrs["type"] = self._cstring32()
        if tag == _DOM["SCTAG_DOM_BLOB"]:
            return
        if tag == _DOM["SCTAG_DOM_FILE"]:
            (ms,) = struct.unpack("<q", self.raw(8))
            node.attrs["lastModified"] = int(ms)
            iso, st = js_ms_to_iso(float(ms))
            node.attrs["lastModifiedIso"] = iso if iso is not None else st
        else:
            node.attrs["lastModified"] = None  # the old tag stores no date
        node.attrs["name"] = self._cstring32()

    def _principal_info(self, tag: int) -> dict[str, Any]:
        kind = _PRINCIPAL_TAGS[tag]
        out: dict[str, Any] = {"type": kind}
        if kind == "system":
            return out
        if kind == "expanded":
            n, _ = self.pair()
            allow = []
            for _ in range(n):
                s_off = self.pos
                sub, _ = self.pair()
                if sub not in _PRINCIPAL_TAGS:
                    raise _bad("expanded_principal_entry", s_off)
                allow.append(self._principal_info(sub))
            out["allowlist"] = allow
            return out
        suffix_len, spec_len = self.pair()
        out["originAttributesSuffix"] = self.raw(suffix_len).decode("utf-8", errors="replace")
        out["spec"] = self.raw(spec_len).decode("utf-8", errors="replace")
        o_off = self.pos
        origin_len, zero = self.pair()
        if zero != 0:
            raise _bad("principal_origin_pair", o_off)
        out["originNoSuffix"] = self.raw(origin_len).decode("utf-8", errors="replace")
        b_off = self.pos
        void, base_len = self.pair()
        if void not in (0, 1) or (void and base_len):
            raise _bad("principal_base_domain", b_off)
        out["baseDomain"] = None if void else self.raw(base_len).decode("utf-8", errors="replace")
        return out

    def _dom(self, tag: int, data: int, off: int) -> JSValue:
        name = TAGS.get(tag)
        if name is None:
            raise DecodeError(Status("decode.unknown_tag", {"format": FORMAT, "tag": f"0x{tag:08x}", "offset": off}))
        if tag in _DOM_NOT_STORED:
            raise _unsupported(tag, off, "not_stored")
        slot = self._placeholder()  # the callback object comes first in allObjs
        node = JSValue("Object", offset=off, wire=name)
        d = _DOM
        if tag in (d["SCTAG_DOM_BLOB"], d["SCTAG_DOM_FILE"], d["SCTAG_DOM_FILE_WITHOUT_LASTMODIFIEDDATE"]):
            node.kind = "Blob" if tag == d["SCTAG_DOM_BLOB"] else "File"
            node.attrs["externalIndex"] = data
            self._blob_or_file(tag, node)
        elif tag == d["SCTAG_DOM_FILELIST"]:
            node.kind = "FileList"
            node.elements = []
            for _ in range(data):
                f_off = self.pos
                ftag, index = self.pair()
                if ftag != d["SCTAG_DOM_FILE"]:
                    raise _bad("file_list_entry", f_off)
                f = JSValue("File", attrs={"externalIndex": index}, offset=f_off, wire="SCTAG_DOM_FILE")
                self._blob_or_file(ftag, f)
                node.elements.append(f)
        elif tag == d["SCTAG_DOM_MUTABLEFILE"]:
            node.kind = "IDBMutableFile"
            node.attrs.update({"externalIndex": data, "type": self._cstring32(), "name": self._cstring32()})
        elif tag == d["SCTAG_DOM_WASM_MODULE"]:
            node.kind = "WebAssembly.Module"
            bytecode, compiled = self.pair()
            node.attrs.update({"flags": data, "bytecodeIndex": bytecode, "compiledIndex": compiled})
        elif tag == d["SCTAG_DOM_URLSEARCHPARAMS"]:
            node.kind = "URLSearchParams"
            count, _ = self.pair()
            node.attrs["params"] = [[self._tstring(2), self._tstring(2)] for _ in range(count)]
        elif tag in _PRINCIPAL_TAGS:
            node.kind = "Principal"
            node.attrs.update(self._principal_info(tag))
        elif tag in (d["SCTAG_DOM_DOMPOINT"], d["SCTAG_DOM_DOMPOINTREADONLY"]):
            node.kind = "DOMPoint" if tag == d["SCTAG_DOM_DOMPOINT"] else "DOMPointReadOnly"
            node.attrs["values"] = [self._pair_double() for _ in range(4)]
        elif tag in (d["SCTAG_DOM_DOMRECT"], d["SCTAG_DOM_DOMRECTREADONLY"]):
            node.kind = "DOMRect" if tag == d["SCTAG_DOM_DOMRECT"] else "DOMRectReadOnly"
            node.attrs["values"] = [self._pair_double() for _ in range(4)]
        elif tag == d["SCTAG_DOM_DOMQUAD"]:
            node.kind = "DOMQuad"
            node.elements = [JSValue("DOMPoint", attrs={"values": [self._pair_double() for _ in range(4)]})
                             for _ in range(4)]
        elif tag in (d["SCTAG_DOM_DOMMATRIX"], d["SCTAG_DOM_DOMMATRIXREADONLY"]):
            node.kind = "DOMMatrix" if tag == d["SCTAG_DOM_DOMMATRIX"] else "DOMMatrixReadOnly"
            is_2d = self.raw(1)[0]
            if is_2d == 1:
                m = [self.double() for _ in range(6)]  # a b c d e f (DOMMatrix 2D)
                node.attrs.update({"is2D": True, "values": [m[0], m[1], 0.0, 0.0, m[2], m[3], 0.0, 0.0,
                                                            0.0, 0.0, 1.0, 0.0, m[4], m[5], 0.0, 1.0]})
            else:
                node.attrs.update({"is2D": False, "values": [self.double() for _ in range(16)]})
        elif tag == d["SCTAG_DOM_IMAGEDATA"]:
            node.kind = "ImageData"
            width, height = self.pair()
            node.attrs.update({"width": width, "height": height, "colorSpace": "srgb"})
            peek_tag, peek_data = self.peek_pair()
            # ImageData.cpp: the colour-space pair is there when the next word
            # is a PredefinedColorSpace value with 0 (older writers left it out)
            if peek_tag < len(PREDEFINED_COLOR_SPACES) and peek_data == 0:
                cs, _ = self.pair()
                node.attrs["colorSpace"] = PREDEFINED_COLOR_SPACES[cs]
            d_off = self.pos
            pixels = self.start_read().resolved()
            if pixels.kind != "Uint8ClampedArray":
                raise _bad("image_data_pixels", d_off)
            start = int(pixels.attrs.get("byteOffset", 0))
            buf = pixels.buffer.resolved().value if pixels.buffer is not None else b""
            node.attrs["data"] = bytes(buf or b"")[start:start + int(pixels.attrs.get("byteLength", 0))]
        elif tag == d["SCTAG_DOM_CRYPTOKEY"]:
            node.kind = "CryptoKey"
            node.attrs.update(self._crypto_key(off))
        elif tag == d["SCTAG_DOM_RTCCERTIFICATE"]:
            node.kind = "RTCCertificate"
            version, auth = self.pair()
            if version != RTCCERTIFICATE_SC_VERSION:
                raise DecodeError(Status("decode.version_unsupported", {
                    "format": "RTCCertificate", "version": version, "supported": "1"}))
            high, low = self.pair()
            us = (high << 32) | low
            if us >= 2**63:
                us -= 2**64
            iso, st = js_ms_to_iso(us / 1000)
            node.attrs.update({
                "authType": _SSL_KEA[auth] if auth < len(_SSL_KEA) else auth, "expires": us,
                "expiresIso": iso if iso is not None else st,
                "privateKeyJwk": self._tstring(2), "certificate": self._buffer()})
        elif tag in (d["SCTAG_DOM_DOMEXCEPTION"], d["SCTAG_DOM_QUOTAEXCEEDEDERROR"]):
            quota = tag == d["SCTAG_DOM_QUOTAEXCEEDEDERROR"]
            node.kind = "QuotaExceededError" if quota else "DOMException"
            node.attrs["reserved"] = self.u32_bytes()
            node.attrs["result"] = f"0x{self.u32_bytes():08X}"
            node.attrs["message"] = self._js_string()
            if quota:
                has_quota, has_requested = self.pair()
                q, rq = self.double(), self.double()
                node.attrs["quota"] = q if has_quota else None
                node.attrs["requested"] = rq if has_requested else None
            else:
                node.attrs["name"] = self._js_string()
                node.attrs["code"] = int(struct.unpack("<H", self.raw(2))[0])
        elif tag in (d["SCTAG_DOM_FILESYSTEMHANDLE"], d["SCTAG_DOM_FILESYSTEMFILEHANDLE"],
                     d["SCTAG_DOM_FILESYSTEMDIRECTORYHANDLE"]):
            k_off = self.pos
            kind = self.u32_bytes()
            if kind >= len(FILE_SYSTEM_HANDLE_KINDS):
                raise _bad("file_system_handle_kind", k_off)
            node.kind = "FileSystemFileHandle" if kind == 0 else "FileSystemDirectoryHandle"
            node.attrs["entryId"] = self.raw(32)
            node.attrs["name"] = self._tstring(2)
            p_off = self.pos
            ptag, _ = self.pair()
            if ptag not in _PRINCIPAL_TAGS:
                raise _bad("file_system_handle_storage_key", p_off)
            node.attrs["storageKey"] = self._principal_info(ptag)
        else:  # pragma: no cover -- every stored DOM tag is handled above
            raise _unsupported(tag, off, "not_stored")
        return self._fill(slot, node)

    def _crypto_key(self, off: int) -> dict[str, Any]:
        attributes, version = self.pair()
        if version != CRYPTOKEY_SC_VERSION:
            raise DecodeError(Status("decode.version_unsupported", {
                "format": "CryptoKey", "version": version, "supported": "1"}))
        out: dict[str, Any] = {
            "type": _CRYPTO_TYPES.get(attributes & _CRYPTO_TYPE_MASK, f"0x{attributes & _CRYPTO_TYPE_MASK:x}"),
            "extractable": bool(attributes & 1),
            "usages": [u for bit, u in _CRYPTO_USAGES if attributes & bit],
            "attributeBits": attributes,
            "symKey": self._buffer(), "privateKey": self._buffer(), "publicKey": self._buffer(),
        }
        algorithm: dict[str, Any] = {"name": self._tstring(2)}
        a_off = self.pos
        a_type, a_version = self.pair()
        if a_version != KEY_ALGORITHM_SC_VERSION:
            raise DecodeError(Status("decode.version_unsupported", {
                "format": "CryptoKey algorithm", "version": a_version, "supported": "1"}))
        if a_type >= len(_KEY_ALGORITHM_TYPES):
            raise DecodeError(Status("decode.unknown_tag", {
                "format": "CryptoKey algorithm", "tag": a_type, "offset": a_off}))
        kind = _KEY_ALGORITHM_TYPES[a_type]
        out["algorithmProxyType"] = kind
        if kind == "AES":
            algorithm["length"] = self.pair()[0]
        elif kind == "HMAC":
            algorithm["length"] = self.pair()[0]
            algorithm["hash"] = self._tstring(2)
        elif kind == "RSA":
            algorithm["modulusLength"] = self.pair()[0]
            algorithm["publicExponent"] = self._buffer()
            algorithm["hash"] = self._tstring(2)
        elif kind == "EC":
            algorithm["namedCurve"] = self._tstring(2)
        out["algorithm"] = algorithm
        return out


def _array_index(key: str) -> int | None:
    """ECMAScript array index: a canonical numeric string below 2**32 - 1."""
    if not key.isdigit() or (len(key) > 1 and key[0] == "0"):
        return None
    n = int(key)
    return n if n < 2**32 - 1 else None


def _time_clipped(ms: float) -> bool:
    """Whether *ms* is its own TimeClip (the reader refuses any other
    stored Date value; TimeClip(-0) is +0)."""
    if math.isnan(ms):
        return True
    if abs(ms) > 8.64e15:
        return False
    if ms == 0:
        return math.copysign(1.0, ms) > 0
    return float(math.trunc(ms)) == ms


def decode_clone(data: bytes) -> SMResult:
    """A SpiderMonkey structured clone (after decompression) to a JS value tree."""
    return SMDecoder(data).decode()
