# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""WebKit SerializedScriptValue decoder (the values WebKit's IndexedDB
stores in Records.value), with the DOM objects WebCore writes into it.

Format described by (WebKit/WebKit at commit
3cf0e887a3fa676050bea0d98b87242b424dfe96; used as the description of the
format, not ported):
    Source/JavaScriptCore/runtime/StructuredCloneTags.h (the grammar,
        SerializationTag, ArrayBufferViewSubtag, SerializableErrorType,
        CurrentMajorVersion = 17, the terminator / pool / 8-bit flag
        values), CloneDeserializerBase.h (the version word: major in the
        low 24 bits, minor in the high 8; valid: major <= 17, minor 0 --
        12.1 the one exception; a value that fails as 12.0 or 14.0 is read
        again as 12.1 / 15, shouldRetryWithVersionUpgrade; booleans are one
        byte from version 14, four before; the string pool and object pool
        and how wide a pool index is; the array, object, Map and Set
        walker, including the second terminator word of version >= 15 and
        12.1 arrays; the terminal values and which of them join the object
        pool).
    Source/WebCore/bindings/js/SerializedScriptValue.cpp (the DOM tags:
        File, FileList, ImageData, Blob, CryptoKey, DOMPoint/Rect/Quad/
        Matrix, RTCCertificate, ImageBitmap, DOMException,
        QuotaExceededError, FileSystemHandle; the version gates of their
        fields; PredefinedColorSpaceTag, ImageDataPixelFormatTag,
        ColorSpaceTag, ImageBitmapSerializationFlags, the crypto key
        subtags and algorithm identifiers), crypto/gcrypt/
        SerializedCryptoKeyWrapGCrypt.cpp and crypto/openssl/
        SerializedCryptoKeyWrapOpenSSL.cpp (non-Apple: the key is stored
        unwrapped), crypto/cocoa/SerializedCryptoKeyWrapCocoa.mm (Apple: a
        binary property list holding the key encrypted with a key-
        encryption key from the keychain), Modules/filesystem/
        FileSystemHandleKind.h.

Handled:
    decoded: every tag the source writes for storage (Array, Object,
        Undefined, Null, Int, Zero, One, False, True, Double, Date, File,
        FileList, ImageData, Blob, String, EmptyString, RegExp,
        ObjectReference, ArrayBuffer, ArrayBufferView, the Boolean /
        String / Number / BigInt wrapper objects, Set, Map, CryptoKey,
        DOMPoint(ReadOnly), DOMRect(ReadOnly), DOMMatrix(ReadOnly),
        DOMQuad, RTCCertificate, ImageBitmap, BigInt, DOMException,
        ResizableArrayBuffer, ErrorInstance, FileSystemHandle,
        QuotaExceededError), for every version 1-17.
    CryptoKey: the unwrapped key (WebKitGTK, WPE) is decoded; an Apple
        wrapped key (a binary property list) is shown with its wrapping
        fields and status webkit.crypto_key_wrapped (the key-encryption key
        is in the device keychain). Told apart by content: the property
        list magic "bplist".
    decode.unsupported_tag reason transfer_only: tags written only for
        postMessage transfers (MessagePortReference, ArrayBufferTransfer,
        ImageBitmapTransfer, OffscreenCanvasTransfer, RTCDataChannelTransfer,
        WebCodecs*, MediaStreamTrack*, MediaSourceHandleTransfer,
        RTCEncoded*Frame, Readable/Writable/TransformStream); reason
        same_process_only: SharedArrayBuffer, WasmModule, WasmMemory, the
        in-memory MessagePort / OffscreenCanvas and a shared string (all
        refer to objects of the writing process).
    any other tag: decode.unknown_tag. Where the reader would fail (bad
        reference, counts, lengths, subtags) decoding stops with
        decode.invalid / decode.invalid_reference; bytes after the value are
        decode.trailing_bytes.

When a value can't be decoded further, decoding stops there with a status;
the containers read so far are returned with decode.stopped_inside and the
stop point in `stopped`.

API: decode_ssv(data) -> WKResult.
"""
from __future__ import annotations

import math
import plistlib
import struct
from dataclasses import dataclass, field
from typing import Any

from crush.formats.indexeddb.dates import js_ms_to_iso
from crush.formats.indexeddb.jsvalue import ELEMENT_SIZE, JSValue
from crush.formats.indexeddb.status import DecodeError, Status, invalid, truncated

FORMAT = "WebKit SerializedScriptValue"
CURRENT_MAJOR_VERSION = 17

TERMINATOR = 0xFFFFFFFF
STRING_POOL_TAG = 0xFFFFFFFE
SHARED_STRING_TAG = 0xFFFFFFFD
NON_INDEX_PROPERTIES = 0xFFFFFFFD
IMAGE_DATA_POOL_TAG = 0xFFFFFFFE
STRING_8BIT_FLAG = 0x80000000
AUTO_LENGTH = 2**64 - 1

TAGS: dict[int, str] = {
    1: "ArrayTag", 2: "ObjectTag", 3: "UndefinedTag", 4: "NullTag", 5: "IntTag", 6: "ZeroTag", 7: "OneTag",
    8: "FalseTag", 9: "TrueTag", 10: "DoubleTag", 11: "DateTag", 12: "FileTag", 13: "FileListTag",
    14: "ImageDataTag", 15: "BlobTag", 16: "StringTag", 17: "EmptyStringTag", 18: "RegExpTag",
    19: "ObjectReferenceTag", 20: "MessagePortReferenceTag", 21: "ArrayBufferTag", 22: "ArrayBufferViewTag",
    23: "ArrayBufferTransferTag", 24: "TrueObjectTag", 25: "FalseObjectTag", 26: "StringObjectTag",
    27: "EmptyStringObjectTag", 28: "NumberObjectTag", 29: "SetObjectTag", 30: "MapObjectTag",
    31: "NonMapPropertiesTag", 32: "NonSetPropertiesTag", 33: "CryptoKeyTag", 34: "SharedArrayBufferTag",
    35: "WasmModuleTag", 36: "DOMPointReadOnlyTag", 37: "DOMPointTag", 38: "DOMRectReadOnlyTag",
    39: "DOMRectTag", 40: "DOMMatrixReadOnlyTag", 41: "DOMMatrixTag", 42: "DOMQuadTag",
    43: "ImageBitmapTransferTag", 44: "RTCCertificateTag", 45: "ImageBitmapTag", 46: "OffscreenCanvasTransferTag",
    47: "BigIntTag", 48: "BigIntObjectTag", 49: "WasmMemoryTag", 50: "RTCDataChannelTransferTag",
    51: "DOMExceptionTag", 52: "WebCodecsEncodedVideoChunkTag", 53: "WebCodecsVideoFrameTag",
    54: "ResizableArrayBufferTag", 55: "ErrorInstanceTag", 56: "InMemoryOffscreenCanvasTag",
    57: "InMemoryMessagePortTag", 58: "WebCodecsEncodedAudioChunkTag", 59: "WebCodecsAudioDataTag",
    60: "MediaStreamTrackTag", 61: "MediaSourceHandleTransferTag", 62: "RTCEncodedAudioFrameTag",
    63: "RTCEncodedVideoFrameTag", 64: "MediaStreamTrackHandleTag", 65: "ReadableStreamTag",
    66: "WritableStreamTag", 67: "TransformStreamTag", 68: "FileSystemHandleTag", 69: "QuotaExceededErrorTag",
    255: "ErrorTag",
}
_T = {name: tag for tag, name in TAGS.items()}
_TRANSFER_ONLY = {_T[n] for n in (
    "MessagePortReferenceTag", "ArrayBufferTransferTag", "ImageBitmapTransferTag", "OffscreenCanvasTransferTag",
    "RTCDataChannelTransferTag", "WebCodecsEncodedVideoChunkTag", "WebCodecsVideoFrameTag",
    "WebCodecsEncodedAudioChunkTag", "WebCodecsAudioDataTag", "MediaStreamTrackTag", "MediaSourceHandleTransferTag",
    "RTCEncodedAudioFrameTag", "RTCEncodedVideoFrameTag", "MediaStreamTrackHandleTag", "ReadableStreamTag",
    "WritableStreamTag", "TransformStreamTag")}
_SAME_PROCESS_ONLY = {_T[n] for n in (
    "SharedArrayBufferTag", "WasmModuleTag", "WasmMemoryTag", "InMemoryOffscreenCanvasTag", "InMemoryMessagePortTag")}

# ArrayBufferViewSubtag
VIEW_SUBTAGS = ("DataView", "Int8Array", "Uint8Array", "Uint8ClampedArray", "Int16Array", "Uint16Array",
                "Int32Array", "Uint32Array", "Float32Array", "Float64Array", "BigInt64Array", "BigUint64Array",
                "Float16Array")
ERROR_TYPES = ("Error", "EvalError", "RangeError", "ReferenceError", "SyntaxError", "TypeError", "URIError")
PREDEFINED_COLOR_SPACES = {0: "srgb", 1: "display-p3", 2: "srgb-linear", 3: "display-p3-linear",
                           4: "rec2100-hlg", 5: "rec2100-pq", 6: "rec2100-linear"}
PIXEL_FORMATS = {0: ("rgba-unorm8", 4), 1: ("rgba-float16", 8)}
# ColorSpaceTag (ImageBitmap)
COLOR_SPACES = {0: "sRGB", 1: "linear sRGB", 2: "Display P3", 3: "CGColorSpace name", 4: "CGColorSpace property list",
                5: "linear Display P3"}
_BITMAP_FLAGS = ((1, "originClean"), (2, "premultiplyAlpha"), (4, "forciblyPremultiplyAlpha"),
                 (8, "bufferAlphaUnpremultiplied"))
FILE_SYSTEM_HANDLE_KINDS = ("FileSystemFileHandle", "FileSystemDirectoryHandle")

# Crypto keys
CURRENT_KEY_FORMAT_VERSION = 1
KEY_CLASSES = ("HMAC", "AES", "RSA", "EC", "Raw", "OKP")
KEY_USAGES = ("encrypt", "decrypt", "sign", "verify", "deriveKey", "deriveBits", "wrapKey", "unwrapKey",
              "encapsulateKey", "encapsulateBits", "decapsulateKey", "decapsulateBits")
# CryptoAlgorithmIdentifierTag -> (identifier, the WebCrypto algorithm name)
ALGORITHMS = {
    0: ("RSAES_PKCS1_v1_5", "RSAES-PKCS1-v1_5"), 1: ("RSASSA_PKCS1_v1_5", "RSASSA-PKCS1-v1_5"),
    2: ("RSA_PSS", "RSA-PSS"), 3: ("RSA_OAEP", "RSA-OAEP"), 4: ("ECDSA", "ECDSA"), 5: ("ECDH", "ECDH"),
    6: ("AES_CTR", "AES-CTR"), 7: ("AES_CBC", "AES-CBC"), 9: ("AES_GCM", "AES-GCM"), 10: ("AES_CFB", "AES-CFB-8"),
    11: ("AES_KW", "AES-KW"), 12: ("HMAC", "HMAC"), 14: ("SHA_1", "SHA-1"), 15: ("DEPRECATED_SHA_224", "SHA-224"),
    16: ("SHA_256", "SHA-256"), 17: ("SHA_384", "SHA-384"), 18: ("SHA_512", "SHA-512"), 20: ("HKDF", "HKDF"),
    21: ("PBKDF2", "PBKDF2"), 22: ("ED25519", "Ed25519"), 23: ("X25519", "X25519"),
}
_AES = {6, 7, 9, 10, 11}
_EC = {4, 5}
_OKP = {22, 23}
OKP_CURVES = ("X25519", "Ed25519")
# usages that make an OKP key private (SerializedScriptValue.cpp readOKPKey)
_OKP_PRIVATE_USAGES = {"sign", "deriveKey", "deriveBits"}
APPLE_WRAPPED_KEY_FIELDS = ("version", "wrappedKEK", "encryptedKey", "tag")


@dataclass
class WKResult:
    """A decoded value: the value tree, the version word as stored, facts,
    statuses."""

    value: JSValue
    major: int | None = None
    minor: int | None = None
    facts: dict[str, Any] = field(default_factory=dict)
    statuses: list[Status] = field(default_factory=list)


def _tag_name(tag: int) -> str:
    return TAGS.get(tag, f"0x{tag:02x}")


def _unsupported(tag: int, off: int, reason: str) -> DecodeError:
    return DecodeError(Status("decode.unsupported_tag", {
        "format": FORMAT, "tag": tag, "name": _tag_name(tag), "offset": off, "reason": reason}))


def _bad(what: str, off: int) -> DecodeError:
    return invalid(FORMAT, what, off)


def version_text(major: int, minor: int) -> str:
    return f"{major}.{minor}" if minor else str(major)


def version_valid(major: int, minor: int) -> bool:
    if major > CURRENT_MAJOR_VERSION:
        return False
    if major == 12:
        return minor <= 1
    return minor == 0


class WKDecoder:
    def __init__(self, data: bytes, major: int = 0xFFFFFFFF, minor: int = 0, base: int = 0) -> None:
        self.data = data
        self.pos = 0
        self.base = base  # offset of data in the bytes the caller decodes (inner crypto key)
        self.major = major
        self.minor = minor
        self.strings: list[str] = []  # the constant pool
        self.objects: list[JSValue] = []  # the object pool
        self.image_data: list[JSValue] = []  # the image data pool
        self.stack: list[JSValue] = []

    # -- primitives -----------------------------------------------------------------

    def _off(self) -> int:
        return self.base + self.pos

    def take(self, n: int) -> bytes:
        if n < 0 or self.pos + n > len(self.data):
            raise truncated(self._off(), n)
        out = self.data[self.pos:self.pos + n]
        self.pos += n
        return out

    def u8(self) -> int:
        return self.take(1)[0]

    def u32(self) -> int:
        return int(struct.unpack("<I", self.take(4))[0])

    def i32(self) -> int:
        return int(struct.unpack("<i", self.take(4))[0])

    def u64(self) -> int:
        return int(struct.unpack("<Q", self.take(8))[0])

    def double(self) -> float:
        v = float(struct.unpack("<d", self.take(8))[0])
        return math.nan if math.isnan(v) else v  # purifyNaN

    def boolean(self) -> bool:
        off = self._off()
        v = self.u8() if self.major >= 14 else self.i32()
        if v not in (0, 1):
            raise _bad("boolean", off)
        return bool(v)

    def length(self) -> int:
        """A buffer or view length: uint32 before version 10, uint64 from 10."""
        return self.u32() if self.major < 10 else self.u64()

    def pool_index(self, pool_size: int) -> int:
        if pool_size <= 0xFF:
            return self.u8()
        if pool_size <= 0xFFFF:
            return int(struct.unpack("<H", self.take(2))[0])
        return self.u32()

    def string_data(self, allow_terminator: bool = False) -> str | None:
        """readStringData: a new string (added to the pool), a pool index, or
        -- where a member list may end -- the terminator (None)."""
        off = self._off()
        n = self.u32()
        if n == TERMINATOR:
            if allow_terminator:
                return None
            raise _bad("string_terminator", off)
        if n == STRING_POOL_TAG:
            i_off = self._off()
            index = self.pool_index(len(self.strings))
            if index >= len(self.strings):
                raise DecodeError(Status("decode.invalid_reference", {
                    "format": f"{FORMAT} string pool", "id": index, "offset": i_off}))
            return self.strings[index]
        if n == SHARED_STRING_TAG:
            raise DecodeError(Status("decode.unsupported_tag", {
                "format": FORMAT, "tag": f"0x{SHARED_STRING_TAG:08x}", "name": "SharedStringTag", "offset": off,
                "reason": "same_process_only"}))
        if n & STRING_8BIT_FLAG:
            text = self.take(n & ~STRING_8BIT_FLAG).decode("latin-1")
        else:
            text = self.take(2 * n).decode("utf-16-le", errors="surrogatepass")
        self.strings.append(text)
        return text

    def string(self) -> str:
        s = self.string_data()
        assert s is not None
        return s

    def nullable_string(self) -> str | None:
        if self.boolean():
            return None
        return self.string()

    def bytes32(self) -> bytes:
        """read(Vector<uint8_t>): uint32 length, bytes."""
        return self.take(self.u32())

    # -- entry ----------------------------------------------------------------------

    def decode(self, read_as: tuple[int, int] | None = None) -> WKResult:
        """The value after the version word; *read_as*: take the stored
        version as this (major, minor) instead (the retry)."""
        res = WKResult(JSValue("undecoded"))
        try:
            if not self.data:
                raise truncated(0, 4)
            version = self.u32()
            major, minor = version & 0xFFFFFF, version >> 24
            res.facts["version"] = version_text(major, minor)
            if read_as is None and not version_valid(major, minor):
                res.major, res.minor = major, minor
                raise DecodeError(Status("decode.version_unsupported", {
                    "format": FORMAT, "version": version_text(major, minor),
                    "supported": f"1-{CURRENT_MAJOR_VERSION} (12.1)"}))
            self.major, self.minor = read_as if read_as is not None else (major, minor)
            res.major, res.minor = self.major, self.minor
            res.value = self.value()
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

    def _pool(self, node: JSValue) -> JSValue:
        node.id = len(self.objects)
        self.objects.append(node)
        return node

    # -- the walker -----------------------------------------------------------------

    def value(self) -> JSValue:
        off = self._off()
        tag = self.u8()
        if tag == _T["ArrayTag"]:
            return self._array(off)
        if tag == _T["ObjectTag"]:
            node = self._pool(JSValue("Object", props=[], offset=off, wire="ObjectTag"))
            self.stack.append(node)
            self._named_members(node)
            self.stack.pop()
            return node
        if tag in (_T["MapObjectTag"], _T["SetObjectTag"]):
            return self._collection(tag, off)
        return self.terminal(tag, off)

    def _array(self, off: int) -> JSValue:
        node = self._pool(JSValue("Array", attrs={"length": self.u32()}, items=[], props=[], offset=off,
                                  wire="ArrayTag"))
        assert node.items is not None
        self.stack.append(node)
        second_word = self.major >= 15 or (self.major == 12 and self.minor == 1)
        while True:
            index = self.u32()
            if second_word:
                if index == TERMINATOR:
                    # end of the indexed members: a second word says what follows
                    index = self.u32()
                    if index == TERMINATOR:
                        break
                    if index == NON_INDEX_PROPERTIES:
                        self._named_members(node)
                        break
            elif index == TERMINATOR:
                break
            elif index == NON_INDEX_PROPERTIES:
                self._named_members(node)
                break
            node.items.append((index, self.value()))
        self.stack.pop()
        return node

    def _named_members(self, node: JSValue) -> None:
        if node.props is None:
            node.props = []
        while True:
            name = self.string_data(allow_terminator=True)
            if name is None:
                return
            node.props.append((name, self.value()))

    def _collection(self, tag: int, off: int) -> JSValue:
        is_map = tag == _T["MapObjectTag"]
        end_tag = _T["NonMapPropertiesTag"] if is_map else _T["NonSetPropertiesTag"]
        node = self._pool(JSValue("Map", entries=[], offset=off, wire="MapObjectTag") if is_map
                          else JSValue("Set", elements=[], offset=off, wire="SetObjectTag"))
        self.stack.append(node)
        while True:
            if self.pos < len(self.data) and self.data[self.pos] == end_tag:
                self.pos += 1
                self._named_members(node)
                break
            if is_map:
                key = self.value()
                assert node.entries is not None
                node.entries.append((key, self.value()))
            else:
                assert node.elements is not None
                node.elements.append(self.value())
        if not node.props:
            node.props = None
        self.stack.pop()
        return node

    # -- terminals ------------------------------------------------------------------

    def terminal(self, tag: int, off: int) -> JSValue:  # noqa: PLR0911, PLR0912 -- one branch per tag
        name = TAGS.get(tag)

        def prim(kind: str, value: object = None) -> JSValue:
            return JSValue(kind, value, offset=off, wire=name)

        if tag == _T["UndefinedTag"]:
            return prim("undefined")
        if tag == _T["NullTag"]:
            return prim("null")
        if tag == _T["IntTag"]:
            return prim("number", float(self.i32()))
        if tag in (_T["ZeroTag"], _T["OneTag"]):
            return prim("number", 0.0 if tag == _T["ZeroTag"] else 1.0)
        if tag in (_T["FalseTag"], _T["TrueTag"]):
            return prim("boolean", tag == _T["TrueTag"])
        if tag == _T["DoubleTag"]:
            return prim("number", self.double())
        if tag == _T["StringTag"]:
            return prim("string", self.string())
        if tag == _T["EmptyStringTag"]:
            return prim("string", "")
        if tag == _T["BigIntTag"]:
            return prim("bigint", self._bigint())
        if tag == _T["DateTag"]:
            ms = self.double()
            node = prim("Date", ms)
            iso, st = js_ms_to_iso(ms)
            if iso is not None:
                node.attrs["iso"] = iso
            node.status = st
            return node
        if tag == _T["RegExpTag"]:
            node = prim("RegExp")
            node.attrs["source"] = self.string()
            node.attrs["flags"] = self.string()
            return node
        if tag == _T["NumberObjectTag"]:
            return self._pool(prim("Number", self.double()))
        if tag == _T["StringObjectTag"]:
            return self._pool(prim("String", self.string()))
        if tag == _T["EmptyStringObjectTag"]:
            return self._pool(prim("String", ""))
        if tag in (_T["TrueObjectTag"], _T["FalseObjectTag"]):
            return self._pool(prim("Boolean", tag == _T["TrueObjectTag"]))
        if tag == _T["BigIntObjectTag"]:
            return self._pool(prim("BigInt", self._bigint()))
        if tag == _T["ErrorInstanceTag"]:
            return self._error(off)
        if tag in (_T["ArrayBufferTag"], _T["ResizableArrayBufferTag"]):
            return self._pool(self._array_buffer(tag, off))
        if tag == _T["ArrayBufferViewTag"]:
            return self._view(off)
        if tag == _T["ObjectReferenceTag"]:
            index = self.pool_index(len(self.objects))
            if index >= len(self.objects):
                raise DecodeError(Status("decode.invalid_reference", {"format": FORMAT, "id": index, "offset": off}))
            return JSValue("ref", attrs={"id": index}, target=self.objects[index], offset=off, wire=name)
        if tag in _TRANSFER_ONLY:
            raise _unsupported(tag, off, "transfer_only")
        if tag in _SAME_PROCESS_ONLY:
            raise _unsupported(tag, off, "same_process_only")
        if tag in (_T["NonMapPropertiesTag"], _T["NonSetPropertiesTag"], _T["ErrorTag"]):
            raise _bad(f"tag_out_of_place:{name}", off)
        if name is None:
            raise DecodeError(Status("decode.unknown_tag", {"format": FORMAT, "tag": tag, "offset": off}))
        return self._dom(tag, off)

    def _bigint(self) -> int:
        sign = self.u8()
        count = self.u32()
        magnitude = int.from_bytes(self.take(8 * count), "little")  # uint64 elements, least significant first
        return -magnitude if sign else magnitude

    def _error(self, off: int) -> JSValue:
        t_off = self._off()
        error_type = self.u8()
        if error_type >= len(ERROR_TYPES):
            raise _bad("error_type", t_off)
        node = JSValue("Error", offset=off, wire="ErrorInstanceTag")
        node.attrs["name"] = ERROR_TYPES[error_type]
        message = self.nullable_string()
        if message is not None:
            node.attrs["message"] = message
        node.attrs["line"] = self.u32()
        node.attrs["column"] = self.u32()
        node.attrs["sourceURL"] = self.nullable_string()
        node.attrs["stack"] = self.nullable_string()
        cause = self.nullable_string()
        if cause is not None:
            # the writer stores the cause as its string conversion
            node.attrs["cause"] = JSValue("string", cause, wire="ErrorInstanceTag/cause")
        return node

    def _array_buffer(self, tag: int, off: int) -> JSValue:
        node = JSValue("ArrayBuffer", offset=off, wire=TAGS[tag])
        if tag == _T["ArrayBufferTag"]:
            node.value = self.take(self.length())
            return node
        n = self.u64()
        max_n = self.u64()
        if n > max_n:
            raise _bad("resizable_buffer_length", off)
        node.attrs.update({"resizable": True, "maxByteLength": max_n})
        node.value = self.take(n)
        return node

    def _view(self, off: int) -> JSValue:
        s_off = self._off()
        subtag = self.u8()
        byte_offset = self.length()
        byte_length = self.length()
        b_off = self._off()
        b_tag = self.u8()
        if b_tag not in (_T["ArrayBufferTag"], _T["ResizableArrayBufferTag"], _T["ObjectReferenceTag"],
                         _T["SharedArrayBufferTag"]):
            raise _bad("array_buffer_view_buffer", b_off)
        buffer = self.terminal(b_tag, b_off)
        target = buffer.resolved()
        if target.kind != "ArrayBuffer":
            raise _bad("array_buffer_view_buffer", b_off)
        if subtag >= len(VIEW_SUBTAGS):
            raise _bad("array_buffer_view_subtag", s_off)
        kind = VIEW_SUBTAGS[subtag]
        size = 1 if kind == "DataView" else ELEMENT_SIZE[kind]
        buf_len = len(target.value or b"")
        node = JSValue(kind, buffer=buffer, offset=off, wire="ArrayBufferViewTag")
        node.attrs["byteOffset"] = byte_offset
        if self.major >= 10 and byte_length == AUTO_LENGTH:
            if not target.attrs.get("resizable"):
                raise _bad("array_buffer_view_auto_length", off)
            node.attrs["lengthTracking"] = True
            byte_length = (buf_len - byte_offset) // size * size if byte_offset <= buf_len else -1
        if byte_length < 0 or byte_length % size or byte_offset % size or byte_offset + byte_length > buf_len:
            raise _bad("array_buffer_view_range", off)
        node.attrs["byteLength"] = byte_length
        if kind != "DataView":
            node.attrs["length"] = byte_length // size
        return self._pool(node)

    # -- DOM objects ----------------------------------------------------------------

    def _file(self, off: int) -> JSValue:
        node = JSValue("File", offset=off, wire="FileTag")
        node.attrs["filePath"] = self.string()
        node.attrs["url"] = self.string()
        node.attrs["type"] = self.string()
        node.attrs["name"] = self.string()
        if self.major > 6:
            ms = self.double()
            # negative: no date (readFile); File gets the value as int64
            if ms >= 0 and math.isfinite(ms):
                node.attrs["lastModified"] = int(ms) if ms == int(ms) else ms
                iso, st = js_ms_to_iso(ms)
                node.attrs["lastModifiedIso"] = iso if iso is not None else st
            else:
                node.attrs["lastModified"] = None
                node.attrs["lastModifiedStored"] = ms
        return node

    def _dom(self, tag: int, off: int) -> JSValue:  # noqa: PLR0912, PLR0915 -- one branch per tag
        name = TAGS[tag]
        node = JSValue("Object", offset=off, wire=name)
        if tag == _T["FileTag"]:
            return self._file(off)
        if tag == _T["FileListTag"]:
            node.kind = "FileList"
            count = self.u32()
            node.elements = []
            for _ in range(count):
                node.elements.append(self._file(self._off()))
            return node
        if tag == _T["ImageDataTag"]:
            return self._image_data(node, off)
        if tag == _T["BlobTag"]:
            node.kind = "Blob"
            node.attrs["url"] = self.string()
            node.attrs["type"] = self.string()
            node.attrs["size"] = self.u64()
            if self.major >= 11:
                node.attrs["memoryCost"] = self.u64()
            return node
        if tag == _T["CryptoKeyTag"]:
            node.kind = "CryptoKey"
            self._crypto_key(node)
            return node
        if tag in (_T["DOMPointReadOnlyTag"], _T["DOMPointTag"], _T["DOMRectReadOnlyTag"], _T["DOMRectTag"]):
            node.kind = name[:-3]
            node.attrs["values"] = [self.double() for _ in range(4)]
            return node
        if tag == _T["DOMQuadTag"]:
            node.kind = "DOMQuad"
            node.elements = [JSValue("DOMPoint", attrs={"values": [self.double() for _ in range(4)]})
                             for _ in range(4)]
            return node
        if tag in (_T["DOMMatrixReadOnlyTag"], _T["DOMMatrixTag"]):
            node.kind = name[:-3]
            is_2d = self.u8() != 0  # always one byte
            if is_2d:
                m = [self.double() for _ in range(6)]  # m11 m12 m21 m22 m41 m42
                node.attrs.update({"is2D": True, "values": [m[0], m[1], 0.0, 0.0, m[2], m[3], 0.0, 0.0,
                                                            0.0, 0.0, 1.0, 0.0, m[4], m[5], 0.0, 1.0]})
            else:
                node.attrs.update({"is2D": False, "values": [self.double() for _ in range(16)]})
            return node
        if tag == _T["RTCCertificateTag"]:
            node.kind = "RTCCertificate"
            expires = self.double()
            iso, st = js_ms_to_iso(expires)
            node.attrs.update({"expires": expires, "expiresIso": iso if iso is not None else st,
                               "certificate": self.string(), "origin": self.string(),
                               "keyedMaterial": self.string()})
            count = self.u32()
            node.attrs["fingerprints"] = [{"algorithm": self.string(), "value": self.string()} for _ in range(count)]
            return node
        if tag == _T["ImageBitmapTag"]:
            return self._image_bitmap(node)
        if tag in (_T["DOMExceptionTag"], _T["QuotaExceededErrorTag"]):
            quota = tag == _T["QuotaExceededErrorTag"]
            node.kind = "QuotaExceededError" if quota else "DOMException"
            node.attrs["message"] = self.string()
            node.attrs["name"] = self.string()
            if self.major >= 16:
                node.attrs["line"] = self.u32()
                node.attrs["column"] = self.u32()
                node.attrs["sourceURL"] = self.nullable_string()
                node.attrs["stack"] = self.nullable_string()
            if quota:
                q, rq = self.double(), self.double()
                node.attrs["quota"] = None if math.isnan(q) else q
                node.attrs["requested"] = None if math.isnan(rq) else rq
            return node
        if tag == _T["FileSystemHandleTag"]:
            k_off = self._off()
            kind = self.u8()
            if kind >= len(FILE_SYSTEM_HANDLE_KINDS):
                raise _bad("file_system_handle_kind", k_off)
            node.kind = FILE_SYSTEM_HANDLE_KINDS[kind]
            node.attrs["name"] = self.string()
            node.attrs["globalIdentifier"] = self.take(16)
            node.attrs["origin"] = self.string()
            return node
        raise _unsupported(tag, off, "transfer_only")  # pragma: no cover -- every other tag is handled above

    def _image_data(self, node: JSValue, off: int) -> JSValue:
        node.kind = "ImageData"
        width = self.u32()
        if width == IMAGE_DATA_POOL_TAG:
            i_off = self._off()
            index = self.pool_index(len(self.image_data))
            if index >= len(self.image_data):
                raise DecodeError(Status("decode.invalid_reference", {
                    "format": f"{FORMAT} image data pool", "id": index, "offset": i_off}))
            return JSValue("ref", attrs={"id": self.image_data[index].id}, target=self.image_data[index],
                           offset=off, wire="ImageDataTag")
        height = self.u32()
        n = self.u32()
        pixels = self.take(n)
        node.attrs.update({"width": width, "height": height, "colorSpace": "srgb"})
        if self.major > 7:
            c_off = self._off()
            cs = self.u8()
            if cs not in PREDEFINED_COLOR_SPACES:
                raise _bad("image_data_color_space", c_off)
            node.attrs["colorSpace"] = PREDEFINED_COLOR_SPACES[cs]
        bytes_per_pixel = 4
        if self.major >= 17:
            p_off = self._off()
            pf = self.u8()
            if pf not in PIXEL_FORMATS:
                raise _bad("image_data_pixel_format", p_off)
            node.attrs["pixelFormat"], bytes_per_pixel = PIXEL_FORMATS[pf]
        if n and width * height * bytes_per_pixel != n:
            raise _bad("image_data_length", off)
        node.attrs["data"] = pixels
        node.id = None
        self.image_data.append(node)
        return node

    def _image_bitmap(self, node: JSValue) -> JSValue:
        node.kind = "ImageBitmap"
        flags = self.u8()
        node.attrs["width"] = self.i32()  # logical size
        node.attrs["height"] = self.i32()
        node.attrs["resolutionScale"] = self.double()
        node.attrs["flags"] = flags
        for bit, flag in _BITMAP_FLAGS:
            node.attrs[flag] = bool(flags & bit)
        node.attrs["colorSpace"] = "sRGB"
        if self.major > 8:
            c_off = self._off()
            cs = self.u8()
            if cs not in COLOR_SPACES:
                raise _bad("image_bitmap_color_space", c_off)
            node.attrs["colorSpace"] = COLOR_SPACES[cs]
            if cs in (3, 4):  # Apple: a CGColorSpace name (UTF-8) or property list
                node.attrs["colorSpaceData"] = self.bytes32()
        node.attrs["pixels"] = self.bytes32()
        if not flags & 1:
            # the reader refuses a bitmap that isn't origin-clean
            node.status = Status("decode.invalid", {"format": FORMAT, "what": "image_bitmap_not_origin_clean",
                                                    "offset": node.offset})
        return node

    # -- crypto keys ----------------------------------------------------------------

    def _crypto_key(self, node: JSValue) -> None:
        start = self._off()
        wrapped = self.bytes32()
        if wrapped[:6] == b"bplist":
            node.attrs["wrapping"] = "Apple (key encrypted with a key-encryption key from the keychain)"
            try:
                fields = plistlib.loads(wrapped, fmt=plistlib.FMT_BINARY)
            except Exception as exc:  # noqa: BLE001 -- shown as a status
                node.attrs["wrapped"] = wrapped
                node.status = Status("decode.invalid", {"format": f"{FORMAT} CryptoKey", "what":
                                                        f"wrapped_key_plist: {exc}", "offset": start})
                return
            if isinstance(fields, dict):
                node.attrs["wrappedFields"] = {k: fields.get(k) for k in APPLE_WRAPPED_KEY_FIELDS if k in fields}
                extra = sorted(k for k in fields if k not in APPLE_WRAPPED_KEY_FIELDS)
                if extra:
                    node.attrs["wrappedOtherFields"] = {k: fields[k] for k in extra}
            else:
                node.attrs["wrapped"] = wrapped
            node.status = Status("webkit.crypto_key_wrapped")
            return
        node.attrs["wrapping"] = "none (stored unwrapped)"
        # A second deserializer reads the key: its own version word (which
        # decides the boolean width) and its own pools.
        inner = WKDecoder(wrapped, base=start + 4)
        version = inner.u32()
        inner.major, inner.minor = version & 0xFFFFFF, version >> 24
        node.attrs["keySerializationVersion"] = version_text(inner.major, inner.minor)
        node.attrs.update(inner.read_crypto_key())

    def _algorithm(self) -> tuple[int, str, str]:
        off = self._off()
        tag = self.u8()
        if tag not in ALGORITHMS:
            raise _bad("crypto_algorithm", off)
        return (tag, *ALGORITHMS[tag])

    def _asymmetric_type(self) -> str:
        off = self._off()
        t = self.u8()
        if t > 1:
            raise _bad("crypto_key_type", off)
        return "private" if t else "public"

    def read_crypto_key(self) -> dict[str, Any]:  # noqa: PLR0915 -- one branch per key class
        out: dict[str, Any] = {}
        off = self._off()
        version = self.u32()
        if version > CURRENT_KEY_FORMAT_VERSION:
            raise DecodeError(Status("decode.version_unsupported", {
                "format": f"{FORMAT} CryptoKey", "version": version, "supported": "0-1"}))
        out["keyFormatVersion"] = version
        out["extractable"] = self.boolean()
        usages = []
        for _ in range(self.u32()):
            u_off = self._off()
            u = self.u8()
            if u >= len(KEY_USAGES):
                raise _bad("crypto_key_usage", u_off)
            usages.append(KEY_USAGES[u])
        out["usages"] = usages
        c_off = self._off()
        key_class = self.u8()
        if key_class >= len(KEY_CLASSES):
            raise _bad("crypto_key_class", c_off)
        cls = KEY_CLASSES[key_class]
        out["keyClass"] = cls
        algorithm: dict[str, Any] = {}
        if cls == "HMAC":
            out["type"] = "secret"
            out["keyData"] = self.bytes32()
            _, hash_id, hash_name = self._algorithm()
            algorithm = {"name": "HMAC", "hash": hash_name, "length": 8 * len(out["keyData"])}
            out["hashId"] = hash_id
        elif cls == "AES":
            tag, ident, js_name = self._algorithm()
            if tag not in _AES:
                raise _bad(f"crypto_aes_algorithm:{ident}", off)
            out["type"] = "secret"
            out["keyData"] = self.bytes32()
            algorithm = {"name": js_name, "length": 8 * len(out["keyData"])}
        elif cls == "RSA":
            _, ident, js_name = self._algorithm()
            restricted = self.boolean()
            out["isRestrictedToHash"] = restricted
            hash_name = None
            if restricted:
                _, _, hash_name = self._algorithm()
            out["type"] = self._asymmetric_type()
            out["modulus"] = self.bytes32()
            out["exponent"] = self.bytes32()
            algorithm = {"name": js_name, "modulusLength": int.from_bytes(out["modulus"], "big").bit_length(),
                         "publicExponent": out["exponent"]}
            if hash_name is not None:
                algorithm["hash"] = hash_name
            if out["type"] == "private":
                out["privateExponent"] = self.bytes32()
                p_off = self._off()
                prime_count = self.u32()
                out["primeCount"] = prime_count
                if prime_count == 1:
                    raise _bad("rsa_prime_count", p_off)
                if prime_count:
                    primes = [{"factor": self.bytes32(), "crtExponent": self.bytes32()}]
                    for _ in range(1, prime_count):
                        primes.append({"factor": self.bytes32(), "crtExponent": self.bytes32(),
                                       "crtCoefficient": self.bytes32()})
                    out["primes"] = primes
        elif cls == "EC":
            tag, ident, js_name = self._algorithm()
            if tag not in _EC:
                raise _bad(f"crypto_ec_algorithm:{ident}", off)
            curve = self.string()
            out["type"] = self._asymmetric_type()
            out["keyData"] = self.bytes32()  # raw point (public) / PKCS#8 (private)
            out["keyDataFormat"] = "pkcs8" if out["type"] == "private" else "raw"
            algorithm = {"name": js_name, "namedCurve": curve}
        elif cls == "Raw":
            _, ident, js_name = self._algorithm()
            out["type"] = "secret"
            out["keyData"] = self.bytes32()
            algorithm = {"name": js_name}
        else:  # OKP
            tag, ident, js_name = self._algorithm()
            if tag not in _OKP:
                raise _bad(f"crypto_okp_algorithm:{ident}", off)
            k_off = self._off()
            curve_tag = self.u8()
            if curve_tag >= len(OKP_CURVES):
                raise _bad("crypto_okp_curve", k_off)
            out["namedCurve"] = OKP_CURVES[curve_tag]
            out["keyData"] = self.bytes32()
            # not stored: the reader takes it from the usages
            out["type"] = "private" if _OKP_PRIVATE_USAGES & set(usages) else "public"
            out["typeFromUsages"] = True
            algorithm = {"name": js_name}
        out["algorithm"] = algorithm
        if self.pos < len(self.data):
            out["keyTrailingBytes"] = len(self.data) - self.pos
        return out


def decode_ssv(data: bytes) -> WKResult:
    """A WebKit SerializedScriptValue (Records.value) to a JS value tree.
    A value that fails as version 12.0 or 14.0 is read again as 12.1 / 15,
    as WebKit does; facts["versionRetry"] says so."""
    data = bytes(data)
    res = WKDecoder(data).decode()

    def failed(r: WKResult) -> bool:  # bytes left over don't make the reader fail
        return any(s.code != "decode.trailing_bytes" for s in r.statuses)

    stored = (res.major or 0, res.minor or 0)
    retry_as = {(12, 0): (12, 1), (14, 0): (15, 0)}.get(stored)
    if retry_as is not None and failed(res):
        second = WKDecoder(data).decode(read_as=retry_as)
        retry = {"stored": version_text(*stored), "readAs": version_text(*retry_as)}
        if not failed(second):
            second.facts["versionRetry"] = retry
            return second
        res.facts["versionRetry"] = {**retry, "result": "failed too"}
    return res
