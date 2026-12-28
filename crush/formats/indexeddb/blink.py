# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Blink SerializedScriptValue: envelope, trailer, host objects, and the
IndexedDB value wrapping around it.

Sources (chromium/chromium at commit 233df1df13641b359455682a695d477d97c282ee,
2026-12-27):
    third_party/blink/renderer/bindings/core/v8/serialization/
        serialization_tag.h, v8_script_value_serializer.cc,
        v8_script_value_deserializer.cc, trailer_reader.cc,
        serialized_params.h, serialized_script_value.h
        (kWireFormatVersion = 21)
    third_party/blink/renderer/bindings/modules/v8/serialization/
        v8_script_value_serializer_for_modules.cc,
        v8_script_value_deserializer_for_modules.cc, web_crypto_sub_tags.h
    third_party/blink/renderer/modules/indexeddb/idb_value_wrapping.cc

Envelope (ReadVersionEnvelope): 0xFF + varint Blink version; from version 16
the V8 header follows separately; from 21 a kTrailerOffsetTag (0xFE) with a
big-endian u64 offset and u32 size of the trailer (kTrailerRequiresInterfacesTag
0xA0 + big-endian u32 count + that many tag bytes). Below 16 Blink and V8
share the version in a single envelope. Blink versions above 21 get
decode.version_unsupported.

IndexedDB wrapping (idb_value_wrapping.cc), a "pseudo version" 0x11 that no
real SSV uses:
    FF 11 01 varint(size) varint(index): the value is in external object
        #index of the record (a blob file), size bytes long.
    FF 11 02 <raw Snappy>: the SSV, Snappy-compressed in one block.

Host objects (serialization_tag.h), by what the writer stores in IndexedDB:
    decoded: kBlobIndexTag i, kFileIndexTag e, kFileListIndexTag L (their
        index points into the record's external objects); inline kBlobTag b,
        kFileTag f, kFileListTag l (version-gated as the deserializer reads
        them); kImageDataTag #, kImageBitmapTag g; kDOMPointTag Q,
        kDOMPointReadOnlyTag W, kDOMRectTag E, kDOMRectReadOnlyTag R,
        kDOMQuadTag T, kDOMMatrixTag Y, kDOMMatrixReadOnlyTag U,
        kDOMMatrix2DTag I, kDOMMatrix2DReadOnlyTag O; kDOMExceptionTag x,
        kQuotaExceededErrorTag q, kToolExecutionErrorTag X (with its cause
        value), kWebTransportErrorTag P; kCryptoKeyTag K (sub-tags 1, 2, 4,
        5, 6, 7, 8, 9; algorithm ids 1-3, 5-26); kDOMFileSystemTag d;
        kFileSystemFileHandleTag n, kFileSystemDirectoryHandleTag N;
        kRTCCertificateTag k.
    decode.unsupported_tag reason transfer_only (the writer refuses them for
        storage or writes them only for postMessage): M h G J H r m w s A V
        p a v y z c D S C, and the Shape Detection tags B F t used behind a
        flag in M71-M81.
    any other byte: decode.unknown_tag.

API: decode_ssv(data, snappy=...) -> SSVResult; decode_idb_value(...) for a
value as IndexedDB stores it.
"""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from crush.formats.indexeddb.dates import js_ms_to_iso
from crush.formats.indexeddb.jsvalue import JSValue
from crush.formats.indexeddb.reader import Reader
from crush.formats.indexeddb.status import DecodeError, Status, invalid
from crush.formats.indexeddb.v8 import V8Decoder

FORMAT = "Blink SerializedScriptValue"
WIRE_FORMAT_VERSION = 21
MIN_VERSION_SEPARATE_ENVELOPE = 16
MIN_VERSION_TRAILER = 21
TRAILER_OFFSET_TAG = 0xFE
TRAILER_REQUIRES_INTERFACES_TAG = 0xA0
REQUIRES_PROCESSING_PSEUDO_VERSION = 0x11
REPLACE_WITH_BLOB = 0x01
COMPRESSED_WITH_SNAPPY = 0x02

Decompressor = Callable[[bytes], bytes]

TAGS: dict[int, str] = {
    ord("M"): "kMessagePortTag", ord("h"): "kMojoHandleTag", ord("b"): "kBlobTag",
    ord("i"): "kBlobIndexTag", ord("f"): "kFileTag", ord("e"): "kFileIndexTag",
    ord("d"): "kDOMFileSystemTag", ord("n"): "kFileSystemFileHandleTag",
    ord("N"): "kFileSystemDirectoryHandleTag", ord("l"): "kFileListTag",
    ord("L"): "kFileListIndexTag", ord("#"): "kImageDataTag", ord("g"): "kImageBitmapTag",
    ord("G"): "kImageBitmapTransferTag", ord("J"): "kElementImageTransferTag",
    ord("H"): "kOffscreenCanvasTransferTag", ord("r"): "kReadableStreamTransferTag",
    ord("m"): "kTransformStreamTransferTag", ord("w"): "kWritableStreamTransferTag",
    ord("s"): "kMediaStreamTrack", ord("Q"): "kDOMPointTag", ord("W"): "kDOMPointReadOnlyTag",
    ord("E"): "kDOMRectTag", ord("R"): "kDOMRectReadOnlyTag", ord("T"): "kDOMQuadTag",
    ord("Y"): "kDOMMatrixTag", ord("U"): "kDOMMatrixReadOnlyTag", ord("I"): "kDOMMatrix2DTag",
    ord("O"): "kDOMMatrix2DReadOnlyTag", ord("K"): "kCryptoKeyTag",
    ord("k"): "kRTCCertificateTag", ord("A"): "kRTCEncodedAudioFrameTag",
    ord("V"): "kRTCEncodedVideoFrameTag", ord("p"): "kRTCDataChannel",
    ord("a"): "kAudioDataTag", ord("v"): "kVideoFrameTag", ord("y"): "kEncodedAudioChunkTag",
    ord("z"): "kEncodedVideoChunkTag", ord("c"): "kCropTargetTag", ord("D"): "kRestrictionTargetTag",
    ord("S"): "kMediaSourceHandleTag", ord("B"): "kDeprecatedDetectedBarcodeTag",
    ord("F"): "kDeprecatedDetectedFaceTag", ord("t"): "kDeprecatedDetectedTextTag",
    ord("C"): "kFencedFrameConfigTag", ord("x"): "kDOMExceptionTag",
    ord("q"): "kQuotaExceededErrorTag", ord("P"): "kWebTransportErrorTag",
    ord("X"): "kToolExecutionErrorTag",
}
_TRANSFER_ONLY = {ord(c) for c in "MhGJHrmwsAVpavyzcDSCBFt"}

# web_crypto_sub_tags.h
CRYPTO_ALGORITHMS = {
    1: "AES-CBC", 2: "HMAC", 3: "RSASSA-PKCS1-v1_5", 5: "SHA-1", 6: "SHA-256", 7: "SHA-384",
    8: "SHA-512", 9: "AES-GCM", 10: "RSA-OAEP", 11: "AES-CTR", 12: "AES-KW", 13: "RSA-PSS",
    14: "ECDSA", 15: "ECDH", 16: "HKDF", 17: "PBKDF2", 18: "Ed25519", 19: "X25519",
    20: "ChaCha20-Poly1305", 21: "ML-DSA-44", 22: "ML-DSA-65", 23: "ML-DSA-87",
    24: "ML-KEM-768", 25: "ML-KEM-1024", 26: "ML-KEM-768-X25519",
}
CRYPTO_CURVES = {1: "P-256", 2: "P-384", 3: "P-521"}
CRYPTO_KEY_TYPES = {1: "public", 2: "private", 3: "secret"}
CRYPTO_USAGES = (
    (1, "encrypt"), (2, "decrypt"), (3, "sign"), (4, "verify"), (5, "deriveKey"),
    (6, "wrapKey"), (7, "unwrapKey"), (8, "deriveBits"), (9, "encapsulateKey"),
    (10, "encapsulateBits"), (11, "decapsulateKey"), (12, "decapsulateBits"),
)
CRYPTO_SUBTAGS = {
    1: "kAesKeyTag", 2: "kHmacKeyTag", 4: "kRsaHashedKeyTag", 5: "kEcKeyTag",
    6: "kNoParamsKeyTag", 7: "kEd25519KeyTag", 8: "kX25519KeyTag", 9: "kNoParamsWithKeyTypeKeyTag",
}

# serialized_params.h
IMAGE_TAGS = {
    0: "kEndTag", 1: "kPredefinedColorSpaceTag", 2: "kCanvasPixelFormatTag",
    3: "kImageDataPixelFormatTag", 4: "kOriginCleanTag", 5: "kIsPremultipliedTag",
    6: "kCanvasOpacityModeTag", 7: "kParametricColorSpaceTag", 8: "kImageOrientationTag",
}
PREDEFINED_COLOR_SPACES = {
    0: "legacy-obsolete", 1: "srgb", 2: "rec2020", 3: "display-p3", 4: "rec2100-hlg",
    5: "rec2100-pq", 6: "srgb-linear", 7: "rec2100-linear", 8: "display-p3-linear",
}
IMAGE_DATA_PIXEL_FORMATS = {0: "rgba-unorm8", 1: "rgba-float16", 2: "rgba-float32"}
CANVAS_PIXEL_FORMATS = {0: "native8-legacy-obsolete", 1: "f16", 2: "rgba8", 3: "bgra8", 4: "rgbx8"}
OPACITY_MODES = {0: "non-opaque", 1: "opaque"}
IMAGE_ORIENTATIONS = {
    0: "top-left", 1: "top-right", 2: "bottom-right", 3: "bottom-left", 4: "left-top",
    5: "right-top", 6: "right-bottom", 7: "left-bottom",
}
PARAMETRIC_COLOR_SPACE_LENGTH = 16


@dataclass
class SSVResult:
    """A decoded Blink value. *value* is None only when the value is held
    outside (external) and wasn't passed in."""

    value: JSValue | None
    blink_version: int | None = None
    v8_version: int | None = None
    facts: dict[str, Any] = field(default_factory=dict)
    statuses: list[Status] = field(default_factory=list)
    decompressed: bytes | None = None  # the SSV after Snappy, when it was compressed
    external: tuple[int, int] | None = None  # (index, size) when stored in a blob


def _unsupported(tag: int, off: int) -> DecodeError:
    return DecodeError(Status("decode.unsupported_tag", {
        "format": FORMAT, "tag": f"0x{tag:02x}", "name": TAGS[tag], "offset": off,
        "reason": "transfer_only",
    }))


class BlinkHost:
    """The Blink host delegate: reads one host object after kHostObject."""

    def __init__(self, version: int | None) -> None:
        # None: no separate Blink envelope (before version 16) -- Blink
        # shares the version V8's header holds.
        self._own_version = version
        self.version = version or 0

    def _utf8(self, r: Reader) -> str:
        n = r.varint(32)
        return r.take(n).decode("utf-8", errors="replace")

    def read_host_object(self, dec: V8Decoder) -> JSValue:
        r = dec.r
        if self._own_version is None:
            self.version = dec.version
        off = r.pos
        tag = r.byte()
        name = TAGS.get(tag)
        if name is None:
            raise DecodeError(Status("decode.unknown_tag", {"format": FORMAT, "tag": f"0x{tag:02x}", "offset": off}))
        if tag in _TRANSFER_ONLY:
            raise _unsupported(tag, off)
        node = JSValue("Object", offset=off, wire=name)  # kind set below
        v = self.version
        if tag == ord("i"):
            if v < 6:
                raise invalid(FORMAT, "blob_index_before_v6", off)
            node.kind = "Blob"
            node.attrs["externalIndex"] = r.varint(32)
        elif tag == ord("e"):
            if v < 6:
                raise invalid(FORMAT, "file_index_before_v6", off)
            node.kind = "File"
            node.attrs["externalIndex"] = r.varint(32)
        elif tag == ord("L"):
            if v < 6:
                raise invalid(FORMAT, "file_list_index_before_v6", off)
            node.kind = "FileList"
            n = r.varint(32)
            node.elements = []
            for _ in range(n):
                f_off = r.pos
                node.elements.append(JSValue("File", attrs={"externalIndex": r.varint(32)}, offset=f_off,
                                             wire="kFileListIndexTag/index"))
        elif tag == ord("b"):
            if v < 3:
                raise invalid(FORMAT, "blob_before_v3", off)
            node.kind = "Blob"
            node.attrs.update({"uuid": self._utf8(r), "type": self._utf8(r), "size": r.varint(64)})
        elif tag == ord("f"):
            node.kind = "File"
            node.attrs.update(self._read_file(r, off))
        elif tag == ord("l"):
            node.kind = "FileList"
            n = r.varint(32)
            node.elements = [JSValue("File", attrs=self._read_file(r, r.pos), wire="kFileListTag/file")
                             for _ in range(n)]
        elif tag == ord("#"):
            node.kind = "ImageData"
            node.attrs.update(self._read_image_data(r, off))
        elif tag == ord("g"):
            node.kind = "ImageBitmap"
            node.attrs.update(self._read_image_bitmap(r, off))
        elif tag in (ord("Q"), ord("W")):
            node.kind = "DOMPoint" if tag == ord("Q") else "DOMPointReadOnly"
            node.attrs["values"] = [r.f64_le() for _ in range(4)]
        elif tag in (ord("E"), ord("R")):
            node.kind = "DOMRect" if tag == ord("E") else "DOMRectReadOnly"
            node.attrs["values"] = [r.f64_le() for _ in range(4)]
        elif tag == ord("T"):
            node.kind = "DOMQuad"
            node.elements = [JSValue("DOMPoint", attrs={"values": [r.f64_le() for _ in range(4)]})
                             for _ in range(4)]
        elif tag in (ord("Y"), ord("U")):
            node.kind = "DOMMatrix" if tag == ord("Y") else "DOMMatrixReadOnly"
            node.attrs.update({"is2D": False, "values": [r.f64_le() for _ in range(16)]})
        elif tag in (ord("I"), ord("O")):
            node.kind = "DOMMatrix" if tag == ord("I") else "DOMMatrixReadOnly"
            a, b, c, d, e, f = (r.f64_le() for _ in range(6))
            # The 2D form stores a..f; as m11..m44 (DOMMatrix 2D layout).
            node.attrs.update({"is2D": True, "values": [a, b, 0.0, 0.0, c, d, 0.0, 0.0,
                                                        0.0, 0.0, 1.0, 0.0, e, f, 0.0, 1.0]})
        elif tag == ord("x"):
            node.kind = "DOMException"
            node.attrs.update({"name": self._utf8(r), "message": self._utf8(r), "stack": self._utf8(r)})
        elif tag == ord("q"):
            node.kind = "QuotaExceededError"
            node.attrs.update({"message": self._utf8(r), "stack": self._utf8(r)})
            has_quota, quota = r.varint(32), r.f64_le()
            has_req, requested = r.varint(32), r.f64_le()
            node.attrs["quota"] = quota if has_quota else None
            node.attrs["requested"] = requested if has_req else None
        elif tag == ord("X"):
            node.kind = "ToolExecutionError"
            node.attrs.update({"message": self._utf8(r), "stack": self._utf8(r)})
            dec.push_open(node)
            node.attrs["cause"] = dec.read_value()
            dec.pop_open(node)
        elif tag == ord("P"):
            node.kind = "WebTransportError"
            fmt = r.varint(32)
            if fmt != 1:
                raise DecodeError(Status("decode.version_unsupported", {
                    "format": "WebTransportError", "version": fmt, "supported": "1"}))
            node.attrs.update({"message": self._utf8(r), "stack": self._utf8(r)})
            source = r.varint(32)
            node.attrs["source"] = {0: "stream", 1: "session"}.get(source, source)
            has_code, code = r.varint(32), r.varint(32)
            node.attrs["streamErrorCode"] = code if has_code else None
        elif tag == ord("K"):
            node.kind = "CryptoKey"
            node.attrs.update(self._read_crypto_key(r, off))
        elif tag == ord("d"):
            node.kind = "DOMFileSystem"
            node.attrs.update({"fileSystemType": r.varint(32), "name": self._utf8(r), "rootURL": self._utf8(r)})
        elif tag in (ord("n"), ord("N")):
            node.kind = "FileSystemFileHandle" if tag == ord("n") else "FileSystemDirectoryHandle"
            node.attrs.update({"name": self._utf8(r), "tokenIndex": r.varint(32)})
        elif tag == ord("k"):
            node.kind = "RTCCertificate"
            node.attrs.update({"pemPrivateKey": self._utf8(r), "pemCertificate": self._utf8(r)})
        else:  # pragma: no cover -- every TAGS entry is handled above
            raise DecodeError(Status("decode.unknown_tag", {"format": FORMAT, "tag": f"0x{tag:02x}", "offset": off}))
        return node

    def _read_file(self, r: Reader, off: int) -> dict[str, Any]:
        v = self.version
        if v < 3:
            raise invalid(FORMAT, "file_before_v3", off)
        out: dict[str, Any] = {"path": self._utf8(r)}
        if v >= 4:
            out["name"] = self._utf8(r)
            out["relativePath"] = self._utf8(r)
        out["uuid"] = self._utf8(r)
        out["type"] = self._utf8(r)
        has_snapshot = r.varint(32) if v >= 4 else 0
        if has_snapshot:
            out["size"] = r.varint(64)
            ms = r.f64_le()
            if v < 8:
                ms *= 1000  # stored in seconds before version 8
            out["lastModified"] = ms
            iso, st = js_ms_to_iso(ms)
            out["lastModifiedIso"] = iso if iso is not None else st
        if v >= 7:
            out["userVisible"] = bool(r.varint(32))
        return out

    def _read_image_tags(self, r: Reader, off: int, allowed: set[int]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        while True:
            t_off = r.pos
            t = r.varint(32)
            if t == 0:
                return out
            if t not in IMAGE_TAGS:
                raise DecodeError(Status("decode.unknown_tag", {"format": f"{FORMAT} image settings", "tag": t, "offset": t_off}))
            if t not in allowed:
                raise invalid(FORMAT, f"image_tag_not_allowed:{IMAGE_TAGS[t]}", t_off)
            if t == 1:
                raw = r.varint(32)
                out["colorSpace"] = PREDEFINED_COLOR_SPACES.get(raw, raw)
            elif t == 2:
                raw = r.varint(32)
                out["canvasPixelFormat"] = CANVAS_PIXEL_FORMATS.get(raw, raw)
            elif t == 3:
                raw = r.varint(32)
                out["pixelFormat"] = IMAGE_DATA_PIXEL_FORMATS.get(raw, raw)
            elif t == 4:
                out["originClean"] = bool(r.varint(32))
            elif t == 5:
                out["isPremultiplied"] = bool(r.varint(32))
            elif t == 6:
                raw = r.varint(32)
                out["opacityMode"] = OPACITY_MODES.get(raw, raw)
            elif t == 7:
                out["parametricColorSpace"] = [r.f64_le() for _ in range(PARAMETRIC_COLOR_SPACE_LENGTH)]
            elif t == 8:
                raw = r.varint(32)
                out["orientation"] = IMAGE_ORIENTATIONS.get(raw, raw)

    def _read_image_data(self, r: Reader, off: int) -> dict[str, Any]:
        out: dict[str, Any] = {"colorSpace": "srgb", "pixelFormat": "rgba-unorm8"}
        if self.version >= 18:
            out.update(self._read_image_tags(r, off, {1, 3}))
        out["width"] = r.varint(32)
        out["height"] = r.varint(32)
        n = r.varint(64)
        out["data"] = r.take(n)
        return out

    def _read_image_bitmap(self, r: Reader, off: int) -> dict[str, Any]:
        out: dict[str, Any] = {}
        if self.version >= 18:
            out.update(self._read_image_tags(r, off, {1, 2, 4, 5, 6, 7, 8}))
        else:
            out["originClean"] = bool(r.varint(32))
            out["isPremultiplied"] = bool(r.varint(32))
        out["width"] = r.varint(32)
        out["height"] = r.varint(32)
        n = r.varint(32)
        out["pixels"] = r.take(n)
        return out

    def _read_crypto_key(self, r: Reader, off: int) -> dict[str, Any]:
        sub = r.byte()
        name = CRYPTO_SUBTAGS.get(sub)
        if name is None:
            raise DecodeError(Status("decode.unknown_tag", {"format": f"{FORMAT} CryptoKey", "tag": sub, "offset": off}))
        out: dict[str, Any] = {"subTag": name}

        def alg(raw: int) -> str:
            if raw not in CRYPTO_ALGORITHMS:
                raise DecodeError(Status("decode.unknown_tag", {"format": f"{FORMAT} CryptoKey algorithm", "tag": raw, "offset": r.pos}))
            return CRYPTO_ALGORITHMS[raw]

        def key_type(raw: int) -> str:
            if raw not in CRYPTO_KEY_TYPES:
                raise DecodeError(Status("decode.unknown_tag", {"format": f"{FORMAT} CryptoKey type", "tag": raw, "offset": r.pos}))
            return CRYPTO_KEY_TYPES[raw]

        algorithm: dict[str, Any] = {}
        if sub == 1:  # AES: id, length in bytes
            algorithm["name"] = alg(r.varint(32))
            algorithm["length"] = r.varint(32) * 8
            out["type"] = "secret"
        elif sub == 2:  # HMAC: length in bytes, hash
            length = r.varint(32) * 8
            algorithm.update({"name": "HMAC", "length": length, "hash": alg(r.varint(32))})
            out["type"] = "secret"
        elif sub == 4:  # RSA hashed
            algorithm["name"] = alg(r.varint(32))
            out["type"] = key_type(r.varint(32))
            algorithm["modulusLength"] = r.varint(32)
            n = r.varint(32)
            algorithm["publicExponent"] = r.take(n)
            algorithm["hash"] = alg(r.varint(32))
        elif sub == 5:  # EC
            algorithm["name"] = alg(r.varint(32))
            out["type"] = key_type(r.varint(32))
            raw = r.varint(32)
            if raw not in CRYPTO_CURVES:
                raise DecodeError(Status("decode.unknown_tag", {"format": f"{FORMAT} CryptoKey curve", "tag": raw, "offset": r.pos}))
            algorithm["namedCurve"] = CRYPTO_CURVES[raw]
        elif sub in (7, 8, 9):  # Ed25519 / X25519 / no params with key type
            algorithm["name"] = alg(r.varint(32))
            out["type"] = key_type(r.varint(32))
        elif sub == 6:  # no params (HKDF, PBKDF2)
            algorithm["name"] = alg(r.varint(32))
            out["type"] = "secret"
        out["algorithm"] = algorithm
        usages_raw = r.varint(32)
        out["extractable"] = bool(usages_raw & 1)
        out["usages"] = [u for bit, u in CRYPTO_USAGES if usages_raw & (1 << bit)]
        out["usageBits"] = usages_raw
        n = r.varint(32)
        out["keyData"] = r.take(n)
        return out


def _read_envelope(data: bytes, res: SSVResult) -> int:
    """Where the V8 header starts; fills Blink version and trailer facts."""
    r = Reader(data)
    if r.peek() != 0xFF:
        return 0
    r.byte()
    version = r.varint(32)
    if version < MIN_VERSION_SEPARATE_ENVELOPE:
        return 0  # single shared envelope: V8 reads it
    if version > WIRE_FORMAT_VERSION:
        raise DecodeError(Status("decode.version_unsupported", {
            "format": FORMAT, "version": version, "supported": f"0-{WIRE_FORMAT_VERSION}"}))
    res.blink_version = version
    if version >= MIN_VERSION_TRAILER:
        t_off = r.pos
        if r.byte() != TRAILER_OFFSET_TAG:
            raise invalid(FORMAT, "trailer_offset_tag", t_off)
        trailer_offset = r.u64_be()
        trailer_size = r.u32_be()
        if trailer_offset or trailer_size:
            res.facts["trailerOffset"] = trailer_offset
            res.facts["trailerSize"] = trailer_size
            if trailer_offset < r.pos or trailer_offset + trailer_size > len(data):
                raise invalid(FORMAT, "trailer_range", t_off)
            res.facts["requiresInterfaces"] = _read_trailer(data, trailer_offset, trailer_size)
    return r.pos


def _read_trailer(data: bytes, offset: int, size: int) -> list[str]:
    r = Reader(data, offset, offset + size)
    out: list[str] = []
    while not r.at_end():
        t_off = r.pos
        if r.byte() != TRAILER_REQUIRES_INTERFACES_TAG or out:
            raise invalid(FORMAT, "trailer", t_off)
        n = r.u32_be()
        out = [TAGS.get(b, f"0x{b:02x}") for b in r.take(n)]
    return out


def decode_ssv(data: bytes, snappy: Decompressor | None = None) -> SSVResult:
    """A Blink SSV (possibly IDB-wrapped) to a JS value tree."""
    res = SSVResult(None)
    if len(data) >= 3 and data[0] == 0xFF and data[1] == REQUIRES_PROCESSING_PSEUDO_VERSION:
        kind = data[2]
        if kind == REPLACE_WITH_BLOB:
            r = Reader(data, 3)
            try:
                size = r.varint(64)
                index = r.varint(32)
            except DecodeError as exc:
                res.statuses.append(exc.status)
                return res
            res.external = (index, size)
            res.facts["wrapping"] = "replace_with_blob"
            return res
        if kind == COMPRESSED_WITH_SNAPPY:
            res.facts["wrapping"] = "snappy"
            if snappy is None:
                res.statuses.append(Status("compression.unavailable", {"method": "snappy"}))
                return res
            try:
                inner = snappy(data[3:])
            except Exception as exc:  # noqa: BLE001 -- reported, never raised
                res.statuses.append(Status("compression.failed", {"method": "snappy", "detail": str(exc)}))
                return res
            res.decompressed = inner
            sub = decode_ssv(inner, snappy=None)
            sub.decompressed = inner
            sub.facts = {**res.facts, **sub.facts}
            return sub
        res.statuses.append(Status("decode.unknown_tag", {
            "format": "IndexedDB value wrapping", "tag": f"0x{kind:02x}", "offset": 2}))
        return res
    try:
        start = _read_envelope(data, res)
    except DecodeError as exc:
        res.statuses.append(exc.status)
        res.value = JSValue("undecoded", status=exc.status, offset=exc.status.params.get("offset", 0))
        return res
    end = res.facts.get("trailerOffset") or len(data)
    # The Blink version gates host objects; below 16 it is the V8 version.
    host = BlinkHost(res.blink_version)
    dec = V8Decoder(data, start, end, host)
    v8 = dec.decode()
    res.v8_version = dec.version
    if res.blink_version is None:
        res.blink_version = dec.version
    res.value = v8.value
    res.statuses.extend(v8.statuses)
    if not v8.statuses and v8.end < end:
        res.facts["bytesAfterValue"] = end - v8.end
    return res
