# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Compare decoded IndexedDB values and keys with a fixture's expected.json
(what the generator page described before writing; see
crush/tests/fixtures/indexeddb/README.md). Backend-neutral: Blob/File
content is read through a callback.

    want = final_state(expected)            # (db, store, key json) -> op
    diffs = compare(op["value"], decoded_json, read_blob)
"""
from __future__ import annotations

import hashlib
import json
from collections.abc import Callable
from typing import Any

FIXTURES_DIR = "fixtures/indexeddb"

# Fields only the decoder writes: derived readings and the pairing with the
# record's external objects. The expected file describes the JS value only.
DECODER_ONLY = frozenset({
    "iso", "externalIndex", "blobNumber", "path", "fileStatus", "lastModifiedUs", "lastModifiedIso", "token",
})
# Stored fields a JS program can't read back, so the page can't describe
# them; the decoder shows them. Any other field the decoder adds is a diff.
# A field the page did describe is compared, never dropped.
STORED_ONLY: dict[str, frozenset[str]] = {
    "RegExp": frozenset({"flagBits"}),
    # Firefox also stores where the error was made and its stack frames;
    # WebKit line, column, source URL and stack
    "Error": frozenset({"stack", "fileName", "lineNumber", "columnNumber", "hasCause", "line", "column",
                        "sourceURL"}),
    "DOMException": frozenset({"stack", "code", "result", "reserved", "line", "column", "sourceURL"}),
    # Firefox: attribute bits, the three key buffers, KeyAlgorithmProxy type;
    # WebKit: the serialized key's own fields
    "CryptoKey": frozenset({"subTag", "usageBits", "keyData", "attributeBits", "symKey", "privateKey",
                            "publicKey", "algorithmProxyType", "wrapping", "keySerializationVersion",
                            "keyFormatVersion", "keyClass", "hashId", "isRestrictedToHash", "modulus", "exponent",
                            "privateExponent", "primeCount", "primes", "keyDataFormat", "namedCurve",
                            "typeFromUsages", "keyTrailingBytes", "wrappedFields", "wrappedOtherFields", "wrapped"}),
    "ImageData": frozenset({"pixelFormat", "colorSpace"}),
    "ImageBitmap": frozenset({
        "parametricColorSpace", "canvasPixelFormat", "opacityMode", "originClean", "isPremultiplied",
        "orientation", "pixels", "resolutionScale", "flags", "premultiplyAlpha", "forciblyPremultiplyAlpha",
        "bufferAlphaUnpremultiplied", "colorSpace", "colorSpaceData",
    }),
    "FileSystemFileHandle": frozenset({"tokenIndex", "entryId", "storageKey", "globalIdentifier", "origin"}),
    "FileSystemDirectoryHandle": frozenset({"tokenIndex", "entryId", "storageKey", "globalIdentifier", "origin"}),
    "RTCCertificate": frozenset({"pemPrivateKey", "pemCertificate", "authType", "certificate", "expires",
                                 "expiresIso", "privateKeyJwk", "origin", "keyedMaterial", "fingerprints"}),
    # WebKit: the blob URL the record's BlobRecords row names, the memory
    # cost, a File's built-in path, a negative (no) date as stored
    "Blob": frozenset({"url", "memoryCost"}),
    "File": frozenset({"url", "filePath", "lastModifiedStored"}),
}
# Values the page read through the JS API that aren't stored as such: the
# browser derives RTCCertificate.expires from the certificate.
JS_ONLY: dict[str, frozenset[str]] = {"RTCCertificate": frozenset({"expires"})}
# The page describes a DOMException through its Error branch (instanceof
# Error holds for DOMException in browsers).
KIND_ALIASES = {("Error", "DOMException")}
HANDLE_KINDS = {"FileSystemFileHandle": "file", "FileSystemDirectoryHandle": "directory"}
# Microseconds between 1601-01-01 and 1970-01-01 (Chromium's file times).
WINDOWS_EPOCH_OFFSET_US = 11_644_473_600_000_000

BlobReader = Callable[[dict[str, Any]], bytes | None]
# (the page's exported key {format, hex}, the decoded CryptoKey) -> differences
ExportCheck = Callable[[dict[str, Any], dict[str, Any]], list[str]]


def strip_decoder_only(key: Any) -> Any:
    if isinstance(key, dict):
        return {k: strip_decoder_only(v) for k, v in key.items() if k not in DECODER_ONLY}
    if isinstance(key, list):
        return [strip_decoder_only(v) for v in key]
    return key


def key_id(key: Any) -> str:
    return json.dumps(strip_decoder_only(key), sort_keys=True, ensure_ascii=False)


def final_state(expected: dict[str, Any]) -> dict[tuple[str, str, str], dict[str, Any]]:
    """The last write per (database, store, key) that survives the later
    deletes, clears, store deletions/renames and database deletions."""
    want: dict[tuple[str, str, str], dict[str, Any]] = {}
    for op in expected["operations"]:
        kind, db, store = op.get("op"), op.get("db"), op.get("store")
        if kind in ("put", "add") and op.get("key") is not None:
            want[(db, store, key_id(op["key"]))] = op
        elif kind == "delete":
            want.pop((db, store, key_id(op["key"])), None)
        elif kind == "clear":
            want = {k: v for k, v in want.items() if k[:2] != (db, store)}
        elif kind == "deleteDatabase":
            want = {k: v for k, v in want.items() if k[0] != db}
        elif kind == "upgrade":
            for change in op.get("changes", []):
                verb, _, rest = change.partition(" ")
                if verb == "deleteObjectStore":
                    want = {k: v for k, v in want.items() if k[:2] != (db, rest)}
                elif verb == "rename":
                    old, _, new = rest.partition(" -> ")
                    want = {((k[0], new, k[2]) if k[:2] == (db, old) else k): v for k, v in want.items()}
    return want


def compare(expected: Any, decoded: Any, read_blob: BlobReader | None = None,
            check_export: ExportCheck | None = None) -> list[str]:
    """Differences between an expected value tree and a decoded one
    (JSValue.to_json(decoder_facts=False)), as readable paths. Object ids are
    matched by position; a reference must point to the matched object.
    *check_export* compares a CryptoKey's exported key with what the backend
    stores (default: the stored key buffer equals the export)."""
    diffs: list[str] = []
    _Walk(read_blob, diffs, check_export).cmp(expected, decoded, "$")
    return diffs


class _Walk:
    def __init__(self, read_blob: BlobReader | None, diffs: list[str],
                 check_export: ExportCheck | None = None) -> None:
        self.read_blob = read_blob
        self.diffs = diffs
        self.check_export = check_export
        self.ids: dict[int, int | None] = {}

    def cmp(self, e: Any, d: Any, path: str) -> None:
        if isinstance(e, dict) and isinstance(d, dict):
            self._dict(dict(e), dict(d), path)
        elif isinstance(e, list) and isinstance(d, dict) and d.get("t") == "DOMPoint":
            self.cmp(e, d.get("values"), path)  # the page lists a DOMQuad's points as values
        elif isinstance(e, list) and isinstance(d, list):
            if len(e) != len(d):
                self.diffs.append(f"{path}: length {len(d)} != expected {len(e)}")
                return
            for i, (a, b) in enumerate(zip(e, d)):
                self.cmp(a, b, f"{path}[{i}]")
        elif e != d:
            self.diffs.append(f"{path}: {d!r} != expected {e!r}")

    def _dict(self, e: dict[str, Any], d: dict[str, Any], path: str) -> None:
        if e.get("t") == "ref":
            target = self.ids.get(e.get("id", -1), -1)
            if d.get("t") != "ref" or d.get("id") != target:
                self.diffs.append(f"{path}: reference {d!r}, expected to object #{e.get('id')} (decoded #{target})")
            return
        full = dict(d)
        if "id" in e:
            self.ids[e.pop("id")] = d.get("id")
        d.pop("id", None)
        for k in DECODER_ONLY:
            d.pop(k, None)
        kind = d.get("t")
        if (e.get("t"), kind) in KIND_ALIASES:
            e["t"] = kind
        for k in JS_ONLY.get(kind, ()):
            e.pop(k, None)
        for k in STORED_ONLY.get(kind, ()):
            if k not in e:
                d.pop(k, None)
        if kind in HANDLE_KINDS and "kind" in e:
            self._eq(path + ".kind", HANDLE_KINDS[kind], e.pop("kind"))
        if kind == "CryptoKey" and "exported" in e and self.check_export is not None:
            self.diffs += [f"{path}.exported: {d}" for d in self.check_export(e.pop("exported"), full)]
        elif kind == "CryptoKey" and "exported" in e:
            # Blink stores one keyData; Firefox the secret key raw, a private
            # key as PKCS#8 and a public key as SPKI (what export() returns)
            stored = full.get("keyData")
            if stored is None:
                stored = {"secret": full.get("symKey"), "private": full.get("privateKey"),
                          "public": full.get("publicKey")}.get(str(full.get("type")))
            self._eq(path + ".exported", stored, e.pop("exported").get("hex"))
        if kind == "ImageData" and "dataHex" in e:
            e["data"] = e.pop("dataHex")
        if "sha256_utf16le" in e:  # a long string, described by digest
            text = d.pop("v", "")
            units = text.encode("utf-16-le", "surrogatepass")
            self._eq(path + ".length", len(units) // 2, e.pop("length"))
            self._eq(path + ".sha256_utf16le", hashlib.sha256(units).hexdigest(), e.pop("sha256_utf16le"))
        elif e.get("t") in ("Blob", "File"):
            self._blob(e, d, decoded_full=full, path=path)
        elif "sha256" in e and "hex" not in e:  # a long buffer, described by digest
            data = bytes.fromhex(d.pop("hex", ""))
            self._eq(path + ".sha256", hashlib.sha256(data).hexdigest(), e.pop("sha256"))
        missing = sorted(set(e) - set(d))
        extra = sorted(set(d) - set(e))
        if missing:
            self.diffs.append(f"{path}: missing {missing}")
        if extra:
            self.diffs.append(f"{path}: extra {extra} = {[d[k] for k in extra]!r}"[:300])
        for k in e:
            if k in d:
                self.cmp(e[k], d[k], f"{path}.{k}")

    def _blob(self, e: dict[str, Any], d: dict[str, Any], decoded_full: dict[str, Any], path: str) -> None:
        sha = e.pop("sha256", None)
        hex_ = e.pop("hex", None)
        if "lastModified" in e:
            us = decoded_full.get("lastModifiedUs")
            ms = (us - WINDOWS_EPOCH_OFFSET_US) // 1000 if isinstance(us, int) else decoded_full.get("lastModified")
            self._eq(path + ".lastModified", ms, e.pop("lastModified"))
            d.pop("lastModified", None)
        if self.read_blob is None:
            return
        content = self.read_blob(decoded_full)
        if content is None:
            self.diffs.append(f"{path}: blob content not readable")
            return
        if sha is not None:
            self._eq(path + ".sha256", hashlib.sha256(content).hexdigest(), sha)
        if hex_ is not None:
            self._eq(path + ".hex", content.hex(), hex_)

    def _eq(self, path: str, got: Any, want: Any) -> None:
        if got != want:
            self.diffs.append(f"{path}: {got!r} != expected {want!r}")
