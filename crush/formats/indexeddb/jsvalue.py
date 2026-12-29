# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""The decoded JavaScript value tree, shared by every serialization decoder.

JS semantics are kept, not mapped onto Python types: an array keeps its
length and only the indices that exist (a hole is an absent index, distinct
from an `undefined` element); Map and Set keep their entries as a list, so
keys that are equal in Python but distinct in JS (1, true, 1.0, "1") stay
separate; Map and Object are different kinds; a second reference to an
object is a "ref" node pointing at the first one; typed arrays keep their
type, offset and length next to their buffer.

JSON (to_json) is the "JS value tree" format the fixture generator writes:
    {"t": kind, ...}, objects with "id", references {"t": "ref", "id": n},
    numbers as strings ("NaN", "Infinity", "-Infinity", "-0", else
    ECMAScript Number::toString). Decoder-only facts are added under
    "wire" (the serialization tag), "offset" (position in the decoded
    bytes) and "status".
"""
from __future__ import annotations

import base64
import math
from dataclasses import dataclass, field
from decimal import Decimal
from typing import Any

from crush.formats.indexeddb.status import Status

TYPED_ARRAY_KINDS = (
    "Int8Array", "Uint8Array", "Uint8ClampedArray", "Int16Array", "Uint16Array",
    "Int32Array", "Uint32Array", "Float16Array", "Float32Array", "Float64Array",
    "BigInt64Array", "BigUint64Array",
)
VIEW_KINDS = (*TYPED_ARRAY_KINDS, "DataView")
ELEMENT_SIZE = {
    "Int8Array": 1, "Uint8Array": 1, "Uint8ClampedArray": 1, "Int16Array": 2,
    "Uint16Array": 2, "Int32Array": 4, "Uint32Array": 4, "Float16Array": 2,
    "Float32Array": 4, "Float64Array": 8, "BigInt64Array": 8, "BigUint64Array": 8,
}
PRIMITIVE_KINDS = ("undefined", "null", "boolean", "number", "bigint", "string")


def js_number(value: float) -> str:
    """A JS number as text: "NaN", "Infinity", "-Infinity", "-0" (the
    stored sign of zero is kept), else ECMAScript Number::toString."""
    if math.isnan(value):
        return "NaN"
    if math.isinf(value):
        return "Infinity" if value > 0 else "-Infinity"
    if value == 0:
        return "-0" if math.copysign(1.0, value) < 0 else "0"
    sign = "-" if value < 0 else ""
    dec = Decimal(repr(abs(value)))  # repr: shortest round-trip digits, like JS
    _, digits_t, exp = dec.as_tuple()
    digits = "".join(str(d) for d in digits_t).rstrip("0") or "0"
    stripped = len("".join(str(d) for d in digits_t)) - len(digits)
    k = len(digits)
    n = int(exp) + stripped + k
    if k <= n <= 21:
        text = digits + "0" * (n - k)
    elif 0 < n <= 21:
        text = digits[:n] + "." + digits[n:]
    elif -6 < n <= 0:
        text = "0." + "0" * (-n) + digits
    else:
        e = n - 1
        mant = digits if k == 1 else digits[0] + "." + digits[1:]
        text = f"{mant}e{'+' if e >= 0 else '-'}{abs(e)}"
    return sign + text


@dataclass(eq=False)
class JSValue:
    """One node of a decoded value. Only the fields its kind uses are set.

    kind: a primitive kind (PRIMITIVE_KINDS), a wrapper ("Boolean",
        "Number", "String", "BigInt"), an object kind ("Object", "Array",
        "Map", "Set", "Date", "RegExp", "ArrayBuffer", a view kind, "Error",
        a platform kind such as "Blob" or "CryptoKey"), "ref", or
        "undecoded" (where decoding stopped; see status).
    value: the primitive (bool, float, int for bigint, str), the Date's
        stored double, the ArrayBuffer's bytes.
    attrs: kind-specific facts (RegExp source/flags, array length, view
        byteOffset/byteLength/length, error name/message, ...).
    items: array elements present, as (index, value).
    props: own properties as (key, value); keys are JS property keys (str).
    entries: Map entries as (key, value).
    elements: Set elements, FileList files, DOMQuad points.
    buffer: a view's ArrayBuffer (or a ref to it).
    id: the object's id in its serialization (references point at it).
    target: for kind "ref", the referenced node.
    offset: where the node starts in the decoded bytes.
    wire: the serialization tag it was read from.
    status: why it is undecoded/incomplete, or a fact about it (e.g. an
        Invalid Date).
    stopped: for a container, the node where decoding stopped inside it.
    """

    kind: str
    value: Any = None
    attrs: dict[str, Any] = field(default_factory=dict)
    items: list[tuple[int, JSValue]] | None = None
    props: list[tuple[str, JSValue]] | None = None
    entries: list[tuple[JSValue, JSValue]] | None = None
    elements: list[JSValue] | None = None
    buffer: JSValue | None = None
    id: int | None = None
    target: JSValue | None = None
    offset: int | None = None
    wire: str | None = None
    status: Status | None = None
    stopped: JSValue | None = None

    def resolved(self) -> JSValue:
        """The node itself, or for a ref the node it points at."""
        return self.target if self.kind == "ref" and self.target is not None else self

    def to_json(self, decoder_facts: bool = True) -> dict[str, Any]:
        """The JS value tree as JSON-serialisable data (see module doc).
        *decoder_facts* adds wire tag, offset and status."""
        return _to_json(self, decoder_facts)


def _num(v: Any) -> str:
    return js_number(float(v))


def _to_json(node: JSValue, facts: bool) -> dict[str, Any]:
    k = node.kind
    out: dict[str, Any] = {"t": k}
    if node.id is not None and k != "ref":
        out["id"] = node.id
    if k in ("undefined", "null"):
        pass
    elif k in ("boolean", "Boolean"):
        out["v"] = bool(node.value)
    elif k in ("number", "Number"):
        out["v"] = _num(node.value)
    elif k in ("bigint", "BigInt"):
        out["v"] = str(node.value)
    elif k in ("string", "String"):
        out["v"] = node.value
    elif k == "Date":
        out["v"] = _num(node.value)
        if "iso" in node.attrs:
            out["iso"] = node.attrs["iso"]
    elif k == "ref":
        out["id"] = node.target.id if node.target is not None else node.attrs.get("id")
    elif k == "Array":
        out["length"] = node.attrs.get("length", 0)
        out["items"] = [[i, _to_json(v, facts)] for i, v in (node.items or [])]
        out["props"] = [[key, _to_json(v, facts)] for key, v in (node.props or [])]
    elif k == "Object":
        out["props"] = [[key, _to_json(v, facts)] for key, v in (node.props or [])]
    elif k == "Map":
        out["entries"] = [[_to_json(a, facts), _to_json(b, facts)] for a, b in (node.entries or [])]
        if node.props:
            out["props"] = [[key, _to_json(v, facts)] for key, v in node.props]
    elif k == "Set":
        out["items"] = [_to_json(v, facts) for v in (node.elements or [])]
        if node.props:
            out["props"] = [[key, _to_json(v, facts)] for key, v in node.props]
    elif k == "ArrayBuffer":
        data: bytes = node.value or b""
        out["byteLength"] = len(data)
        out["hex"] = data.hex()
        for key in ("resizable", "maxByteLength", "immutable"):
            if key in node.attrs:
                out[key] = node.attrs[key]
    elif k in VIEW_KINDS:
        out["buffer"] = _to_json(node.buffer, facts) if node.buffer is not None else None
        for key in ("byteOffset", "byteLength", "length", "lengthTracking", "backedByResizable"):
            if key in node.attrs:
                out[key] = node.attrs[key]
    elif k in ("FileList", "DOMQuad"):
        out.update(_plain(node.attrs))
        out["files" if k == "FileList" else "points"] = [_to_json(v, facts) for v in (node.elements or [])]
    else:
        out.update(_plain(node.attrs))
        if k == "Error" and "cause" in node.attrs:
            out["cause"] = _to_json(node.attrs["cause"], facts)
        if k == "Error" and node.elements:
            # SpiderMonkey: the stored stack, a SavedFrame chain
            out["stack"] = [_to_json(v, facts) for v in node.elements]
        elif node.elements:
            out["elements"] = [_to_json(v, facts) for v in node.elements]
    if facts:
        if node.wire:
            out["wire"] = node.wire
        if node.offset is not None:
            out["offset"] = node.offset
        if node.status is not None:
            out["status"] = node.status.to_json()
        if node.stopped is not None:
            out["stopped"] = _to_json(node.stopped, facts)
    return out


def _plain(attrs: dict[str, Any]) -> dict[str, Any]:
    """attrs as JSON: bytes as hex, floats as JS numbers, nodes skipped."""
    out: dict[str, Any] = {}
    for key, v in attrs.items():
        if isinstance(v, JSValue):
            continue
        out[key] = _plain_value(v)
    return out


def _plain_value(v: Any) -> Any:
    if isinstance(v, (bytes, bytearray)):
        return bytes(v).hex()
    if isinstance(v, float):
        return js_number(v)
    if isinstance(v, dict):
        return {str(k): _plain_value(x) for k, x in v.items()}
    if isinstance(v, (list, tuple)):
        return [_plain_value(x) for x in v]
    if isinstance(v, Status):
        return v.to_json()
    return v


def bytes_b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def walk(node: JSValue) -> list[JSValue]:
    """Every node of the tree once (refs are not followed), depth first."""
    out: list[JSValue] = []
    stack = [node]
    while stack:
        n = stack.pop()
        out.append(n)
        children: list[JSValue] = []
        children += [v for _, v in n.items or []]
        children += [v for _, v in n.props or []]
        for a, b in n.entries or []:
            children += [a, b]
        children += n.elements or []
        if n.buffer is not None:
            children.append(n.buffer)
        cause = n.attrs.get("cause")
        if isinstance(cause, JSValue):
            children.append(cause)
        if n.stopped is not None:
            children.append(n.stopped)
        stack.extend(reversed(children))
    return out
