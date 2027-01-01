# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""FlatBuffers parser -- schema-less structural decode. The decoding is
crush/formats/flatbuffers (see its README.md for what is certain, what is
heuristic and the node shape); this module passes it the Protobuf
package's scalar readings, turns its status codes into Crush's
ParseIssues, builds the search index and the metadata rows.

Explicit-only parser (FlatBuffers has no reliable magic; the 4-byte
file_identifier is optional). Use "Open as → FlatBuffers" or the BLOB
Inspector's FlatBuffers reading.
"""
from __future__ import annotations

from typing import Any

from crush.core.issues import ParseIssue
from crush.core.vfs import VFS, VFSNode
from crush.formats import flatbuffers as fb
from crush.formats.protobuf import Interpretation, interpret_fixed32, interpret_fixed64
from crush.parsers.base import AbstractParser, ParseResult

# Characters of decoded strings kept for the search index (like the
# Protobuf parser's text index; display and export are never limited).
_TEXT_INDEX_CHARS = 4000


def protobuf_scalar_readings(raw: bytes) -> list[Interpretation]:
    """The Protobuf decoder's readings of a 4- or 8-byte slot (fixed32 /
    fixed64, timestamp candidates included) -- the scalar readings Crush
    passes to the FlatBuffers package."""
    return interpret_fixed32(raw) if len(raw) == 4 else interpret_fixed64(raw)


def to_issues(obj: Any) -> Any:
    """Crush's ParseIssue for every package Status in *obj*: one Status, or
    the Statuses inside dicts and lists (decode results, node trees),
    replaced in place, and the Statuses in their params. Code "x" becomes
    "flatbuffers.x" ("schema.x" becomes "flatbuffers.schema.x"); params
    and detail stay as they are."""
    def param(value: Any) -> Any:
        if isinstance(value, fb.Status):
            return convert(value)
        if isinstance(value, list):
            return [param(v) for v in value]
        return value

    def convert(st: fb.Status) -> ParseIssue:
        params = {k: param(v) for k, v in st.params.items()}
        return ParseIssue(f"flatbuffers.{st.code}", params, detail=st.detail)

    if isinstance(obj, fb.Status):
        return convert(obj)
    # Iterative: node trees nest as deep as the buffer's offsets do.
    stack: list[Any] = [obj]
    seen: set[int] = set()
    while stack:
        cur = stack.pop()
        if id(cur) in seen:
            continue
        seen.add(id(cur))
        if isinstance(cur, dict):
            items: Any = cur.items()
        elif isinstance(cur, list):
            items = enumerate(cur)
        else:
            continue
        for k, v in list(items):
            if isinstance(v, fb.Status):
                cur[k] = convert(v)
            elif isinstance(v, (dict, list)):
                stack.append(v)
    return obj


def text_index(decoded: dict[str, Any]) -> str:
    """The decoded strings for the search index, in decode order, up to
    _TEXT_INDEX_CHARS characters. A ref's target_node isn't walked again:
    its strings are indexed where it was decoded first."""
    texts: list[str] = []
    chars = 0
    stack: list[dict[str, Any]] = list(reversed(decoded.get("buffers", [])))
    while stack and chars < _TEXT_INDEX_CHARS:
        node = stack.pop()
        if node.get("as") == "string":
            text = node.get("text")
            if text:
                texts.append(text[: _TEXT_INDEX_CHARS - chars])
                chars += len(texts[-1])
        stack.extend(reversed(node.get("children") or []))
    return " ".join(texts)


def decode_buffer(raw: bytes) -> dict[str, Any]:
    """The package's schema-less decode of *raw* with the Protobuf scalar
    readings, statuses as ParseIssues, plus ``text_index``."""
    decoded = fb.decode_buffer(raw, scalar_readings=protobuf_scalar_readings)
    if not decoded["statuses"]:
        del decoded["statuses"]
    to_issues(decoded)
    decoded["text_index"] = text_index(decoded)
    return decoded


class FlatBuffersParser(AbstractParser):
    """Schema-less FlatBuffers decoder."""

    DISPLAY_NAME = "FlatBuffers (schema-less)"
    SUPPORTED_EXTENSIONS: list[str] = []
    # Bytes in, plain dicts out.
    PARSE_OFF_UI_THREAD = True

    def can_parse(self, path: str, peek_bytes: bytes) -> bool:  # noqa: ARG002
        return False  # Explicit-only

    def parse(self, node: VFSNode, vfs: VFS) -> ParseResult:
        raw = vfs.read(node)
        decoded = decode_buffer(raw)
        meta = schema_less_metadata(decoded)
        meta["File size"] = f"{node.size:,} B"
        return ParseResult(
            viewer_type="flatbuffers",
            data={"raw": raw, "decoded": decoded},
            metadata=meta,
            text_index=decoded.get("text_index", ""),
        )


def schema_less_metadata(decoded: dict[str, Any]) -> dict[str, Any]:
    """The parser's notes on a schema-less decode -- for every place that
    shows one (the viewer tab's Properties, the BLOB Inspector's summary)."""
    meta: dict[str, Any] = {"Format": "FlatBuffers (schema-less)"}
    meta.update(root_metadata(decoded))
    meta["Field widths"] = ParseIssue("flatbuffers.widths_heuristic")
    if decoded.get("ambiguous"):
        meta["Ambiguous fields"] = ambiguous_issue(decoded)
    if decoded.get("cycles"):
        meta["Cycles"] = ParseIssue("flatbuffers.cycles", {"count": decoded["cycles"]})
    unref = decoded.get("unreferenced", [])
    if unref:
        meta["Unreferenced bytes"] = ParseIssue(
            "flatbuffers.unreferenced",
            {"bytes": sum(e - s for s, e in unref), "ranges": len(unref)},
        )
    return meta


def root_metadata(decoded: dict[str, Any]) -> dict[str, Any]:
    """Which root layouts validate and why the others don't, for a
    schema-less or a schema decode: "Root" and "Root layouts not valid", or
    "Parse warning" when none does."""
    meta: dict[str, Any] = {}
    layouts = [b["layout"] for b in decoded.get("buffers", [])]
    if not layouts:
        meta["Parse warning"] = ParseIssue(
            "flatbuffers.no_root", {"reasons": decoded.get("root_failures", [])}
        )
        return meta
    meta["Root"] = ParseIssue(
        "flatbuffers.root_both_layouts" if len(layouts) > 1 else "flatbuffers.root_layout",
        {"layout": ParseIssue(f"flatbuffers.layout_{layouts[0]}")},
    )
    if decoded.get("root_failures"):
        meta["Root layouts not valid"] = decoded["root_failures"]
    return meta


def ambiguous_issue(decoded: dict[str, Any]) -> ParseIssue | None:
    """Why fields show several candidates instead of a value (None when no
    field does)."""
    count = decoded.get("ambiguous", 0)
    if not count:
        return None
    return ParseIssue("flatbuffers.ambiguous_fields", {"count": count})
