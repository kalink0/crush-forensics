# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Protobuf parser -- schema-less wire decode.

The decoding is crush/formats/protobuf (see its README.md); this module turns
its status codes into Crush's ParseIssues (to_issue), builds the search text
from the decoded fields and marks the candidate labels for translation.

Explicit-only parser. Use "Open as Protobuf Viewer" from the context menu.
"""
from __future__ import annotations

from typing import Any

from crush.core.issues import QT_TRANSLATE_NOOP, ParseIssue
from crush.core.vfs import VFS, VFSNode
from crush.formats.protobuf import MAX_DEPTH, Status
from crush.formats.protobuf import decode_message as _decode_package
from crush.parsers.base import AbstractParser, ParseResult

# Candidate labels the views translate (Gen(interp.label) in the viewers),
# by candidate code. The decoder's labels are plain English; this table is
# where Crush marks them for the translation catalogs.
INTERPRETATION_LABELS: dict[str, str] = {
    "unix_s": QT_TRANSLATE_NOOP("GeneratedView", "Unix timestamp (s)"),
    "chrome_us": QT_TRANSLATE_NOOP("GeneratedView", "Chrome/WebKit timestamp (µs)"),
    "cocoa": QT_TRANSLATE_NOOP("GeneratedView", "Cocoa timestamp"),
    "unix_double_s": QT_TRANSLATE_NOOP("GeneratedView", "Unix timestamp (double, s)"),
    "unix_uint64_s": QT_TRANSLATE_NOOP("GeneratedView", "Unix timestamp (uint64, s)"),
    "unix_uint32_s": QT_TRANSLATE_NOOP("GeneratedView", "Unix timestamp (uint32, s)"),
    "unix_ms": QT_TRANSLATE_NOOP("GeneratedView", "Unix timestamp (ms)"),
    "unix_us": QT_TRANSLATE_NOOP("GeneratedView", "Unix timestamp (µs)"),
    "filetime": QT_TRANSLATE_NOOP("GeneratedView", "Windows FILETIME (100 ns)"),
    "raw_bytes": QT_TRANSLATE_NOOP("GeneratedView", "raw bytes"),
}

# Characters of decoded text that go into the search index.
_TEXT_INDEX_CHARS = 4000


def to_issue(status: Status) -> ParseIssue:
    """Crush's ParseIssue for a decoder Status: code "x" becomes
    "protobuf.x"; params and detail stay as they are. "nesting_limit"
    (Python's recursion limit) is protobuf.decode_error with Crush's
    common.nesting_limit as its detail."""
    if status.code == "nesting_limit":
        return ParseIssue("protobuf.decode_error", detail=ParseIssue("common.nesting_limit"))
    return ParseIssue(f"protobuf.{status.code}", dict(status.params), detail=status.detail)


class ProtobufParser(AbstractParser):
    """Schema-less Protobuf decoder (wire format only)."""

    DISPLAY_NAME = "Protobuf (schema-less)"
    SUPPORTED_EXTENSIONS: list[str] = []

    def can_parse(self, path: str, peek_bytes: bytes) -> bool:  # noqa: ARG002
        return False  # Explicit-only

    def parse(self, node: VFSNode, vfs: VFS) -> ParseResult:
        raw = vfs.read(node)
        decoded, warning, text_index = _decode_message(raw)
        meta: dict[str, Any] = {
            "Format": "Protobuf (schema-less)",
            "File size": f"{node.size:,} B",
            "Entries": str(len(decoded.get("entries", []))),
        }
        if warning:
            meta["Parse warning"] = warning
        if decoded.get("depth_limited"):
            meta["Nesting"] = ParseIssue("protobuf.depth_limit", {
                "count": decoded["depth_limited"], "limit": MAX_DEPTH,
            })
        if decoded.get("ambiguous"):
            meta["Ambiguous fields"] = ambiguous_issue(decoded)
        return ParseResult(
            viewer_type="protobuf",
            data={"raw": raw, "decoded": decoded},
            metadata=meta,
            text_index=text_index,
        )


def decode_message(raw: bytes) -> tuple[dict[str, Any], ParseIssue | None]:
    """(decoded, warning) for *raw* as the Protobuf viewer decodes a file:
    every field with all its candidate readings, nested messages tried, for
    ProtobufTreeWidget. Used for protobuf bytes inside another format (a
    SEGB record's payload)."""
    decoded, warning, _text = _decode_message(raw)
    return decoded, warning


def ambiguous_issue(decoded: dict[str, Any]) -> ParseIssue | None:
    """Why some fields show two candidates instead of a value (None when
    no field does) -- for every place that shows a decoded message."""
    count = decoded.get("ambiguous", 0)
    if not count:
        return None
    return ParseIssue("protobuf.ambiguous_payloads", {"count": count})


def _decode_message(
    raw: bytes, *, max_depth: int = MAX_DEPTH
) -> tuple[dict[str, Any], ParseIssue | None, str]:
    """(decoded, warning, text_index): the decoder's result, its status as
    a ParseIssue and the search text of the decoded fields."""
    decoded, status = _decode_package(raw, max_depth=max_depth)
    warning = to_issue(status) if status is not None else None
    return decoded, warning, _text_index(decoded["entries"])


def _text_index(entries: list[dict[str, Any]]) -> str:
    """The text of every string, nested message and string candidate in
    field order, each message's text capped at _TEXT_INDEX_CHARS."""
    parts: list[str] = []
    for entry in entries:
        value = entry.get("value")
        if not isinstance(value, dict):
            continue
        vtype = value.get("type")
        if vtype == "message":
            nested = _text_index(value["entries"])
            if nested:
                parts.append(nested)
        elif vtype == "candidates":
            message, string = value["candidates"]
            nested = _text_index(message["entries"])
            if nested:
                parts.append(nested)
            parts.append(string["text"])
        elif vtype == "string":
            parts.append(value["text"])
    return " ".join(_limit_text(parts))


def _limit_text(parts: list[str], max_chars: int = _TEXT_INDEX_CHARS) -> list[str]:
    out: list[str] = []
    total = 0
    for part in parts:
        if not part:
            continue
        if total + len(part) > max_chars:
            out.append(part[: max_chars - total])
            break
        out.append(part)
        total += len(part)
    return out
