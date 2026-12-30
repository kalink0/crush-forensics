# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Hive box parser (Dart/Flutter Hive 2.x and Hive CE) -- the reading is
crush/formats/hive (see its README.md); this module turns its result into
a ParseResult and its status codes into Crush's ParseIssues.

Detection is by content: Hive boxes have no magic bytes, so the registry's
256-byte peek isn't enough. can_parse_node() reads the first frame (its
declared length, no size limit) and accepts the file when that frame's
CRC32 with seed 0 matches and its key and value read completely. Where the
first 256 bytes already imply the frame length (a fixed-size, string or
byte-list value) and it differs from the declared one, nothing more is read. Encrypted
boxes (CRC seeded with the key) are opened through "Open as -> Hive
(Encrypted)...".
"""
from __future__ import annotations

from typing import Any

from crush.core.issues import ParseIssue
from crush.core.passwords import WrongPasswordError
from crush.core.vfs import VFS, VFSNode
from crush.formats import hive as hf
from crush.parsers.base import AbstractParser, ParseResult

AES_KEY_LENGTH = hf.AES_KEY_LENGTH

STATE_LIVE = hf.STATE_LIVE
STATE_OVERWRITTEN = hf.STATE_OVERWRITTEN
STATE_DELETED = hf.STATE_DELETED
STATE_RECOVERED = hf.STATE_RECOVERED
STATE_UNVERIFIED = hf.STATE_UNVERIFIED


def to_issues(obj: Any) -> Any:
    """Crush's ParseIssue for every reader Status in *obj*: one Status, or
    the Statuses inside dicts and lists (records, value trees, stop info),
    replaced in place. Code "x" becomes "hive.x", except "nesting_limit",
    which is Crush's common.nesting_limit; params and detail stay as they
    are."""
    def convert(st: hf.Status) -> ParseIssue:
        code = "common.nesting_limit" if st.code == "nesting_limit" else f"hive.{st.code}"
        return ParseIssue(code, dict(st.params), detail=st.detail)

    if isinstance(obj, hf.Status):
        return convert(obj)
    # Iterative: value trees nest as deep as the box does.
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
            if isinstance(v, hf.Status):
                cur[k] = convert(v)
            elif isinstance(v, (dict, list)):
                stack.append(v)
    return obj


def parse_key_text(text: str) -> bytes | None:
    """A 32-byte Hive key from hex (spaces, colons, dashes and a 0x prefix
    allowed) or base64; None when the text is neither."""
    import base64
    import binascii

    cleaned = text.strip()
    hex_text = cleaned[2:] if cleaned.lower().startswith("0x") else cleaned
    hex_text = hex_text.replace(" ", "").replace(":", "").replace("-", "")
    if len(hex_text) == 2 * AES_KEY_LENGTH:
        try:
            return bytes.fromhex(hex_text)
        except ValueError:
            pass
    try:
        raw = base64.b64decode(cleaned, validate=True)
    except (binascii.Error, ValueError):
        try:
            raw = base64.urlsafe_b64decode(cleaned + "=" * (-len(cleaned) % 4))
        except (binascii.Error, ValueError):
            return None
    return raw if len(raw) == AES_KEY_LENGTH else None


class HiveParser(AbstractParser):
    """Hive box (Dart/Flutter key-value store)."""

    DISPLAY_NAME = "Hive Box (Dart / Flutter)"
    SUPPORTED_EXTENSIONS: list[str] = []
    SUPPORTS_PASSWORD = True
    PARSE_OFF_UI_THREAD = True

    def can_parse(self, path: str, peek_bytes: bytes) -> bool:  # noqa: ARG002
        return False  # by the first frame, see can_parse_node

    def can_parse_node(self, node: VFSNode, vfs: VFS) -> bool:
        if node.is_dir or node.size < 10:
            return False

        def read(offset: int, n: int) -> bytes:
            return vfs.peek(node, offset + n)[offset:]

        try:
            return hf.first_frame_is_hive(read, node.size)
        except OSError:
            return False

    def parse(
        self, node: VFSNode, vfs: VFS, password: str | bytes | None = None,
    ) -> ParseResult:
        data = vfs.read(node)
        key: bytes | None = None
        if password is not None:
            key = password.encode("utf-8") if isinstance(password, str) else bytes(password)
            if len(key) != AES_KEY_LENGTH:
                raise WrongPasswordError(ParseIssue("hive.key_length", {"length": len(key)}))
        return read_box(data, key, node.size)


def read_box(data: bytes, key: bytes | None, size: int) -> ParseResult:
    """Read a whole box into a ParseResult for the Hive viewer."""
    box = hf.read_box(data, key, size)
    problem = hf.key_problem(box)
    if problem is not None:
        raise WrongPasswordError(to_issues(problem))

    records = to_issues(box.records)
    unverified = to_issues(box.unverified)
    recovered = to_issues(box.recovered)
    stop_info = to_issues(box.stop)
    unverified_info = to_issues(box.unverified_info)
    counts = box.counts
    seeds = box.crc_seeds
    aes_count = box.aes_count

    meta: dict[str, Any] = {
        "Format": "Hive Box (Dart / Flutter)",
        "File size": f"{size:,} B",
        "Frames read": f"{len(records):,}",
        "Live": f"{counts[STATE_LIVE]:,}",
        "Overwritten": f"{counts[STATE_OVERWRITTEN]:,}",
        "Deleted": f"{counts[STATE_DELETED]:,}",
    }
    if size == 0:
        # Hive creates the file on openBox, before any write.
        meta["Content status"] = ParseIssue("hive.file_empty")
    elif stop_info is not None:
        meta["Read stopped"] = ParseIssue("hive.stopped_at", {
            "offset": stop_info["offset"], "reason": stop_info["reason"],
            "behaviour": stop_info["behaviour"],
        })
        if unverified_info is not None:
            meta["Unverified (no key)"] = ParseIssue(
                "hive.unverified_summary_end" if unverified_info["reaches_end"]
                else "hive.unverified_summary_stop",
                {
                    "count": unverified_info["count"],
                    "offset": unverified_info["end_offset"],
                    "reason": unverified_info["end_reason"] or "",
                },
            )
        meta["Recovered (heuristic)"] = f"{len(recovered):,}"
    else:
        meta["Read stopped"] = ParseIssue("hive.read_to_end")
    if key is None:
        meta["Encryption"] = ParseIssue("hive.encryption_none_read")
        if aes_count:
            meta["Values of AES-CBC shape"] = ParseIssue("hive.aes_shape_summary", {"count": aes_count})
    elif seeds["key"] == 0 and not any(r["value_plain"] is not None for r in records):
        meta["Encryption"] = ParseIssue("hive.encryption_key_unverified")
    else:
        meta["Encryption"] = ParseIssue("hive.encryption_key", {
            "key_seed": seeds["key"], "zero_seed": seeds["zero"],
        })

    return ParseResult(
        viewer_type="hive",
        data={
            "records": records,
            "unverified": unverified,
            "unverified_info": unverified_info,
            "recovered": recovered,
            "stop": stop_info,
            "empty": size == 0,
            "encrypted": key is not None,
            "crc_seeds": seeds,
            "__hive_file_bytes": data,
        },
        metadata=meta,
        format_short_name="Hive",
    )
