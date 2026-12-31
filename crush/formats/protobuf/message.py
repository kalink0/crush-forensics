# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Schema-less walk of a Protobuf message (wire format only).

decode_message() reads every field of a message in file order: its number,
wire type, byte ranges, value and the candidate readings of the value
(interp.py). A length-delimited payload is tried as a nested message up to
MAX_DEPTH; README.md describes the decoded structure, the statuses and the
heuristics.
"""
from __future__ import annotations

from typing import Any

from .interp import Interpretation, interpret_fixed32, interpret_fixed64, interpret_varint
from .status import Status
from .wire import read_varint

# Nesting depth up to which a length-delimited payload is tried as a nested
# message -- the default recursion limit of the official protobuf libraries.
# Deeper payloads are shown as string/bytes and counted (see depth_limited).
MAX_DEPTH = 100

# Length of a bytes value's hex_preview; the entry's "raw" holds the full payload.
PREVIEW_BYTES = 64


def decode_message(
    data: bytes, *, max_depth: int = MAX_DEPTH
) -> tuple[dict[str, Any], Status | None]:
    """Decode *data* as a Protobuf message.

    Returns (decoded, status). decoded["entries"] holds the fields read up to
    where decoding stopped; status is None when the whole message was read.
    decoded["depth_limited"] counts the length-delimited fields at
    *max_depth* that were not tried as nested messages; decoded["ambiguous"]
    the ones that decode both as a nested message and as UTF-8 text -- their
    value is {"type": "candidates", "candidates": [message, string]}.
    """
    return _decode(data, depth=0, base_offset=0, max_depth=max_depth)


def _decode(
    raw: bytes,
    *,
    depth: int,
    base_offset: int,
    max_depth: int,
) -> tuple[dict[str, Any], Status | None]:
    entries: list[dict[str, Any]] = []
    warning: Status | None = None
    depth_limited = 0
    ambiguous = 0

    idx = 0
    try:
        while idx < len(raw):
            entry_start = idx
            key, idx = read_varint(raw, idx)
            if key is None:
                warning = Status("truncated_key")
                break
            key_end = idx
            field_no = key >> 3
            wire_type = key & 0x7

            if wire_type == 0:  # varint
                value_start = idx
                val, idx = read_varint(raw, idx)
                if val is None:
                    warning = Status("truncated_varint")
                    break
                entries.append({
                    "field": field_no,
                    "wire_type": "varint",
                    "value": val,
                    "interpretations": interpret_varint(val),
                    "byte_range": (base_offset + entry_start, base_offset + idx),
                    "key_range": (base_offset + entry_start, base_offset + key_end),
                    "value_range": (base_offset + value_start, base_offset + idx),
                })

            elif wire_type == 1:  # 64-bit
                if idx + 8 > len(raw):
                    warning = Status("truncated_fixed64")
                    break
                value_start = idx
                chunk = raw[idx:idx + 8]
                val = int.from_bytes(chunk, "little", signed=False)
                idx += 8
                entries.append({
                    "field": field_no,
                    "wire_type": "fixed64",
                    "value": val,
                    "interpretations": interpret_fixed64(chunk),
                    "byte_range": (base_offset + entry_start, base_offset + idx),
                    "key_range": (base_offset + entry_start, base_offset + key_end),
                    "value_range": (base_offset + value_start, base_offset + idx),
                })

            elif wire_type == 5:  # 32-bit
                if idx + 4 > len(raw):
                    warning = Status("truncated_fixed32")
                    break
                value_start = idx
                chunk = raw[idx:idx + 4]
                val = int.from_bytes(chunk, "little", signed=False)
                idx += 4
                entries.append({
                    "field": field_no,
                    "wire_type": "fixed32",
                    "value": val,
                    "interpretations": interpret_fixed32(chunk),
                    "byte_range": (base_offset + entry_start, base_offset + idx),
                    "key_range": (base_offset + entry_start, base_offset + key_end),
                    "value_range": (base_offset + value_start, base_offset + idx),
                })

            elif wire_type == 2:  # length-delimited
                length_start = idx
                length, idx = read_varint(raw, idx)
                if length is None:
                    warning = Status("truncated_length")
                    break
                if idx + length > len(raw):
                    warning = Status("truncated_payload")
                    break
                payload_start = idx
                payload = raw[idx:idx + length]
                idx += length

                entry: dict[str, Any] = {
                    "field": field_no,
                    "wire_type": "length-delimited",
                    "length": length,
                    "byte_range": (base_offset + entry_start, base_offset + idx),
                    "key_range": (base_offset + entry_start, base_offset + key_end),
                    "length_range": (base_offset + length_start, base_offset + payload_start),
                    "value_range": (base_offset + payload_start, base_offset + idx),
                }

                if payload:
                    nested_ok = False
                    if depth >= max_depth:
                        depth_limited += 1
                    else:
                        nested, nested_warn = _decode(
                            payload,
                            depth=depth + 1,
                            base_offset=base_offset + payload_start,
                            max_depth=max_depth,
                        )
                        # Limit hits below count even when that payload in the
                        # end isn't taken as a message.
                        depth_limited += nested.get("depth_limited", 0)
                        if nested_warn is None and nested.get("entries"):
                            nested_ok = True
                            ambiguous += nested.get("ambiguous", 0)
                            # Wire type 2 doesn't declare whether the payload
                            # really is a submessage: bytes that happen to be
                            # grammatically valid protobuf decode as one too.
                            # The raw bytes are always a reading beside it.
                            entry["interpretations"] = [
                                Interpretation(
                                    "raw_bytes", "raw bytes", _bytes_preview(payload)["hex_preview"]
                                )
                            ]
                            if _looks_like_utf8(payload):
                                # Text can be valid protobuf too ("120533877"
                                # reads as field 6, fixed64; "event" as field
                                # 12, fixed32): both readings are candidates,
                                # neither is the field's value.
                                entry["value"] = {
                                    "type": "candidates",
                                    "candidates": [
                                        {"type": "message", "entries": nested["entries"]},
                                        {"type": "string", "text": payload.decode("utf-8")},
                                    ],
                                }
                                ambiguous += 1
                            else:
                                entry["value"] = {"type": "message", "entries": nested["entries"]}
                    if not nested_ok:
                        if _looks_like_utf8(payload):
                            text = payload.decode("utf-8", errors="replace")
                            entry["value"] = {"type": "string", "text": text}
                        else:
                            entry["value"] = _bytes_preview(payload)
                else:
                    entry["value"] = {"type": "bytes", "length": 0, "hex_preview": ""}

                # The full payload, independent of the preview above.
                entry["raw"] = payload

                entries.append(entry)

            elif wire_type == 3:  # start group -- deprecated; skip and continue
                idx, ok = _skip_group(raw, idx, field_no)
                if not ok:
                    warning = Status("truncated_group", {"field": field_no})
                    break

            elif wire_type == 4:  # end group -- unexpected at top level
                warning = Status("unexpected_end_group", {"field": field_no})
                break

            else:
                warning = Status("unknown_wire_type", {"wire_type": wire_type})
                break

    except RecursionError:
        # Python's recursion limit, not a property of the data: groups
        # nested in groups (_skip_group has no depth bound).
        warning = Status("nesting_limit")
    except Exception as exc:  # noqa: BLE001
        warning = Status("decode_error", detail=str(exc))

    decoded: dict[str, Any] = {
        "entries": entries, "depth_limited": depth_limited, "ambiguous": ambiguous,
    }
    return decoded, warning


def _skip_group(data: bytes, idx: int, field_no: int) -> tuple[int, bool]:
    """Skip a deprecated group (wire types 3/4) and return (new_idx, ok).

    Reads fields until the matching end-group tag (wire_type=4, same field_no).
    Returns ok=False on truncation or field-number mismatch.
    """
    while idx < len(data):
        key, idx = read_varint(data, idx)
        if key is None:
            return idx, False
        f = key >> 3
        wt = key & 0x7
        if wt == 4:  # end group -- must match opening field number
            return idx, f == field_no
        elif wt == 0:  # varint
            val, idx = read_varint(data, idx)
            if val is None:
                return idx, False
        elif wt == 1:  # fixed64
            if idx + 8 > len(data):
                return idx, False
            idx += 8
        elif wt == 2:  # length-delimited
            length, idx = read_varint(data, idx)
            if length is None or idx + length > len(data):
                return idx, False
            idx += length
        elif wt == 3:  # nested start group
            idx, ok = _skip_group(data, idx, f)
            if not ok:
                return idx, False
        elif wt == 5:  # fixed32
            if idx + 4 > len(data):
                return idx, False
            idx += 4
        else:
            return idx, False
    return idx, False  # EOF without matching end-group tag


def _looks_like_utf8(data: bytes) -> bool:
    """Heuristic: valid UTF-8 with more than 90 % printable characters
    (tab, CR and LF count as printable)."""
    try:
        text = data.decode("utf-8")
    except Exception:
        return False
    if not text:
        return False
    printable = sum(1 for ch in text if ch.isprintable() or ch in "\r\n\t")
    return printable / max(1, len(text)) > 0.9


def _bytes_preview(data: bytes, max_len: int = PREVIEW_BYTES) -> dict[str, Any]:
    preview = data[:max_len].hex(" ")
    if len(data) > max_len:
        preview = f"{preview} …"
    return {"type": "bytes", "length": len(data), "hex_preview": preview}
