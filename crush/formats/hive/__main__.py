# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Command line: list every frame of a Hive box.

    python -m crush.formats.hive BOX [--key HEX] [--json]

Exit code 0 when the file was read, also when the walk stops early (that is
a result). 1 when the file can't be read, 2 for wrong arguments (including a
key that isn't 32 bytes).
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from .box import BoxRead, key_problem, read_box
from .reader import AES_KEY_LENGTH, stored_type_id, type_name
from .status import Status

EXIT_OK = 0
EXIT_UNREADABLE = 1
EXIT_USAGE = 2


def _status_json(st: Status | None) -> dict[str, Any] | None:
    return st.to_json() if st is not None else None


def _node_json(node: dict[str, Any]) -> dict[str, Any]:
    """A value tree as JSON: every field the reader sets, except its internal
    equality key."""
    out: dict[str, Any] = {}
    for k, v in node.items():
        if k == "_eq":
            continue
        if k == "issue":
            out[k] = _status_json(v)
        elif k == "children":
            out[k] = [{"label": c["label"], "node": _node_json(c["node"])} for c in v]
        elif k == "interpretations":
            out[k] = [_node_json(n) for n in v]
        elif k == "content":
            out[k] = list(v)
        else:
            out[k] = v
    return out


def _type_id(rec: dict[str, Any]) -> int | None:
    """The value's stored type ID, where the value bytes are plain (not a
    deletion, not ciphertext left undecrypted, not an unverified frame)."""
    if rec["deleted"] or rec["value_type"] == "(not decoded)":
        return None
    if rec["value_plain"] is not None:
        buf = rec["value_plain"]
    elif rec["value_type"] == "(encrypted)":
        return None
    else:
        buf = rec["value_raw"]
    return stored_type_id(buf, 0, len(buf))


def _frame_json(rec: dict[str, Any]) -> dict[str, Any]:
    tid = _type_id(rec)
    return {
        "index": rec["index"],
        "offset": rec["offset"],
        "length": rec["length"],
        "state": rec["state"],
        "crc_seed": rec["crc_seed"],
        "key_type": rec["key_type"],
        "key": rec["key"],
        "deleted": rec["deleted"],
        "type_id": tid,
        "type_name": type_name(tid) if tid is not None else None,
        "heuristic": rec["heuristic"],
        "value": _node_json(rec["value"]) if rec["value"] is not None else None,
        "value_hex": rec["value_raw"].hex(),
        "value_plain_hex": rec["value_plain"].hex() if rec["value_plain"] is not None else None,
        "statuses": [st.to_json() for st in rec["issues"]],
    }


def _frames_in_file_order(box: BoxRead) -> list[dict[str, Any]]:
    recs = box.records + box.unverified + box.recovered
    return sorted(recs, key=lambda r: (r["offset"], r["index"]))


def box_json(box: BoxRead, path: str) -> dict[str, Any]:
    stop = box.stop
    unv = box.unverified_info
    return {
        "file": path,
        "size": box.size,
        "encrypted": box.encrypted,
        "key_problem": _status_json(key_problem(box)),
        "counts": dict(box.counts),
        "crc_seeds": dict(box.crc_seeds),
        "frames": [_frame_json(r) for r in _frames_in_file_order(box)],
        "stop": None if stop is None else {
            "offset": stop["offset"],
            "declared_length": stop["declared_length"],
            "bytes_after": stop["bytes_after"],
            "reason": _status_json(stop["reason"]),
            "behaviour": _status_json(stop["behaviour"]),
            "hint": _status_json(stop["hint"]),
        },
        "unverified_chain": None if unv is None else {
            "count": unv["count"],
            "reaches_end": unv["reaches_end"],
            "end_offset": unv["end_offset"],
            "end_reason": _status_json(unv["end_reason"]),
        },
    }


def _status_text(st: Status | None) -> str:
    if st is None:
        return "-"
    text = st.code
    if st.params:
        text += " " + json.dumps(st.params, ensure_ascii=False, default=str)
    if st.detail:
        text += f" ({st.detail})"
    return text


def box_text(box: BoxRead, path: str) -> list[str]:
    lines = [
        f"{path}: {box.size:,} B, "
        + ("read with key" if box.encrypted else "read without key"),
        "counts: " + ", ".join(f"{k} {v:,}" for k, v in box.counts.items()),
    ]
    problem = key_problem(box)
    if problem is not None:
        lines.append(f"key: {_status_text(problem)}")
    for rec in _frames_in_file_order(box):
        tid = _type_id(rec)
        key = json.dumps(rec["key"], ensure_ascii=False) if isinstance(rec["key"], str) else str(rec["key"])
        parts = [
            f"#{rec['index']}", f"@{rec['offset']}", f"len {rec['length']}", rec["state"],
            f"crc {rec['crc_seed']}", f"key {key}",
        ]
        if rec["deleted"]:
            parts.append("(deletion)")
        elif rec["value"] is not None:
            name = type_name(tid) if tid is not None else rec["value_type"]
            parts.append(f"{name}: {json.dumps(rec['value_text'], ensure_ascii=False)}")
            if rec["heuristic"]:
                parts.append("[heuristic]")
        else:
            parts.append(f"value {rec['value_raw'].hex()}")
        if rec["issues"]:
            parts.append("| " + "; ".join(_status_text(st) for st in rec["issues"]))
        lines.append("  ".join(parts))
    stop = box.stop
    if stop is None:
        lines.append("stop: none, the frames reach exactly to the end of the file")
    else:
        line = (f"stop @{stop['offset']}: {_status_text(stop['reason'])}"
                f" | {_status_text(stop['behaviour'])}")
        if stop["hint"] is not None:
            line += f" | {_status_text(stop['hint'])}"
        lines.append(line)
    unv = box.unverified_info
    if unv is not None:
        end = ("reaches the end of the file" if unv["reaches_end"]
               else f"ends @{unv['end_offset']}: {_status_text(unv['end_reason'])}")
        lines.append(f"unverified chain: {unv['count']} frame(s), {end}")
    return lines


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m crush.formats.hive",
        description="List every frame of a Hive box (isar/hive 2.x, Hive CE).",
    )
    parser.add_argument("box", help="the box file")
    parser.add_argument("--key", help=f"AES key of an encrypted box, {AES_KEY_LENGTH} bytes as hex")
    parser.add_argument("--json", action="store_true", help="full output as JSON")
    args = parser.parse_args(argv)

    key: bytes | None = None
    if args.key is not None:
        try:
            key = bytes.fromhex(args.key)
        except ValueError:
            parser.error("--key: not hex")
        if len(key) != AES_KEY_LENGTH:
            st = Status("key_length", {"length": len(key)})
            print(json.dumps(st.to_json()) if args.json else _status_text(st), file=sys.stderr)
            return EXIT_USAGE

    try:
        data = Path(args.box).read_bytes()
    except OSError as exc:
        print(f"{args.box}: {exc}", file=sys.stderr)
        return EXIT_UNREADABLE

    box = read_box(data, key)
    if args.json:
        json.dump(box_json(box, args.box), sys.stdout, indent=2)
        sys.stdout.write("\n")
    else:
        if hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(errors="backslashreplace")
        for line in box_text(box, args.box):
            print(line)
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
