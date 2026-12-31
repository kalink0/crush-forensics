# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Command line: the fields of a Protobuf message, schema-less.

    python -m crush.formats.protobuf FILE [--json]

Without --json one line per field on stdout (indented by nesting), each
candidate reading on its own line below it; the status and the counts on
stderr. Exit code 0 when the file was read, also when a status says
decoding stopped (that is a result). 1 when the file can't be read, 2 for
wrong arguments.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from .interp import Interpretation
from .message import decode_message
from .status import Status

EXIT_OK = 0
EXIT_UNREADABLE = 1
EXIT_USAGE = 2


def _interp_json(interp: Interpretation) -> dict[str, str]:
    return {"code": interp.code, "label": interp.label, "value": interp.value}


def _value_json(value: Any) -> Any:
    if not isinstance(value, dict):
        return value
    vtype = value.get("type")
    if vtype == "message":
        return {"type": "message", "entries": entries_json(value["entries"])}
    if vtype == "candidates":
        return {"type": "candidates", "candidates": [_value_json(c) for c in value["candidates"]]}
    return dict(value)


def entries_json(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Every entry with all its keys: ranges as lists, raw as hex."""
    out: list[dict[str, Any]] = []
    for entry in entries:
        item: dict[str, Any] = {}
        for key, val in entry.items():
            if key == "value":
                item[key] = _value_json(val)
            elif key == "interpretations":
                item[key] = [_interp_json(i) for i in val]
            elif key == "raw":
                item[key] = val.hex()
            elif isinstance(val, tuple):
                item[key] = list(val)
            else:
                item[key] = val
        out.append(item)
    return out


def result_json(decoded: dict[str, Any], status: Status | None, path: str) -> dict[str, Any]:
    return {
        "file": path,
        "status": status.to_json() if status is not None else None,
        "depth_limited": decoded["depth_limited"],
        "ambiguous": decoded["ambiguous"],
        "entries": entries_json(decoded["entries"]),
    }


def _scalar_text(entry: dict[str, Any]) -> str:
    value = entry.get("value")
    if not isinstance(value, dict):
        return str(value)
    vtype = value.get("type")
    if vtype == "string":
        return json.dumps(value["text"], ensure_ascii=False)
    if vtype == "bytes":
        return f"bytes ({value['length']}) {entry.get('raw', b'').hex(' ')}".rstrip()
    return str(vtype)


def entries_text(entries: list[dict[str, Any]], indent: int = 0) -> list[str]:
    """One line per field, its candidate readings below it, nested
    messages and candidates indented. Full values, nothing shortened."""
    lines: list[str] = []
    pad = "  " * indent
    for entry in entries:
        start, end = entry["byte_range"]
        lines.append(
            f"{pad}{entry['field']} {entry['wire_type']} [{start}, {end}): {_scalar_text(entry)}"
        )
        raw = entry.get("raw")
        for interp in entry.get("interpretations", []):
            text = raw.hex(" ") if interp.code == "raw_bytes" and raw is not None else interp.value
            lines.append(f"{pad}  = {interp.code}: {text}")
        value = entry.get("value")
        if not isinstance(value, dict):
            continue
        if value.get("type") == "message":
            lines.extend(entries_text(value["entries"], indent + 1))
        elif value.get("type") == "candidates":
            message, string = value["candidates"]
            lines.append(f"{pad}  candidate message:")
            lines.extend(entries_text(message["entries"], indent + 2))
            lines.append(f"{pad}  candidate string: {json.dumps(string['text'], ensure_ascii=False)}")
    return lines


def status_text(st: Status) -> str:
    text = st.code
    if st.params:
        text += " " + json.dumps(st.params, ensure_ascii=False, default=str)
    if st.detail:
        text += f" ({st.detail})"
    return text


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m crush.formats.protobuf",
        description="Decode a Protobuf message without a schema (wire format).",
    )
    parser.add_argument("file", help="the file holding the message")
    parser.add_argument("--json", action="store_true", help="full output as JSON")
    args = parser.parse_args(argv)

    try:
        data = Path(args.file).read_bytes()
    except OSError as exc:
        print(f"{args.file}: {exc}", file=sys.stderr)
        return EXIT_UNREADABLE

    decoded, status = decode_message(data)
    if args.json:
        json.dump(result_json(decoded, status, args.file), sys.stdout, indent=2)
        sys.stdout.write("\n")
        return EXIT_OK
    for reconf in (sys.stdout, sys.stderr):
        if hasattr(reconf, "reconfigure"):
            reconf.reconfigure(errors="backslashreplace")
    for line in entries_text(decoded["entries"]):
        print(line)
    if status is not None:
        print(status_text(status), file=sys.stderr)
    if decoded["depth_limited"]:
        print(f"depth_limited {decoded['depth_limited']}", file=sys.stderr)
    if decoded["ambiguous"]:
        print(f"ambiguous {decoded['ambiguous']}", file=sys.stderr)
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
