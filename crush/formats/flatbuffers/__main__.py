# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Command line: the structure of a FlatBuffer, schema-less or against a
binary schema.

    python -m crush.formats.flatbuffers FILE [--schema SCHEMA.bfbs [--root-type TYPE]] [--json]

Without --json one line per node on stdout (indented by nesting), each
candidate reading and each status of a node on its own line below it, then
the unreferenced ranges; the statuses about the whole decode, the root
layouts that don't validate and the counts on stderr. Exit code 0 when the
file was read, also when no root layout validates (that is a result). 1
when a file can't be read, 2 for wrong arguments (a schema that isn't a
usable .bfbs, a root type that isn't a table of it).

No scalar readings are passed in, so 4- and 8-byte slots get the package's
own type readings and the result carries timestamp_readings_not_computed
(README.md).
"""
from __future__ import annotations

import argparse
import json
import math
import sys
from pathlib import Path
from typing import Any, TextIO

from .bfbs import SchemaError, read_bfbs
from .schema import decode_with_schema
from .schemaless import decode_buffer
from .status import Status

EXIT_OK = 0
EXIT_UNREADABLE = 1
EXIT_USAGE = 2

# Keys of a node that the listing shows in its own form (or, for
# target_node, not again: the node it holds is listed where it was decoded
# first, at the offset the ref's "target" names).
_OWN_FORM = frozenset({
    "node", "range", "highlight", "children", "interpretations", "issue", "target_node",
})


def _float_text(value: float) -> str:
    if math.isnan(value):
        return "nan"
    return "inf" if value > 0 else "-inf"


def _plain(value: Any) -> Any:
    """*value* one level down as JSON-ready: statuses and readings as
    dicts, tuples as lists, bytes as hex, NaN/infinity as text, a node's
    target_node left out (the node is listed where it was decoded first)."""
    if isinstance(value, Status):
        return value.to_json()
    if isinstance(value, tuple) and {"code", "label", "value"} <= set(getattr(value, "_fields", ())):
        reading: Any = value
        return {"code": reading.code, "label": reading.label, "value": reading.value}
    if isinstance(value, dict):
        return {k: v for k, v in value.items() if k != "target_node"}
    if isinstance(value, (list, tuple)):
        return list(value)
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value).hex()
    if isinstance(value, float) and not math.isfinite(value):
        return _float_text(value)
    return value


def write_json(obj: Any, out: TextIO, indent: int = 2) -> None:
    """*obj* as indented JSON, written without recursion (node trees nest
    as deep as the buffer's offsets do)."""
    # Frame: [items iterator, closing bracket, level, is a dict, first item]
    stack: list[list[Any]] = []

    def start(value: Any, level: int) -> None:
        value = _plain(value)
        if isinstance(value, dict) and value:
            out.write("{")
            stack.append([iter(value.items()), "}", level, True, True])
        elif isinstance(value, list) and value:
            out.write("[")
            stack.append([iter(value), "]", level, False, True])
        else:
            out.write(json.dumps(value))

    start(obj, 0)
    while stack:
        frame = stack[-1]
        items, close, level, is_dict, first = frame
        try:
            item = next(items)
        except StopIteration:
            stack.pop()
            out.write("\n" + " " * (indent * level) + close)
            continue
        out.write(("" if first else ",") + "\n" + " " * (indent * (level + 1)))
        frame[4] = False
        if is_dict:
            key, item = item
            out.write(json.dumps(str(key)) + ": ")
        start(item, level + 1)


def status_text(st: Status) -> str:
    text = st.code
    params = st.to_json().get("params")
    if params:
        text += " " + json.dumps(params, ensure_ascii=False, default=str)
    if st.detail:
        text += f" ({st.detail})"
    return text


def _fact_text(value: Any) -> str:
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).hex(" ")
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, tuple) and len(value) == 2 and all(isinstance(v, int) for v in value):
        return f"[{value[0]}, {value[1]})"
    if isinstance(value, float) and not math.isfinite(value):
        return _float_text(value)
    return str(value)


def nodes_text(nodes: list[dict[str, Any]]) -> list[str]:
    """One line per node: its kind, every fact it has and its byte range;
    its readings (``= code: value``) and its status (``! code``) below it,
    its children indented. Full values, nothing shortened."""
    lines: list[str] = []
    stack: list[tuple[dict[str, Any], int]] = [(n, 0) for n in reversed(nodes)]
    while stack:
        node, level = stack.pop()
        pad = "  " * level
        facts = " ".join(
            f"{key}={_fact_text(value)}" for key, value in node.items() if key not in _OWN_FORM
        )
        line = f"{pad}{node['node']}"
        if facts:
            line += f" {facts}"
        if "range" in node:
            line += f" {_fact_text(tuple(node['range']))}"
        lines.append(line)
        if node.get("issue") is not None:
            lines.append(f"{pad}  ! {status_text(node['issue'])}")
        for reading in node.get("interpretations") or []:
            lines.append(f"{pad}  = {reading.code}: {reading.value}")
        stack.extend((child, level + 1) for child in reversed(node.get("children") or []))
    return lines


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m crush.formats.flatbuffers",
        description="Decode a FlatBuffer: schema-less, or against a binary schema (.bfbs).",
    )
    parser.add_argument("file", help="the file holding the buffer")
    parser.add_argument(
        "--schema", help="a binary schema (.bfbs, written by flatc -b --schema --bfbs-builtins)",
    )
    parser.add_argument(
        "--root-type", help="the buffer's root table (default: the schema's root_type)",
    )
    parser.add_argument("--json", action="store_true", help="full output as JSON")
    args = parser.parse_args(argv)
    if args.root_type and not args.schema:
        parser.error("--root-type needs --schema")

    try:
        data = Path(args.file).read_bytes()
    except OSError as exc:
        print(f"{args.file}: {exc}", file=sys.stderr)
        return EXIT_UNREADABLE

    if args.schema:
        try:
            schema_bytes = Path(args.schema).read_bytes()
        except OSError as exc:
            print(f"{args.schema}: {exc}", file=sys.stderr)
            return EXIT_UNREADABLE
        try:
            schema = read_bfbs(schema_bytes)
        except SchemaError as exc:
            message = f"{args.schema}: {status_text(exc.status)}"
            if exc.status.code == "schema.not_bfbs":
                message += (
                    "; --schema takes a binary schema only. Compile a .fbs with"
                    " flatc -b --schema --bfbs-builtins"
                )
            print(message, file=sys.stderr)
            return EXIT_USAGE
        root_type = args.root_type or schema.root_table
        tables = schema.table_names()
        if root_type is None or root_type not in tables:
            what = (
                "the schema declares no root_type; pass --root-type"
                if root_type is None else f"{root_type} is not a table of the schema"
            )
            print(f"{args.schema}: {what}. Tables: {', '.join(tables)}", file=sys.stderr)
            return EXIT_USAGE
        decoded = decode_with_schema(schema, root_type, data)
    else:
        decoded = decode_buffer(data)

    if args.json:
        result = {"file": args.file, "schema": args.schema, **decoded}
        write_json(result, sys.stdout)
        sys.stdout.write("\n")
        return EXIT_OK
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="backslashreplace")
    for line in nodes_text(decoded["buffers"]):
        print(line)
    for start, end in decoded["unreferenced"]:
        print(f"unreferenced [{start}, {end})")
    for st in decoded.get("statuses", []):
        print(status_text(st), file=sys.stderr)
    for st in decoded["root_failures"]:
        print(f"root_failure {status_text(st)}", file=sys.stderr)
    for key in ("ambiguous", "cycles", "issues"):
        if decoded.get(key):
            print(f"{key} {decoded[key]}", file=sys.stderr)
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
