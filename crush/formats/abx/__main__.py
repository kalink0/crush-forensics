# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Command line: the XML reconstructed from an ABX file.

    python -m crush.formats.abx FILE [--json]

Without --json the XML goes to stdout as UTF-8 (exactly the decoder's
text) and every status to stderr, one per line. Exit code 0 when the file
was read, also when a status says it isn't ABX or decoding stopped (those
are results). 1 when the file can't be read, 2 for wrong arguments.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from .decoder import AbxDecodeResult, AbxNode, ByteRange, decode_abx
from .status import Status

EXIT_OK = 0
EXIT_UNREADABLE = 1
EXIT_USAGE = 2


def _range(r: ByteRange | None) -> list[int] | None:
    return None if r is None else [r[0], r[1]]


def node_json(node: AbxNode) -> dict[str, Any]:
    return {
        "kind": node.kind,
        "origin": node.origin,
        "name": node.name,
        "start": _range(node.start),
        "end": _range(node.end),
        "attrs": [{"name": n, "range": _range(r)} for n, r in node.attrs],
        "text": [_range(r) for r in node.text],
        "tail": [_range(r) for r in node.tail],
        "has_child": node.has_child,
        "top_level": node.top_level,
    }


def result_json(result: AbxDecodeResult, path: str) -> dict[str, Any]:
    return {
        "file": path,
        "xml": result.xml,
        "wrapper": result.wrapper,
        "statuses": [st.to_json() for st in result.warnings],
        "nodes": [node_json(n) for n in result.nodes],
    }


def status_text(st: Status) -> str:
    text = st.code
    if st.params:
        text += " " + json.dumps(st.params, ensure_ascii=False, default=str)
    if st.detail:
        text += f" ({st.detail})"
    return text


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m crush.formats.abx",
        description="Reconstruct the XML of an ABX (Android Binary XML) file.",
    )
    parser.add_argument("file", help="the ABX file")
    parser.add_argument("--json", action="store_true", help="full output as JSON")
    args = parser.parse_args(argv)

    try:
        data = Path(args.file).read_bytes()
    except OSError as exc:
        print(f"{args.file}: {exc}", file=sys.stderr)
        return EXIT_UNREADABLE

    result = decode_abx(data)
    if args.json:
        json.dump(result_json(result, args.file), sys.stdout, indent=2)
        sys.stdout.write("\n")
        return EXIT_OK
    sys.stdout.flush()
    sys.stdout.buffer.write(result.xml.encode("utf-8"))
    sys.stdout.buffer.flush()
    if hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(errors="backslashreplace")
    for st in result.warnings:
        print(status_text(st), file=sys.stderr)
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
