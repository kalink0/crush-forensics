# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Command line: a Realm file's header, schema, tables and free list as JSON.

    python -m crush.formats.realm FILE [--key HEX] COMMAND

Commands: header, schema, tables, freelist.

FILE is read ``rb`` and nothing is written next to it. With --key (the raw
64-byte key as hex) FILE is decrypted in memory first; every offset in the
output is then into the decrypted bytes, and ``decryption`` lists the
decryption's statuses.

Output is JSON on stdout: statuses as code/params/detail, bytes as hex (a
bytes value in a table column as {"bytes": hex}, so it isn't taken for
text), infinity/NaN as text. Nothing is left out. Exit code 0 when the
file was read, also when a status says something didn't decode; 1 when
FILE can't be read; 2 for wrong arguments and for a key that can't be used
or doesn't open FILE (then the key's status as JSON on stdout).
"""
from __future__ import annotations

import argparse
import json
import math
import sys
from pathlib import Path
from typing import Any

from .crypto import RealmKeyError, decrypt_realm, parse_hex_key
from .reader import RealmResult, read_realm
from .status import Status

EXIT_OK = 0
EXIT_UNREADABLE = 1
EXIT_USAGE = 2


def _float_text(value: float) -> str:
    if math.isnan(value):
        return "nan"
    return "inf" if value > 0 else "-inf"


def _plain(value: Any) -> Any:
    """*value* as JSON-ready data: statuses as dicts, bytes as hex, tuples
    as lists, dict keys as text, infinity/NaN as text."""
    if isinstance(value, Status):
        return value.to_json()
    if isinstance(value, dict):
        return {k if isinstance(k, str) else str(k): _plain(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_plain(v) for v in value]
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value).hex()
    if isinstance(value, float) and not math.isfinite(value):
        return _float_text(value)
    return value


def _value_json(value: Any) -> Any:
    """A decoded column value: bytes (a Binary value) as {"bytes": hex}, also
    inside a list or dictionary value."""
    if isinstance(value, (bytes, bytearray)):
        return {"bytes": bytes(value).hex()}
    if isinstance(value, dict):
        return {k if isinstance(k, str) else str(k): _value_json(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_value_json(v) for v in value]
    return _plain(value)


def _table_json(table: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in table.items():
        if k == "columns":
            out[k] = {str(idx): [_value_json(x) for x in vals] for idx, vals in v.items()}
        else:
            out[k] = _plain(v)
    return out


def _columns_json(table: dict[str, Any]) -> list[dict[str, Any]]:
    names = table.get("column_names") or []
    types = table.get("column_types") or []
    targets = table.get("column_target_tables") or []
    return [
        {
            "name": name,
            "type": types[i] if i < len(types) else None,
            "target_table": targets[i] if i < len(targets) else None,
        }
        for i, name in enumerate(names)
    ]


def _schema_json(schema: list[str | None], tables: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Every table name with its columns; ``columns`` None for a table whose
    data didn't decode (its reason is in ``cluster_status`` /
    ``pre_cluster_status``). Removed tables' slots are in
    ``removed_tables``, not here."""
    by_name = {t["name"]: t for t in tables}
    return [
        {"name": name, "columns": _columns_json(by_name[name]) if name in by_name else None}
        for name in schema
        if name is not None
    ]


# ---------------------------------------------------------------------------
# Commands: each returns the JSON result for one RealmResult
# ---------------------------------------------------------------------------

def cmd_header(r: RealmResult) -> dict[str, Any]:
    return {
        "header": _plain(r.header),
        "header_status": _plain(r.header_status),
        "active_index": r.active_index,
        "inactive_ref_index": r.inactive_ref_index,
        "top_refs": _plain({k: v for k, v in r.top_refs.items() if k != "schema_diff"}),
        "streaming_form": _plain(r.streaming_form),
        "streaming": _plain(r.streaming),
    }


def cmd_schema(r: RealmResult) -> dict[str, Any]:
    return {
        "header_status": _plain(r.header_status),
        "unsupported_row_format": r.unsupported_row_format,
        "schema": _schema_json(r.schema, r.tables),
        "removed_tables": r.removed_tables,
        "inactive_schema": _schema_json(r.inactive_schema, r.inactive_tables),
        "inactive_removed_tables": r.inactive_removed_tables,
        "schema_diff": _plain(r.top_refs.get("schema_diff")),
        "tables_status": _plain(r.tables_status),
    }


def cmd_tables(r: RealmResult) -> dict[str, Any]:
    return {
        "header_status": _plain(r.header_status),
        "unsupported_row_format": r.unsupported_row_format,
        "tables": [_table_json(t) for t in r.tables],
        "inactive_tables": [_table_json(t) for t in r.inactive_tables],
        "row_data": _plain(r.row_data),
        "cluster_status": _plain(r.cluster_status),
        "pre_cluster_status": _plain(r.pre_cluster_status),
        "tables_status": _plain(r.tables_status),
    }


def cmd_freelist(r: RealmResult) -> dict[str, Any]:
    return {
        "header_status": _plain(r.header_status),
        "freed_blocks": _plain(r.freed_blocks),
        "free_list_statuses": _plain(r.free_list_statuses),
    }


COMMANDS = {
    "header": (cmd_header, "header fields, both top refs and the streaming form"),
    "schema": (cmd_schema, "table names and columns of both snapshots, and how they differ"),
    "tables": (cmd_tables, "tables of both snapshots with every value"),
    "freelist": (cmd_freelist, "free-list entries of both top refs with their bytes"),
}


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m crush.formats.realm",
        description="Read a Realm file's header, schema, tables and free list; output as JSON.",
    )
    parser.add_argument("file", help="the Realm file")
    parser.add_argument("--key", help="encryption key of an encrypted file, 64 bytes as hex")
    parser.add_argument("command", choices=list(COMMANDS), metavar="COMMAND",
                        help="; ".join(f"{n}: {h}" for n, (_f, h) in COMMANDS.items()))
    return parser


def _write(result: dict[str, Any]) -> None:
    json.dump(result, sys.stdout, indent=2, ensure_ascii=False)
    sys.stdout.write("\n")


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    head: dict[str, Any] = {"file": args.file, "command": args.command, "decrypted": args.key is not None}
    try:
        data = Path(args.file).read_bytes()
    except OSError as exc:
        print(f"{args.file}: {exc}", file=sys.stderr)
        return EXIT_UNREADABLE
    decryption: list[Status] = []
    if args.key is not None:
        try:
            data, decryption = decrypt_realm(data, parse_hex_key(args.key))
        except RealmKeyError as exc:
            _write({**head, "key_error": exc.status.to_json()})
            return EXIT_USAGE
        head["decryption"] = _plain(decryption)
    result = COMMANDS[args.command][0](read_realm(data))
    _write({**head, **result})
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
