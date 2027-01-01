# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Command line: a SQLite database's WAL frames, earlier states, rollback
journal, freelist, freeblocks and unallocated space.

    python -m crush.formats.sqlite DB COMMAND [--wal WAL] [--shm SHM] [--journal JOURNAL] [--json]

Commands: frames, states, state-copy --state TAG --out PATH, journal,
freelist, freeblocks, unallocated.

DB's -wal, -shm and -journal are found next to it by name (DB-wal, ...) or
given with --wal, --shm, --journal. Evidence is never opened through
sqlite3 and nothing is written next to it: files are read ``rb`` (the -shm
before anything else); for the freelist's candidates, which need the
schema, DB and its -wal are copied into a temporary directory, the copy is
opened read-only and the directory is deleted at the end. state-copy writes
only --out.

Without --json a listing on stdout, the statuses on stderr; with --json
everything as JSON on stdout (statuses as code/params/detail, bytes as hex,
ranges as [start, end)). Nothing is left out. Exit code 0 when the files
were read, also when a status says something is damaged; 1 when a file
can't be read (also a -wal or -journal the command needs that isn't
there); 2 for wrong arguments and what isn't supported: a file without the
SQLite header (an encrypted database, SQLCipher, or not a SQLite database),
a state that isn't available or an --out that exists.
"""
from __future__ import annotations

import argparse
import json
import math
import shutil
import sqlite3
import sys
import tempfile
from pathlib import Path
from typing import Any, TextIO

from .freeblocks import scan_database_freeblocks
from .freelist import candidate_tiers, carve_freelist_rows, carve_targets, unmatched_targets, walk_freelist_pages
from .journal import extract_journal_rows, parse_rollback_journal, read_db_header_page_size
from .state_copy import list_states, write_state_copy
from .status import Status
from .unallocated import scan_database_unallocated
from .wal import build_wal_page_overlay, classify_wal_frames, read_wal_index, wal_log_end

EXIT_OK = 0
EXIT_UNREADABLE = 1
EXIT_USAGE = 2

_SQLITE_MAGIC = b"SQLite format 3\x00"
_DB_HEADER_SIZE = 100


class _Stop(Exception):
    """Ends the command with *message* on stderr and exit code *code*."""

    def __init__(self, code: int, message: str) -> None:
        super().__init__(message)
        self.code = code


# ---------------------------------------------------------------------------
# Output forms
# ---------------------------------------------------------------------------

def _float_text(value: float) -> str:
    if math.isnan(value):
        return "nan"
    return "inf" if value > 0 else "-inf"


def _plain(value: Any) -> Any:
    """*value* as JSON-ready data: statuses as dicts, bytes as hex, tuples
    and sets as lists, infinity/NaN as text."""
    if isinstance(value, Status):
        return value.to_json()
    if isinstance(value, dict):
        return {str(k): _plain(v) for k, v in value.items()}
    if isinstance(value, (set, frozenset)):
        return [_plain(v) for v in sorted(value)]
    if isinstance(value, (list, tuple)):
        return [_plain(v) for v in value]
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value).hex()
    if isinstance(value, float) and not math.isfinite(value):
        return _float_text(value)
    return value


def _value_json(value: Any) -> Any:
    """A decoded record value: bytes (a BLOB, or TEXT that isn't UTF-8) as
    {"bytes": hex}, so it isn't taken for a TEXT value."""
    if isinstance(value, (bytes, bytearray)):
        return {"bytes": bytes(value).hex()}
    return _plain(value)


def _value_text(value: Any) -> str:
    if value is None:
        return "NULL"
    if isinstance(value, (bytes, bytearray)):
        return f"x'{bytes(value).hex()}'"
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, float) and not math.isfinite(value):
        return _float_text(value)
    return str(value)


def status_text(st: Status) -> str:
    text = st.code
    params = st.to_json().get("params")
    if params:
        text += " " + json.dumps(params, ensure_ascii=False, default=str)
    if st.detail:
        text += f" ({st.detail})"
    return text


def _opt_status(st: Status | None) -> str:
    return "-" if st is None else status_text(st)


# ---------------------------------------------------------------------------
# Inputs
# ---------------------------------------------------------------------------

class _Inputs:
    """DB and the files read with it, found by name or given."""

    def __init__(self, args: argparse.Namespace) -> None:
        self.db = Path(args.db)
        self.wal_path = Path(args.wal) if args.wal else Path(f"{self.db}-wal")
        self.shm_path = Path(args.shm) if args.shm else Path(f"{self.db}-shm")
        self.journal_path = Path(args.journal) if args.journal else Path(f"{self.db}-journal")
        self.wal_given = bool(args.wal)
        self.shm_given = bool(args.shm)
        self.journal_given = bool(args.journal)

    def read_header(self) -> int:
        """DB's page size, from its 100-byte header."""
        try:
            with open(self.db, "rb") as fh:
                header = fh.read(_DB_HEADER_SIZE)
        except OSError as exc:
            raise _Stop(EXIT_UNREADABLE, f"{self.db}: {exc}") from exc
        if header[:16] != _SQLITE_MAGIC:
            raise _Stop(EXIT_USAGE, (
                f"{self.db}: no SQLite header ('SQLite format 3' at offset 0): an encrypted database"
                " (SQLCipher), which the command line doesn't read, or not a SQLite database"
            ))
        if len(header) < _DB_HEADER_SIZE:
            raise _Stop(EXIT_UNREADABLE, f"{self.db}: shorter than the {_DB_HEADER_SIZE}-byte database header")
        page_size = read_db_header_page_size(header)
        if page_size < 512 or page_size > 65536 or page_size & (page_size - 1):
            raise _Stop(EXIT_UNREADABLE, f"{self.db}: the header's page size {page_size} isn't valid")
        return page_size

    def shm(self) -> bytes | None:
        """The -shm, None when there is none (read_wal_index() says so)."""
        if not self.shm_given and not self.shm_path.exists():
            return None
        try:
            return self.shm_path.read_bytes()
        except OSError as exc:
            raise _Stop(EXIT_UNREADABLE, f"{self.shm_path}: {exc}") from exc

    def wal(self, needed: bool) -> bytes | None:
        """The -wal; None when there is none and the command can do without."""
        if not self.wal_given and not self.wal_path.exists():
            if needed:
                raise _Stop(EXIT_UNREADABLE, f"{self.wal_path}: no -wal file (give one with --wal)")
            return None
        try:
            return self.wal_path.read_bytes()
        except OSError as exc:
            raise _Stop(EXIT_UNREADABLE, f"{self.wal_path}: {exc}") from exc

    def journal(self) -> bytes:
        if not self.journal_given and not self.journal_path.exists():
            raise _Stop(EXIT_UNREADABLE, f"{self.journal_path}: no -journal file (give one with --journal)")
        try:
            return self.journal_path.read_bytes()
        except OSError as exc:
            raise _Stop(EXIT_UNREADABLE, f"{self.journal_path}: {exc}") from exc


def _frames(wal: bytes, wal_path: Path, problems: list[Status]) -> tuple[int, list[dict[str, Any]]]:
    classified = classify_wal_frames(wal, problems)
    if classified is None:
        raise _Stop(EXIT_UNREADABLE, f"{wal_path}: not a WAL file (no WAL magic, or shorter than its 32-byte header)")
    return classified


def _checkpoint_json(checkpoint: Any) -> dict[str, Any]:
    return {
        "usable": checkpoint.usable,
        "status": checkpoint.status(),
        "reason": checkpoint.reason,
        "header_values": checkpoint.header_values(),
    }


# ---------------------------------------------------------------------------
# Commands: each returns (JSON result, listing lines, statuses)
# ---------------------------------------------------------------------------

Result = tuple[dict[str, Any], list[str], list[Status]]


def cmd_frames(inp: _Inputs, args: argparse.Namespace) -> Result:
    shm = inp.shm()
    inp.read_header()
    wal = inp.wal(needed=True)
    assert wal is not None
    problems: list[Status] = []
    page_size, frames = _frames(wal, inp.wal_path, problems)
    log_end = wal_log_end(wal)
    checkpoint = read_wal_index(shm, wal)
    lines = [f"page size {page_size}, {len(frames)} frames"]
    for f in frames:
        line = (
            f"frame {f['frame']} page {f['page']} offset {f['offset']} db_size {f['db_size']}"
            f" commit {'yes' if f['is_commit'] else 'no'} salt_ok {'yes' if f['salt_ok'] else 'no'}"
            f" tx {'-' if f['tx'] is None else f['tx']} {f['status']}"
        )
        if f["reason"] is not None:
            line += f" reason {status_text(f['reason'])}"
        lines.append(line)
    lines.append(f"log end: {_opt_status(log_end)}")
    lines.append(f"checkpoint: {status_text(checkpoint.status())}")
    lines.append(f"WAL-index: {'usable' if checkpoint.usable else 'not usable'}"
                 + ("" if checkpoint.reason is None else f" ({status_text(checkpoint.reason)})"))
    values = checkpoint.header_values()
    if values is not None:
        lines.append(f"WAL-index header: {status_text(values)}")
    result = {
        "page_size": page_size, "frames": frames, "log_end": log_end,
        "checkpoint": _checkpoint_json(checkpoint),
    }
    return result, lines, problems


def _state_list(inp: _Inputs) -> tuple[int, bytes, list[dict[str, Any]], int, Any, list[Any], list[Status]]:
    shm = inp.shm()
    db_page_size = inp.read_header()
    wal = inp.wal(needed=True)
    assert wal is not None
    problems: list[Status] = []
    page_size, frames = _frames(wal, inp.wal_path, problems)
    checkpoint = read_wal_index(shm, wal)
    states = list_states(inp.db, wal, frames, page_size, checkpoint, False)
    return db_page_size, wal, frames, page_size, checkpoint, states, problems


def _state_json(entry: Any) -> dict[str, Any]:
    return {
        "tag": entry.file_tag() or None, "kind": entry.kind, "end_frame": entry.end_frame, "tx": entry.tx,
        "label": entry.label(), "title": entry.title(), "unavailable": entry.unavailable,
        "page_count": entry.page_count, "lost": entry.lost, "absent": entry.absent,
    }


def cmd_states(inp: _Inputs, args: argparse.Namespace) -> Result:
    _db_ps, _wal, _frames_, page_size, checkpoint, states, problems = _state_list(inp)
    lines = [f"checkpoint: {status_text(checkpoint.status())}"]
    if not states:
        lines.append("no state but the current one (the WAL's log has no transaction)")
    for e in states:
        line = f"{e.file_tag() or '(current)'} {status_text(e.title())}"
        if e.kind != "current":
            line += f" pages {e.page_count} lost {sorted(e.lost)} absent {sorted(e.absent)}"
        line += f" unavailable {_opt_status(e.unavailable)}"
        lines.append(line)
    result = {
        "page_size": page_size, "checkpoint": _checkpoint_json(checkpoint),
        "states": [_state_json(e) for e in states],
    }
    return result, lines, problems


def cmd_state_copy(inp: _Inputs, args: argparse.Namespace) -> Result:
    out = Path(args.out)
    sidecars = {Path(f"{inp.db}{s}").absolute() for s in ("", "-wal", "-shm", "-journal")}
    if out.absolute() in sidecars:
        raise _Stop(EXIT_USAGE, f"{out}: --out names DB or a file SQLite reads with it (-wal, -shm, -journal)")
    if out.exists() or out.is_symlink():
        raise _Stop(EXIT_USAGE, f"{out}: --out exists; it is never overwritten")
    _db_ps, wal, frames, page_size, checkpoint, states, problems = _state_list(inp)
    tags = [e.file_tag() for e in states if e.file_tag()]
    entry = next((e for e in states if e.file_tag() and e.file_tag() == args.state), None)
    if entry is None:
        raise _Stop(EXIT_USAGE, f"--state {args.state}: no such state; states: {', '.join(tags) or 'none'}")
    if entry.unavailable is not None:
        raise _Stop(EXIT_USAGE, f"--state {args.state}: not available: {status_text(entry.unavailable)}")
    try:
        write_state_copy(inp.db, wal, frames, page_size, checkpoint, entry, out)
    except OSError as exc:
        raise _Stop(EXIT_UNREADABLE, f"{out}: {exc}") from exc
    zeros = sorted(entry.lost | entry.absent)
    lines = [
        f"{out}: {status_text(entry.title())}, {entry.page_count} pages of {page_size} bytes",
        f"lost pages (a checkpoint overwrote them), written as zeros: {sorted(entry.lost)}",
        f"absent pages (in no file), written as zeros: {sorted(entry.absent)}",
    ]
    if zeros:
        lines.append("tables and indexes reaching these pages can't be read from the copy")
    result = {"out": str(out), "page_size": page_size, "state": _state_json(entry), "complete": not zeros}
    return result, lines, problems


def cmd_journal(inp: _Inputs, args: argparse.Namespace) -> Result:
    inp.read_header()
    data = inp.journal()
    parsed = parse_rollback_journal(data)
    problems: list[Status] = []
    rows = extract_journal_rows(parsed, problems)
    segments = []
    lines = [f"page size {parsed.page_size}, {len(parsed.segments)} segments,"
             f" mergeable {'yes' if parsed.mergeable else 'no'}"]
    if parsed.error is not None:
        lines.append(f"error: {status_text(parsed.error)}")
    for seg in parsed.segments:
        h = seg.header
        header = {
            "offset": h.offset, "n_rec": h.n_rec, "nonce": h.nonce, "db_orig_size": h.db_orig_size,
            "sector_size": h.sector_size, "page_size": h.page_size, "records_start": h.records_start,
        }
        lines.append(
            f"segment {seg.index} at {h.offset}: n_rec {h.n_rec} nonce {h.nonce} db_orig_size {h.db_orig_size}"
            f" sector_size {h.sector_size} page_size {h.page_size} records_start {h.records_start}"
            f" fully_valid {'yes' if seg.fully_valid else 'no'}"
        )
        records = []
        for r in seg.records:
            records.append({
                "record": r.record_index, "page": r.page_num,
                "page_range": [r.page_offset, r.page_offset + r.page_size],
                "checksum_offset": r.checksum_offset, "checksum_stored": r.checksum_stored,
                "checksum_computed": r.checksum_computed, "checksum_valid": r.checksum_valid,
            })
            lines.append(
                f"  record {r.record_index} page {r.page_num} data [{r.page_offset}, {r.page_offset + r.page_size})"
                f" checksum stored {r.checksum_stored} computed {r.checksum_computed}"
                f" {'valid' if r.checksum_valid else 'NOT valid'}"
            )
        segments.append({"index": seg.index, "header": header, "fully_valid": seg.fully_valid, "records": records})
    trailing = parsed.trailing_data or b""
    lines.append(f"trailing bytes [{parsed.trailing_offset}, {parsed.trailing_offset + len(trailing)}):"
                 f" {trailing.hex() or '-'}")
    out_rows = []
    for jr in rows:
        out_rows.append({
            "segment": jr.segment_index, "record": jr.record_index, "page": jr.page_num, "kind": jr.kind,
            "rowid": jr.rowid,
            "values": None if jr.values is None else [_value_json(v) for v in jr.values],
            "raw": jr.raw, "range": [jr.file_offset, jr.file_offset + jr.byte_length],
            "checksum_valid": jr.checksum_valid,
        })
        content = (
            ", ".join(_value_text(v) for v in jr.values) if jr.values is not None
            else f"x'{(jr.raw or b'').hex()}'"
        )
        lines.append(
            f"row segment {jr.segment_index} record {jr.record_index} page {jr.page_num} {jr.kind}"
            f" rowid {'-' if jr.rowid is None else jr.rowid}"
            f" [{jr.file_offset}, {jr.file_offset + jr.byte_length})"
            f" checksum {'valid' if jr.checksum_valid else 'NOT valid'}: {content}"
        )
    result = {
        "journal": str(inp.journal_path), "page_size": parsed.page_size, "mergeable": parsed.mergeable,
        "error": parsed.error, "segments": segments,
        "trailing": {"range": [parsed.trailing_offset, parsed.trailing_offset + len(trailing)], "data": trailing},
        "rows": out_rows,
    }
    return result, lines, problems


def _schema_targets(inp: _Inputs) -> tuple[dict[str, Any] | None, str | None]:
    """carve_targets() through a read-only connection to a copy of DB and
    its -wal in a temporary directory, deleted afterwards; (None, error)
    when the copy's schema can't be read."""
    with tempfile.TemporaryDirectory(prefix="crush-sqlite-") as tmp:
        copy = Path(tmp) / (inp.db.name or "database")
        try:
            shutil.copyfile(inp.db, copy)
            if inp.wal_given or inp.wal_path.exists():
                shutil.copyfile(inp.wal_path, f"{copy}-wal")
        except OSError as exc:
            return None, str(exc)
        try:
            conn = sqlite3.connect(f"{copy.absolute().as_uri()}?mode=ro", uri=True)
        except sqlite3.Error as exc:
            return None, str(exc)
        try:
            return carve_targets(conn), None
        except sqlite3.Error as exc:
            return None, str(exc)
        finally:
            conn.close()


def cmd_freelist(inp: _Inputs, args: argparse.Namespace) -> Result:
    page_size = inp.read_header()
    wal = inp.wal(needed=False)
    overlay = build_wal_page_overlay(wal, page_size) if wal is not None else None
    problems: list[Status] = []
    entries = walk_freelist_pages(inp.db, page_size, overlay, problems)
    carved = carve_freelist_rows(inp.db, page_size, entries, overlay, problems)
    targets, schema_error = _schema_targets(inp)
    if targets is not None:
        not_matched = unmatched_targets(targets)
        if not_matched is not None:
            problems.append(not_matched)

    lines = [f"page size {page_size}, -wal {'read' if wal is not None else 'none'}"]
    lines += [f"freelist page {e['page']} {e['kind']}" for e in entries]
    if schema_error is not None:
        lines.append(f"heuristic candidates not computed: the schema can't be read ({schema_error})")
    out_pages = []
    for c in carved:
        rows = []
        for rowid, values in c["rows"]:
            row: dict[str, Any] = {"rowid": rowid, "values": [_value_json(v) for v in values]}
            text = (
                f"carved page {c['page']} ({c['kind']}, {c['btree']} b-tree)"
                f" rowid {'-' if rowid is None else rowid}: {', '.join(_value_text(v) for v in values)}"
            )
            if targets is not None:
                full, count_only = candidate_tiers(values, c["btree"], targets)
                row["heuristic_candidates"] = {"count_and_storage_classes": full, "count_only": count_only}
                text += f" | heuristic candidates: count+classes {full} count only {count_only}"
            rows.append(row)
            lines.append(text)
        out_pages.append({"page": c["page"], "kind": c["kind"], "btree": c["btree"], "rows": rows})
    result = {
        "page_size": page_size, "wal": str(inp.wal_path) if wal is not None else None,
        "pages": entries, "carved": out_pages, "schema_error": schema_error,
    }
    return result, lines, problems


def _scan(inp: _Inputs, scan: Any, what: str) -> Result:
    page_size = inp.read_header()
    wal = inp.wal(needed=False)
    overlay = build_wal_page_overlay(wal, page_size) if wal is not None else None
    problems: list[Status] = []
    found = scan(inp.db, page_size, overlay, problems)
    lines = [f"page size {page_size}, -wal {'read' if wal is not None else 'none'}, {len(found)} {what}"]
    for e in found:
        lines.append(
            f"page {e['page']} type 0x{e['page_type']:02X} offset {e['offset']} size {e['size']}:"
            f" x'{e['data'].hex()}'"
        )
    result = {"page_size": page_size, "wal": str(inp.wal_path) if wal is not None else None, what: found}
    return result, lines, problems


def cmd_freeblocks(inp: _Inputs, args: argparse.Namespace) -> Result:
    return _scan(inp, scan_database_freeblocks, "freeblocks")


def cmd_unallocated(inp: _Inputs, args: argparse.Namespace) -> Result:
    return _scan(inp, scan_database_unallocated, "unallocated")


COMMANDS = {
    "frames": (cmd_frames, "WAL frames with their status, the log end and the checkpoint"),
    "states": (cmd_states, "the database states the WAL gives"),
    "state-copy": (cmd_state_copy, "write one state as a database file to --out"),
    "journal": (cmd_journal, "rollback journal segments, page records and rows"),
    "freelist": (cmd_freelist, "freelist trunk/leaf pages and the cells carved from them"),
    "freeblocks": (cmd_freeblocks, "freeblocks of every page holding records"),
    "unallocated": (cmd_unallocated, "unallocated space of every page holding records"),
}


def _parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--wal", help="the -wal file (default: DB-wal)")
    common.add_argument("--shm", help="the -shm file (default: DB-shm)")
    common.add_argument("--journal", help="the rollback journal (default: DB-journal)")
    common.add_argument("--json", action="store_true", help="full output as JSON")
    parser = argparse.ArgumentParser(
        prog="python -m crush.formats.sqlite",
        description="Read a SQLite database's WAL, states, rollback journal, freelist, freeblocks"
                    " and unallocated space, without opening it through sqlite3.",
    )
    parser.add_argument("db", help="the database file")
    sub = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")
    for name, (_func, help_text) in COMMANDS.items():
        cmd = sub.add_parser(name, parents=[common], help=help_text, description=help_text)
        if name == "state-copy":
            cmd.add_argument("--state", required=True, help="the state's tag, as `states` lists it")
            cmd.add_argument("--out", required=True, help="the file to write; must not exist")
    return parser


def _write(result: dict[str, Any], out: TextIO) -> None:
    json.dump(_plain(result), out, indent=2, ensure_ascii=False)
    out.write("\n")


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    inp = _Inputs(args)
    func = COMMANDS[args.command][0]
    try:
        result, lines, problems = func(inp, args)
    except _Stop as stop:
        print(str(stop), file=sys.stderr)
        return stop.code
    if args.json:
        _write({"db": str(inp.db), "command": args.command, **result, "statuses": problems}, sys.stdout)
        return EXIT_OK
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="backslashreplace")
    for line in lines:
        print(line)
    for st in problems:
        print(status_text(st), file=sys.stderr)
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
