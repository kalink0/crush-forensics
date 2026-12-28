# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""SQLite Write-Ahead Log (`-wal`) parser -- structured view for a WAL file
opened on its own, without its companion .db.

Magic-detected (see crush.core.sqlite_wal.classify_wal_frames), same
detection this module's already-existing companion handling in
sqlite_parser.py uses. Unlike a rollback journal, every WAL frame is
kept as found (Active, Superseded, Uncommitted, Invalid or WAL slack -- see
classify_wal_frames' docstring), so there
is no "merge into a reconstructed current view" step here: this just lists
every frame's own decoded page content directly, the same inventory
table_viewer.py's "WAL Frames" tab builds for a -wal opened alongside its
.db. No schema is available without the companion database, so rows are
shown as raw decoded values, not resolved to real column names.
"""
from __future__ import annotations

from collections import Counter
from typing import Any

from crush.core.cell_locator import RawBytesCellLocator
from crush.core.issues import ParseIssue
from crush.core.sqlite_wal import (
    PAGE_TYPE_INDEX_INTERIOR,
    PAGE_TYPE_INDEX_LEAF,
    PAGE_TYPE_TABLE_LEAF,
    classify_wal_frames,
    get_btree_page_type,
    parse_index_page,
    parse_table_leaf_page,
    wal_log_end,
)
from crush.core.vfs import VFS, VFSNode
from crush.parsers.base import AbstractParser, ParseResult

_WAL_MAGIC_BYTES = (b"\x37\x7f\x06\x82", b"\x37\x7f\x06\x83")


class SQLiteWALParser(AbstractParser):
    SUPPORTED_EXTENSIONS = ["-wal"]
    DISPLAY_NAME = "SQLite WAL"

    def can_parse(self, path: str, peek_bytes: bytes) -> bool:
        return peek_bytes[:4] in _WAL_MAGIC_BYTES

    def parse(self, node: VFSNode, vfs: VFS) -> ParseResult:
        raw = vfs.read(node)
        wal_problems: list[ParseIssue] = []
        classified = classify_wal_frames(raw, wal_problems)

        columns = ["Frame", "Page", "Transaction", "Status", "RowID", "Value", "Offset (B)"]
        rows: list[list[Any]] = []
        text_parts: list[str] = []
        # Byte provenance for the embedded Hex pane's "Show Hex" -- every row
        # decoded from a given frame shares that frame's own (header + page)
        # span, keyed by row index (see RawBytesCellLocator/data["rowids"]
        # below), same whole-frame granularity table_viewer.py's own
        # companion-mode WAL Frames tab highlights.
        row_ranges: dict[int, tuple[int, int]] = {}

        if classified is not None:
            page_size, frames = classified

            def _append_row(row: list[Any], frame_offset: int) -> None:
                row_ranges[len(rows)] = (frame_offset, frame_offset + 24 + page_size)
                rows.append(row)

            for f in frames:
                page_start = f["offset"] + 24
                page_bytes = raw[page_start: page_start + page_size]
                btree_offset = 100 if f["page"] == 1 else 0
                page_type = get_btree_page_type(page_bytes, f["page"]) if f["salt_ok"] else None
                # Table-leaf cells keep their rowid; index b-tree cells (a
                # WITHOUT ROWID table's rows or an ordinary index's entries
                # -- no schema here to tell) have none, values in record order.
                parsed: list[tuple[Any, list[Any]]] | None = None
                if page_type == PAGE_TYPE_TABLE_LEAF:
                    parsed = parse_table_leaf_page(
                        page_bytes, page_size=page_size, btree_offset=btree_offset,
                    )
                elif page_type in (PAGE_TYPE_INDEX_LEAF, PAGE_TYPE_INDEX_INTERIOR):
                    cells = parse_index_page(page_bytes, page_size=page_size, btree_offset=btree_offset)
                    parsed = [("(index b-tree cell)", values) for values, _layout in cells or ()]
                if not parsed:
                    _append_row([
                        f["frame"], f["page"], f["tx"] or "—", f["status"],
                        "—",
                        "(not a decodable table-leaf or index b-tree page)" if f["salt_ok"] else "(WAL slack)",
                        f["offset"],
                    ], f["offset"])
                    continue
                for rowid, values in parsed:
                    value_text = str(values)
                    for v in values:
                        if isinstance(v, str) and v.strip():
                            text_parts.append(v)
                    _append_row([
                        f["frame"], f["page"], f["tx"] or "—", f["status"],
                        rowid, value_text, f["offset"],
                    ], f["offset"])

        meta: dict[str, Any] = {
            "Format": "SQLite Write-Ahead Log",
            "File size": f"{node.size:,} B",
        }
        if classified is None:
            meta["Status"] = ParseIssue("sqlite_wal.invalid")
        else:
            _page_size, frames = classified
            counts = Counter(f["status"] for f in frames)
            meta["Frames"] = str(len(frames))
            meta["Active"] = str(counts.get("Active", 0))
            meta["Superseded"] = str(counts.get("Superseded", 0))
            meta["Uncommitted"] = str(counts.get("Uncommitted", 0))
            meta["Invalid"] = str(counts.get("Invalid", 0))
            meta["WAL slack"] = str(counts.get("WAL slack", 0))
            log_end = wal_log_end(raw)
            if log_end is not None:
                meta["Log end"] = log_end
            if wal_problems:
                meta["Status"] = wal_problems
        meta["Note"] = ParseIssue("sqlite_wal.standalone")

        data: dict[str, Any] = {
            "WAL Frames": {
                "columns": columns, "rows": rows, "truncated": False,
                "rowids": list(range(len(rows))),
            },
            "__cell_locator": RawBytesCellLocator(
                file_bytes=raw, label="-wal file", row_ranges=row_ranges,
            ),
        }
        return ParseResult(
            viewer_type="table",
            data=data,
            metadata=meta,
            text_index=" ".join(text_parts[:2000]),
        )
