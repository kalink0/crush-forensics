# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""CellLocator (crush/core/cell_locator.py) for ESE databases, backing the
Table Viewer's embedded Hex pane when an .edb/.dat/.dit file is open.

The parser keeps only where each shown row's record is (its page and node
tag). Where a row's values are is worked out when a cell is selected, by
reading that one record again from the file's bytes with
EseDatabase.record_spans(): holding every value's byte ranges for every
shown row of a large database (Windows.edb has tables of hundreds of
columns) would cost far more memory than the rows themselves.

Display columns are the parser's: "Record state" (the node's flags), "Page"
(where the record is, not a stored value: no column range), then the
table's columns in EseDatabase.table_columns() order.
"""
from __future__ import annotations

import io
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from crush.core.cell_locator import CellLocation
from crush.core.issues import ParseIssue

if TYPE_CHECKING:
    # Imported where used: crush.parsers imports the ESE parser, which
    # imports this module.
    from crush.parsers.ese_reader import EseDatabase, RecordSpans, Table

_MAIN = "main"  # one physical file

# Display column keys besides the table's own column keys (Record.values).
STATE_COLUMN = "state"
PAGE_COLUMN = "page"


@dataclass
class _ShownTable:
    table: Table
    # Per display column: STATE_COLUMN, PAGE_COLUMN or a Record.values key.
    columns: list[Any]
    # Per shown row (the TableViewer rowid is the row's index): (page, tag).
    rows: list[tuple[int, int]] = field(default_factory=list)
    # page -> indexes of the shown rows stored on it (for Hex -> table).
    by_page: dict[int, list[int]] = field(default_factory=dict)


class EseCellLocator:
    """Byte-provenance lookup for one open ESE database's shown rows.

    *read* returns the file's bytes (None when it can't be read); it is
    called when the Hex pane is first shown, not at parse time.
    """

    def __init__(self, read: Callable[[], bytes | None]) -> None:
        self._read = read
        self._bytes: bytes | None = None
        self._db: EseDatabase | None = None
        self._tables: dict[str, _ShownTable] = {}
        self._spans: dict[tuple[str, int], RecordSpans | None] = {}

    def add_table(self, name: str, table: Table, columns: list[Any]) -> None:
        self._tables[name] = _ShownTable(table, columns)

    def add_row(self, name: str, page: int, tag: int) -> None:
        shown = self._tables[name]
        shown.by_page.setdefault(page, []).append(len(shown.rows))
        shown.rows.append((page, tag))

    # CellLocator

    def default_file_kind(self) -> str:
        return _MAIN

    def read_file(self, file_kind: str) -> bytes | None:  # noqa: ARG002
        if self._bytes is None:
            self._bytes = self._read()
        return self._bytes

    def label_for(self, file_kind: str) -> str:  # noqa: ARG002
        return "ESE database"

    def why_not_located(self, table_name: str, row_key: Any) -> ParseIssue | None:
        shown = self._tables.get(table_name)
        if shown is None or not isinstance(row_key, int) or not 0 <= row_key < len(shown.rows):
            return None
        page, tag = shown.rows[row_key]
        return ParseIssue("locate.ese_node_unreadable", {"page": page, "tag": tag})

    def locate_cell(
        self, table_name: str, row_key: Any, col_idx: int | None
    ) -> CellLocation | None:
        shown = self._tables.get(table_name)
        if shown is None:
            return None
        spans = self._record_spans(table_name, row_key)
        if spans is None:
            return None
        column_ranges = None
        if col_idx is not None and 0 <= col_idx < len(shown.columns):
            key = shown.columns[col_idx]
            if key == STATE_COLUMN:
                column_ranges = list(spans.state)
            elif key != PAGE_COLUMN:
                column_ranges = list(spans.columns.get(key, [])) or None
        return CellLocation(file_kind=_MAIN, row_ranges=list(spans.node), column_ranges=column_ranges)

    def locate_offset(
        self, table_name: str, file_kind: str, offset: int  # noqa: ARG002
    ) -> tuple[Any, int | None] | None:
        """The shown row (and column) whose record covers *offset*. Only the
        record pages are searched: bytes of a long value, on a page of the
        long-value tree, are not attributed back to their row."""
        shown = self._tables.get(table_name)
        db = self._database()
        if shown is None or db is None:
            return None
        page = offset // db.file.page_size - 1
        for row_key in shown.by_page.get(page, []):
            spans = self._record_spans(table_name, row_key)
            if spans is None or not any(s <= offset < e for s, e in spans.node):
                continue
            for col_idx, key in enumerate(shown.columns):
                ranges = (
                    spans.state if key == STATE_COLUMN
                    else [] if key == PAGE_COLUMN
                    else spans.columns.get(key, [])
                )
                if any(s <= offset < e for s, e in ranges):
                    return row_key, col_idx
            return row_key, None
        return None

    # internals

    def _database(self) -> EseDatabase | None:
        from crush.parsers.ese_reader import EseDatabase, EseError

        if self._db is None:
            data = self.read_file(_MAIN)
            if data is None:
                return None
            try:
                self._db = EseDatabase(io.BytesIO(data), len(data))
            except EseError:
                return None
        return self._db

    def _record_spans(self, table_name: str, row_key: Any) -> RecordSpans | None:
        shown = self._tables.get(table_name)
        if shown is None or not isinstance(row_key, int) or not 0 <= row_key < len(shown.rows):
            return None
        cache_key = (table_name, row_key)
        if cache_key not in self._spans:
            db = self._database()
            if db is None:
                return None
            if len(self._spans) >= 256:
                self._spans.clear()
            page, tag = shown.rows[row_key]
            self._spans[cache_key] = db.record_spans(shown.table, page, tag)
        return self._spans[cache_key]
