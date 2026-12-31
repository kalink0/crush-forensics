# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Record layout from the declared schema: which record field is which
column (a WITHOUT ROWID table stores its PRIMARY KEY columns first), and
the rows of one b-tree page placed into a table's columns.

The schema is read through a sqlite3 connection the caller opened: this
package never opens a database through sqlite3 itself, so the caller
decides how evidence is opened (a copy, read-only, a SQLCipher key)."""
from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from typing import Any, Callable

from .page import (
    PAGE_TYPE_INDEX_INTERIOR,
    PAGE_TYPE_INDEX_LEAF,
    RowByteLayout,
    parse_index_page,
    parse_table_leaf_page,
)
from .status import Status


def quote_ident(name: str) -> str:
    """*name* as an SQLite identifier, whatever characters it holds.

    Standard SQL quoting: ``"…"`` with every ``"`` inside doubled. The
    ``[…]`` form has no escape for ``]`` and must not be used. (Copy of
    Crush's crush/core/sql_ident.py, so this package stands alone.)
    """
    return '"' + name.replace('"', '""') + '"'


def without_rowid_tables(
    conn: sqlite3.Connection, problems: list[Status] | None = None
) -> set[str]:
    """Names of the WITHOUT ROWID tables the schema declares (PRAGMA
    table_list, column "wr" -- SQLite's own parse of each CREATE TABLE).
    The PRAGMA exists from SQLite 3.37; with an older library the set is
    empty and one btree.without_rowid_unknown status says so."""
    try:
        rows = conn.execute("PRAGMA main.table_list").fetchall()
    except Exception as exc:
        if problems is not None:
            problems.append(Status("btree.without_rowid_unknown", detail=str(exc)))
        return set()
    return {str(r[1]) for r in rows if r[2] == "table" and r[4]}


@dataclass(frozen=True)
class TableRecordLayout:
    """How one table's rows are stored, from its declared schema.

    *columns*/*declared_types* are in CREATE TABLE order (PRAGMA
    table_xinfo). *record_columns[i]* is the declared column index of
    record field i, or None if the order isn't defined (*issue* says why).
    A rowid table's record holds the columns in declared order. A WITHOUT
    ROWID table's record holds the PRIMARY KEY columns in PRIMARY KEY
    order, then the remaining columns in declared order, a column repeated
    in the PRIMARY KEY with the same collation stored once (SQLite file
    format, sections 2.4 and 2.4.1). *pk_columns* are the declared indexes
    of the PRIMARY KEY columns in that order (WITHOUT ROWID only).
    """
    name: str
    columns: tuple[str, ...]
    declared_types: tuple[str, ...]
    without_rowid: bool
    record_columns: tuple[int, ...] | None
    pk_columns: tuple[int, ...] = ()
    issue: Status | None = None


def read_table_layouts(
    conn: sqlite3.Connection, problems: list[Status] | None = None
) -> dict[str, TableRecordLayout]:
    """TableRecordLayout of every table in sqlite_master.

    For a WITHOUT ROWID table the order is derived from the column list
    and PRIMARY KEY positions (PRAGMA table_xinfo) by the file-format rule
    above and checked against the column list of the table's PRIMARY KEY
    index (PRAGMA index_xinfo), which SQLite builds from the same CREATE
    TABLE. Not mapped, with a status, when the two differ (e.g. a column in
    the PRIMARY KEY twice with different collations, which table_xinfo can't
    express). A table of either kind with generated columns is not mapped
    either: the file format document doesn't say whether or where those are
    stored in a record.
    """
    layouts: dict[str, TableRecordLayout] = {}
    try:
        names = [
            str(r[0]) for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        ]
    except Exception as exc:
        if problems is not None:
            problems.append(Status("wal.table_map_failed", detail=str(exc)))
        return layouts
    without_rowid = without_rowid_tables(conn, problems)
    for name in names:
        try:
            xinfo = conn.execute(f"PRAGMA main.table_xinfo({quote_ident(name)})").fetchall()
        except Exception:
            continue
        columns = tuple(str(r[1]) for r in xinfo)
        types = tuple(str(r[2] or "") for r in xinfo)
        generated = any(r[6] in (2, 3) for r in xinfo)
        generated_issue = Status("btree.layout_generated_columns", {"table": name})
        if name not in without_rowid:
            layouts[name] = (
                TableRecordLayout(name, columns, types, False, None, issue=generated_issue)
                if generated
                else TableRecordLayout(name, columns, types, False, tuple(range(len(columns))))
            )
            continue
        pk = tuple(cid for _pos, cid in sorted((int(r[5]), int(r[0])) for r in xinfo if r[5]))
        issue: Status | None = None
        order: tuple[int, ...] | None = pk + tuple(i for i in range(len(columns)) if i not in pk)
        if generated:
            issue = generated_issue
            order = None
        elif _pk_index_order(conn, name) != order:
            issue = Status("btree.layout_unsettled", {"table": name})
            order = None
        layouts[name] = TableRecordLayout(name, columns, types, True, order, pk, issue)
    return layouts


def _pk_index_order(conn: sqlite3.Connection, table: str) -> tuple[int, ...] | None:
    """Column indexes of a WITHOUT ROWID table's PRIMARY KEY index, in
    index order (PRAGMA index_xinfo), or None if it can't be read."""
    try:
        for row in conn.execute(f"PRAGMA main.index_list({quote_ident(table)})").fetchall():
            if row[3] == "pk":
                info = conn.execute(f"PRAGMA main.index_xinfo({quote_ident(str(row[1]))})").fetchall()
                return tuple(int(r[1]) for r in info)
    except Exception:
        return None
    return None


def record_to_columns(
    table: TableRecordLayout, values: list[Any]
) -> tuple[list[Any], list[int | None]] | None:
    """Place a decoded record's *values* (record order) into *table*'s
    declared columns. Returns (values in declared order, record field index
    per declared column), or None if they can't be placed: the order isn't
    defined, the record has more fields than the table stores, or (WITHOUT
    ROWID) fewer fields than its PRIMARY KEY. Columns past the end of a
    shorter record are None, as for a row written before ALTER TABLE ADD
    COLUMN (SQLite file format, section 2.1: missing trailing fields take
    the column default)."""
    order = table.record_columns
    if order is None or len(values) > len(order) or len(values) < len(table.pk_columns):
        return None
    out: list[Any] = [None] * len(table.columns)
    fields: list[int | None] = [None] * len(table.columns)
    for i, value in enumerate(values):
        out[order[i]] = value
        fields[order[i]] = i
    return out, fields


def record_field_names(table: TableRecordLayout) -> list[str]:
    """*table*'s column names in record order ([] if that order isn't
    defined -- fields are then only numbered)."""
    if table.record_columns is None:
        return []
    return [table.columns[c] for c in table.record_columns]


@dataclass
class ListedCell:
    """One cell of a page, for listings: *values* in the table's declared
    column order with *names*, or -- *names* None -- as stored in the
    record, fields only numbered (no table, or a record that can't be
    placed into the table's columns; *issue* then says why)."""
    rowid: int | None
    values: list[Any]
    names: tuple[str, ...] | None
    layout: RowByteLayout
    issue: Status | None = None


# list_page_cells() states besides "rows"
PAGE_NO_RECORDS = "no_records"        # page type holds no records (interior table page, overflow, ...)
PAGE_EMPTY = "empty"                  # a record page without cells
PAGE_INDEX_NOT_TABLE = "index_not_table"  # index b-tree page outside every table's b-tree


def list_page_cells(
    page: bytes,
    table: TableRecordLayout | None,
    *,
    page_size: int = 0,
    overflow_reader: Callable[[int], bytes | None] | None = None,
    btree_offset: int = 0,
    problems: list[Status] | None = None,
    page_num: int | str | None = None,
) -> tuple[list[ListedCell], str]:
    """Every cell of one page as a listing shows it, and the page state:
    "rows", PAGE_NO_RECORDS, PAGE_EMPTY or PAGE_INDEX_NOT_TABLE.

    *table* is the table the page belongs to (None: not part of any
    table's b-tree). Its rows are decoded with decode_table_page(); a
    record that doesn't fit its columns is listed as stored, with its
    status. A table-leaf page outside every table's b-tree is listed as
    stored. An index b-tree page outside every table's b-tree is an
    ordinary index's page or no longer in use; its cells are not listed as
    rows.
    """
    if len(page) <= btree_offset:
        return [], PAGE_NO_RECORDS
    page_type = page[btree_offset]
    cells: list[ListedCell] = []
    if table is not None:
        rows = decode_table_page(
            page, table, page_size=page_size, overflow_reader=overflow_reader,
            btree_offset=btree_offset, problems=problems, page_num=page_num,
        )
        if rows is None:
            return [], PAGE_NO_RECORDS
        cells = [
            ListedCell(
                r.rowid, r.values, table.columns if r.issue is None else None, r.layout, r.issue,
            )
            for r in rows
        ]
    elif page_type in (PAGE_TYPE_INDEX_LEAF, PAGE_TYPE_INDEX_INTERIOR):
        return [], PAGE_INDEX_NOT_TABLE
    else:
        parsed_table = parse_table_leaf_page(
            page, page_size=page_size, overflow_reader=overflow_reader,
            btree_offset=btree_offset, want_ranges=True, problems=problems, page_num=page_num,
        )
        if parsed_table is None:
            return [], PAGE_NO_RECORDS
        cells = [ListedCell(rowid, values, None, layout) for rowid, values, layout in parsed_table]
    return cells, ("rows" if cells else PAGE_EMPTY)


@dataclass
class DecodedRow:
    """One row of a table, decoded from a b-tree page: *rowid* (None for a
    WITHOUT ROWID table, whose rows the PRIMARY KEY columns identify),
    *values* in the table's declared column order, *column_fields[i]* the
    record field index behind declared column i (None: not in the record),
    *record_values* the record's fields as stored, and the cell's layout.

    A record that can't be placed into the table's columns has *issue*
    set (why, see placement_issue()); its *values* are then the record's
    fields as stored and *column_fields* is empty."""
    rowid: int | None
    values: list[Any]
    column_fields: list[int | None]
    record_values: list[Any]
    layout: RowByteLayout
    issue: Status | None = None


def decode_table_page(
    page: bytes,
    table: TableRecordLayout,
    *,
    page_size: int = 0,
    overflow_reader: Callable[[int], bytes | None] | None = None,
    btree_offset: int = 0,
    problems: list[Status] | None = None,
    page_num: int | str | None = None,
) -> list[DecodedRow] | None:
    """Decode the rows *table* keeps on one page of its b-tree.

    A rowid table's rows are on table-leaf pages (parse_table_leaf_page());
    a WITHOUT ROWID table's on index pages, leaf and interior
    (parse_index_page()). Returns None if *page* isn't a page of that kind
    that holds rows. Every decoded record is returned: one that can't be
    placed into the table's columns (see record_to_columns()) as stored,
    with its status, and counted in one btree.rows_not_mapped status for
    the page.
    """
    cells: list[tuple[int | None, list[Any], RowByteLayout]]
    if table.without_rowid:
        parsed_index = parse_index_page(
            page, page_size=page_size, overflow_reader=overflow_reader,
            btree_offset=btree_offset, problems=problems, page_num=page_num,
        )
        if parsed_index is None:
            return None
        cells = [(None, values, layout) for values, layout in parsed_index]
    else:
        parsed_table = parse_table_leaf_page(
            page, page_size=page_size, overflow_reader=overflow_reader,
            btree_offset=btree_offset, want_ranges=True, problems=problems, page_num=page_num,
        )
        if parsed_table is None:
            return None
        cells = list(parsed_table)

    rows: list[DecodedRow] = []
    not_placed: list[list[Any]] = []
    for rowid, values, layout in cells:
        placed = record_to_columns(table, values)
        if placed is None:
            not_placed.append(values)
            rows.append(DecodedRow(
                rowid, list(values), [], values, layout, placement_issue(table, values),
            ))
            continue
        rows.append(DecodedRow(rowid, placed[0], placed[1], values, layout))
    if not_placed and problems is not None:
        problems.append(rows_not_mapped_issue(table, page_num, not_placed))
    return rows


def placement_issue(table: TableRecordLayout, values: list[Any]) -> Status:
    """Why record_to_columns() can't place *values* into *table*'s
    columns: the table's own layout status, or the record's field count."""
    return table.issue or Status("btree.record_field_count", {
        "fields": len(values),
        "stored": len(table.record_columns or ()),
        "pk": len(table.pk_columns),
    })


def rows_not_mapped_issue(
    table: TableRecordLayout, page_num: int | str | None, records: list[list[Any]]
) -> Status:
    """btree.rows_not_mapped for *records* (record order) of one page that
    record_to_columns() couldn't place into *table*'s columns, with the
    first record's reason (placement_issue())."""
    reason = placement_issue(table, records[0] if records else [])
    return Status("btree.rows_not_mapped", {
        "page": "?" if page_num is None else page_num, "count": len(records),
        "table": table.name, "reason": reason,
    })
