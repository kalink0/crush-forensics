# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""ESE (Extensible Storage Engine, "JET Blue") database parser: SRUDB.dat,
Windows.edb, WebCacheV01.dat, ntds.dit, Exchange .edb and others.

The decoding itself is in crush/parsers/ese_reader.py. This module turns the
tables into the Table Viewer's shape:

- every table of the catalog (system tables included), with each record's
  state (Live, or Deleted for a node ESE flagged deleted but has not yet
  removed) and the page it is stored on in front of the table's columns;
- a "[Schema]" table listing every column with its ESE type, codepage and
  flags, so the declared type of a value is always visible;
- the first _ROW_LIMIT rows of each table in memory, and every row in a
  temporary SQLite file (``__db_path``) for SQL queries and paging, so a
  large database is never held in memory as a whole.

A value that could not be decoded is shown as its raw bytes, and why is
listed in the Properties panel ("Not decoded").
"""
from __future__ import annotations

import json
import logging
import sqlite3
from collections import Counter
from collections.abc import Iterator
from typing import Any

from crush.core import tempdir
from crush.core.cell_values import DecodedValue
from crush.core.ese_offsets import PAGE_COLUMN, STATE_COLUMN, EseCellLocator
from crush.core.issues import ParseIssue
from crush.core.load_phase import check_cancelled
from crush.core.sql_ident import quote_ident
from crush.core.vfs import VFS, VFSNode
from crush.parsers.base import AbstractParser, ParseResult
from crush.parsers.ese_reader import (
    ESE_SIGNATURE,
    Column,
    EseDatabase,
    EseError,
    is_partial_text,
    is_undecoded,
    partial_text_parts,
    text_of,
    undecoded_parts,
)

_logger = logging.getLogger(__name__)

# Rows of each table shown without SQL (as for SQLite databases).
_ROW_LIMIT = 10_000
# Characters of text collected for the file filter's content search.
_TEXT_INDEX_LIMIT = 8_000
_INSERT_BATCH = 2_000

# Format revisions below this one store tagged columns in an older layout
# (before Windows XP SP3), which the reader does not implement.
_OLD_TAGGED_BELOW = 9

SCHEMA_TABLE = "[Schema]"
STATE_LIVE = "Live"
STATE_DELETED = "Deleted"


class EseParser(AbstractParser):
    SUPPORTED_EXTENSIONS = [".edb", ".dat", ".dit"]
    DISPLAY_NAME = "ESE database"
    # Reads from the VFS and writes a temp SQLite file; no Qt objects or
    # connections are kept in the result.
    PARSE_OFF_UI_THREAD = True

    def can_parse(self, path: str, peek_bytes: bytes) -> bool:
        # The file header signature at offset 4. A streaming file (.stm)
        # shares it, and a damaged header can give a page size ESE doesn't
        # use: both are taken, so the parser can say why it can't read them.
        return len(peek_bytes) >= 8 and peek_bytes[4:8] == ESE_SIGNATURE

    def parse(self, node: VFSNode, vfs: VFS) -> ParseResult:
        # The SQL copy sits in this folder; the result names it in
        # data["__temp_dir"] and the viewer removes it. A parse that fails
        # or is cancelled removes it here.
        work_dir = tempdir.mkdtemp(prefix="crush_ese_")
        sql_path = str(work_dir / "ese.db")
        conn: sqlite3.Connection | None = None

        def _discard() -> None:
            if conn is not None:
                conn.close()  # first: Windows can't remove an open file
            tempdir.remove(work_dir)

        try:
            conn = sqlite3.connect(sql_path)
            with vfs.open(node) as stream:
                result = _parse(node, stream, _file_reader(node, vfs), conn, sql_path)
            result.data["__temp_dir"] = str(work_dir)
            result.data["__all_rows"] = _all_rows_reader(node, vfs)
            return result
        except EseError as exc:
            _discard()
            return _failed(node, vfs, exc.issue)
        except Exception as exc:  # noqa: BLE001 -- one bad file must not stop the app
            _discard()
            _logger.warning("ESE parse error for %s: %s", node.path, exc, exc_info=True)
            return _failed(node, vfs, ParseIssue("ese.parse_failed", detail=str(exc)))
        except BaseException:
            _discard()
            raise


def _failed(node: VFSNode, vfs: VFS, issue: ParseIssue) -> ParseResult:
    try:
        raw = vfs.read(node)
    except Exception:  # noqa: BLE001
        raw = b""
    return ParseResult(
        viewer_type="hex",
        data=raw,
        metadata={
            "Format": "ESE database",
            "File size": f"{node.size:,} B",
            "Parse error": issue,
        },
    )


def _file_reader(node: VFSNode, vfs: VFS) -> Any:
    """Reads the whole file for the Hex pane, when it is first shown."""
    def read() -> bytes | None:
        try:
            return vfs.read(node)
        except Exception as exc:  # noqa: BLE001 -- the pane just stays empty
            _logger.warning("ESE: %s not read for the Hex pane: %s", node.path, exc)
            return None
    return read


def _parse(
    node: VFSNode, stream: Any, read_file: Any, conn: sqlite3.Connection, sql_path: str,
) -> ParseResult:
    """The parse of the open *stream*; the tables are also written to the
    SQL copy at *sql_path* through *conn*, which this closes."""
    db = EseDatabase(stream, node.size)
    # Where each shown row's record is, for the Table Viewer's Hex pane.
    locator = EseCellLocator(read_file)
    hdr = db.header
    meta: dict[str, Any] = {
        "Format": "ESE database",
        "File size": f"{node.size:,} B",
        "Version": hdr.format_text,
        "Page size": f"{hdr.page_size:,} B",
        "Database state": hdr.state_name,
    }
    if hdr.creation_time:
        meta["Created"] = hdr.creation_time
    if hdr.db_state == 2:
        meta["Status"] = ParseIssue("ese.dirty_shutdown")
    meta["Note"] = [ParseIssue("ese.times_local"), ParseIssue("ese.checksums_not_verified")]
    if hdr.format_revision < _OLD_TAGGED_BELOW:
        # Read with the current layout regardless: say so.
        meta["Status"] = [
            *([meta["Status"]] if "Status" in meta else []),
            ParseIssue("ese.old_format", {"revision": hdr.format_revision}),
        ]

    data: dict[str, Any] = {}
    text_parts: list[str] = []
    text_len = 0
    not_decoded: Counter[tuple[str, str]] = Counter()
    first_issue: dict[tuple[str, str], ParseIssue] = {}
    partly_decoded: Counter[str] = Counter()
    first_cut: dict[str, ParseIssue] = {}
    table_problems: list[ParseIssue] = list(db.catalog_problems)
    total_records = 0
    total_deleted = 0
    truncated_tables: list[str] = []
    sql_issue: ParseIssue | None = None
    # Tables the SQL copy could not take (e.g. more columns than SQLite allows).
    sql_missing: list[ParseIssue] = []

    schema_rows: list[list[Any]] = []
    for table in db.tables:
        for col in db.table_columns(table):
            schema_rows.append([
                table.name, col.name, col.id, col.type_name,
                col.codepage or None, f"0x{col.flags:x}",
                "template" if col.from_template else None,
            ])
    schema_cols = ["Table", "Column", "Column id", "Type", "Codepage", "Flags", "From template"]
    data[SCHEMA_TABLE] = {"columns": schema_cols, "rows": schema_rows, "truncated": False}
    sql_issue = sql_issue or _sql_write_table(conn, SCHEMA_TABLE, schema_cols, schema_rows)

    for table in db.tables:
        columns = db.table_columns(table)
        names = _column_names(columns)
        sql_cols = names
        rows: list[list[Any]] = []
        batch: list[list[Any]] = []
        problems: list[ParseIssue] = []
        sql_ok = False
        if sql_issue is None:
            create_issue = _sql_create(conn, table.name, sql_cols)
            sql_ok = create_issue is None
            if create_issue is not None:
                sql_missing.append(ParseIssue(
                    "ese.sql_table_missing", {"table": table.name, "reason": create_issue},
                ))
        locator.add_table(table.name, table, [STATE_COLUMN, PAGE_COLUMN] + [_value_key(c) for c in columns])
        count = 0
        for record in db.iter_records(table, problems):
            count += 1
            if count % 1000 == 0:
                check_cancelled()
            if record.deleted:
                total_deleted += 1
            row = _record_row(record, columns)
            for col, value in zip(columns, row[2:]):
                stored = record.values.get(_value_key(col))
                for issue in _issues_in(stored):
                    k = (table.name, issue.code)
                    not_decoded[k] += 1
                    first_issue.setdefault(k, issue)
                for issue in _cut_issues_in(stored):
                    partly_decoded[table.name] += 1
                    first_cut.setdefault(table.name, issue)
                text = text_of(value)
                if text_len < _TEXT_INDEX_LIMIT and isinstance(text, str) and text.strip():
                    text_parts.append(text)
                    text_len += len(text)
            if len(rows) <= _ROW_LIMIT:
                rows.append(row)
                if len(rows) <= _ROW_LIMIT:
                    locator.add_row(table.name, record.page, record.tag)
            if sql_ok:
                batch.append([_sql_value(v) for v in row])
                if len(batch) >= _INSERT_BATCH:
                    sql_issue = _sql_insert(conn, table.name, sql_cols, batch)
                    sql_ok = sql_issue is None
                    batch = []
        if sql_ok and batch:
            sql_issue = _sql_insert(conn, table.name, sql_cols, batch)
        total_records += count
        problems.extend(db.long_value_problems(table))
        truncated = len(rows) > _ROW_LIMIT
        if truncated:
            truncated_tables.append(table.name)
        data[table.name] = {
            "columns": names,
            "rows": rows[:_ROW_LIMIT],
            # Row keys for the Hex pane's locator (the row's index).
            "rowids": list(range(min(len(rows), _ROW_LIMIT))),
            "truncated": truncated,
        }
        for p in problems:
            table_problems.append(ParseIssue("ese.table_problem", {"table": table.name, "problem": p}))

    try:
        conn.commit()
        conn.close()
    except sqlite3.Error as exc:
        sql_issue = sql_issue or ParseIssue("ese.sql_failed", detail=str(exc))
    data["__cell_locator"] = locator
    if sql_issue is None:
        data["__db_path"] = sql_path
        if sql_missing:
            meta["SQL"] = sql_missing
    else:
        meta["SQL"] = sql_issue

    meta["Tables"] = str(len(db.tables))
    meta["Records"] = f"{total_records:,}"
    if total_deleted:
        meta["Deleted"] = ParseIssue("ese.deleted_records", {"count": total_deleted})
    if not_decoded:
        meta["Not decoded"] = [
            ParseIssue("ese.not_decoded", {
                "table": tname, "count": n, "reason": first_issue[(tname, code)],
            })
            for (tname, code), n in sorted(not_decoded.items())
        ]
    if partly_decoded:
        meta["Partly decoded"] = [
            ParseIssue("ese.partly_decoded", {
                "table": tname, "count": n, "reason": first_cut[tname],
            })
            for tname, n in sorted(partly_decoded.items())
        ]
    if truncated_tables:
        meta["Row limit"] = ParseIssue("ese.row_limit", {
            "limit": _ROW_LIMIT, "tables": ", ".join(truncated_tables),
        })
    if table_problems:
        meta["Parse warning"] = table_problems
    return ParseResult(
        viewer_type="table",
        data=data,
        metadata=meta,
        text_index=" ".join(text_parts),
        viewer_hints={"show_db_tabs": False},
        format_short_name="ESE",
    )


def _record_row(record: Any, columns: list[Column]) -> list[Any]:
    """One record as a row of the Table Viewer: its state and page, then
    each column's value as shown."""
    row: list[Any] = [STATE_DELETED if record.deleted else STATE_LIVE, record.page]
    row.extend(_display(record.values.get(_value_key(col))) for col in columns)
    return row


def _all_rows_reader(node: VFSNode, vfs: VFS) -> Any:
    """Every row of a table, read from the file again exactly as the parse
    reads the rows the grid shows -- for an export of a table the grid
    shows only the first rows of. A read error is raised where it happens."""
    def rows(name: str) -> Iterator[list[Any]]:
        with vfs.open(node) as stream:
            db = EseDatabase(stream, node.size)
            table = next((t for t in db.tables if t.name == name), None)
            if table is None:
                raise KeyError(name)
            columns = db.table_columns(table)
            for record in db.iter_records(table, []):
                yield _record_row(record, columns)

    return rows


def _value_key(col: Column) -> int:
    """The column's key in Record.values: template tagged columns as -id."""
    return -col.id if col.from_template and col.id >= 256 else col.id


def _column_names(columns: list[Column]) -> list[str]:
    """Header names: record state and page first, then the table's columns.
    A table column of the same name as one of ours keeps its name; ours
    gets an "(ESE)" suffix. Duplicate column names (template + own) get
    their id appended."""
    # Compared without case, as SQLite compares column names.
    taken = {c.name.casefold() for c in columns}
    state = "Record state" if "record state" not in taken else "Record state (ESE)"
    page = "Page" if "page" not in taken else "Page (ESE)"
    names = [state, page]
    seen: set[str] = {n.casefold() for n in names}
    for col in columns:
        name = col.name if col.name.casefold() not in seen else f"{col.name} (id {col.id})"
        seen.add(name.casefold())
        names.append(name)
    return names


def _display(value: Any) -> Any:
    """A decoded value as the Table Viewer shows it."""
    if is_undecoded(value):
        raw, _issue = undecoded_parts(value)
        return raw
    if is_partial_text(value):
        # (text up to the incomplete last character, all stored bytes)
        return partial_text_parts(value)[0]
    if isinstance(value, list):
        return [_display(v) for v in value]
    return value


def _issues_in(value: Any) -> list[ParseIssue]:
    if is_undecoded(value):
        return [undecoded_parts(value)[1]]
    if isinstance(value, list):
        return [i for v in value for i in _issues_in(v)]
    return []


def _cut_issues_in(value: Any) -> list[ParseIssue]:
    if is_partial_text(value):
        return [partial_text_parts(value)[1]]
    if isinstance(value, list):
        return [i for v in value for i in _cut_issues_in(v)]
    return []


def _sql_value(value: Any) -> Any:
    if isinstance(value, DecodedValue):
        return value.text
    if isinstance(value, list):
        return json.dumps([_json_value(v) for v in value], ensure_ascii=False)
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int) and not -(2**63) <= value < 2**63:
        return str(value)
    return value


def _json_value(value: Any) -> Any:
    if isinstance(value, DecodedValue):
        return value.text
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).hex()
    return value


def _sql_create(conn: sqlite3.Connection, table: str, columns: list[str]) -> ParseIssue | None:
    """Create *table* in the SQL copy; why not, if it can't be."""
    limit = conn.getlimit(sqlite3.SQLITE_LIMIT_COLUMN)
    if len(columns) > limit:
        return ParseIssue("ese.sql_too_many_columns", {"count": len(columns), "limit": limit})
    try:
        conn.execute(
            f"CREATE TABLE {quote_ident(table)} ({', '.join(quote_ident(c) for c in columns)})"  # noqa: S608
        )
        return None
    except sqlite3.Error as exc:
        _logger.warning("ESE: SQL table %r not created: %s", table, exc)
        return ParseIssue("ese.sql_create_failed", detail=str(exc))


def _sql_insert(
    conn: sqlite3.Connection, table: str, columns: list[str], rows: list[list[Any]]
) -> ParseIssue | None:
    placeholders = ", ".join("?" * len(columns))
    try:
        conn.executemany(f"INSERT INTO {quote_ident(table)} VALUES ({placeholders})", rows)  # noqa: S608
        return None
    except sqlite3.Error as exc:
        return ParseIssue("ese.sql_failed", detail=str(exc))


def _sql_write_table(
    conn: sqlite3.Connection, table: str, columns: list[str], rows: list[list[Any]]
) -> ParseIssue | None:
    issue = _sql_create(conn, table, columns)
    return issue if issue is not None else _sql_insert(conn, table, columns, rows)

