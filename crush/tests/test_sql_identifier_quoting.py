# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Names from the evidence are quoted, never interpreted, wherever Crush puts them into SQL.

A table, view or index name can hold any character. If a name could end the
quoting early, the rest of it would run as SQL: Crush would show rows or
columns of another object (or invented literals) under that name and hide
what the object really stores.
"""
from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest
from PySide6.QtGui import QStandardItemModel

from crush.core.sql_ident import quote_ident
from crush.core.sqlite_freelist import carve_targets
from crush.core.vfs import FileVFS
from crush.parsers.sqlite_parser import SQLiteParser
from crush.viewers.table_viewer import TableViewer

# Each crafted name ends the old "[...]" quoting with "]" and appends SQL.
UNION_TABLE = "x] UNION SELECT 'FORGED-ROW' --"
UNION_VIEW = "v] UNION SELECT 'FORGED-VIEW' --"
# PRAGMA table_info([real])--]) would describe the table "real".
PRAGMA_TABLE = "real])--"
PRAGMA_INDEX = "idx])--"
QUOTE_TABLE = 'q"uo"te'
BRACKET_TABLE = "[br]ack]et"

# The rows each table really stores.
# "x" and "real" make the crafted names valid SQL under the old quoting, so it
# showed other rows instead of failing.
STORED = {
    "real": "genuine",
    "x": "row of table x",
    UNION_TABLE: "stored-row",
    PRAGMA_TABLE: "own-row",
    QUOTE_TABLE: "quoted-row",
    BRACKET_TABLE: "bracket-row",
}
# The columns each table really has.
COLUMNS = {
    "real": ["real_col"],
    "x": ["v"],
    UNION_TABLE: ["v"],
    PRAGMA_TABLE: ["own_col"],
    QUOTE_TABLE: ["v"],
    BRACKET_TABLE: ["v"],
}


def _make_db(path: Path) -> None:
    conn = sqlite3.connect(path)
    for table, value in STORED.items():
        col = COLUMNS[table][0]
        conn.execute(f"CREATE TABLE {quote_ident(table)} ({quote_ident(col)} TEXT)")
        conn.execute(f"INSERT INTO {quote_ident(table)} VALUES (?)", (value,))
    conn.execute(f"CREATE VIEW {quote_ident(UNION_VIEW)} AS SELECT v FROM {quote_ident(UNION_TABLE)}")
    conn.execute(f"CREATE INDEX {quote_ident(PRAGMA_INDEX)} ON {quote_ident(PRAGMA_TABLE)} (own_col)")
    conn.commit()
    conn.close()


@pytest.fixture
def db_path(tmp_path: Path) -> Path:
    path = tmp_path / "crafted_names.db"
    _make_db(path)
    return path


def _parse(db_path: Path) -> dict:
    vfs = FileVFS(db_path)
    return SQLiteParser().parse(vfs.root(), vfs).data


def _rows(model: QStandardItemModel) -> list[list[str]]:
    return [
        [model.item(r, c).text() if model.item(r, c) else "" for c in range(model.columnCount())]
        for r in range(model.rowCount())
    ]


def _row_for(model: QStandardItemModel, name: str) -> list[str]:
    matches = [row for row in _rows(model) if row[0] == name]
    assert len(matches) == 1, f"{name!r} listed {len(matches)} times"
    return matches[0]


@pytest.mark.parametrize(
    "name",
    ["plain", "x] y", 'a"b', '""', "[x]", "a]]b", "'; DROP TABLE t; --", "", "ü ünïcode"],
)
def test_quote_ident_round_trips_any_name(name: str) -> None:
    conn = sqlite3.connect(":memory:")
    conn.execute(f"CREATE TABLE {quote_ident(name)} (c)")
    conn.execute(f"INSERT INTO {quote_ident(name)} VALUES (1)")
    assert conn.execute("SELECT name FROM sqlite_master").fetchall() == [(name,)]
    assert conn.execute(f"SELECT c FROM {quote_ident(name)}").fetchall() == [(1,)]


def test_parser_shows_each_tables_own_rows_and_columns(db_path: Path) -> None:
    data = _parse(db_path)
    for table, value in STORED.items():
        assert data[table]["rows"] == [[value]], table
        assert data[table]["columns"] == COLUMNS[table], table


def test_view_queried_live_shows_its_own_rows(qapp, widgets, db_path: Path) -> None:
    tv = widgets(TableViewer(_parse(db_path), source_name=db_path.name))
    tv._load_table(UNION_VIEW)
    cells = [cell for row in _rows(tv._source_model) for cell in row]
    assert tv._sql_status.text() == ""
    assert "stored-row" in cells
    assert not any("FORGED" in cell for cell in cells)
    assert tv._source_model.rowCount() == 1


def test_summary_counts_each_objects_own_rows(qapp, widgets, db_path: Path) -> None:
    tv = widgets(TableViewer(_parse(db_path), source_name=db_path.name))
    tv._load_summary()
    for name in [*STORED, UNION_VIEW]:
        assert _row_for(tv._source_model, name)[2] == "1 row", name


def test_db_structure_shows_each_objects_own_columns(qapp, widgets, db_path: Path) -> None:
    tv = widgets(TableViewer(_parse(db_path), source_name=db_path.name))
    tv._load_db_structure()
    for table, cols in COLUMNS.items():
        assert _row_for(tv._source_model, table)[2] == f"({', '.join(cols)})", table
    assert _row_for(tv._source_model, PRAGMA_INDEX)[2] == f"ON {PRAGMA_TABLE} (own_col)"


def test_freelist_and_structure_column_maps_use_each_tables_own_columns(
    qapp, widgets, db_path: Path
) -> None:
    tv = widgets(TableViewer(_parse(db_path), source_name=db_path.name))
    conn = sqlite3.connect(db_path)
    try:
        targets = carve_targets(conn)
    finally:
        conn.close()
    record_cols = tv._table_record_columns()
    for table, cols in COLUMNS.items():
        assert list(targets[table].fields) == cols, table
        assert record_cols[table] == cols, table


def test_sql_completions_list_each_objects_own_columns(qapp, widgets, db_path: Path) -> None:
    tv = widgets(TableViewer(_parse(db_path), source_name=db_path.name))
    tv._refresh_sql_completions()
    schema = tv._sql_input._schema
    for table, cols in COLUMNS.items():
        assert schema[table] == cols, table
    assert schema[UNION_VIEW] == ["v"]
