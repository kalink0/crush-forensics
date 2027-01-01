# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Which table a WAL frame or rollback-journal record belongs to: the table
its page had in the database state the frame or record belongs to, not in
the current state. Fixture: sqlite_page_reuse.tar.gz (pages of table a
freed, then used by table b; see sqlite_page_reuse_README.md)."""
from __future__ import annotations

import sqlite3
import tarfile
from pathlib import Path
from typing import Any

import pytest
from PySide6.QtCore import Qt

from crush.core.sqlite_wal import (
    build_page_table_map,
    classify_wal_frames,
    parse_table_leaf_page,
    wal_frame_tables,
)
from crush.core.vfs import DirectoryVFS
from crush.formats.sqlite.states import _without_rowid_of_schema
from crush.parsers.sqlite_parser import SQLiteParser

FIXTURE = Path(__file__).parent / "fixtures" / "sqlite_page_reuse.tar.gz"
WAL_DB = "sqlite_wal_page_reuse.db"
JOURNAL_DB = "sqlite_journal_page_reuse.db"


@pytest.fixture()
def root(tmp_path: Path) -> Path:
    with tarfile.open(FIXTURE) as tar:
        tar.extractall(tmp_path, filter="data")
    return tmp_path


def _first_text(page: bytes, page_size: int) -> str:
    rows = parse_table_leaf_page(page, page_size=page_size) or []
    return str(rows[0][1][1]) if rows and len(rows[0][1]) > 1 else ""


def test_frames_keep_the_table_of_their_transaction(root: Path) -> None:
    db = root / WAL_DB
    wal = Path(f"{db}-wal").read_bytes()
    classified = classify_wal_frames(wal)
    assert classified is not None
    page_size, frames = classified
    conn = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    try:
        current = build_page_table_map(conn, wal, page_size)
    finally:
        conn.close()
    tables = wal_frame_tables(db, wal, frames, page_size, current)
    # Frames holding a's rows on pages b holds now.
    reused = [f for f in frames if f["status"] == "Superseded" and current.get(f["page"]) == "b"
              and _first_text(wal[f["offset"] + 24:f["offset"] + 24 + page_size], page_size).startswith("a-row")]
    assert len(reused) >= 10
    assert {tables[f["frame"]] for f in reused} == {"a"}
    # The current versions of those pages are b's.
    active = [f for f in frames if f["status"] == "Active" and f["page"] in {r["page"] for r in reused}]
    assert active and {tables[f["frame"]] for f in active} == {"b"}


def _viewer(root: Path, name: str, widgets: Any) -> Any:
    from crush.viewers.table_viewer import TableViewer

    vfs = DirectoryVFS(root)
    node = next(c for c in vfs.root().children if c.name == name)
    result = SQLiteParser().parse(node, vfs)
    return widgets(TableViewer(result.data)), result


def test_wal_history_lists_rows_of_pages_used_by_another_table_now(qapp, widgets, root: Path) -> None:  # noqa: ANN001
    viewer, result = _viewer(root, WAL_DB, widgets)
    viewer._get_wal_frames()
    rows: dict[str, list[list[Any]]] = {"a": [], "b": []}
    for table in rows:
        columns = result.data[table]["columns"]
        rows[table] = [r["row_data"] for r in viewer._wal_history_rows(table, columns)]
    # the id column is the row id (stored as NULL); the text names the row
    deleted = {int(str(v[1])[6:9]) for v in rows["a"] if str(v[1]).startswith("a-row")}
    assert set(range(21, 201)) <= deleted
    assert not [v for v in rows["b"] if str(v[1]).startswith("a-row")]


def _column(model: Any, title: str) -> int:
    return next(c for c in range(model.columnCount()) if model.headerData(c, Qt.Orientation.Horizontal) == title)


def test_wal_frames_view_names_the_table_of_the_frame(qapp, widgets, root: Path) -> None:  # noqa: ANN001
    viewer, _ = _viewer(root, WAL_DB, widgets)
    viewer._load_table("WAL Frames (generated)")
    model = viewer._source_model
    table_col, content_col = _column(model, "Table"), _column(model, "Content")
    tables = {model.item(r, table_col).text() for r in range(model.rowCount())
              if "a-row" in model.item(r, content_col).text()}
    assert tables == {"a"}


def test_journal_records_keep_the_table_of_the_restored_state(qapp, widgets, root: Path) -> None:  # noqa: ANN001
    """A journal record holds a page from before the interrupted transaction;
    its table is the one the rollback restores (a), not the as-found file's."""
    viewer, _ = _viewer(root, JOURNAL_DB, widgets)
    viewer._load_table("Rollback Journal (generated)")
    model = viewer._source_model
    table_col, value_col, kind_col = _column(model, "Table"), _column(model, "Value"), _column(model, "Kind")
    tables = {model.item(r, table_col).text() for r in range(model.rowCount())
              if model.item(r, kind_col).text() == "Live cell" and "a-row" in model.item(r, value_col).text()}
    assert tables == {"a"}


def test_without_rowid_of_an_earlier_schema_is_sqlites_own_parse() -> None:
    """The WITHOUT ROWID tables of an earlier state come from SQLite loading
    that state's CREATE TABLE texts as a schema: what an opened file
    accepts (reserved names, undefined collations and functions) counts."""
    schema = (
        ("plain", "CREATE TABLE plain(a, b)"),
        ("wr", "CREATE TABLE wr(k TEXT PRIMARY KEY, v) WITHOUT ROWID"),
        ("sqlite_sequence", "CREATE TABLE sqlite_sequence(name,seq)"),
        ("coll", "CREATE TABLE coll(n TEXT COLLATE LOCALIZED, k PRIMARY KEY) WITHOUT ROWID"),
        ("chk", "CREATE TABLE chk(a CHECK (undefined_func(a)), b PRIMARY KEY) WITHOUT ROWID"),
    )
    assert _without_rowid_of_schema(schema, {}) == ({"wr", "coll", "chk"}, None)


def test_without_rowid_of_an_unparsable_schema_gives_sqlites_message() -> None:
    schema = (("broken", "CREATE TABLE broken(a,"),)
    cache: dict[Any, Any] = {}
    tables, error = _without_rowid_of_schema(schema, cache)
    assert tables == set() and error
    assert cache[schema] == (set(), error)  # parsed once per schema
