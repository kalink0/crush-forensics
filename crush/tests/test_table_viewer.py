# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Tests for TableViewer's virtual blob-tab path/metadata (crush/viewers/table_viewer.py)."""
from __future__ import annotations

import sqlite3
import struct
from pathlib import Path

from PySide6.QtCore import QModelIndex, Qt
from PySide6.QtGui import QTextCursor, QTextDocument

from crush.core.sqlite_freeblocks import scan_database_freeblocks
from crush.core.sqlite_unallocated import scan_database_unallocated
from crush.viewers.table_viewer import (
    TableViewer,
    _TS_UNDECODED_COLOR,
    _format_wal_row_content,
    _STRUCTURE_BYTE_RANGE_ROLE,
    _STRUCTURE_FILE_KIND_ROLE,
)


def _shown(tooltip: str) -> str:
    """The text a (rich-text) tooltip shows."""
    doc = QTextDocument()
    doc.setHtml(tooltip)
    return doc.toPlainText()


def _make_viewer() -> TableViewer:
    data = {"t1": {"columns": ["id", "data"], "rows": [[1, b"hello"]]}}
    return TableViewer(data, source_name="mydb.sqlite")


def test_scroll_claim_is_released_when_viewer_is_deleted_without_close(qapp) -> None:
    """A viewer deleted with its window gets no closeEvent of its own. The
    foreground I/O claim its scrolling took must still be released, or the
    background type scan of every window stays paused for the session."""
    import shiboken6

    from crush.core import work_priority

    before = work_priority._foreground_count
    tv = _make_viewer()
    tv._on_table_scroll_activity()
    assert work_priority._foreground_count == before + 1
    shiboken6.delete(tv)
    assert work_priority._foreground_count == before


def test_normal_table_path_and_metadata(qapp) -> None:
    tv = _make_viewer()
    idx = tv._table_view.model().index(0, 2)  # 0=Row, 1=id, 2=data
    col_header = tv._table_view.model().headerData(2, Qt.Orientation.Horizontal)
    path, meta = tv._virtual_cell_path_and_metadata(idx, col_header)
    assert path == "/virtual/mydb.sqlite/t1/data/1"
    assert meta == {"Source column": "data", "Source row": "1", "Source table": "t1"}


def test_different_queries_produce_different_paths(qapp) -> None:
    """Regression: the query-mode path used to hardcode the literal "query"
    for every query, so two different queries could collide on the same
    virtual path and one tab would silently show the other's data."""
    tv = _make_viewer()
    idx = tv._table_view.model().index(0, 2)
    col_header = tv._table_view.model().headerData(2, Qt.Orientation.Horizontal)
    tv._query_results_active = True

    tv._last_executed_query = "SELECT id, data FROM t1 WHERE id=1"
    path_a, meta_a = tv._virtual_cell_path_and_metadata(idx, col_header)
    tv._last_executed_query = "SELECT id, data FROM t1 WHERE id=2"
    path_b, meta_b = tv._virtual_cell_path_and_metadata(idx, col_header)

    assert path_a != path_b
    assert meta_a["Source query"] == "SELECT id, data FROM t1 WHERE id=1"
    assert meta_b["Source query"] == "SELECT id, data FROM t1 WHERE id=2"
    assert "Source table" not in meta_a


def test_editing_sql_input_after_run_does_not_change_already_shown_results_path(
    qapp, tmp_path: Path
) -> None:
    """Regression: the path/metadata used to read the SQL editor's *live*
    text at cell-open time instead of the query that actually produced the
    currently-displayed results. Editing the box (without re-running)
    between opening two cells from the same still-displayed result set must
    not change what "Source query" reports for either of them."""
    db_path = tmp_path / "t.sqlite"
    conn = sqlite3.connect(db_path)
    conn.execute("CREATE TABLE t1 (id INTEGER, data BLOB)")
    conn.execute("INSERT INTO t1 VALUES (1, ?)", (b"hello",))
    conn.execute("INSERT INTO t1 VALUES (2, ?)", (b"world",))
    conn.commit()
    conn.close()

    data = {"t1": {"columns": ["id", "data"], "rows": []}, "__db_path": str(db_path)}
    tv = TableViewer(data, source_name="t.sqlite")

    tv._sql_input.setPlainText("SELECT id, data FROM t1 WHERE id = 1")
    tv._run_sql()
    assert tv._query_results_active

    idx0 = tv._table_view.model().index(0, 2)
    col_header = tv._table_view.model().headerData(2, Qt.Orientation.Horizontal)
    path_1, meta_1 = tv._virtual_cell_path_and_metadata(idx0, col_header)

    # Edit the box afterwards WITHOUT re-running — still-displayed results
    # are still from the id=1 query.
    tv._sql_input.setPlainText("SELECT id, data FROM t1 WHERE id = 2")
    path_2, meta_2 = tv._virtual_cell_path_and_metadata(idx0, col_header)

    assert path_1 == path_2
    assert meta_1["Source query"] == meta_2["Source query"] == "SELECT id, data FROM t1 WHERE id = 1"


def test_switching_tables_clears_stale_cell_detail_box(qapp) -> None:
    """Regression for #73: the cell-detail box at the bottom of the view
    kept showing the previously selected cell's data after switching
    tables via the dropdown, until a new cell was clicked in the freshly
    loaded (unselected) table."""
    data = {
        "t1": {"columns": ["id", "data"], "rows": [[1, "alpha"]]},
        "t2": {"columns": ["id", "data"], "rows": [[1, "beta"]]},
    }
    tv = TableViewer(data, source_name="mydb.sqlite")

    idx = tv._table_view.model().index(0, 2)
    tv._table_view.setCurrentIndex(idx)
    tv._on_current_cell_changed(idx, QModelIndex())
    assert "alpha" in tv._cell_detail_view.toPlainText()

    tv._load_table("t2")

    assert tv._cell_detail_view.toPlainText() == ""
    assert tv._cell_detail_label.text() == "—  No cell selected"


def test_switching_to_plain_table_clears_stale_sql_status(qapp) -> None:
    """Same bug class as #73, found in a fourth spot: the status line below
    the SQL box (e.g. WAL Frames' "double-click to open in hex viewer" hint,
    or Freelist Recovery's carve summary) is tab-specific but was never
    cleared on switch -- a plain table's own loader never touches it, so it
    kept describing whichever generated tab was visited last."""
    data = {
        "t1": {"columns": ["id", "data"], "rows": [[1, "alpha"]]},
    }
    tv = TableViewer(data, source_name="mydb.sqlite")

    tv._sql_status.setStyleSheet("color: red;")
    tv._sql_status.setText("Error scanning freelist pages: boom")

    tv._load_table("t1")

    assert tv._sql_status.text() == ""
    assert tv._sql_status.styleSheet() == ""


def test_freelist_table_filter_change_clears_stale_cell_detail_box(qapp) -> None:
    """Same bug class as #73, found in a second spot: switching the Freelist
    Recovery tab's "View as" filter bypasses _load_table entirely, so it
    never got the fix applied there."""
    tv = _make_viewer()
    tv._cell_detail_label.setText("Row 1  ·  data")
    tv._cell_detail_view.setPlainText("alpha")

    tv._freelist_render_state = ([], [], {})
    tv._on_freelist_table_filter_changed("(all tables)")

    assert tv._cell_detail_view.toPlainText() == ""
    assert tv._cell_detail_label.text() == "—  No cell selected"


def test_running_query_clears_stale_cell_detail_box(qapp, tmp_path: Path) -> None:
    """Same bug class as #73, found in a third spot: running a SQL query
    swaps in a whole new model but never cleared the cell-detail box either."""
    db_path = tmp_path / "t.sqlite"
    conn = sqlite3.connect(db_path)
    conn.execute("CREATE TABLE t1 (id INTEGER, data TEXT)")
    conn.execute("INSERT INTO t1 VALUES (1, 'alpha')")
    conn.commit()
    conn.close()

    data = {"t1": {"columns": ["id", "data"], "rows": [[1, "alpha"]]}, "__db_path": str(db_path)}
    tv = TableViewer(data, source_name="t.sqlite")
    tv._table_combo.setCurrentText("t1")

    idx = tv._table_view.model().index(0, 2)
    tv._table_view.setCurrentIndex(idx)
    tv._on_current_cell_changed(idx, QModelIndex())
    assert "alpha" in tv._cell_detail_view.toPlainText()

    tv._sql_input.setPlainText("SELECT id, data FROM t1")
    tv._run_sql()

    assert tv._cell_detail_view.toPlainText() == ""
    assert tv._cell_detail_label.text() == "—  No cell selected"


def _select_text(tv: TableViewer, text: str) -> None:
    """Select *text* in the SQL editor, the way the user marks a statement."""
    start = tv._sql_input.toPlainText().index(text)
    cursor = tv._sql_input.textCursor()
    cursor.setPosition(start)
    cursor.setPosition(start + len(text), QTextCursor.MoveMode.KeepAnchor)
    tv._sql_input.setTextCursor(cursor)


def test_run_sql_runs_only_the_marked_multiline_statement(qapp, widgets, tmp_path: Path) -> None:
    """Regression: Qt's selectedText() separates lines with U+2029; the
    replace() call turning it back into newlines lost that character twice,
    so a marked statement got mangled and was rejected as not a SELECT."""
    db_path = tmp_path / "t.sqlite"
    conn = sqlite3.connect(db_path)
    conn.execute("CREATE TABLE t1 (id INTEGER, data TEXT)")
    conn.execute("INSERT INTO t1 VALUES (1, 'alpha')")
    conn.execute("INSERT INTO t1 VALUES (2, 'beta')")
    conn.commit()
    conn.close()

    data = {"t1": {"columns": ["id", "data"], "rows": []}, "__db_path": str(db_path)}
    tv = widgets(TableViewer(data, source_name="t.sqlite"))
    marked = "SELECT data\nFROM t1\nWHERE id = 2"
    tv._sql_input.setPlainText(f"SELECT * FROM t1;\n\n{marked};\n")
    _select_text(tv, marked)
    tv._run_sql()

    assert tv._query_results_active
    model = tv._table_view.model()
    assert model.rowCount() == 1
    assert model.data(model.index(0, 1)) == "beta"


def test_run_sql_marked_statement_in_realm_table(qapp, widgets) -> None:
    """The Realm viewer's Tables tab is a TableViewer over a temp SQLite
    file (_create_realm_sqlite): running a marked statement works there too."""
    from crush.viewers.realm_viewer import _create_realm_sqlite

    table = {"columns": ["name", "age"], "rows": [["alice", 30], ["bob", 25]]}
    tmp = _create_realm_sqlite({"class_Person": table})
    assert tmp is not None
    data = {"class_Person": table, "__db_path": str(tmp)}
    tv = widgets(TableViewer(data, show_db_tabs=False))
    tables = [
        r[0] for r in sqlite3.connect(tmp).execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        )
    ]
    marked = f'SELECT name\nFROM "{tables[0]}"\nWHERE age < 30'
    tv._sql_input.setPlainText(f"-- other\n{marked}\n")
    _select_text(tv, marked)
    tv._run_sql()

    model = tv._table_view.model()
    assert model.rowCount() == 1
    assert model.data(model.index(0, 1)) == "bob"


def test_derived_column_header_is_marked_with_reason(qapp, widgets) -> None:
    from crush.core.issues import ParseIssue

    data = {
        "SEGB": {
            "columns": ["Index", "State"],
            "rows": [[0, "Written"]],
            "derived_columns": {"Index": ParseIssue("segb.derived_index")},
        }
    }
    tv = widgets(TableViewer(data, show_db_tabs=False))
    model = tv._source_model
    header = model.horizontalHeaderItem(1)
    assert header.text() == "Index [derived]"
    assert "not stored in the file" in header.toolTip()
    assert "order the reader returned" in header.toolTip()
    assert model.horizontalHeaderItem(2).text() == "State"
    assert not model.horizontalHeaderItem(2).toolTip()
    assert "not stored in the file" in model.horizontalHeaderItem(0).toolTip()  # Row

    # Decoding the column as a timestamp and clearing it again keeps the reason.
    tv._col_ts_formats[1] = "unix_s"
    tv._apply_col_ts_format(1)
    assert "not stored in the file" in header.toolTip()
    tv._col_ts_formats.pop(1)
    tv._revert_col_ts_format(1)
    assert header.text() == "Index [derived]"
    assert "order the reader returned" in header.toolTip()


def test_query_result_row_header_has_tooltip(qapp, widgets, tmp_path: Path) -> None:
    db_path = tmp_path / "t.sqlite"
    conn = sqlite3.connect(db_path)
    conn.execute("CREATE TABLE t1 (id INTEGER)")
    conn.execute("INSERT INTO t1 VALUES (1)")
    conn.commit()
    conn.close()
    tv = widgets(TableViewer({"t1": {"columns": ["id"], "rows": []}, "__db_path": str(db_path)}))
    tv._sql_input.setPlainText("SELECT id FROM t1")
    tv._run_sql()
    tip = tv._query_model.headerData(0, Qt.Orientation.Horizontal, Qt.ItemDataRole.ToolTipRole)
    assert "not stored in the file" in tip


def test_format_wal_row_content_uses_real_column_names() -> None:
    assert _format_wal_row_content(["alice", 30], ["name", "age"]) == "name=alice, age=30"


def test_format_wal_row_content_falls_back_to_positional_on_column_mismatch() -> None:
    """No column-name list, or one whose length doesn't match the decoded
    row's value count (unknown/stale table mapping) — show plain values
    rather than misaligning them with the wrong names."""
    assert _format_wal_row_content(["x", "y", "z"], []) == "x, y, z"
    assert _format_wal_row_content(["x", "y", "z"], ["only_one_col"]) == "x, y, z"


def _make_live_wal_db(path: Path) -> sqlite3.Connection:
    """Create a real WAL-mode DB with a committed frame still sitting in the
    -wal file. Returns the writer connection -- keep it open for the rest of
    the test, since closing the last connection to a WAL-mode database
    checkpoints and removes the -wal file (wal_autocheckpoint=0 only stops
    the *automatic* per-commit checkpoint, not the close-time one)."""
    conn = sqlite3.connect(str(path))
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA wal_autocheckpoint=0")
    conn.execute("CREATE TABLE messages (id INTEGER PRIMARY KEY, body TEXT)")
    conn.commit()
    conn.execute("INSERT INTO messages (body) VALUES ('hello-wal-content')")
    conn.commit()
    return conn


def test_wal_frames_content_column_decodes_row(qapp, tmp_path: Path) -> None:
    """The WAL Frames tab's Content column should decode a frame's page and
    show the actual row values, using real column names for a page mapped
    to a known table."""
    db_path = tmp_path / "live.db"
    writer = _make_live_wal_db(db_path)
    try:
        data = {
            "__db_path": str(db_path),
            "messages": {"columns": ["id", "body"], "rows": [[1, "hello-wal-content"]]},
        }
        tv = TableViewer(data, source_name="live.db")
        tv._load_wal_frames()

        model = tv._source_model
        headers = [
            model.headerData(c, Qt.Orientation.Horizontal) for c in range(model.columnCount())
        ]
        assert "Content" in headers
        content_col = headers.index("Content")

        contents = [model.item(r, content_col).text() for r in range(model.rowCount())]
        assert any("hello-wal-content" in c for c in contents)
        assert any("body=hello-wal-content" in c for c in contents)
    finally:
        writer.close()


def _make_live_wal_db_with_overflow(path: Path) -> tuple[sqlite3.Connection, str]:
    """Real WAL-mode DB, page_size small enough that a single big TEXT value
    spills onto an overflow page -- both the table's leaf page and its
    overflow page(s) end up WAL-resident (wal_autocheckpoint=0), same
    overflow shape as test_sqlite_wal_locate.py's fixture but kept live in
    the -wal file instead of checkpointed to the base file."""
    conn = sqlite3.connect(str(path))
    conn.execute("PRAGMA page_size=512")
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA wal_autocheckpoint=0")
    conn.execute("CREATE TABLE messages (id INTEGER PRIMARY KEY, body TEXT)")
    conn.commit()
    big_body = "z" * 4000
    conn.execute("INSERT INTO messages (body) VALUES (?)", (big_body,))
    conn.commit()
    return conn, big_body


def test_wal_frames_content_column_resolves_overflow_value(qapp, tmp_path: Path) -> None:
    """Regression: the WAL Frames tab's Content column decoded a frame's
    page via parse_table_leaf_page() without an overflow_reader, so a value
    spilling onto an overflow page rendered as the '<OVERFLOW>' sentinel
    instead of its real content -- even though the same overflow-chasing
    machinery already backs the embedded Hex pane's locate_cell()/
    locate_offset()."""
    db_path = tmp_path / "live.db"
    writer, big_body = _make_live_wal_db_with_overflow(db_path)
    try:
        data = {
            "__db_path": str(db_path),
            "messages": {"columns": ["id", "body"], "rows": [[1, big_body]]},
        }
        tv = TableViewer(data, source_name="live.db")
        tv._load_wal_frames()

        model = tv._source_model
        headers = [
            model.headerData(c, Qt.Orientation.Horizontal) for c in range(model.columnCount())
        ]
        content_col = headers.index("Content")
        contents = [model.item(r, content_col).text() for r in range(model.rowCount())]

        assert any(big_body in c for c in contents)
        assert not any("<OVERFLOW>" in c for c in contents)
    finally:
        writer.close()


def _make_live_wal_db_with_superseded_overflow(path: Path) -> tuple[sqlite3.Connection, str]:
    """Real WAL-mode DB where the frame holding an overflowing row's leaf
    page gets superseded by a later commit that only adds a second,
    unrelated row to the same page -- the first row's overflow chain itself
    is never rewritten, so the superseded frame's reconstructed value must
    still match it exactly."""
    conn = sqlite3.connect(str(path))
    conn.execute("PRAGMA page_size=512")
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA wal_autocheckpoint=0")
    conn.execute("CREATE TABLE messages (id INTEGER PRIMARY KEY, body TEXT)")
    conn.commit()
    big_body = "z" * 4000
    conn.execute("INSERT INTO messages (id, body) VALUES (1, ?)", (big_body,))
    conn.commit()
    conn.execute("INSERT INTO messages (id, body) VALUES (2, 'small')")
    conn.commit()
    return conn, big_body


def test_inject_wal_rows_resolves_overflow_value(qapp, tmp_path: Path) -> None:
    """Regression: _inject_wal_rows() (the "Show WAL history" toggle's
    superseded/uncommitted row injection into the normal table view) called
    parse_table_leaf_page() without page_size or an overflow_reader at all,
    so an injected row whose value spilled onto an overflow page rendered as
    the '<OVERFLOW>' sentinel instead of its real content."""
    db_path = tmp_path / "live.db"
    writer, big_body = _make_live_wal_db_with_superseded_overflow(db_path)
    try:
        data = {"__db_path": str(db_path)}
        tv = TableViewer(data, source_name="live.db")
        tv._get_wal_frames()  # populate _page_table_map, like _load_table_impl does

        injected_rows: list[list[object]] = []

        def _append_row(
            row_data: list[object],
            source_label: str | None = None,
            row_color: object = None,
            wal_byte_range: tuple[int, int] | None = None,
            wal_row_ranges: list[tuple[int, int]] | None = None,
            wal_column_ranges: list[list[tuple[int, int]] | None] | None = None,
            source_tooltip: str | None = None,
        ) -> None:
            injected_rows.append(row_data)

        count = tv._inject_wal_rows("messages", ["id", "body"], _append_row)

        assert count >= 1
        assert any(row[1] == big_body for row in injected_rows)
        assert not any(row[1] == "<OVERFLOW>" for row in injected_rows)
    finally:
        writer.close()


def test_normal_table_wal_history_row_hex_sync_highlights_frame(qapp, tmp_path: Path) -> None:
    """Regression: a WAL-history row injected into a normal table's own view
    ("Show WAL history" toggle checked) never highlighted anything in the
    embedded Hex pane -- _sync_hex_pane() required a rowid, which these rows
    don't have (that's the whole point: several frames on the same page can
    share one rowid, since this is showing a superseded version of it)."""
    db_path = tmp_path / "live.db"
    writer, big_body = _make_live_wal_db_with_superseded_overflow(db_path)
    try:
        data = {
            "__db_path": str(db_path),
            "messages": {"columns": ["id", "body"], "rows": [[1, big_body], [2, "small"]]},
        }
        tv = TableViewer(data, source_name="live.db")
        tv._table_combo.setCurrentText("messages")
        tv._load_table("messages")

        tv._wal_toggle.setChecked(True)  # triggers _on_wal_toggle -> reload with WAL rows

        model = tv._source_model
        headers = [
            model.headerData(c, Qt.Orientation.Horizontal) for c in range(model.columnCount())
        ]
        body_col = headers.index("body")
        wal_row = next(
            r for r in range(model.rowCount())
            if model.item(r, 0).data(_STRUCTURE_BYTE_RANGE_ROLE) is not None
        )
        assert model.item(wal_row, body_col).text() == big_body

        # _sync_hex_pane() is gated on the hex panel's real Qt visibility,
        # which requires the widget to actually be shown, not just its own
        # setVisible(True) flag (see test_realm_hex_provenance.py).
        tv.show()
        tv._toggle_hex_pane()  # loads + shows the pane
        proxy_idx = tv._proxy_model.mapFromSource(model.index(wal_row, body_col))
        tv._table_view.setCurrentIndex(proxy_idx)

        assert tv._hex_file_kind == "wal"
        assert tv._hex_viewer._focus_ranges
    finally:
        writer.close()


def _make_live_wal_db_with_superseded_row(path: Path) -> sqlite3.Connection:
    """Real WAL-mode DB where an UPDATE rewrites the same row -- the frame
    holding its old value becomes Superseded. Both values stay small enough
    to stay fully inline (no overflow chain), so a column's highlighted
    bytes reconstruct to an exact, easily comparable string."""
    conn = sqlite3.connect(str(path))
    conn.execute("PRAGMA page_size=512")
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA wal_autocheckpoint=0")
    conn.execute("CREATE TABLE messages (id INTEGER PRIMARY KEY, body TEXT)")
    conn.commit()
    conn.execute("INSERT INTO messages (id, body) VALUES (1, 'first-version')")
    conn.commit()
    conn.execute("UPDATE messages SET body = 'second-version' WHERE id = 1")
    conn.commit()
    return conn


def test_normal_table_wal_history_row_hex_sync_highlights_column(qapp, tmp_path: Path) -> None:
    """Regression: a WAL-history row's hex highlight covered the entire WAL
    frame (24-byte header + whole page) no matter which column was selected,
    unlike a real row (row bytes, plus one specific column's own bytes drawn
    on top). Selecting the "body" column of a superseded row must now
    reconstruct to exactly its own old value, not the whole frame."""
    db_path = tmp_path / "live.db"
    writer = _make_live_wal_db_with_superseded_row(db_path)
    try:
        data = {
            "__db_path": str(db_path),
            "messages": {"columns": ["id", "body"], "rows": [[1, "second-version"]]},
        }
        tv = TableViewer(data, source_name="live.db")
        tv._table_combo.setCurrentText("messages")
        tv._load_table("messages")
        tv._wal_toggle.setChecked(True)

        model = tv._source_model
        headers = [
            model.headerData(c, Qt.Orientation.Horizontal) for c in range(model.columnCount())
        ]
        body_col = headers.index("body")
        wal_row = next(
            r for r in range(model.rowCount())
            if model.item(r, 0).data(_STRUCTURE_BYTE_RANGE_ROLE) is not None
        )
        assert model.item(wal_row, body_col).text() == "first-version"

        tv.show()
        tv._toggle_hex_pane()
        proxy_idx = tv._proxy_model.mapFromSource(model.index(wal_row, body_col))
        tv._table_view.setCurrentIndex(proxy_idx)

        assert tv._hex_file_kind == "wal"
        ranges = tv._hex_viewer._focus_ranges
        assert ranges
        # Narrower than the whole frame -- proves column precision, not the
        # old whole-frame highlight.
        highlighted_len = sum(e - s for s, e in ranges)
        assert highlighted_len < 24 + tv._wal_page_size

        # Row range(s) come first, drawn under the column range(s) -- same
        # order as a real cell's CellLocation.row_ranges + column_ranges.
        # The column range (the last one here, no overflow on either side)
        # must be exactly the body value's own bytes, not the row's.
        wal_data = Path(str(db_path) + "-wal").read_bytes()
        col_start, col_end = ranges[-1]
        assert wal_data[col_start:col_end] == b"first-version"
    finally:
        writer.close()


def test_overflow_cell_hex_sync_highlights_every_page_of_row_and_column(
    qapp, tmp_path: Path
) -> None:
    """Regression: the Hex pane highlighted only the first five byte ranges.
    A row spilling onto overflow pages already has more than five, so the
    selected column -- passed after the row's ranges -- wasn't highlighted
    at all. Every piece of the row must now be highlighted in one color,
    and every piece of the column in a second one on top."""
    from crush.core.vfs import DirectoryVFS
    from crush.parsers.sqlite_parser import SQLiteParser

    evidence_dir = tmp_path / "evidence"
    evidence_dir.mkdir()
    db_path = evidence_dir / "overflow.db"
    big_body = "y" * 4000
    conn = sqlite3.connect(str(db_path))
    conn.execute("PRAGMA page_size=512")
    conn.execute("CREATE TABLE messages (id INTEGER PRIMARY KEY, body TEXT)")
    conn.execute("INSERT INTO messages (body) VALUES (?)", (big_body,))
    conn.commit()
    conn.close()

    vfs = DirectoryVFS(evidence_dir)
    node = next(c for c in vfs.root().children if c.name == "overflow.db")
    result = SQLiteParser().parse(node, vfs)

    tv = TableViewer(result.data, source_name="overflow.db")
    tv.show()
    try:
        tv._table_combo.setCurrentText("messages")
        tv._load_table("messages")
        model = tv._source_model
        body_col = _find_column(model, "body")
        tv._toggle_hex_pane()
        tv._table_view.setCurrentIndex(tv._proxy_model.mapFromSource(model.index(0, body_col)))

        ranges = tv._hex_viewer._focus_ranges
        colors = tv._hex_viewer._focus_color_idx
        row_ranges = [rng for rng, color in zip(ranges, colors) if color == 0]
        column_ranges = [rng for rng, color in zip(ranges, colors) if color == 1]
        assert set(colors) == {0, 1}
        assert len(row_ranges) > 5  # past the old cap

        raw = db_path.read_bytes()
        assert b"".join(raw[start:end] for start, end in column_ranges) == big_body.encode()
    finally:
        tv.close()


def test_wal_frames_hex_sync_highlights_selected_frame(qapp, tmp_path: Path) -> None:
    """Regression: the WAL Frames tab's rows were excluded from the embedded
    Hex pane's table<->hex sync entirely (_is_pseudo_table()), so selecting a
    frame while "Show Hex" was open never highlighted anything, and clicking
    inside that highlight in the hex pane couldn't select anything back
    either. Each row now carries its own exact byte range in the -wal file
    (frame header + page) -- used directly, since an individual WAL frame
    has no rowid/table-name identity the regular CellLocator could resolve.
    A row for one decoded record narrows that to the record's own cell
    (see test_wal_frames_one_row_per_record); a frame without records keeps
    the whole-frame range, checked here."""
    db_path = tmp_path / "live.db"
    writer = _make_live_wal_db(db_path)
    try:
        data = {
            "__db_path": str(db_path),
            "messages": {"columns": ["id", "body"], "rows": [[1, "hello-wal-content"]]},
        }
        tv = TableViewer(data, source_name="live.db")
        tv._load_wal_frames()

        model = tv._source_model
        headers = [
            model.headerData(c, Qt.Orientation.Horizontal) for c in range(model.columnCount())
        ]
        offset_col = headers.index("Offset (B)")
        rowid_col = headers.index("RowID")
        source_row = next(
            r for r in range(model.rowCount()) if model.item(r, rowid_col).text() == "—"
        )
        expected_offset = int(model.item(source_row, offset_col).text())

        proxy_idx = tv._proxy_model.mapFromSource(model.index(source_row, 0))
        tv._sync_wal_hex_pane(proxy_idx)

        assert tv._hex_file_kind == "wal"
        assert tv._hex_viewer._focus_ranges
        start, end = tv._hex_viewer._focus_ranges[0]
        assert start == expected_offset
        assert end == expected_offset + 24 + tv._wal_page_size

        # Hex → WAL Frames: clicking anywhere inside that range selects the
        # same row back.
        tv._select_row_for_byte_offset(expected_offset + 1)
        selected = tv._table_view.currentIndex()
        assert selected.isValid()
        assert tv._proxy_model.mapToSource(selected).row() == source_row
    finally:
        writer.close()


def test_wal_frames_one_row_per_record(qapp, widgets, tmp_path: Path) -> None:
    """A frame whose page holds several records gets one row per record,
    each repeating the frame's metadata, with its own rowid and content.
    Every frame still appears (a frame without records keeps one row), and
    the counter names frames and rows separately. Selecting a record row
    highlights exactly that record's cell; a hex click inside a later
    record's cell selects that record's row, not the frame's first row."""
    db_path = tmp_path / "multi.db"
    writer = sqlite3.connect(str(db_path))
    writer.execute("PRAGMA journal_mode=WAL")
    writer.execute("PRAGMA wal_autocheckpoint=0")
    writer.execute("CREATE TABLE messages (id INTEGER PRIMARY KEY, body TEXT)")
    writer.commit()
    writer.executemany(
        "INSERT INTO messages (body) VALUES (?)", [(f"body-{i}",) for i in range(1, 4)]
    )
    writer.commit()
    try:
        data = {
            "__db_path": str(db_path),
            "messages": {
                "columns": ["id", "body"],
                "rows": [[i, f"body-{i}"] for i in range(1, 4)],
            },
        }
        tv = widgets(TableViewer(data, source_name="multi.db"))
        tv._load_wal_frames()
        frames = tv._get_wal_frames()
        assert frames

        model = tv._source_model
        headers = [
            model.headerData(c, Qt.Orientation.Horizontal) for c in range(model.columnCount())
        ]
        col = {name: headers.index(name) for name in
               ("Frame", "Status", "Table", "RowID", "Offset (B)", "Content")}

        def cell(r: int, name: str) -> str:
            return model.item(r, col[name]).text()

        record_rows = [r for r in range(model.rowCount()) if cell(r, "Table") == "messages"
                       and cell(r, "RowID") != "—"]
        assert [cell(r, "RowID") for r in record_rows] == ["1", "2", "3"]
        assert [cell(r, "Content") for r in record_rows] == [
            f"id=None, body=body-{i}" for i in range(1, 4)
        ]
        assert len({(cell(r, "Frame"), cell(r, "Status"), cell(r, "Offset (B)"))
                    for r in record_rows}) == 1

        listed = {int(cell(r, "Frame")) for r in range(model.rowCount())}
        assert listed == {f["frame"] for f in frames}
        assert tv._row_count_label.text().startswith(
            f"({len(frames)} frames, {model.rowCount()} rows; frames: "
        )

        wal = Path(str(db_path) + "-wal").read_bytes()
        last = record_rows[-1]
        tv._sync_wal_hex_pane(tv._proxy_model.mapFromSource(model.index(last, 0)))
        assert tv._hex_file_kind == "wal"
        (start, end), = tv._hex_viewer._focus_ranges
        assert wal[start:end].endswith(b"body-3")

        tv._select_row_for_byte_offset(end - 1)
        assert tv._proxy_model.mapToSource(tv._table_view.currentIndex()).row() == last
    finally:
        writer.close()


def test_wal_invalid_frames_show_log_end_and_reason(qapp, widgets, tmp_path: Path) -> None:
    """A checksum break in the -wal: the DB Info overview names where the
    log ends, WAL-history rows injected from Invalid frames carry the
    frame's reason as tooltip, and the WAL Frames counter says frames and
    rows separately."""
    from crush.core.sqlite_wal import classify_wal_frames

    db_path = tmp_path / "broken.db"
    writer = sqlite3.connect(str(db_path))
    writer.execute("PRAGMA journal_mode=WAL")
    writer.execute("PRAGMA wal_autocheckpoint=0")
    writer.execute("CREATE TABLE messages (id INTEGER PRIMARY KEY, body TEXT)")
    writer.commit()
    for i in range(1, 4):
        writer.execute("INSERT INTO messages (body) VALUES (?)", (f"body-{i}",))
        writer.commit()
    wal_path = Path(str(db_path) + "-wal")
    try:
        wal = bytearray(wal_path.read_bytes())
        _page_size, frames = classify_wal_frames(bytes(wal))
        bad = next(f for f in frames if f["tx"] == max(g["tx"] for g in frames))
        wal[bad["offset"] + 24 + 200] ^= 0xFF
        wal_path.write_bytes(bytes(wal))

        data = {
            "__db_path": str(db_path),
            "messages": {
                "columns": ["id", "body"],
                "rows": [[i, f"body-{i}"] for i in range(1, 4)],
            },
        }
        tv = widgets(TableViewer(data, source_name="broken.db"))

        tv._load_db_info()
        model = tv._source_model
        overview = {model.item(r, 0).text(): model.item(r, 1).text()
                    for r in range(model.rowCount()) if model.item(r, 1) is not None}
        assert overview["WAL log end"].startswith(f"At frame {bad['frame']:,}: its checksum")

        tv._wal_toggle.setChecked(True)
        tv._load_table("messages")
        model = tv._source_model
        tips = [_shown(model.item(r, 0).toolTip()) for r in range(model.rowCount())]
        assert any(t.startswith("Frame checksum does not match") for t in tips)

        tv._load_wal_frames()
        label = tv._row_count_label.text()
        assert label.startswith(
            f"({len(frames)} frames, {tv._source_model.rowCount()} rows; frames: "
        )
        assert "1 invalid" in label
    finally:
        writer.close()


def _open_crash_frozen_result(evidence_dir: Path, conn: sqlite3.Connection):
    """Parse *evidence_dir*'s crash.db through the real SQLiteParser while
    *conn* still holds the crash-frozen, uncommitted transaction open, then
    roll it back and close it -- shared setup tail for the two tests below.
    """
    from crush.core.vfs import DirectoryVFS
    from crush.parsers.sqlite_parser import SQLiteParser

    assert (evidence_dir / "crash.db-journal").exists()
    try:
        vfs = DirectoryVFS(evidence_dir)
        node = next(c for c in vfs.root().children if c.name == "crash.db")
        return SQLiteParser().parse(node, vfs)
    finally:
        conn.rollback()
        conn.close()


def test_rollback_journal_default_view_and_toggle(qapp, tmp_path: Path) -> None:
    """End-to-end: a real crash-frozen DB (interrupted transaction, valid
    hot -journal) opened through SQLiteParser must show the post-rollback
    row by default in the normal table view (mirroring WAL's existing
    transparent merge) and reveal the interrupted write's own value only
    when "Show pre-rollback state" is checked.

    Pre-populates many committed rows/pages, then updates rows spread
    across most of them in the crash transaction -- with no cheap
    brand-new (never-journaled) pages available to evict instead, a tiny
    cache_size forces the actually-dirty, already-journaled target page to
    spill to the base file too, so its as-found bytes differ from the
    journal's pre-transaction image (same technique as
    test_sqlite_journal.py's _freeze_mid_transaction()).
    """
    evidence_dir = tmp_path / "evidence"
    evidence_dir.mkdir()
    db_path = evidence_dir / "crash.db"

    conn = sqlite3.connect(str(db_path), isolation_level=None)
    conn.execute("PRAGMA page_size=4096")
    conn.execute("PRAGMA journal_mode=DELETE")
    conn.execute("CREATE TABLE messages (id INTEGER PRIMARY KEY, body TEXT)")
    conn.execute("INSERT INTO messages (body) VALUES ('before-crash')")
    for i in range(400):
        conn.execute("INSERT INTO messages (body) VALUES (?)", (f"pre-{i}" * 50,))
    conn.commit()

    conn.execute("PRAGMA cache_size=10")
    conn.execute("BEGIN")
    conn.execute("UPDATE messages SET body = 'during-crash-txn' WHERE id = 1")
    conn.execute("UPDATE messages SET body = body || '-x' WHERE id > 1")

    result = _open_crash_frozen_result(evidence_dir, conn)
    assert "merged into current view" in str(result.metadata["Rollback journal"])

    tv = TableViewer(result.data, source_name="crash.db")
    tv.show()  # .isVisible() below needs the widget actually shown, not just setVisible(True)
    assert tv._table_combo.findText("Rollback Journal (generated)") >= 0

    # Default view: already the recovered ("before-crash") state, no toggle needed.
    tv._table_combo.setCurrentText("messages")
    tv._load_table("messages")
    model = tv._source_model
    headers = [model.headerData(c, Qt.Orientation.Horizontal) for c in range(model.columnCount())]
    id_col, body_col = headers.index("id"), headers.index("body")
    row1 = next(r for r in range(model.rowCount()) if model.item(r, id_col).text() == "1")
    assert model.item(row1, body_col).text() == "before-crash"

    # Toggle reveals the discarded, interrupted-transaction value too.
    assert tv._journal_toggle.isVisible()
    tv._journal_toggle.setChecked(True)  # triggers _on_journal_toggle -> reload
    model = tv._source_model
    headers = [model.headerData(c, Qt.Orientation.Horizontal) for c in range(model.columnCount())]
    body_col = headers.index("body")
    # The injected rows source from the *base* file's as-found bytes (the
    # interrupted write that was never rolled back on disk) -- not from the
    # journal, which holds the *old* pre-transaction content that the
    # default view above already shows once merged.
    injected_rows = [
        r for r in range(model.rowCount())
        if model.item(r, 0).data(_STRUCTURE_FILE_KIND_ROLE) == "base"
        and model.item(r, 0).data(_STRUCTURE_BYTE_RANGE_ROLE) is not None
    ]
    assert injected_rows
    assert any(model.item(r, body_col).text() == "during-crash-txn" for r in injected_rows)

    tv._toggle_hex_pane()
    proxy_idx = tv._proxy_model.mapFromSource(model.index(injected_rows[0], 0))
    tv._table_view.setCurrentIndex(proxy_idx)
    assert tv._hex_file_kind == "base"
    assert tv._hex_viewer._focus_ranges


def test_rollback_journal_tab_recovers_deleted_row_with_hex_provenance(
    qapp, tmp_path: Path
) -> None:
    """The dedicated Rollback Journal tab must surface a row deleted
    *before* the crash (still sitting in a freeblock, per
    sqlite_freeblocks.py) as a distinct entry with working hex provenance --
    "alle Einträge, auch gelöschte" (see conversation ground rule).

    Kept to a single leaf page throughout (small table, nothing else
    inserted before the crash transaction) -- a b-tree split/rebalance
    rebuilds a page's cell-content area from its live cells only, which
    would silently destroy the freeblock before the crash transaction ever
    got a chance to journal it (same technique as
    test_sqlite_journal.py's test_extract_journal_rows_recovers_deleted_row_from_freeblock).
    """
    evidence_dir = tmp_path / "evidence"
    evidence_dir.mkdir()
    db_path = evidence_dir / "crash.db"

    # id=1 is deleted, not id=2 -- freeing the physically *last*-allocated
    # cell on a page (id=2, inserted after id=1) just moves the content-area
    # boundary back with no freeblock created at all; only freeing an
    # earlier cell, with something still allocated "above" it, forces a
    # genuine freeblock-list entry (see sqlite_freeblocks.py).
    conn = sqlite3.connect(str(db_path), isolation_level=None)
    conn.execute("PRAGMA page_size=4096")
    conn.execute("PRAGMA journal_mode=DELETE")
    conn.execute("PRAGMA secure_delete=OFF")
    conn.execute("CREATE TABLE messages (id INTEGER PRIMARY KEY, body TEXT)")
    conn.execute("INSERT INTO messages (id, body) VALUES (1, 'deleted-then-crash')")
    conn.execute("INSERT INTO messages (id, body) VALUES (2, 'stays-alive')")
    conn.execute("DELETE FROM messages WHERE id = 1")
    conn.commit()

    conn.execute("PRAGMA cache_size=10")
    conn.execute("BEGIN")
    conn.execute("UPDATE messages SET body = 'touched-during-crash' WHERE id = 2")
    for i in range(300):  # force a cache spill so the journal header gets stamped
        conn.execute("INSERT INTO messages (body) VALUES (?)", (f"filler-{i}" * 50,))

    result = _open_crash_frozen_result(evidence_dir, conn)

    tv = TableViewer(result.data, source_name="crash.db")
    tv.show()
    tv._toggle_hex_pane()

    tv._table_combo.setCurrentText("Rollback Journal (generated)")
    tv._load_table("Rollback Journal (generated)")
    jmodel = tv._source_model
    jheaders = [jmodel.headerData(c, Qt.Orientation.Horizontal) for c in range(jmodel.columnCount())]
    kind_col, value_col, offset_col = (
        jheaders.index("Kind"), jheaders.index("Value"), jheaders.index("Offset (B)")
    )
    deleted_rows = [
        r for r in range(jmodel.rowCount())
        if jmodel.item(r, kind_col).text() == "Freeblock (deleted)"
        and "deleted-then-crash" in jmodel.item(r, value_col).text()
    ]
    assert deleted_rows

    journal_bytes = Path(result.data["__journal_path"]).read_bytes()
    offset = int(jmodel.item(deleted_rows[0], offset_col).text())
    assert b"deleted-then-crash" in journal_bytes[offset:offset + 64]

    proxy_idx = tv._proxy_model.mapFromSource(jmodel.index(deleted_rows[0], 0))
    tv._table_view.setCurrentIndex(proxy_idx)
    assert tv._hex_file_kind == "journal"
    assert tv._hex_viewer._focus_ranges


def _make_single_delete_db(path: Path, page_size: int = 1024) -> None:
    """Insert 10 rows, delete one from the middle -- a single-row DELETE
    doesn't free the whole page (freelist_count stays 0), so SQLite splices
    the cell into the page's freeblock list instead. Same fixture shape as
    test_sqlite_freeblocks.py's."""
    conn = sqlite3.connect(str(path))
    conn.execute(f"PRAGMA page_size={page_size}")
    conn.execute("PRAGMA secure_delete=OFF")
    conn.execute("CREATE TABLE messages (id INTEGER PRIMARY KEY, body TEXT)")
    for i in range(10):
        conn.execute(
            "INSERT INTO messages (body) VALUES (?)", (f"row-{i}-payload-CANARY{i:02d}",)
        )
    conn.commit()
    conn.execute("DELETE FROM messages WHERE id = 5")
    conn.commit()
    conn.close()


def test_freeblocks_hex_sync_highlights_exact_byte_range(qapp, tmp_path: Path) -> None:
    """Regression: Freeblocks rows were excluded from the embedded Hex
    pane's table<->hex sync entirely (_is_pseudo_table()), same gap the WAL
    Frames tab had. Unlike a WAL frame, a freeblock already carries an exact
    page-local (offset, size), so the fix gets cell-level precision here,
    not just whole-page."""
    db_path = tmp_path / "single_delete.db"
    page_size = 1024
    _make_single_delete_db(db_path, page_size)

    freeblocks = scan_database_freeblocks(db_path, page_size)
    assert freeblocks
    fb = freeblocks[0]
    expected_start = (fb["page"] - 1) * page_size + fb["offset"]
    expected_end = expected_start + fb["size"]

    tv = TableViewer({"__db_path": str(db_path)}, source_name="single_delete.db")
    tv._reset_source_model()
    tv._populate_freeblocks_table(freeblocks, {}, set())

    model = tv._source_model
    page_item = model.item(0, 0)
    assert page_item.data(_STRUCTURE_FILE_KIND_ROLE) == "base"
    assert page_item.data(_STRUCTURE_BYTE_RANGE_ROLE) == (expected_start, expected_end)

    tv.show()
    tv._toggle_hex_pane()
    proxy_idx = tv._proxy_model.mapFromSource(model.index(0, 0))
    tv._table_view.setCurrentIndex(proxy_idx)

    assert tv._hex_file_kind == "base"
    assert tv._hex_viewer._focus_ranges == [(expected_start, expected_end)]

    # The freeblock's own 4-byte header overwrites the first 4 bytes of the
    # old cell, so only what follows is the actual leftover row data.
    raw = db_path.read_bytes()
    assert raw[expected_start + 4:expected_end] == fb["data"]

    # Hex → Freeblocks: clicking anywhere inside that range selects the row.
    tv._select_row_for_byte_offset(expected_start + 5)
    selected = tv._table_view.currentIndex()
    assert selected.isValid()
    assert tv._proxy_model.mapToSource(selected).row() == 0


def _corrupt_page_with_unallocated_gap(
    db_path: Path, page_num: int, page_size: int, gap_fill: bytes
) -> None:
    """Overwrite one on-disk table-leaf page's cell-pointer array so the gap
    before its cell-content area holds *gap_fill* instead of whatever was
    there -- deterministic stand-in for the "usually all-zero" real gap
    (see sqlite_unallocated.py's own docstring), same page shape as
    test_sqlite_unallocated.py's _make_page()."""
    with open(db_path, "r+b") as fh:
        fh.seek((page_num - 1) * page_size)
        page = bytearray(fh.read(page_size))
        cell_count = struct.unpack_from(">H", page, 3)[0]
        ptr_array_end = 8 + cell_count * 2
        content_start = struct.unpack_from(">H", page, 5)[0] or 65536
        end = min(ptr_array_end + len(gap_fill), content_start, page_size)
        page[ptr_array_end:end] = gap_fill[: end - ptr_array_end]
        fh.seek((page_num - 1) * page_size)
        fh.write(page)


def test_unallocated_space_hex_sync_highlights_exact_byte_range(qapp, tmp_path: Path) -> None:
    """Regression: Unallocated Space rows had the same missing hex-sync gap
    as Freeblocks -- fixed the same way, using the entry's own exact
    page-local (offset, size)."""
    db_path = tmp_path / "unalloc.db"
    page_size = 1024
    conn = sqlite3.connect(str(db_path))
    conn.execute(f"PRAGMA page_size={page_size}")
    conn.execute("CREATE TABLE messages (id INTEGER PRIMARY KEY, body TEXT)")
    conn.execute("INSERT INTO messages (body) VALUES ('hello')")
    conn.commit()
    conn.close()

    _corrupt_page_with_unallocated_gap(db_path, 2, page_size, b"stale-pointer-leftover")

    entries = scan_database_unallocated(db_path, page_size)
    assert entries
    entry = entries[0]
    expected_start = (entry["page"] - 1) * page_size + entry["offset"]
    expected_end = expected_start + entry["size"]

    tv = TableViewer({"__db_path": str(db_path)}, source_name="unalloc.db")
    tv._reset_source_model()
    tv._populate_unallocated_table(entries, {}, set())

    model = tv._source_model
    page_item = model.item(0, 0)
    assert page_item.data(_STRUCTURE_FILE_KIND_ROLE) == "base"
    assert page_item.data(_STRUCTURE_BYTE_RANGE_ROLE) == (expected_start, expected_end)

    tv.show()
    tv._toggle_hex_pane()
    proxy_idx = tv._proxy_model.mapFromSource(model.index(0, 0))
    tv._table_view.setCurrentIndex(proxy_idx)

    assert tv._hex_file_kind == "base"
    assert tv._hex_viewer._focus_ranges == [(expected_start, expected_end)]
    raw = db_path.read_bytes()
    assert raw[expected_start:expected_end] == entry["data"]


def _make_dropped_table_db(path: Path) -> None:
    """Create a DB, fill a table across multiple pages, then drop it.

    DROP TABLE frees the table's pages onto the freelist; with
    secure_delete=OFF and no VACUUM, everything but the first freed page
    (which gets overwritten with trunk bookkeeping) keeps its original
    table-leaf bytes, so the freed rows are still carveable. Mirrors the
    fixture in test_sqlite_freelist.py, but written to a real path (not a
    NamedTemporaryFile) so a TableViewer can open it as __db_path.
    """
    conn = sqlite3.connect(str(path))
    conn.execute("PRAGMA page_size=1024")
    conn.execute("PRAGMA auto_vacuum=NONE")
    conn.execute("PRAGMA secure_delete=OFF")
    conn.execute("CREATE TABLE messages (id INTEGER PRIMARY KEY, body TEXT)")
    padding = "x" * 400
    for i in range(30):
        conn.execute("INSERT INTO messages (body) VALUES (?)", (f"secret-{i}-{padding}",))
    conn.commit()
    conn.execute("DROP TABLE messages")
    conn.commit()
    conn.close()


def test_freelist_recovery_tab_carves_dropped_table_rows(qapp, tmp_path: Path) -> None:
    """End-to-end regression guard: a dropped table's freed pages still carry
    old row data (secure_delete=OFF, no VACUUM), so the Freelist Recovery tab
    must show carved rows rather than "0 rows carved". The core carving
    functions already have unit tests in test_sqlite_freelist.py; this covers
    the TableViewer wiring on top (schema lookup, model population, status
    text) that those don't touch."""
    db_path = tmp_path / "dropped.db"
    _make_dropped_table_db(db_path)

    tv = TableViewer({"__db_path": str(db_path)}, source_name="dropped.db")
    tv._freelist_cache = tv._get_freelist_data()  # precompute -> fast path, no bg thread
    tv._load_freelist_recovery()

    model = tv._source_model
    cell_texts = [
        model.item(r, c).text()
        for r in range(model.rowCount())
        for c in range(model.columnCount())
        if model.item(r, c) is not None
    ]
    assert any("secret-" in t for t in cell_texts)
    assert "0 rows carved" not in tv._row_count_label.text()


def test_freeblocks_all_zero_data_shown_explicitly(qapp) -> None:
    """A freeblock whose leftover bytes are all zero (secure_delete was on,
    or the space was never written before being linked into the freeblock)
    decodes fine but renders as an invisible blank cell -- indistinguishable
    from "nothing here" even though Size (B) shows a real freeblock. The
    Data column must say so explicitly instead of looking empty."""
    tv = _make_viewer()
    tv._reset_source_model()
    freeblocks = [{"page": 2, "offset": 100, "size": 20, "data": b"\x00" * 16}]
    tv._populate_freeblocks_table(freeblocks, {}, set())

    model = tv._source_model
    headers = [
        model.headerData(c, Qt.Orientation.Horizontal) for c in range(model.columnCount())
    ]
    data_col = headers.index("Data")
    assert model.item(0, data_col).text() == "(all zero — 16 B)"


def test_freeblocks_nonzero_data_still_shown_as_text(qapp) -> None:
    """Regression guard alongside the all-zero case above: real leftover
    content must still render as plain decoded text, not the placeholder."""
    tv = _make_viewer()
    tv._reset_source_model()
    freeblocks = [{"page": 2, "offset": 100, "size": 20, "data": b"secret-payload"}]
    tv._populate_freeblocks_table(freeblocks, {}, set())

    model = tv._source_model
    headers = [
        model.headerData(c, Qt.Orientation.Horizontal) for c in range(model.columnCount())
    ]
    data_col = headers.index("Data")
    assert model.item(0, data_col).text() == "secret-payload"


def test_freelist_recovery_tab_always_present(qapp, tmp_path: Path) -> None:
    """Regression: the Freelist Recovery tab used to be added to the table
    combo only if PRAGMA freelist_count (read live, through the connection)
    was nonzero at construction time -- inconsistent with Freeblocks/
    Unallocated, which are always present and just report "nothing found".
    A DB with no freed pages at all must still show the tab."""
    db_path = tmp_path / "clean.db"
    conn = sqlite3.connect(str(db_path))
    conn.execute("CREATE TABLE t (id INTEGER)")
    conn.commit()
    conn.close()

    tv = TableViewer({"__db_path": str(db_path)}, source_name="clean.db")
    items = [tv._table_combo.itemText(i) for i in range(tv._table_combo.count())]
    assert tv._freelist_label in items


def test_freelist_recovery_sees_pages_freed_only_in_uncheckpointed_wal(
    qapp, tmp_path: Path
) -> None:
    """Regression: walk_freelist_pages()/carve_freelist_rows() used to read
    only the base file's raw bytes, completely ignoring a live -wal
    sidecar. A DROP TABLE recorded only in the WAL (wal_autocheckpoint=0, no
    checkpoint yet) updates the freelist header and frees pages *only*
    inside not-yet-checkpointed WAL frames -- a plain base-file scan sees
    the pre-drop header (first_trunk=0) and reports "No freelist pages
    found" despite a live connection's PRAGMA freelist_count already being
    nonzero. This is exactly the inconsistency a user hit in practice
    (tab shown -- because __init__ checks freelist_count live -- but the
    scan itself came back empty)."""
    db_path = tmp_path / "live.db"
    writer = sqlite3.connect(str(db_path))
    try:
        writer.execute("PRAGMA journal_mode=WAL")
        writer.execute("PRAGMA page_size=1024")
        writer.execute("PRAGMA wal_autocheckpoint=0")
        writer.execute("PRAGMA secure_delete=OFF")
        writer.execute("CREATE TABLE messages (id INTEGER PRIMARY KEY, body TEXT)")
        writer.commit()
        padding = "x" * 400
        for i in range(30):
            writer.execute(
                "INSERT INTO messages (body) VALUES (?)", (f"secret-{i}-{padding}",)
            )
        writer.commit()
        writer.execute("DROP TABLE messages")
        writer.commit()

        # Sanity check on the premise: raw base-file header must indeed
        # still show no freelist (that's what makes this a WAL-only state).
        raw_header = db_path.read_bytes()[:100]
        assert struct.unpack_from(">I", raw_header, 32)[0] == 0

        tv = TableViewer({"__db_path": str(db_path)}, source_name="live.db")
        entries, carved = tv._get_freelist_data()
        assert entries
        assert carved
        assert any(
            "secret-" in v
            for c in carved
            for _rowid, values in c["rows"]
            for v in values
            if isinstance(v, str)
        )
    finally:
        writer.close()


def test_freelist_recovery_tab_explains_zero_carved_rows(qapp, tmp_path: Path) -> None:
    """When freed pages exist but genuinely hold nothing recoverable (e.g.
    secure_delete was on at write time), the status text must say so
    explicitly rather than leaving a bare "0 rows carved" that reads like a
    broken feature."""
    db_path = tmp_path / "empty.db"
    conn = sqlite3.connect(str(db_path))
    conn.execute("PRAGMA page_size=1024")
    conn.execute("CREATE TABLE t (id INTEGER)")
    conn.commit()
    conn.close()

    tv = TableViewer({"__db_path": str(db_path)}, source_name="empty.db")
    # No real freelist needed to exercise this path -- feed one synthetic
    # freed-page entry with no carved rows directly, bypassing the scan.
    tv._freelist_cache = ([{"page": 2, "kind": "leaf"}], [])
    tv._load_freelist_recovery()

    assert "0 rows carved" in tv._row_count_label.text()
    assert "not a parsing failure" in tv._sql_status.text()


def test_open_bytes_with_format_requested_carries_metadata_dict(qapp) -> None:
    """The signal must accept fmt=None (auto-detect) alongside the new
    metadata dict without a PySide6 signature mismatch."""
    tv = _make_viewer()
    received = []
    tv.open_bytes_with_format_requested.connect(
        lambda data, name, fmt, meta: received.append((data, name, fmt, meta))
    )
    tv.open_bytes_with_format_requested.emit(b"hi", "/virtual/db/t1/data/1", None, {"Source table": "t1"})
    assert received == [(b"hi", "/virtual/db/t1/data/1", None, {"Source table": "t1"})]


# ---------------------------------------------------------------------------
# "Decode column as timestamp" -- TEXT cells holding a number, and cells that
# can't be decoded (issue #104)
#
# These read the model through model.data()/headerData() rather than holding
# QStandardItem wrappers from model.item(): keeping those wrappers alive until
# the final garbage collection intermittently aborts the whole pytest process
# on exit (PySide teardown, reproducible on the untouched code too).
# ---------------------------------------------------------------------------

_TS = 1713884690406
_TS_DECODED = "2024-04-23 15:04:50.406 UTC"


def _ts_viewer():
    data = {"t": {"columns": ["n", "txt", "mixed"], "rows": [
        [_TS, str(_TS), "n/a"],
        [_TS, f" {_TS} ", ""],
        [_TS, str(_TS), None],
    ]}}
    tv = TableViewer(data, source_name="ts.sqlite")
    tv._table_combo.setCurrentText("t")
    return tv


def _apply(tv, col: int, fmt: str) -> None:
    tv._col_ts_formats[col] = fmt
    tv._apply_col_ts_format(col)


def _revert(tv, col: int) -> None:
    tv._col_ts_formats.pop(col)
    tv._revert_col_ts_format(col)


def _cell(tv, r: int, c: int, role=Qt.ItemDataRole.DisplayRole):
    m = tv._source_model
    return m.data(m.index(r, c), role)


def _fg_name(tv, r: int, c: int):
    brush = _cell(tv, r, c, Qt.ItemDataRole.ForegroundRole)
    return None if brush is None else brush.color().name()


def _texts(tv, col: int) -> list[str]:
    return [_cell(tv, r, col) for r in range(tv._source_model.rowCount())]


def _htext(tv, col: int) -> str:
    return tv._source_model.headerData(col, Qt.Orientation.Horizontal, Qt.ItemDataRole.DisplayRole)


def _htip(tv, col: int):
    return tv._source_model.headerData(col, Qt.Orientation.Horizontal, Qt.ItemDataRole.ToolTipRole)


def test_ts_decode_converts_text_cells_like_integer_cells(qapp) -> None:
    tv = _ts_viewer()
    _apply(tv, 1, "unix_ms")  # INTEGER
    _apply(tv, 2, "unix_ms")  # TEXT, one with surrounding whitespace
    assert _texts(tv, 1) == [_TS_DECODED] * 3
    assert _texts(tv, 2) == [_TS_DECODED] * 3
    assert _htext(tv, 2) == "txt [unix ms]"
    assert not _htip(tv, 2)  # nothing failed, nothing to explain


def test_ts_decode_marks_undecodable_cells_and_leaves_them_as_stored(qapp) -> None:
    tv = _ts_viewer()
    _apply(tv, 3, "unix_ms")

    assert _cell(tv, 0, 3) == "n/a"  # shown exactly as stored
    assert _fg_name(tv, 0, 3) == _TS_UNDECODED_COLOR.name()
    assert "not a number" in _cell(tv, 0, 3, Qt.ItemDataRole.ToolTipRole)

    # An empty string and a NULL are nothing to decode -- not flagged.
    assert not _cell(tv, 1, 3, Qt.ItemDataRole.ToolTipRole)
    assert not _cell(tv, 2, 3, Qt.ItemDataRole.ToolTipRole)

    # Nothing in this column decoded, and the header must not look like it did.
    assert _htext(tv, 3) == "mixed [unix ms: none decodable]"
    assert "1 of 1" in _htip(tv, 3)


def test_ts_decode_out_of_range_format_is_reported_not_silent(qapp) -> None:
    """A ms epoch read as seconds is beyond year 9999: the old code left every cell
    unchanged but still put the format suffix in the header."""
    tv = _ts_viewer()
    _apply(tv, 1, "unix_s")
    assert _texts(tv, 1) == [str(_TS)] * 3
    assert all("out of range" in _cell(tv, r, 1, Qt.ItemDataRole.ToolTipRole) for r in range(3))
    assert _htext(tv, 1) == "n [unix s: none decodable]"


def test_ts_decode_partially_decodable_column_says_how_many_failed(qapp) -> None:
    data = {"t": {"columns": ["ts"], "rows": [[_TS], [str(_TS)], ["oops"], [None]]}}
    tv = TableViewer(data, source_name="p.sqlite")
    tv._table_combo.setCurrentText("t")
    _apply(tv, 1, "unix_ms")
    assert _texts(tv, 1) == [_TS_DECODED, _TS_DECODED, "oops", ""]
    assert _htext(tv, 1) == "ts [unix ms]"  # something did decode
    assert "1 of 3" in _htip(tv, 1)


def test_ts_reapplying_another_format_starts_from_the_stored_text(qapp) -> None:
    tv = _ts_viewer()
    _apply(tv, 2, "unix_s")   # out of range -> cells flagged
    _apply(tv, 2, "unix_ms")  # now valid: flags must be gone, values decoded
    assert _texts(tv, 2) == [_TS_DECODED] * 3
    assert not any(_cell(tv, r, 2, Qt.ItemDataRole.ToolTipRole) for r in range(3))
    assert _htext(tv, 2) == "txt [unix ms]"


def test_ts_decode_in_sql_result_view(qapp) -> None:
    tv = _ts_viewer()
    tv._load_table_from_query({"columns": ["n", "txt", "mixed"], "rows": [
        [_TS, str(_TS), "n/a"], [_TS, "x", None],
    ]})
    assert tv._query_results_active
    model = tv._proxy_model

    def cell(r: int, c: int, role=Qt.ItemDataRole.DisplayRole):
        return model.data(model.index(r, c), role)

    _apply(tv, 2, "unix_ms")  # TEXT column: one numeric string, one not
    assert cell(0, 2) == _TS_DECODED
    assert cell(1, 2) == "x"
    assert cell(1, 2, Qt.ItemDataRole.ForegroundRole) == _TS_UNDECODED_COLOR
    assert "not a number" in cell(1, 2, Qt.ItemDataRole.ToolTipRole)
    assert cell(0, 2, Qt.ItemDataRole.ToolTipRole) is None
    assert cell(0, 2, Qt.ItemDataRole.UserRole) == str(_TS)  # raw value untouched
    assert model.headerData(2, Qt.Orientation.Horizontal) == "txt [unix ms]"
    assert "1 of 2" in model.headerData(2, Qt.Orientation.Horizontal, Qt.ItemDataRole.ToolTipRole)

    _apply(tv, 3, "unix_ms")  # only a non-numeric string and a NULL
    assert model.headerData(3, Qt.Orientation.Horizontal) == "mixed [unix ms: none decodable]"

    _revert(tv, 2)
    assert cell(0, 2) == str(_TS)
    assert model.headerData(2, Qt.Orientation.Horizontal) == "txt"


_SYSTEMTIME = struct.pack("<8H", 2024, 6, 4, 27, 14, 36, 42, 500)
_SYSTEMTIME_DECODED = "2024-06-27 14:36:42.5 UTC"


def test_ts_byte_format_decodes_blob_cells_and_reverts(qapp, widgets) -> None:  # noqa: ANN001
    data = {"t": {"columns": ["st"], "rows": [[_SYSTEMTIME], [b"\x01\x02"], [_SYSTEMTIME.hex()]]}}
    tv = widgets(TableViewer(data, source_name="b.sqlite"))
    tv._table_combo.setCurrentText("t")
    blob_fg = _fg_name(tv, 0, 1)

    _apply(tv, 1, "systemtime")
    assert _cell(tv, 0, 1) == _SYSTEMTIME_DECODED
    assert _cell(tv, 0, 1, Qt.ItemDataRole.UserRole) == _SYSTEMTIME  # raw bytes untouched
    assert _cell(tv, 2, 1) == _SYSTEMTIME_DECODED  # hex text
    assert _cell(tv, 1, 1) == "<BLOB 2 B>"  # wrong length: shown as stored, flagged
    assert _fg_name(tv, 1, 1) == _TS_UNDECODED_COLOR.name()
    assert "2 bytes" in _cell(tv, 1, 1, Qt.ItemDataRole.ToolTipRole)

    _revert(tv, 1)
    assert _cell(tv, 0, 1) == f"<BLOB {len(_SYSTEMTIME)} B>"
    assert _fg_name(tv, 1, 1) == blob_fg
    assert not _cell(tv, 1, 1, Qt.ItemDataRole.ToolTipRole)


def test_ts_number_format_leaves_blob_cells_alone(qapp, widgets) -> None:  # noqa: ANN001
    data = {"t": {"columns": ["n"], "rows": [[_SYSTEMTIME], [_TS]]}}
    tv = widgets(TableViewer(data, source_name="b.sqlite"))
    tv._table_combo.setCurrentText("t")
    _apply(tv, 1, "unix_ms")
    assert _cell(tv, 0, 1) == f"<BLOB {len(_SYSTEMTIME)} B>"
    assert not _cell(tv, 0, 1, Qt.ItemDataRole.ToolTipRole)
    assert _cell(tv, 1, 1) == _TS_DECODED


def test_ts_byte_format_in_sql_result_view(qapp, widgets) -> None:  # noqa: ANN001
    tv = widgets(_ts_viewer())
    tv._load_table_from_query({"columns": ["st"], "rows": [[_SYSTEMTIME], [b"\x01"]]})
    model = tv._proxy_model

    def cell(r: int, role=Qt.ItemDataRole.DisplayRole):
        return model.data(model.index(r, 1), role)

    _apply(tv, 1, "systemtime")
    assert cell(0) == _SYSTEMTIME_DECODED
    assert cell(0, Qt.ItemDataRole.UserRole) == _SYSTEMTIME
    assert cell(1) == "<BLOB 1 B>"
    assert cell(1, Qt.ItemDataRole.ForegroundRole) == _TS_UNDECODED_COLOR
    _revert(tv, 1)
    assert cell(0) == f"<BLOB {len(_SYSTEMTIME)} B>"
    assert cell(1, Qt.ItemDataRole.ForegroundRole) == Qt.GlobalColor.blue


def _find_column(model, header: str) -> int:
    for c in range(model.columnCount()):
        if model.headerData(c, Qt.Orientation.Horizontal) == header:
            return c
    raise AssertionError(f"no {header!r} column in model")


def _find_row_containing(model, col: int, needle: str) -> int:
    for r in range(model.rowCount()):
        if needle in str(model.data(model.index(r, col)) or ""):
            return r
    raise AssertionError(f"no row with {needle!r} in column {col}")


def test_standalone_wal_show_hex_and_row_provenance_end_to_end(qapp, tmp_path: Path) -> None:
    """End-to-end regression for the standalone -wal "Show Hex stays empty" /
    "row click doesn't highlight anything" bugs -- builds the real
    TableViewer the way viewer_factory.make_viewer() does from a real
    SQLiteWALParser result, then drives the actual "Show Hex" button handler
    and the actual row-selection signal (not the CellLocator in isolation)."""
    from PySide6.QtCore import QItemSelectionModel

    from crush.core.vfs import DirectoryVFS
    from crush.parsers.sqlite_wal_parser import SQLiteWALParser

    db_path = tmp_path / "live.db"
    conn = sqlite3.connect(str(db_path))
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA wal_autocheckpoint=0")
    conn.execute("CREATE TABLE messages (id INTEGER PRIMARY KEY, body TEXT)")
    conn.commit()
    conn.execute("INSERT INTO messages (body) VALUES ('hello-wal-content')")
    conn.commit()
    try:
        vfs = DirectoryVFS(tmp_path)
        wal_node = next(c for c in vfs.root().children if c.name == "live.db-wal")
        wal_bytes = vfs.read(wal_node)
        result = SQLiteWALParser().parse(wal_node, vfs)
    finally:
        conn.close()

    tv = TableViewer(result.data, source_name=wal_node.name, **result.viewer_hints)
    tv.show()  # _sync_hex_pane() (row-selection highlight below) is gated on real isVisible()

    assert not tv._hex_pane_loaded
    tv._toggle_hex_pane()
    assert tv._hex_toggle_btn.text() == "Hide Hex"
    assert tv._hex_pane_loaded
    assert tv._hex_viewer._data == wal_bytes

    model = tv._table_view.model()
    value_col = _find_column(model, "Value")
    target_row = _find_row_containing(model, value_col, "hello-wal-content")
    idx = model.index(target_row, value_col)
    tv._table_view.selectionModel().setCurrentIndex(
        idx,
        QItemSelectionModel.SelectionFlag.ClearAndSelect
        | QItemSelectionModel.SelectionFlag.Rows,
    )

    assert tv._hex_viewer._focus_ranges, "selecting a row did not highlight anything in the hex pane"
    start, end = tv._hex_viewer._focus_ranges[0]
    assert b"hello-wal-content" in wal_bytes[start:end]
    tv.close()  # shown widgets need an explicit close(), not just going out of scope


def test_standalone_journal_show_hex_and_row_provenance_end_to_end(qapp, tmp_path: Path) -> None:
    """Same end-to-end regression as
    test_standalone_wal_show_hex_and_row_provenance_end_to_end, for a
    standalone -journal file."""
    from PySide6.QtCore import QItemSelectionModel

    from crush.core.vfs import DirectoryVFS
    from crush.parsers.sqlite_journal_parser import SQLiteJournalParser

    evidence_dir = tmp_path / "evidence"
    evidence_dir.mkdir()
    db_path = evidence_dir / "crash.db"

    conn = sqlite3.connect(str(db_path), isolation_level=None)
    conn.execute("PRAGMA page_size=4096")
    conn.execute("PRAGMA journal_mode=DELETE")
    conn.execute("CREATE TABLE messages (id INTEGER PRIMARY KEY, body TEXT)")
    conn.execute("INSERT INTO messages (body) VALUES ('before-crash')")
    for i in range(400):
        conn.execute("INSERT INTO messages (body) VALUES (?)", (f"pre-{i}" * 50,))
    conn.commit()

    conn.execute("PRAGMA cache_size=10")
    conn.execute("BEGIN")
    conn.execute("UPDATE messages SET body = 'during-crash-txn' WHERE id = 1")
    conn.execute("UPDATE messages SET body = body || '-x' WHERE id > 1")
    try:
        vfs = DirectoryVFS(evidence_dir)
        journal_node = next(c for c in vfs.root().children if c.name == "crash.db-journal")
        journal_bytes = vfs.read(journal_node)
        result = SQLiteJournalParser().parse(journal_node, vfs)
    finally:
        conn.rollback()
        conn.close()

    tv = TableViewer(result.data, source_name=journal_node.name, **result.viewer_hints)
    tv.show()  # _sync_hex_pane() (row-selection highlight below) is gated on real isVisible()

    assert not tv._hex_pane_loaded
    tv._toggle_hex_pane()
    assert tv._hex_toggle_btn.text() == "Hide Hex"
    assert tv._hex_pane_loaded
    assert tv._hex_viewer._data == journal_bytes

    model = tv._table_view.model()
    value_col = _find_column(model, "Value")
    target_row = _find_row_containing(model, value_col, "before-crash")
    idx = model.index(target_row, value_col)
    tv._table_view.selectionModel().setCurrentIndex(
        idx,
        QItemSelectionModel.SelectionFlag.ClearAndSelect
        | QItemSelectionModel.SelectionFlag.Rows,
    )

    assert tv._hex_viewer._focus_ranges, "selecting a row did not highlight anything in the hex pane"
    start, end = tv._hex_viewer._focus_ranges[0]
    assert b"before-crash" in journal_bytes[start:end]
    tv.close()  # shown widgets need an explicit close(), not just going out of scope


# -- Strings view ------------------------------------------------------------

_STRINGS = "Strings (generated)"


def _open_strings(tv: TableViewer) -> None:
    tv._table_combo.setCurrentIndex(tv._table_combo.findData(_STRINGS))
    assert tv._current_table() == _STRINGS


def _select(tv: TableViewer, row: int, col: int = 0) -> None:
    tv._table_view.setCurrentIndex(tv._table_view.model().index(row, col))


def test_strings_view_lists_db_and_wal_strings_and_marks_them_in_hex(
    qapp, widgets, tmp_path: Path
) -> None:
    db_path = tmp_path / "live.db"
    writer = _make_live_wal_db(db_path)
    try:
        tv = widgets(TableViewer({"__db_path": str(db_path)}, source_name="live.db"))
        tv.show()
        _open_strings(tv)
        assert tv._strings_min.isVisible()
        model = tv._table_view.model()
        assert model.rowCount() > 0
        file_col, value_col = _find_column(model, "File"), _find_column(model, "Value")
        region_col = _find_column(model, "Region")

        # A string only in the -wal: selecting it switches the Hex pane to
        # the -wal file and marks exactly its bytes there.
        tv._toggle_hex_pane()
        row = _find_row_containing(model, value_col, "hello-wal-content")
        assert model.data(model.index(row, file_col)) == "-wal file"
        assert "WAL frame" in model.data(model.index(row, region_col))
        _select(tv, row, value_col)
        assert tv._hex_file_kind == "wal"
        (start, end), = tv._hex_viewer._focus_ranges
        wal_bytes = Path(str(db_path) + "-wal").read_bytes()
        value = model.data(model.index(row, value_col))
        assert wal_bytes[start:end] == value.encode("ascii")
        assert b"hello-wal-content" in wal_bytes[start:end]

        # A db-file string switches back to the db file.
        row = _find_row_containing(model, value_col, "SQLite format 3")
        _select(tv, row)
        assert tv._hex_file_kind == "base"
        assert tv._hex_viewer._focus_ranges == [(0, 15)]

        # Hex -> table: a byte inside a string selects that string's row.
        tv._table_view.clearSelection()
        tv._on_hex_offset_focused(3)
        current = tv._table_view.currentIndex()
        assert model.data(model.index(current.row(), value_col)) == "SQLite format 3"
        tv.close()
    finally:
        writer.close()


def test_strings_view_min_length_filter_and_sort(qapp, widgets, tmp_path: Path) -> None:
    db_path = tmp_path / "single_delete.db"
    _make_single_delete_db(db_path)
    tv = widgets(TableViewer({"__db_path": str(db_path)}, source_name="single_delete.db"))
    _open_strings(tv)
    model = tv._table_view.model()
    all_rows = model.rowCount()
    value_col = _find_column(model, "Value")

    tv._search.setText("canary03")  # case-insensitive, like every view's filter
    assert tv._strings_filter_timer.isActive()  # applied after a pause in typing
    assert model.rowCount() == all_rows
    tv._apply_filter(tv._search.text())  # what the timer does
    assert model.rowCount() >= 1
    assert all(
        "CANARY03" in model.data(model.index(r, value_col)) for r in range(model.rowCount())
    )
    assert "of" in tv._row_count_label.text()
    tv._search.setText("")
    tv._apply_filter("")
    assert model.rowCount() == all_rows

    length_col = _find_column(model, "Length (B)")
    tv._table_view.sortByColumn(length_col, Qt.SortOrder.DescendingOrder)
    lengths = [int(model.data(model.index(r, length_col))) for r in range(model.rowCount())]
    assert lengths == sorted(lengths, reverse=True)

    tv._strings_min.setValue(20)  # rescans with the new threshold
    model = tv._table_view.model()
    assert 0 < model.rowCount() < all_rows
    assert all(
        len(model.data(model.index(r, value_col))) >= 20 for r in range(model.rowCount())
    )


def test_strings_view_reports_unreadable_companion(qapp, widgets, tmp_path: Path) -> None:
    db_path = tmp_path / "single_delete.db"
    _make_single_delete_db(db_path)
    Path(str(db_path) + "-wal").write_bytes(b"")
    tv = widgets(TableViewer({"__db_path": str(db_path)}, source_name="single_delete.db"))
    tv.show()
    _open_strings(tv)
    assert tv._source_status.isVisible()
    assert "-wal file is empty" in tv._source_status.text()
    tv.close()


def test_strings_view_says_when_nothing_is_found(qapp, widgets, tmp_path: Path) -> None:
    db_path = tmp_path / "single_delete.db"
    _make_single_delete_db(db_path)
    tv = widgets(TableViewer({"__db_path": str(db_path)}, source_name="single_delete.db"))
    tv._strings_min.setValue(100_000)
    _open_strings(tv)
    model = tv._table_view.model()
    assert model.rowCount() == 1
    assert "No strings of at least 100000 characters found" in model.data(model.index(0, 0))


def test_strings_view_does_not_claim_a_search_when_nothing_was_read(
    qapp, widgets, tmp_path: Path
) -> None:
    db_path = tmp_path / "single_delete.db"
    _make_single_delete_db(db_path)
    tv = widgets(TableViewer({"__db_path": str(db_path)}, source_name="single_delete.db"))
    # Unreadable by the time the view scans. Not by deleting the file: the
    # viewer holds it open, and Windows refuses to delete an open file.
    tv._db_path = tmp_path / "missing.db"
    _open_strings(tv)
    model = tv._table_view.model()
    assert "nothing was searched" in model.data(model.index(0, 0))
    assert "could not be read" in tv._source_status.text()


def test_strings_hex_offset_lookup_matches_a_full_walk(qapp, widgets, tmp_path: Path) -> None:
    db_path = tmp_path / "single_delete.db"
    _make_single_delete_db(db_path)
    tv = widgets(TableViewer({"__db_path": str(db_path)}, source_name="single_delete.db"))
    _open_strings(tv)
    model = tv._strings_model
    size = db_path.stat().st_size

    def walk(offset: int) -> int | None:
        for row in range(model.rowCount()):
            fs, _fi, hi = model._locate(row)
            hit = fs.hits[hi]
            if fs.file_kind == "base" and hit.offset <= offset < hit.end:
                return row
        return None

    assert not model._sorted and not model._filter  # the bisection path
    for offset in range(0, size, 7):
        assert model.row_for_offset("base", offset) == walk(offset)


def test_every_strings_region_word_is_marked_for_translation() -> None:
    import crush.core.sqlite_strings as ss
    from crush.viewers.table_viewer import _STRINGS_REGION_WORDS

    words = {
        value for name, value in vars(ss).items()
        if name.startswith(("KIND_", "AREA_")) and isinstance(value, str)
    }
    assert words and words <= set(_STRINGS_REGION_WORDS)


def test_leaving_strings_view_restores_normal_tables(qapp, widgets, tmp_path: Path) -> None:
    db_path = tmp_path / "single_delete.db"
    _make_single_delete_db(db_path)
    data = {
        "__db_path": str(db_path),
        "messages": {"columns": ["id", "body"], "rows": [[1, "alpha"], [2, "beta"]]},
    }
    tv = widgets(TableViewer(data, source_name="single_delete.db"))
    _open_strings(tv)
    tv._search.setText("alpha")
    tv._table_combo.setCurrentIndex(tv._table_combo.findData("messages"))
    assert not tv._strings_active
    assert not tv._strings_min.isVisible()
    model = tv._table_view.model()
    assert tv._proxy_model.sourceModel() is tv._source_model
    assert model.rowCount() == 1  # the search text filters the table again


def test_ts_sql_expression_uses_the_column_name_and_runs(qapp, widgets) -> None:  # noqa: ANN001
    import sqlite3

    tv = widgets(_ts_viewer())
    _apply(tv, 2, "unix_ms")
    expr = tv._ts_sql_expression(2, "unix_ms")
    assert '"txt"' in expr and " AS " not in expr
    conn = sqlite3.connect(":memory:")
    try:
        conn.execute("CREATE TABLE t (n, txt, mixed)")
        conn.execute("INSERT INTO t VALUES (?, ?, ?)", (_TS, str(_TS), "n/a"))
        assert conn.execute(f"SELECT {expr} FROM t").fetchone()[0] == _TS_DECODED.removesuffix(" UTC")
    finally:
        conn.close()


def test_ts_stored_values_are_the_stored_ones_not_the_decoded(qapp, widgets) -> None:  # noqa: ANN001
    tv = widgets(_ts_viewer())
    _apply(tv, 1, "unix_ms")
    _apply(tv, 2, "unix_ms")
    assert tv._ts_stored_values(1) == [_TS] * 3
    assert tv._ts_stored_values(2) == [str(_TS), f" {_TS} ", str(_TS)]


def test_ts_sql_expression_in_sql_result_view_uses_the_query_column(qapp, widgets) -> None:  # noqa: ANN001
    tv = widgets(_ts_viewer())
    tv._load_table_from_query({"columns": ["created"], "rows": [[_TS], [1.5]]})
    _apply(tv, 1, "unix_ms")
    assert '"created"' in tv._ts_sql_expression(1, "unix_ms")
    assert tv._ts_stored_values(1) == [_TS, 1.5]
