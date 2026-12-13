# SPDX-License-Identifier: Apache-2.0
"""The Table Viewer's CSV export: every row of a table, view or query result
the grid shows only the first rows of, the grid's filter and timestamp
formats applied to all of them, and BLOB cells written complete as Base64."""
from __future__ import annotations

import base64
import csv
import sqlite3
from pathlib import Path
from typing import Any

import pytest

import crush.parsers.sqlite_parser as sqlite_parser
import crush.viewers.table_viewer as tv_module
from crush.core.cell_values import DecodedValue, RenderedBytes
from crush.core.load_phase import LoadCancelled, phase_reporter
from crush.core.vfs import DirectoryVFS
from crush.parsers.sqlite_parser import SQLiteParser
from crush.viewers.table_export import Cell, value_cell, write_csv
from crush.viewers.table_viewer import TableViewer

_LIMIT = 5
_ROWS = 12
_T0 = 1_700_000_000  # 2023-11-14 22:13:20 UTC


def _make_db(path: Path) -> None:
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE msg (id INTEGER PRIMARY KEY, body TEXT, sent INTEGER, data BLOB)")
    for i in range(1, _ROWS + 1):
        body = "needle here" if i in (2, 11) else f"text {i}"
        conn.execute(
            "INSERT INTO msg VALUES (?, ?, ?, ?)", (i, body, _T0 + i, bytes([i]) * (i + 2))
        )
    conn.execute("CREATE VIEW v_msg AS SELECT id, body FROM msg")
    conn.commit()
    conn.close()


@pytest.fixture
def viewer(qapp: Any, widgets: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> TableViewer:
    # The grid's row limit made small, so a table of _ROWS rows is shown in part.
    monkeypatch.setattr(sqlite_parser, "_ROW_LIMIT", _LIMIT)
    src = tmp_path / "src"
    src.mkdir()
    _make_db(src / "chat.db")
    vfs = DirectoryVFS(src)
    node = next(c for c in vfs.root().children if c.name == "chat.db")
    result = SQLiteParser().parse(node, vfs)
    tv: TableViewer = widgets(TableViewer(result.data, source_name="chat.db"))
    return tv


def _export(tv: TableViewer, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> list[list[str]]:
    out = tmp_path / "out.csv"
    monkeypatch.setattr(tv_module.QFileDialog, "getSaveFileName", lambda *a, **k: (str(out), ""))
    monkeypatch.setattr(tv_module.PlainMessageBox, "information", lambda *a, **k: None)
    monkeypatch.setattr(tv_module.PlainMessageBox, "warning", lambda *a, **k: None)
    tv._export_csv()
    with out.open(encoding="utf-8", newline="") as f:
        return list(csv.reader(f))


def test_every_row_of_a_table_shown_in_part(
    viewer: TableViewer, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    viewer._load_table("msg")
    assert viewer._proxy_model.rowCount() == _LIMIT

    rows = _export(viewer, tmp_path, monkeypatch)

    assert rows[0] == ["Row", "id", "body", "sent", "data [base64]"]
    assert [r[0] for r in rows[1:]] == [str(n) for n in range(1, _ROWS + 1)]
    assert [r[1] for r in rows[1:]] == [str(n) for n in range(1, _ROWS + 1)]
    # The stored bytes complete, not "<BLOB n B>".
    assert rows[-1][4] == base64.b64encode(bytes([_ROWS]) * (_ROWS + 2)).decode()


def test_the_filter_applies_to_every_row(
    viewer: TableViewer, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    viewer._load_table("msg")
    viewer._search.setText("NEEDLE")  # the grid's matching: no case
    viewer._apply_filter(viewer._search.text())

    rows = _export(viewer, tmp_path, monkeypatch)

    # Row 11 is beyond the rows the grid shows: found all the same.
    assert [r[1] for r in rows[1:]] == ["2", "11"]


def test_a_timestamp_format_applies_to_every_row(
    viewer: TableViewer, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    viewer._load_table("msg")
    viewer._col_ts_formats[3] = "unix_s"
    viewer._apply_col_ts_format(3)

    rows = _export(viewer, tmp_path, monkeypatch)

    assert rows[0][3] == "sent [unix s]"
    shown = {
        viewer._proxy_model.index(r, 0).data(): viewer._proxy_model.index(r, 3).data()
        for r in range(viewer._proxy_model.rowCount())
    }
    assert rows[1][3] == shown["1"] == "2023-11-14 22:13:21 UTC"  # as the grid shows it
    assert rows[_ROWS][3] == "2023-11-14 22:13:32 UTC"  # a row the grid doesn't show


def test_a_view_shown_in_part_says_so_and_exports_every_row(
    viewer: TableViewer, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(tv_module, "_VIEW_ROW_LIMIT", _LIMIT)
    viewer._load_table("v_msg")
    assert viewer._proxy_model.rowCount() == _LIMIT
    assert "first" in viewer._row_count_label.text()

    rows = _export(viewer, tmp_path, monkeypatch)

    assert [r[1] for r in rows[1:]] == [str(n) for n in range(1, _ROWS + 1)]


def test_a_query_result_cut_by_auto_limit_exports_every_row(
    viewer: TableViewer, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(tv_module, "_QUERY_ROW_LIMIT", _LIMIT)
    viewer._sql_input.setPlainText("SELECT id, data FROM msg WHERE id > 1")
    viewer._run_sql()
    assert viewer._proxy_model.rowCount() == _LIMIT

    rows = _export(viewer, tmp_path, monkeypatch)

    assert rows[0] == ["Row", "id", "data [base64]"]
    assert [r[1] for r in rows[1:]] == [str(n) for n in range(2, _ROWS + 1)]


def test_a_table_shown_whole_exports_blobs_as_base64(
    qapp: Any, widgets: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    tv: TableViewer = widgets(TableViewer({"t": {
        "columns": ["name", "payload", "rendered", "decoded"],
        "rows": [
            ["a", b"\x00\x01\xff", RenderedBytes("1: 150", b"\x08\x96\x01"),
             DecodedValue("Grüße", "Grüße".encode("utf-16-le"))],
            ["b", None, None, None],
        ],
    }}))
    tv._load_table("t")

    rows = _export(tv, tmp_path, monkeypatch)

    # A column with stored bytes as the value says so; a decoded text stays text.
    assert rows[0] == ["Row", "name", "payload [base64]", "rendered [base64]", "decoded"]
    # The grid's order (by Row, descending by default).
    assert rows[1:] == [["2", "b", "", "", ""], ["1", "a", "AAH/", "CJYB", "Grüße"]]


def test_a_read_error_keeps_the_rows_and_says_so(tmp_path: Path) -> None:
    def rows() -> Any:
        for i in range(3):
            yield [Cell(str(i), str(i))]
        raise sqlite3.DatabaseError("database disk image is malformed")

    out = tmp_path / "out.csv"
    result = write_csv(str(out), rows(), lambda b64, ts: ["n"], 1)

    assert result.rows_written == 3
    assert result.error == "database disk image is malformed"
    lines = out.read_text(encoding="utf-8").splitlines()
    assert lines[:4] == ["n", "0", "1", "2"]
    assert lines[-1] == "# export incomplete: read error after 3 rows: database disk image is malformed"


def test_a_cancel_leaves_no_file(tmp_path: Path) -> None:
    out = tmp_path / "out.csv"
    out.write_text("earlier", encoding="utf-8")
    with phase_reporter(lambda _p: None, cancelled=lambda: True):
        with pytest.raises(LoadCancelled):
            write_csv(str(out), iter([[Cell("x", "x")]]), lambda b64, ts: ["n"], 1)
    assert out.read_text(encoding="utf-8") == "earlier"  # left as it was


def test_a_blob_decoded_by_a_timestamp_format_writes_the_time() -> None:
    # SYSTEMTIME: 16 bytes -- 2023-11-14 22:13:20.000
    systemtime = bytes.fromhex("e7070b0002000e0016000d0014000000")
    cell = value_cell(systemtime, "systemtime")
    assert cell.blob is None
    assert cell.text.startswith("2023-11-14 22:13:20")
    # Not decodable: the bytes, written complete.
    short = value_cell(b"\x01\x02", "systemtime")
    assert short.blob == b"\x01\x02" and short.ts == 2
