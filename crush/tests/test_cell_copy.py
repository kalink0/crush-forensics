# SPDX-License-Identifier: Apache-2.0
"""Ctrl+C in a list, table or tree copies the cell's value -- what the
viewer's own copy action gives -- not the cell's display text: a shortened
preview, a "<BLOB n B>" placeholder, a label shown in place of a name
(crush/ui/exact_copy.py install_cell_copy). Real key events; expected
values from the input data, never from the widget."""
from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from typing import Any

from PySide6.QtCore import QModelIndex, Qt
from PySide6.QtGui import (
    QGuiApplication,
    QKeyEvent,
    QKeySequence,
    QStandardItem,
    QStandardItemModel,
)
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QAbstractItemView, QApplication, QTableView, QVBoxLayout, QWidget

from crush.ui.exact_copy import COPY_TEXT_ROLE, cell_copy_text, install_cell_copy
from crush.viewers.generated_text import EXPORT_TEXT_ROLE


def _ctrl_c(view: QAbstractItemView, index: QModelIndex) -> str:
    view.window().show()
    QApplication.processEvents()
    view.setCurrentIndex(index)
    view.setFocus()
    QGuiApplication.clipboard().setText("<unchanged>")
    QTest.keyClick(view, Qt.Key.Key_C, Qt.KeyboardModifier.ControlModifier)
    return QGuiApplication.clipboard().text()


# -- the mechanism ----------------------------------------------------------------------

class _ParentWithOwnCopy(QWidget):
    """Like TableViewer: a Ctrl+C of its own for another view."""

    def __init__(self) -> None:
        super().__init__()
        self.own_copies = 0

    def keyPressEvent(self, event: QKeyEvent) -> None:  # noqa: N802
        if event.matches(QKeySequence.StandardKey.Copy):
            self.own_copies += 1
            QGuiApplication.clipboard().setText("parent's copy")


def test_ctrl_c_copies_copy_text_else_export_text_else_the_cell(qapp, widgets) -> None:  # noqa: ANN001
    parent = widgets(_ParentWithOwnCopy())
    model = QStandardItemModel(parent)
    preview, generated, plain = QStandardItem("abc… (9 chars total)"), QStandardItem("Gelöscht"), QStandardItem("as is")
    preview.setData("abcdefghi", COPY_TEXT_ROLE)
    generated.setData("Deleted", EXPORT_TEXT_ROLE)
    model.appendRow([preview, generated, plain])
    view = QTableView()
    view.setModel(model)
    QVBoxLayout(parent).addWidget(view)
    install_cell_copy(view)

    assert _ctrl_c(view, model.index(0, 0)) == "abcdefghi"
    assert _ctrl_c(view, model.index(0, 1)) == "Deleted"
    assert _ctrl_c(view, model.index(0, 2)) == "as is"
    # Handled by the view: the parent's own Ctrl+C (another view's rows)
    # doesn't run over it.
    assert parent.own_copies == 0


def test_ctrl_c_uses_the_viewers_own_copy_text(qapp, widgets) -> None:  # noqa: ANN001
    model = QStandardItemModel()
    model.appendRow([QStandardItem("shown")])
    view = widgets(QTableView())
    view.setModel(model)
    install_cell_copy(view, lambda index: f"value of row {index.row()}")
    assert _ctrl_c(view, model.index(0, 0)) == "value of row 0"


# -- per viewer -------------------------------------------------------------------------

def test_mmkv_value_cell_copies_the_whole_value(qapp, widgets) -> None:  # noqa: ANN001
    from crush.viewers.mmkv_viewer import _VALUE_COL, MMKVRecordsWidget

    long_text = "head " + "x" * 600 + " tail"
    widget = widgets(MMKVRecordsWidget([{
        "index": 0, "key": "k", "state": "Live", "type": "string",
        "raw": long_text.encode(), "decoded": long_text, "value_bytes": long_text.encode(),
    }]))
    index = widget._proxy.index(0, _VALUE_COL)
    assert index.data() != long_text  # the cell shows a preview
    assert _ctrl_c(widget._table, index) == long_text
    # Copy Value writes the same text.
    assert cell_copy_text(widget._model, widget._model.index(0, _VALUE_COL)) == long_text


def test_protobuf_bytes_cell_copies_every_byte(qapp, widgets) -> None:  # noqa: ANN001
    from crush.parsers.protobuf_parser import _decode_message
    from crush.viewers.protobuf_viewer import ProtobufTreeWidget

    payload = bytes(range(256)) * 2  # past the 64-byte preview
    decoded, _warning, _ = _decode_message(b"\x0a\x80\x04" + payload)
    widget = widgets(ProtobufTreeWidget(decoded))
    index = widget._model.index(0, 1)
    assert index.data() != payload.hex(" ")
    assert _ctrl_c(widget._tree, index) == payload.hex(" ")
    assert widget._cell_copy_text(index) == payload.hex(" ")  # Copy value
    assert _ctrl_c(widget._tree, widget._model.index(0, 0)) == "field 1"  # Copy key


def test_leveldb_preview_cells_copy_the_whole_key_and_value(qapp, widgets) -> None:  # noqa: ANN001
    from crush.viewers.leveldb_viewer import _COLUMNS, LevelDbRecordsWidget

    text = "v" * 300
    value = text.encode()
    binary = bytes(range(40))
    record = {
        "seq": 1, "state": "Live", "file": "000003.log", "offset": 0,
        "user_key_text": "key", "user_key_bytes": binary,
        "value_text": text, "value_bytes": value,
        "internal_key_bytes": b"", "compressed": False, "checksum_ok": True,
    }
    binary_record = {**record, "seq": 2, "value_text": None, "value_bytes": binary}
    widget = widgets(LevelDbRecordsWidget([record, binary_record]))
    proxy = widget._proxy

    def cell(seq: int, column: str) -> QModelIndex:
        col = _COLUMNS.index(column)
        row = next(r for r in range(proxy.rowCount()) if proxy.index(r, 0).data() == str(seq))
        return proxy.index(row, col)

    assert _ctrl_c(widget._table, cell(1, "Value (text)")) == text
    assert _ctrl_c(widget._table, cell(1, "Value (hex)")) == value.hex(" ")
    assert _ctrl_c(widget._table, cell(1, "User Key (hex)")) == binary.hex(" ")
    # No text reading: copied as the cell names it, not as an empty string.
    assert _ctrl_c(widget._table, cell(2, "Value (text)")) == "<binary 40 B>"


def test_coredata_stored_cell_copies_the_stored_value(qapp, widgets) -> None:  # noqa: ANN001
    from crush.viewers.coredata_views import RecordDetailPanel

    blob = bytes(range(64))
    values = [
        SimpleNamespace(name="data", kind="attribute", type_text="Binary", value="", raw=blob,
                        columns=["ZDATA"], heuristic=None, status=None),
        SimpleNamespace(name="title", kind="attribute", type_text="String", value="a\nb",
                        raw="a\nb", columns=["ZTITLE"], heuristic=None, status=None),
    ]
    panel = widgets(RecordDetailPanel())
    panel.show_record("Note", 1, "ZNOTE", values, None)
    attrs = panel.model.index(0, 0)
    stored_blob = panel.model.index(0, 4, attrs)
    stored_text = panel.model.index(1, 4, attrs)
    assert "preview" in stored_blob.data()
    assert _ctrl_c(panel.tree, stored_blob) == blob.hex(" ")
    assert stored_text.data() == repr("a\nb")  # shown quoted and escaped
    assert _ctrl_c(panel.tree, stored_text) == "a\nb"


def test_ctrl_c_in_a_pane_of_the_sqlite_viewer_copies_that_pane_not_the_grid(
    qapp, widgets,  # noqa: ANN001
) -> None:
    """The table viewer's own Ctrl+C copies the grid's rows; a Core Data
    pane inside it used to hand its Ctrl+C on to it."""
    from crush.viewers.table_viewer import TableViewer

    viewer = widgets(TableViewer({"t": {"columns": ["id", "data"], "rows": [[1, "grid"]]}}))
    grid = viewer._table_view.model().index(0, 2)
    viewer._table_view.setCurrentIndex(grid)
    viewer._on_current_cell_changed(grid, QModelIndex())
    pane = viewer._cd_object_panel
    pane.setVisible(True)
    pane.model.appendRow([QStandardItem("key"), QStandardItem("pane value"), QStandardItem("")])
    assert _ctrl_c(pane.tree, pane.model.index(0, 1)) == "pane value"


def test_chromium_cache_cell_copies_the_value_unformatted(qapp, widgets) -> None:  # noqa: ANN001
    from crush.viewers.chromium_cache_viewer import _ENTRY_COLUMNS, _RowsModel

    model = _RowsModel([{"id": 1, "body_size": 1234567}], _ENTRY_COLUMNS)
    view = widgets(QTableView())
    view.setModel(model)
    install_cell_copy(view)
    col = next(i for i, (_h, shown, _s) in enumerate(_ENTRY_COLUMNS) if shown == "body_size")
    assert model.index(0, col).data() == "1,234,567"
    assert _ctrl_c(view, model.index(0, col)) == "1234567"


def test_realm_freed_block_cell_copies_every_string(qapp, widgets) -> None:  # noqa: ANN001
    from crush.viewers.realm_viewer import FreeDataViewer

    strings = [f"s{i}" for i in range(7)]
    viewer = widgets(FreeDataViewer([
        {"offset": 16, "size": 64, "source": "active", "strings": strings, "bytes": b"\x00" * 64},
    ]))
    index = viewer._model.index(0, 4)
    assert "more" in index.data()
    assert _ctrl_c(viewer._table, index) == " | ".join(strings)


def test_analyzer_cell_copy_equals_copy_cell(qapp, widgets) -> None:  # noqa: ANN001
    from crush.viewers.analyzer_result_viewer import AnalyzerResultViewer

    viewer = widgets(AnalyzerResultViewer({
        "status": "ok", "columns": [{"key": "path", "label": "Path", "type": "str"}],
        "rows": [{"path": "/private/var/mobile/x"}],
    }))
    index = viewer._proxy_model.index(0, 0)
    assert _ctrl_c(viewer._table, index) == "/private/var/mobile/x"
    assert cell_copy_text(viewer._proxy_model, index) == "/private/var/mobile/x"


def test_search_panel_size_copies_as_shown(qapp, widgets, tmp_path: Path) -> None:  # noqa: ANN001
    """A size is a presentation, not a shortening: copied as shown."""
    from crush.core.vfs import DirectoryVFS
    from crush.ui.search_panel import SearchPanel

    (tmp_path / "f.bin").write_bytes(b"x" * 5000)
    vfs = DirectoryVFS(tmp_path)
    node = next(c for c in vfs.root().children if c.name == "f.bin")
    panel = widgets(SearchPanel())
    panel._vfs = vfs
    panel._populate([node])
    assert _ctrl_c(panel._table, panel._proxy.index(0, 3)) == "4.9 KB"


def test_filesystem_tree_copies_the_identifier_shown(
    qapp, widgets, tmp_path: Path,  # noqa: ANN001
) -> None:
    """Ctrl+C copies the container identifier the cell shows; Copy File
    Name (the context menu) gives the folder's real name."""
    from crush.tests.test_ios_containers import APP_GUID, _device, _find, _tree_item, _wait
    from crush.core.session import Session
    from crush.core.vfs import DirectoryVFS
    from crush.ui.fs_panel import FilesystemPanel

    panel: Any = widgets(FilesystemPanel(Session()))
    vfs = DirectoryVFS(_device(tmp_path))
    panel.load_vfs(vfs)
    item = _tree_item(panel, vfs, _find(vfs.root(), APP_GUID))
    _wait(qapp, lambda: item.text() != APP_GUID)
    index = panel._proxy.mapFromSource(item.index())
    panel._tree.expand(index.parent())
    assert _ctrl_c(panel._tree, index) == "com.example.app"

    panel.set_show_container_names(False)
    assert _ctrl_c(panel._tree, index) == APP_GUID
