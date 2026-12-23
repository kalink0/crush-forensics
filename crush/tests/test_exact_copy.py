# SPDX-License-Identifier: Apache-2.0
"""Copying from a text widget gives the shown text character for character
(crush/ui/exact_copy.py): Qt's own copy turns CR LF and a lone CR into LF,
U+00A0 into a space and U+2028 into LF. Expected values come from the input
strings, never from the widget."""
from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from PySide6.QtCore import Qt
from PySide6.QtGui import QClipboard, QGuiApplication, QTextCursor
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QPlainTextEdit, QTextEdit, QWidget

from crush.ui.exact_copy import ExactPlainTextEdit, ExactTextEdit, ExactTextMixin

NBSP = "\N{NO-BREAK SPACE}"
LS = "\N{LINE SEPARATOR}"
PS = "\N{PARAGRAPH SEPARATOR}"
EMOJI = "\N{GRINNING FACE}"  # two UTF-16 units: Qt counts it as two positions
TEXT = f"one\r\ntwo\rthree{NBSP}x{LS}y\nfour {EMOJI} five{PS}six\r\n"


def _position(text: str, index: int) -> int:
    """The document position of *text*[index] (CR LF is one block break,
    a character outside the BMP is two positions)."""
    head = text[:index].replace("\r\n", "\n")
    return sum(2 if ord(c) > 0xFFFF else 1 for c in head)


def _key_copy(widget: QWidget) -> str:
    QGuiApplication.clipboard().setText("<unchanged>")
    widget.setFocus()
    QTest.keyClick(widget, Qt.Key.Key_C, Qt.KeyboardModifier.ControlModifier)
    return QGuiApplication.clipboard().text()


def _select_all_and_copy(widget: QWidget) -> str:
    widget.setFocus()
    QTest.keyClick(widget, Qt.Key.Key_A, Qt.KeyboardModifier.ControlModifier)
    return _key_copy(widget)


def _select(widget: QPlainTextEdit | QTextEdit, text: str, start: int, end: int) -> None:
    cursor = widget.textCursor()
    cursor.setPosition(_position(text, start))
    cursor.setPosition(_position(text, end), QTextCursor.MoveMode.KeepAnchor)
    widget.setTextCursor(cursor)


def _shown(widget: QWidget) -> QWidget:
    widget.show()
    QApplication.processEvents()
    return widget


# -- the mechanism, on both widget kinds --------------------------------------------

@pytest.mark.parametrize("cls", [ExactPlainTextEdit, ExactTextEdit])
def test_select_all_copies_the_text_as_given(qapp, widgets, cls: type) -> None:  # noqa: ANN001
    edit = _shown(widgets(cls()))
    edit.setReadOnly(True)
    edit.setPlainText(TEXT)
    assert _select_all_and_copy(edit) == TEXT


@pytest.mark.parametrize("cls", [ExactPlainTextEdit, ExactTextEdit])
@pytest.mark.parametrize(("start", "end"), [
    (1, 7),                                 # "ne\r\ntw": across a CR LF
    (5, TEXT.index("x") + 1),               # across the lone CR, NBSP kept
    (TEXT.index("x"), TEXT.index("y") + 1),  # U+2028 kept inside the line
    (TEXT.index("four"), TEXT.index("five") + 4),  # around the emoji
    (TEXT.index("five"), TEXT.index("six") + 3),   # across U+2029
    (TEXT.index("six"), len(TEXT)),          # up to the trailing CR LF
])
def test_partial_selection_copies_its_exact_slice(
    qapp, widgets, cls: type, start: int, end: int,  # noqa: ANN001
) -> None:
    edit = _shown(widgets(cls()))
    edit.setPlainText(TEXT)
    _select(edit, TEXT, start, end)
    assert _key_copy(edit) == TEXT[start:end]


def test_every_copy_path_gives_the_exact_text(qapp, widgets) -> None:  # noqa: ANN001
    edit = _shown(widgets(ExactPlainTextEdit()))
    edit.setPlainText(TEXT)
    edit.selectAll()
    # The context menu's Copy runs copy(); a drag and the selection
    # clipboard take createMimeDataFromSelection() -- plain text only.
    QGuiApplication.clipboard().setText("<unchanged>")
    edit.copy()
    assert QGuiApplication.clipboard().text() == TEXT
    mime = edit.createMimeDataFromSelection()
    assert mime.formats() == ["text/plain"]
    assert mime.text() == TEXT


def test_selection_clipboard_gets_the_exact_text(qapp, widgets) -> None:  # noqa: ANN001
    clipboard = QGuiApplication.clipboard()
    if not clipboard.supportsSelection():
        pytest.skip("this platform has no selection clipboard")
    edit = _shown(widgets(ExactPlainTextEdit()))
    edit.setPlainText(TEXT)
    edit.setFocus()
    QTest.keyClick(edit, Qt.Key.Key_A, Qt.KeyboardModifier.ControlModifier)
    QApplication.processEvents()
    assert clipboard.text(QClipboard.Mode.Selection) == TEXT


def test_text_put_in_another_way_copies_the_documents_text(qapp, widgets) -> None:  # noqa: ANN001
    """Without a recorded string (text inserted through a cursor), the copy
    is the document's own characters with LF for each block break --
    U+00A0 and U+2028 kept."""
    edit = _shown(widgets(ExactTextEdit()))
    QTextCursor(edit.document()).insertText(f"a{NBSP}b{LS}c{PS}d")
    assert _select_all_and_copy(edit) == f"a{NBSP}b{LS}c\nd"


# -- every text pane --------------------------------------------------------------------

def _text_view(widgets: Any, _tmp: Path) -> tuple[Any, Any]:
    from crush.viewers.text_viewer import TextView

    view = widgets(TextView(TEXT))
    return view, view._editor


def _value_field(widgets: Any, _tmp: Path) -> tuple[Any, Any]:
    from crush.viewers.value_field import ValueField, show_value

    field = widgets(ValueField())
    show_value(field, TEXT)
    return field, field


def _cell_detail(widgets: Any, _tmp: Path) -> tuple[Any, Any]:
    from PySide6.QtCore import QModelIndex

    from crush.viewers.table_viewer import TableViewer

    viewer = widgets(TableViewer({"t": {"columns": ["id", "data"], "rows": [[1, TEXT]]}}))
    index = viewer._table_view.model().index(0, 2)
    viewer._table_view.setCurrentIndex(index)
    viewer._on_current_cell_changed(index, QModelIndex())
    return viewer, viewer._cell_detail_view


def _blob_text(widgets: Any, _tmp: Path) -> tuple[Any, Any]:
    from crush.viewers.blob_inspector import _BlobPanel

    panel = widgets(_BlobPanel(TEXT.encode("utf-8")))
    panel._select_format("UTF-8 text")
    return panel, panel._viewer


def _log_raw_panel(widgets: Any, tmp: Path) -> tuple[Any, Any]:
    from crush.core.vfs import DirectoryVFS
    from crush.viewers.multi_log_viewer import MultiLogViewer

    (tmp / "x.log").write_bytes(b"2024-07-16 18:35:04 hello\n")
    vfs = DirectoryVFS(tmp)
    node = next(c for c in vfs.root().children if c.name == "x.log")
    viewer = widgets(MultiLogViewer(node, vfs))
    for worker in viewer._workers.values():
        worker.wait(10_000)
    viewer._raw_panel.setPlainText(TEXT)
    return viewer, viewer._raw_panel


def _leveldb_log(widgets: Any, _tmp: Path) -> tuple[Any, Any]:
    from crush.viewers.leveldb_viewer import LevelDbViewer

    viewer = widgets(LevelDbViewer({"log_files": {"LOG": TEXT}}))
    (edit,) = viewer.findChildren(ExactPlainTextEdit)
    return viewer, edit


_PANES: dict[str, Callable[[Any, Path], tuple[Any, Any]]] = {
    "text view": _text_view,
    "Value field": _value_field,
    "cell detail": _cell_detail,
    "BLOB Inspector text": _blob_text,
    "log raw panel": _log_raw_panel,
    "LevelDB LOG": _leveldb_log,
}


@pytest.mark.parametrize("name", list(_PANES))
def test_text_pane_copies_the_shown_text_exactly(
    qapp, widgets, tmp_path: Path, name: str,  # noqa: ANN001
) -> None:
    top, edit = _PANES[name](widgets, tmp_path)
    _shown(top)
    assert isinstance(edit, ExactTextMixin)
    assert _select_all_and_copy(edit) == TEXT
    _select(edit, TEXT, 1, 7)
    assert _key_copy(edit) == "ne\r\ntw"


def test_value_field_text_is_the_value_as_set(qapp, widgets) -> None:  # noqa: ANN001
    from crush.viewers.value_field import ValueField, show_value

    field = widgets(ValueField())
    show_value(field, TEXT)
    assert field.text() == TEXT


def test_blob_inspector_copy_buttons_give_the_shown_text(qapp, widgets) -> None:  # noqa: ANN001
    from crush.viewers.blob_inspector import _BlobPanel

    panel = widgets(_BlobPanel(TEXT.encode("utf-8")))
    panel._select_format("UTF-8 text")
    for copy in (panel._copy_current, panel._copy_all):
        QGuiApplication.clipboard().setText("<unchanged>")
        copy()
        assert QGuiApplication.clipboard().text() == TEXT


def test_pdf_diff_keeps_the_lines_characters(qapp, widgets) -> None:  # noqa: ANN001
    from crush.parsers.pdf_parser import PdfRevision
    from crush.viewers.pdf_viewer import _PdfDiffView

    def revision(text: str) -> PdfRevision:
        fields: dict[str, Any] = {f: None for f in PdfRevision._fields}
        return PdfRevision(**{**fields, "data": b"", "text": text})

    view = _shown(widgets(_PdfDiffView([revision(f"a{NBSP}b\n"), revision(f"a{NBSP}c\n")])))
    copied = _select_all_and_copy(view._diff_view)
    assert f"-a{NBSP}b\n+a{NBSP}c\n" in copied


def test_format_preview_copies_the_lines_as_they_are(qapp, widgets) -> None:  # noqa: ANN001
    from crush.viewers.multi_log_viewer import DefineFormatDialog

    lines = [f"2024-07-16  18:35:04\tA{NBSP}B", "second   line"]
    dialog = _shown(widgets(DefineFormatDialog(lines, [(0, "x.log")])))
    dialog._pattern_edit.setText("")
    dialog._refresh_preview()
    copied = _select_all_and_copy(dialog._preview)
    assert copied.endswith("\n\n" + "\n".join(lines))

    dialog._pattern_edit.setText(r"(?P<timestamp>\S+)")
    dialog._refresh_preview()
    copied = _select_all_and_copy(dialog._preview)
    assert copied == f"  1 ✓ {lines[0]}\n  2 ✓ {lines[1]}"
