# SPDX-License-Identifier: Apache-2.0
"""The Properties panel fits a narrow dock: long values without spaces
(paths, hashes) wrap instead of making the panel scroll sideways, the
buttons stack, and copying a value gives it as stored -- nothing is inserted
to allow the breaks (crush/ui/props_panel.py, plain_text.WrapAnywhereText)."""
from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtGui import QGuiApplication
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QBoxLayout

from crush.core.vfs import BytesVFS, VFSNode
from crush.tests.layout_rows import layout_widgets
from crush.ui.plain_text import WrapAnywhereText
from crush.ui.props_panel import PropertiesPanel

LONG_PATH = "/Dump/data/system/" + "very_long_directory_name_without_spaces/" * 4 + "packages.xml"
SHA256 = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
ZWSP_VALUE = "before\N{ZERO WIDTH SPACE}after"


def _panel(widgets, width: int) -> PropertiesPanel:  # noqa: ANN001
    panel = widgets(PropertiesPanel())
    panel.resize(width, 700)
    panel.show()
    node = VFSNode(name="packages.xml", path=LONG_PATH, is_dir=False)
    panel.update_properties(
        node, {"Format": "Android Binary XML", "SHA-256": SHA256, "Note": ZWSP_VALUE},
        BytesVFS(b"abc", "packages.xml"),
    )
    for _ in range(3):
        QApplication.processEvents()
    return panel


def _value(panel: PropertiesPanel, text: str) -> WrapAnywhereText:
    (value,) = [
        w for w in layout_widgets(panel._layout)
        if isinstance(w, WrapAnywhereText) and w.text() == text
    ]
    return value


def test_narrow_panel_wraps_long_values_and_does_not_scroll_sideways(qapp, widgets) -> None:  # noqa: ANN001
    panel = _panel(widgets, 220)
    assert panel.horizontalScrollBar().maximum() == 0
    path = _value(panel, LONG_PATH)
    assert path.height() > 2 * path.fontMetrics().lineSpacing()
    assert path.height() >= path.heightForWidth(path.width())
    assert path.verticalScrollBar().maximum() == 0  # all of it shown


def test_real_ctrl_c_on_a_hash_copies_exactly_the_hash(qapp, widgets) -> None:  # noqa: ANN001
    panel = _panel(widgets, 220)
    value = _value(panel, SHA256)
    assert value.height() > value.fontMetrics().lineSpacing()  # wrapped
    value.setFocus()
    QTest.keyClick(value, Qt.Key.Key_A, Qt.KeyboardModifier.ControlModifier)
    QGuiApplication.clipboard().setText("<unchanged>")
    QTest.keyClick(value, Qt.Key.Key_C, Qt.KeyboardModifier.ControlModifier)
    copied = QGuiApplication.clipboard().text()
    assert copied == SHA256
    assert len(copied) == 64


def test_a_zero_width_space_in_a_value_is_shown_and_copied(qapp, widgets) -> None:  # noqa: ANN001
    panel = _panel(widgets, 220)
    value = _value(panel, ZWSP_VALUE)
    assert "\N{ZERO WIDTH SPACE}" in value.document().toRawText()
    value.selectAll()
    value.copy()
    assert QGuiApplication.clipboard().text() == ZWSP_VALUE


def test_buttons_stack_when_narrow_and_sit_side_by_side_when_wide(qapp, widgets) -> None:  # noqa: ANN001
    panel = _panel(widgets, 220)
    row = panel._button_row
    assert row is not None
    assert row.direction() == QBoxLayout.Direction.TopToBottom
    panel.resize(900, 700)
    QApplication.processEvents()
    assert row.direction() == QBoxLayout.Direction.LeftToRight


def test_header_is_bold_and_wraps(qapp, widgets) -> None:  # noqa: ANN001
    panel = widgets(PropertiesPanel())
    panel.resize(220, 600)
    panel.show()
    name = "a_very_long_file_name_without_any_spaces_at_all_in_it.sqlite-wal"
    panel.update_properties(VFSNode(name=name, path=f"/{name}", is_dir=False), {})
    QApplication.processEvents()
    header = _value(panel, name)
    assert header.font().bold()
    assert header.height() > header.fontMetrics().lineSpacing()
    assert panel.horizontalScrollBar().maximum() == 0
