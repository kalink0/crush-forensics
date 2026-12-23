# SPDX-License-Identifier: Apache-2.0
"""The Properties panel's values wrap anywhere -- a long path, a hash, a long
file name -- with nothing inserted to allow the breaks, and copying a value
gives it as stored (crush/ui/props_panel.py, plain_text.WrapAnywhereText).
How the panel looks (no sideways scrolling, buttons stacking) is checked by
hand: layout values differ between platforms."""
from __future__ import annotations

import pytest
from PySide6.QtCore import Qt
from PySide6.QtGui import QGuiApplication, QTextOption
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QTextEdit

from crush.core.vfs import BytesVFS, VFSNode
from crush.tests.layout_rows import layout_widgets
from crush.ui.plain_text import WrapAnywhereText
from crush.ui.props_panel import PropertiesPanel

NAME = "a_very_long_file_name_without_any_spaces_at_all_in_it.sqlite-wal"
LONG_PATH = "/Dump/data/system/" + "very_long_directory_name_without_spaces/" * 4 + NAME
SHA256 = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
ZWSP_VALUE = "before\N{ZERO WIDTH SPACE}after"


def _panel(widgets) -> PropertiesPanel:  # noqa: ANN001
    panel = widgets(PropertiesPanel())
    panel.resize(220, 700)
    panel.show()
    node = VFSNode(name=NAME, path=LONG_PATH, is_dir=False)
    panel.update_properties(
        node, {"Format": "SQLite WAL", "SHA-256": SHA256, "Note": ZWSP_VALUE},
        BytesVFS(b"abc", NAME),
    )
    QApplication.processEvents()
    return panel


def _value(panel: PropertiesPanel, text: str) -> WrapAnywhereText:
    (value,) = [
        w for w in layout_widgets(panel._layout)
        if isinstance(w, WrapAnywhereText) and w.text() == text
    ]
    return value


@pytest.mark.parametrize("text", [NAME, LONG_PATH, SHA256], ids=["header", "path", "hash"])
def test_long_values_wrap_anywhere_with_nothing_inserted(qapp, widgets, text: str) -> None:  # noqa: ANN001
    value = _value(_panel(widgets), text)
    assert value.lineWrapMode() == QTextEdit.LineWrapMode.WidgetWidth
    assert value.wordWrapMode() == QTextOption.WrapMode.WrapAtWordBoundaryOrAnywhere
    assert value.document().toRawText() == text


def test_real_ctrl_c_on_a_hash_copies_exactly_the_hash(qapp, widgets) -> None:  # noqa: ANN001
    value = _value(_panel(widgets), SHA256)
    value.setFocus()
    QTest.keyClick(value, Qt.Key.Key_A, Qt.KeyboardModifier.ControlModifier)
    QGuiApplication.clipboard().setText("<unchanged>")
    QTest.keyClick(value, Qt.Key.Key_C, Qt.KeyboardModifier.ControlModifier)
    copied = QGuiApplication.clipboard().text()
    assert copied == SHA256
    assert len(copied) == 64


def test_a_zero_width_space_in_a_value_is_shown_and_copied(qapp, widgets) -> None:  # noqa: ANN001
    value = _value(_panel(widgets), ZWSP_VALUE)
    assert "\N{ZERO WIDTH SPACE}" in value.document().toRawText()
    value.selectAll()
    value.copy()
    assert QGuiApplication.clipboard().text() == ZWSP_VALUE
