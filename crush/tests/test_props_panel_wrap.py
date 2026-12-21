# SPDX-License-Identifier: Apache-2.0
"""The Properties panel fits its width: long values without spaces (paths,
hashes) wrap instead of making the panel scroll sideways, and copying them
gives the text as stored (crush/ui/props_panel.py, BreakAnywhereLabel)."""
from __future__ import annotations

from PySide6.QtGui import QGuiApplication
from PySide6.QtWidgets import QApplication

from crush.core.vfs import VFSNode
from crush.tests.layout_rows import layout_widgets
from crush.ui.plain_text import BreakAnywhereLabel
from crush.ui.props_panel import PropertiesPanel

LONG_PATH = "/Dump/data/system/" + "very_long_directory_name_without_spaces/" * 4 + "packages.xml"
HASH = "7fa327b0e1cb1" * 5


def test_narrow_panel_wraps_long_values_and_does_not_scroll(
    qapp: QApplication, widgets,  # noqa: ANN001
) -> None:
    panel = widgets(PropertiesPanel())
    panel.resize(220, 600)
    panel.show()
    node = VFSNode(name="packages.xml", path=LONG_PATH, is_dir=False)
    panel.update_properties(node, {"Format": "Android Binary XML", "Value": HASH})
    QApplication.processEvents()

    assert panel.horizontalScrollBar().maximum() == 0
    path_labels = [
        w for w in layout_widgets(panel._layout)
        if isinstance(w, BreakAnywhereLabel) and w.text() == LONG_PATH
    ]
    assert path_labels, "path is shown in a wrapping label, with its text as stored"
    assert path_labels[0].height() > path_labels[0].fontMetrics().lineSpacing() * 2


def test_break_points_never_reach_text_or_clipboard(qapp: QApplication) -> None:  # noqa: ARG001
    label = BreakAnywhereLabel(HASH)
    assert label.text() == HASH
    assert "\u200b" in QLabel_shown_text(label)
    QGuiApplication.clipboard().setText("x\u200by")
    label._clean_clipboard()
    assert QGuiApplication.clipboard().text() == "xy"
    label.setText("short words stay whole")
    assert QLabel_shown_text(label) == "short words stay whole"


def QLabel_shown_text(label: BreakAnywhereLabel) -> str:  # noqa: N802
    from PySide6.QtWidgets import QLabel

    return QLabel.text(label)
