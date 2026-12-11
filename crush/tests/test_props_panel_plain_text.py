# SPDX-License-Identifier: Apache-2.0
"""The Properties panel shows names, paths and metadata values as stored:
text that looks like HTML is not read as markup (crush/ui/props_panel.py)."""
from __future__ import annotations

import pytest
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QApplication, QLabel

from crush.core.issues import ParseIssue
from crush.core.vfs import VFSNode
from crush.tests.layout_rows import layout_widgets
from crush.ui.props_panel import PropertiesPanel

MARKUP = "<b>Acme</b> &lt;1&gt;"


def _labels_with(panel: PropertiesPanel, text: str) -> list[QLabel]:
    return [
        w for w in layout_widgets(panel._layout) if isinstance(w, QLabel) and text in w.text()
    ]


@pytest.mark.parametrize("value", [
    MARKUP,
    f"[1] Comment: {MARKUP}\n[2] Author: x",
    ParseIssue("exif.parse_failed", {"reason": MARKUP}),
])
def test_metadata_value_is_plain_text(
    qapp: QApplication, widgets, value: object,  # noqa: ANN001
) -> None:
    panel = widgets(PropertiesPanel())
    node = VFSNode(name="a.png", path="/a.png", is_dir=False)
    panel.update_properties(node, {"Make": value})
    (label,) = _labels_with(panel, MARKUP)
    assert label.textFormat() == Qt.TextFormat.PlainText
    assert label.text() == str(value)


def test_file_name_and_path_are_plain_text(
    qapp: QApplication, widgets,  # noqa: ANN001
) -> None:
    panel = widgets(PropertiesPanel())
    name = "<i>x</i>  &amp;.txt"
    panel.update_properties(VFSNode(name=name, path=f"/dir/{name}", is_dir=False), {})
    header, path = _labels_with(panel, name)
    assert (header.text(), path.text()) == (name, f"/dir/{name}")
    assert header.font().bold()
    assert all(w.textFormat() == Qt.TextFormat.PlainText for w in (header, path))


def test_analyzer_result_texts_are_plain_text(
    qapp: QApplication, widgets,  # noqa: ANN001
) -> None:
    panel = widgets(PropertiesPanel())
    panel.show_analyzer_result(
        {"analyzer": {"id": "x"}, "run": {"input_path": f"/in/{MARKUP}"}},
        title=f"T {MARKUP}", relevance=f"R {MARKUP}",
    )
    labels = _labels_with(panel, MARKUP)
    assert [w.text() for w in labels] == [f"T {MARKUP}", f"R {MARKUP}", f"/in/{MARKUP}"]
    assert all(w.textFormat() == Qt.TextFormat.PlainText for w in labels)
