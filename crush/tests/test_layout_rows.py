# SPDX-License-Identifier: Apache-2.0
"""crush/tests/layout_rows.py reads a layout's widgets without leaving the
stale QLayoutItem wrappers ``itemAt()`` does (see its docstring), which
aborted a CI run in PropertiesPanel.clear()."""
from __future__ import annotations

import shiboken6
from PySide6.QtWidgets import QFormLayout, QLabel, QLayoutItem, QPushButton, QWidget

from crush.core.vfs import VFSNode
from crush.tests.layout_rows import Role, form_rows, label_texts, layout_widgets
from crush.ui.props_panel import PropertiesPanel


def _item_wrappers() -> list[QLayoutItem]:
    return [
        o for o in shiboken6.getAllValidWrappers()
        if isinstance(o, QLayoutItem) and not isinstance(o, QFormLayout)
    ]


def _form() -> tuple[QWidget, QFormLayout]:
    parent = QWidget()
    form = QFormLayout(parent)
    form.addRow(QLabel("header"))
    form.addRow("Key:", QLabel("value"))
    form.addRow(QPushButton("button"))
    return parent, form


def test_rows_in_order_by_role(qapp) -> None:  # noqa: ARG001
    parent, form = _form()
    rows = form_rows(form)
    assert [set(r) for r in rows] == [{Role.SpanningRole}, {Role.LabelRole, Role.FieldRole}, {Role.SpanningRole}]
    assert label_texts(form) == ["header", "Key:", "value"]
    assert isinstance(layout_widgets(form)[-1], QPushButton)
    parent.deleteLater()


def test_itemat_leaves_stale_wrappers_the_helpers_do_not(qapp) -> None:  # noqa: ARG001
    before = len(_item_wrappers())
    parent, form = _form()
    items = form.count()  # header, "Key:", value, button
    for i in range(items):
        form.itemAt(i).widget()
    while form.rowCount():
        form.removeRow(0)  # deletes the items: their wrappers stay "valid"
    assert len(_item_wrappers()) - before == items == 4
    # Deleting the layout's widget at once (not deleteLater) releases them,
    # so no later allocation in the run can be handed one of them.
    shiboken6.delete(parent)
    del form, parent
    assert len(_item_wrappers()) == before

    before = len(_item_wrappers())
    parent, form = _form()
    label_texts(form)
    form_rows(form)
    while form.rowCount():
        form.removeRow(0)
    assert len(_item_wrappers()) == before
    parent.deleteLater()


def test_reading_the_properties_panel_leaves_no_item_wrappers(qapp) -> None:  # noqa: ARG001
    panel = PropertiesPanel()
    node = VFSNode(name="x.bin", path="/x.bin", is_dir=False, size=1)
    before = len(_item_wrappers())
    for _ in range(3):
        panel.update_properties(node, {"Format": "Test", "Status": "ok"})
        assert "<b>x.bin</b>" in label_texts(panel._layout)
    assert len(_item_wrappers()) == before
    panel.deleteLater()
