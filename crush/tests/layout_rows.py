# SPDX-License-Identifier: Apache-2.0
"""Read the widgets of a layout in tests without asking it for its items.

``layout.itemAt()`` returns a Python wrapper for a QLayoutItem, which is
not a QObject: PySide keeps that wrapper attached to the layout, still
"valid", after the layout has deleted the item (QFormLayout.removeRow,
as PropertiesPanel.clear() does on every update). A later Qt object
allocated at the same address is then handed back as that stale wrapper
(seen in CI: a QAction that was a QWidgetItem, "has no attribute
'triggered'") or freed twice, aborting the test run. These helpers find
the layout's widgets among its parent widget's children and ask the layout
only for their positions, so no item wrapper is made.
"""
from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QFormLayout, QLabel, QLayout, QWidget

from crush.ui.plain_text import WrapAnywhereText

Role = QFormLayout.ItemRole

# The widgets that show a text of a panel: labels, and the wrapping value
# texts of the Properties panel (both answer text()).
TEXT_WIDGETS = (QLabel, WrapAnywhereText)


def _children(layout: QLayout) -> list[QWidget]:
    parent = layout.parentWidget()
    if parent is None:
        return []
    return [w for w in parent.findChildren(QWidget) if w.parentWidget() is parent]


def form_rows(layout: QFormLayout) -> list[dict[Role, QWidget]]:
    """The widgets of each row of *layout*, top to bottom, by role (a
    label and a field, or one spanning widget)."""
    rows: dict[int, dict[Role, QWidget]] = {}
    for widget in _children(layout):
        row, role = layout.getWidgetPosition(widget)
        if row >= 0:
            rows.setdefault(row, {})[role] = widget
    return [rows[r] for r in sorted(rows)]


def layout_widgets(layout: QLayout) -> list[QWidget]:
    """The widgets directly in *layout*, in its order (for a QFormLayout:
    row by row, label before field)."""
    if isinstance(layout, QFormLayout):
        order = [Role.LabelRole, Role.FieldRole, Role.SpanningRole]
        return [row[role] for row in form_rows(layout) for role in order if role in row]
    placed = [(layout.indexOf(w), w) for w in _children(layout)]
    return [w for index, w in sorted(placed, key=lambda p: p[0]) if index >= 0]


def label_texts(layout: QLayout) -> list[str]:
    """The text of every text widget (TEXT_WIDGETS) directly in *layout*, in its order."""
    return [w.text() for w in layout_widgets(layout) if isinstance(w, TEXT_WIDGETS)]


def is_plain_text(widget: QWidget) -> bool:
    """Whether a text widget shows its text as it is, never read as markup:
    a QLabel set to PlainText, or a WrapAnywhereText whose document holds
    exactly its text."""
    if isinstance(widget, WrapAnywhereText):
        shown = widget.document().toRawText().replace("\N{PARAGRAPH SEPARATOR}", "\n")
        return shown == widget.text()
    return isinstance(widget, QLabel) and widget.textFormat() == Qt.TextFormat.PlainText


def form_label_text(row: dict[Role, QWidget]) -> str | None:
    """The text of a form row's label, None when it has none."""
    label = row.get(Role.LabelRole)
    return label.text() if isinstance(label, QLabel) else None
