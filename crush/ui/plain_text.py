# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Text that is or may be from the evidence, shown as it is.

A QLabel, a QMessageBox and a tooltip read their text as HTML when it looks
like HTML (Qt's AutoText guess). A file name, path, column name or metadata
value such as ``<b>x</b>`` would then show formatted, with its tags gone, and
markup like ``<span style="color:...">`` or ``<br>`` could hide text or add
rows that aren't stored. The helpers here keep such text literal:

- plain_label() / make_plain(): a label that never reads its text as markup.
- WrapAnywhereText: label-like text that also wraps a long run without
  spaces (a path, a hash) instead of widening its panel.
- plain_tooltip(): a tooltip string whose text shows literally, line breaks
  kept.
- PlainMessageBox: a QMessageBox (instance or the static warning/information/
  critical/question helpers) whose text and informative text are plain.
"""
from __future__ import annotations

import html
import math

from PySide6.QtCore import QEvent, QSize, Qt
from PySide6.QtGui import QColor, QPalette, QTextOption
from PySide6.QtWidgets import QFrame, QLabel, QMessageBox, QSizePolicy, QTextEdit, QWidget

from crush.ui.exact_copy import ExactTextMixin

_SELECTABLE = (
    Qt.TextInteractionFlag.TextSelectableByMouse
    | Qt.TextInteractionFlag.TextSelectableByKeyboard
)

_Button = QMessageBox.StandardButton


def make_plain(label: QLabel) -> QLabel:
    """*label*, set to show its text as it is (never read as markup)."""
    label.setTextFormat(Qt.TextFormat.PlainText)
    return label


def plain_label(text: str = "", *, wrap: bool = True, selectable: bool = True) -> QLabel:
    """A label for text that is or may be from the evidence: shown as it
    is, wrapping and selectable unless told otherwise."""
    label = make_plain(QLabel(text))
    label.setWordWrap(wrap)
    if selectable:
        label.setTextInteractionFlags(_SELECTABLE)
    return label


class WrapAnywhereText(ExactTextMixin, QTextEdit):
    """Text that is or may be from the evidence, looking like a selectable
    label: plain (never markup), wrapping at spaces and -- for a long run
    without them, a path, a hash, base64 -- anywhere, so it never widens its
    panel. Nothing is inserted to allow the breaks: text() and copying (any
    way, see crush.ui.exact_copy) give the text as set. Its height follows
    its width (height-for-width), as a word-wrapping QLabel's does."""

    def __init__(self, text: str = "", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setReadOnly(True)
        self.setAcceptRichText(False)
        self.setUndoRedoEnabled(False)
        self.setTextInteractionFlags(_SELECTABLE)
        self.setFrameShape(QFrame.Shape.NoFrame)
        self.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.setLineWrapMode(QTextEdit.LineWrapMode.WidgetWidth)
        self.setWordWrapMode(QTextOption.WrapMode.WrapAtWordBoundaryOrAnywhere)
        self.document().setDocumentMargin(0)
        # No box of its own: the panel shows through, as behind a label.
        self.viewport().setAutoFillBackground(False)
        palette = self.palette()
        palette.setColor(QPalette.ColorRole.Base, QColor(0, 0, 0, 0))
        self.setPalette(palette)
        policy = QSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Preferred)
        policy.setHeightForWidth(True)
        self.setSizePolicy(policy)
        self._heights: dict[int, int] = {}
        self.setText(text)

    def setText(self, text: str) -> None:  # noqa: N802 -- QLabel's name
        self.setPlainText(str(text))
        self._heights.clear()
        self.updateGeometry()

    def text(self) -> str:
        return self.shown_text()

    def changeEvent(self, event: QEvent) -> None:  # noqa: N802
        super().changeEvent(event)
        if event.type() in (QEvent.Type.FontChange, QEvent.Type.StyleChange):
            self._heights.clear()
            self.updateGeometry()

    def hasHeightForWidth(self) -> bool:  # noqa: N802
        return True

    def heightForWidth(self, width: int) -> int:  # noqa: N802
        height = self._heights.get(width)
        if height is None:
            doc = self.document().clone(self)
            doc.setDefaultFont(self.font())
            option = doc.defaultTextOption()
            option.setWrapMode(QTextOption.WrapMode.WrapAtWordBoundaryOrAnywhere)
            doc.setDefaultTextOption(option)
            frame = 2 * self.frameWidth()
            doc.setTextWidth(max(1, width - frame))
            height = math.ceil(doc.size().height()) + frame
            doc.deleteLater()
            self._heights[width] = height
        return height

    def sizeHint(self) -> QSize:  # noqa: N802
        # As wide as its longest line unwrapped (QFormLayout puts a field
        # under its label when that doesn't fit), as high as that needs.
        metrics = self.fontMetrics()
        lines = self.text().splitlines() or [""]
        width = max(metrics.horizontalAdvance(line) for line in lines) + 2 * self.frameWidth() + 2
        return QSize(width, self.heightForWidth(width))

    def minimumSizeHint(self) -> QSize:  # noqa: N802
        metrics = self.fontMetrics()
        return QSize(metrics.horizontalAdvance("W") * 2, metrics.lineSpacing())


def plain_tooltip(text: str) -> str:
    """*text* as a tooltip that shows it literally. A tooltip has no text
    format of its own, so the text is escaped inside a paragraph that keeps
    its line breaks and spaces; "" stays "" (no tooltip)."""
    if not text:
        return ""
    return f"<p style='white-space: pre-wrap'>{html.escape(text)}</p>"  # i18n: keep -- markup


class PlainMessageBox(QMessageBox):
    """A QMessageBox whose text and informative text are always plain text
    (Qt applies the format to both). The static helpers match QMessageBox's
    and return the button that was clicked."""

    def __init__(self, *args: object, **kwargs: object) -> None:
        super().__init__(*args, **kwargs)  # type: ignore[call-overload]
        self.setTextFormat(Qt.TextFormat.PlainText)

    @staticmethod
    def _show(
        icon: QMessageBox.Icon, parent: QWidget | None, title: str, text: str,
        buttons: QMessageBox.StandardButton, default: QMessageBox.StandardButton,
    ) -> QMessageBox.StandardButton:
        box = PlainMessageBox(icon, title, text, buttons, parent)
        if default != _Button.NoButton:
            box.setDefaultButton(default)
        if box.exec() == -1:
            return _Button.Cancel
        clicked = box.clickedButton()
        return box.standardButton(clicked) if clicked is not None else _Button.NoButton

    @staticmethod
    def warning(  # type: ignore[override]
        parent: QWidget | None, title: str, text: str,
        buttons: QMessageBox.StandardButton = _Button.Ok,
        defaultButton: QMessageBox.StandardButton = _Button.NoButton,  # noqa: N803 -- Qt's name
    ) -> QMessageBox.StandardButton:
        return PlainMessageBox._show(
            QMessageBox.Icon.Warning, parent, title, text, buttons, defaultButton
        )

    @staticmethod
    def information(  # type: ignore[override]
        parent: QWidget | None, title: str, text: str,
        buttons: QMessageBox.StandardButton = _Button.Ok,
        defaultButton: QMessageBox.StandardButton = _Button.NoButton,  # noqa: N803 -- Qt's name
    ) -> QMessageBox.StandardButton:
        return PlainMessageBox._show(
            QMessageBox.Icon.Information, parent, title, text, buttons, defaultButton
        )

    @staticmethod
    def critical(  # type: ignore[override]
        parent: QWidget | None, title: str, text: str,
        buttons: QMessageBox.StandardButton = _Button.Ok,
        defaultButton: QMessageBox.StandardButton = _Button.NoButton,  # noqa: N803 -- Qt's name
    ) -> QMessageBox.StandardButton:
        return PlainMessageBox._show(
            QMessageBox.Icon.Critical, parent, title, text, buttons, defaultButton
        )

    @staticmethod
    def question(  # type: ignore[override]
        parent: QWidget | None, title: str, text: str,
        buttons: QMessageBox.StandardButton = _Button.Yes | _Button.No,
        defaultButton: QMessageBox.StandardButton = _Button.NoButton,  # noqa: N803 -- Qt's name
    ) -> QMessageBox.StandardButton:
        return PlainMessageBox._show(
            QMessageBox.Icon.Question, parent, title, text, buttons, defaultButton
        )
