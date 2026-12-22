# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""A viewer's "Value:" field, always holding the whole value.

ValueField is the field the tree viewers show under the tree: read-only and
one line, like a QLineEdit; its Wrap checkbox (wrap_checkbox()) wraps a long
value over as many lines as it needs (up to a few, then it scrolls), so the
whole value reads without scrolling sideways. show_value()
fills it, or a plain one-line QLineEdit.

QLineEdit.setText() cuts anything past maxLength() without notice, and
maxLength() defaults to 32,767 characters -- a long string or a blob of more
than ~10,900 bytes as hex used to end early while looking complete. That
default is only a setting: show_value() lifts it to the largest length Qt
takes, so the field holds the complete value.
"""
from __future__ import annotations

from PySide6.QtCore import QSize, Qt
from PySide6.QtGui import QTextOption
from PySide6.QtWidgets import QCheckBox, QFrame, QLineEdit, QPlainTextEdit, QSizePolicy

from crush.ui.exact_copy import ExactTextMixin
from crush.ui.i18n import translate

# The largest maxLength() QLineEdit accepts (a C int).
_NO_LIMIT = 2**31 - 1


class ValueField(ExactTextMixin, QPlainTextEdit):
    """A read-only value field that wraps instead of scrolling sideways.

    It answers the QLineEdit calls a viewer makes on its value field
    (text(), setText(), setCursorPosition(), maxLength()). Unwrapped (the
    default) it is one line that scrolls sideways; wrapped (set_wrap()) it
    grows to at most MAX_LINES as the value needs, then scrolls down.
    text() and copying give the value as set, character for character."""

    MAX_LINES = 6

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setReadOnly(True)
        self._wrap = False
        self.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        self.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        # A blob's hex or a base64 value has no spaces: break anywhere then.
        self.setWordWrapMode(QTextOption.WrapMode.WrapAtWordBoundaryOrAnywhere)
        self.setFrameShape(QFrame.Shape.StyledPanel)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        self.document().setDocumentMargin(2)
        self.document().documentLayout().documentSizeChanged.connect(
            lambda _size: self._fit_height()
        )
        self._fit_height()

    def set_wrap(self, on: bool) -> None:
        """Wrap the value over up to MAX_LINES lines, or keep it on one."""
        self._wrap = on
        self.setLineWrapMode(
            QPlainTextEdit.LineWrapMode.WidgetWidth if on
            else QPlainTextEdit.LineWrapMode.NoWrap
        )
        self.setVerticalScrollBarPolicy(
            Qt.ScrollBarPolicy.ScrollBarAsNeeded if on
            else Qt.ScrollBarPolicy.ScrollBarAlwaysOff
        )
        self._fit_height()

    def wraps(self) -> bool:
        return self._wrap

    # -- the QLineEdit calls viewers make ---------------------------------
    def text(self) -> str:
        return self.shown_text()

    def setText(self, text: str) -> None:
        self.setPlainText(text)

    def setCursorPosition(self, pos: int) -> None:
        cursor = self.textCursor()
        cursor.setPosition(min(pos, len(self.toPlainText())))
        self.setTextCursor(cursor)

    def maxLength(self) -> int:
        return _NO_LIMIT  # a QPlainTextEdit has no length limit

    def setMaxLength(self, _length: int) -> None:
        return

    # -- height ------------------------------------------------------------
    def _line_px(self) -> int:
        return self.fontMetrics().lineSpacing()

    def _fit_height(self) -> None:
        # documentSize() is in lines for a QPlainTextEdit layout.
        lines = 1
        if self._wrap:
            lines = int(self.document().documentLayout().documentSize().height()) or 1
            lines = max(1, min(lines, self.MAX_LINES))
        margins = self.contentsMargins()
        frame = 2 * int(self.document().documentMargin()) + margins.top() + margins.bottom()
        height = lines * self._line_px() + frame + 2
        if self.height() != height:
            self.setFixedHeight(height)

    def resizeEvent(self, event) -> None:  # type: ignore[override]
        super().resizeEvent(event)
        self._fit_height()

    def sizeHint(self) -> QSize:  # type: ignore[override]
        return QSize(super().sizeHint().width(), self.height())


def wrap_checkbox(field: ValueField) -> QCheckBox:
    """A "Wrap" checkbox, unticked, that wraps *field* while ticked."""
    box = QCheckBox(translate("ValueField", "Wrap"))
    box.setToolTip(translate("ValueField", "Wrap a long value over several lines"))
    box.toggled.connect(field.set_wrap)
    return box


def value_text(value: str | bytes) -> str:
    """*value* as the field shows (and Copy value copies) it: a blob as its
    bytes in space-separated hex, a string as it is."""
    return value.hex(" ") if isinstance(value, bytes) else value


def show_value(field: QLineEdit | ValueField, value: str | bytes) -> None:
    """Put the whole of *value* into *field*, never cut."""
    if field.maxLength() != _NO_LIMIT:
        field.setMaxLength(_NO_LIMIT)
    field.setText(value_text(value))
    field.setCursorPosition(0)
