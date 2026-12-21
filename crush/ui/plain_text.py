# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Text that is or may be from the evidence, shown as it is.

A QLabel, a QMessageBox and a tooltip read their text as HTML when it looks
like HTML (Qt's AutoText guess). A file name, path, column name or metadata
value such as ``<b>x</b>`` would then show formatted, with its tags gone, and
markup like ``<span style="color:...">`` or ``<br>`` could hide text or add
rows that aren't stored. The helpers here keep such text literal:

- plain_label() / make_plain(): a label that never reads its text as markup.
- BreakAnywhereLabel / plain_label(break_anywhere=True): one that also
  wraps a long run without spaces (a path, a hash) instead of growing wider.
- plain_tooltip(): a tooltip string whose text shows literally, line breaks
  kept.
- PlainMessageBox: a QMessageBox (instance or the static warning/information/
  critical/question helpers) whose text and informative text are plain.
"""
from __future__ import annotations

import html
import re

from PySide6.QtCore import Qt
from PySide6.QtGui import QGuiApplication
from PySide6.QtWidgets import QLabel, QMessageBox, QWidget

_SELECTABLE = (
    Qt.TextInteractionFlag.TextSelectableByMouse
    | Qt.TextInteractionFlag.TextSelectableByKeyboard
)

_Button = QMessageBox.StandardButton


def make_plain(label: QLabel) -> QLabel:
    """*label*, set to show its text as it is (never read as markup)."""
    label.setTextFormat(Qt.TextFormat.PlainText)
    return label


# A zero-width space: a line may break there, and it shows nothing.
_ZWSP = "\u200b"
# Runs without spaces longer than this get break points; shorter words wrap
# whole, as before.
_LONG_RUN = re.compile(r"\S{25,}")


def _with_break_points(text: str) -> str:
    return _LONG_RUN.sub(lambda m: _ZWSP.join(m.group(0)), text.replace(_ZWSP, ""))


class BreakAnywhereLabel(QLabel):
    """A plain, wrapping label that also breaks a long run without spaces
    (a path, a hash, base64) anywhere, so it never widens its panel.

    The breaks are zero-width spaces in the shown text only: text() and
    selectedText() give the text as set, and copying a selection puts the
    text on the clipboard without them."""

    def __init__(self, text: str = "", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._text = ""
        self.setTextFormat(Qt.TextFormat.PlainText)
        self.setWordWrap(True)
        self.setText(text)

    def setText(self, text: str) -> None:  # type: ignore[override]
        self._text = str(text)
        super().setText(_with_break_points(self._text))

    def text(self) -> str:  # type: ignore[override]
        return self._text

    def selectedText(self) -> str:  # type: ignore[override]
        return super().selectedText().replace(_ZWSP, "")

    def _clean_clipboard(self) -> None:
        clipboard = QGuiApplication.clipboard()
        copied = clipboard.text()
        if _ZWSP in copied:
            clipboard.setText(copied.replace(_ZWSP, ""))

    # Ctrl+C and the label's own context menu (Copy) copy the shown text.
    def keyPressEvent(self, event) -> None:  # type: ignore[override]
        super().keyPressEvent(event)
        self._clean_clipboard()

    def contextMenuEvent(self, event) -> None:  # type: ignore[override]
        super().contextMenuEvent(event)  # runs the menu to its end
        self._clean_clipboard()


def plain_label(
    text: str = "", *, wrap: bool = True, selectable: bool = True,
    break_anywhere: bool = False,
) -> QLabel:
    """A label for text that is or may be from the evidence: shown as it
    is, wrapping and selectable unless told otherwise. *break_anywhere*
    also wraps a long run without spaces (BreakAnywhereLabel)."""
    if break_anywhere:
        label: QLabel = BreakAnywhereLabel(text)
        if selectable:
            label.setTextInteractionFlags(_SELECTABLE)
        return label
    label = make_plain(QLabel(text))
    label.setWordWrap(wrap)
    if selectable:
        label.setTextInteractionFlags(_SELECTABLE)
    return label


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
