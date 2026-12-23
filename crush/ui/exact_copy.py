# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Copying gives the value, character for character.

Item views: Qt's own Ctrl+C in a QAbstractItemView copies the current
cell's display text -- a shortened preview, a "<BLOB n B>" placeholder, a
label shown in place of a name. install_cell_copy() makes Ctrl+C write the
cell's copy text instead (cell_copy_text(): COPY_TEXT_ROLE where the model
sets it, else what export writes for the cell), or what a viewer's own copy
action writes, given as *text_for*.

Text widgets: a QTextDocument splits the text it is given into blocks at
CR LF, a lone CR, LF and U+2029, and Qt's plain-text copy joins them with LF
and turns U+00A0 into a space and U+2028 into LF. ExactTextMixin keeps the
string the widget was given and copies the slice of it that a selection
covers -- for Ctrl+C, the context menu's Copy, the selection clipboard
(middle-click) and dragging, which all take Qt's createMimeDataFromSelection().
The clipboard is only ever written, never read back.
"""
from __future__ import annotations

import re
from collections.abc import Callable
from typing import Any

from PySide6.QtCore import (
    QAbstractItemModel,
    QEvent,
    QMimeData,
    QModelIndex,
    QObject,
    QPersistentModelIndex,
    QStringListModel,
    Qt,
)
from PySide6.QtGui import QGuiApplication, QKeyEvent, QKeySequence, QTextCharFormat, QTextCursor
from PySide6.QtWidgets import QAbstractItemView, QPlainTextEdit, QTextEdit


# What copying a cell writes when that differs from what the cell shows: the
# stored value behind a shortened preview, a blob's bytes behind a
# "<BLOB n B>" placeholder, a folder's real name behind a label shown in its
# place. Unlike generated_text.EXPORT_TEXT_ROLE (the English original of
# Crush's own words) it holds data of the artifact. Read by cell_copy_text().
COPY_TEXT_ROLE = Qt.ItemDataRole.UserRole + 31
# Where a QTextDocument starts a new block (verified against Qt: CR LF counts
# once; U+2028, NEL, VT and FF stay inside a block).
_PARAGRAPH_SEPARATOR = "\N{PARAGRAPH SEPARATOR}"  # U+2029
_BLOCK_BREAK = re.compile("\r\n|[\r\n\N{PARAGRAPH SEPARATOR}]")


# -- item views ----------------------------------------------------------------

def cell_copy_text(
    model: QAbstractItemModel, index: QModelIndex | QPersistentModelIndex,
) -> str:
    """What copying a cell writes: its COPY_TEXT_ROLE where set (the stored
    value behind what the cell shows), else what export writes for it (the
    English original of Crush's own words, else the shown text)."""
    # Here, not at the top: crush.viewers imports this module while loading.
    from crush.viewers.generated_text import export_cell_text

    value = model.data(index, COPY_TEXT_ROLE)
    if value is not None:
        return str(value)
    return export_cell_text(model, index)


class _CellCopyFilter(QObject):
    def __init__(
        self, view: QAbstractItemView, text_for: Callable[[QModelIndex], str] | None,
    ) -> None:
        super().__init__(view)
        self._view = view
        self._text_for = text_for

    def eventFilter(self, watched: QObject, event: QEvent) -> bool:  # noqa: N802
        etype = event.type()
        if etype not in (QEvent.Type.KeyPress, QEvent.Type.ShortcutOverride):
            return False
        if not isinstance(event, QKeyEvent) or not event.matches(QKeySequence.StandardKey.Copy):
            return False
        if etype == QEvent.Type.ShortcutOverride:
            event.accept()  # the key press comes to the view, not to a shortcut
            return True
        index = self._view.currentIndex()
        if index.isValid():
            model = self._view.model()
            text = self._text_for(index) if self._text_for else cell_copy_text(model, index)
            QGuiApplication.clipboard().setText(text)
        # Handled here: Qt's own copy (the display text) doesn't run, and the
        # key doesn't go on to a parent's own Ctrl+C for another view.
        return True


def install_cell_copy(
    view: QAbstractItemView, text_for: Callable[[QModelIndex], str] | None = None,
) -> None:
    """Make Ctrl+C in *view* copy the current cell's value: *text_for(index)*
    when given (a viewer's own copy action, so the two can't differ), else
    cell_copy_text() of the view's model."""
    view.installEventFilter(_CellCopyFilter(view, text_for))


# -- text widgets --------------------------------------------------------------

class ExactTextMixin:
    """For a QPlainTextEdit / QTextEdit subclass (listed before it): copying
    a selection gives that part of the string the widget was given, as it is.

    setPlainText() and set_formatted() record that string; clear() empties
    it. Text put in another way (setHtml(), the cursor) can't be traced back
    to a string: then the copy is the document's own text, with each block
    break as LF and every other character kept."""

    # An empty document until the first text is set (characterCount() 1).
    _shown: str | None = ""
    _shown_chars: int = 1
    _line_starts: list[int] | None = None
    _wide: bool = False

    # -- recording ---------------------------------------------------------
    def _remember(self, text: str | None) -> None:
        self._shown = text
        self._line_starts = None
        self._wide = text is not None and _has_wide(text)
        self._shown_chars = self.document().characterCount()  # type: ignore[attr-defined]

    def setPlainText(self, text: str) -> None:  # noqa: N802
        super().setPlainText(text)  # type: ignore[misc]
        self._remember(str(text))

    def clear(self) -> None:
        super().clear()  # type: ignore[misc]
        self._remember("")

    def setHtml(self, html: str) -> None:  # noqa: N802
        super().setHtml(html)  # type: ignore[misc]
        self._remember(None)

    def set_formatted(self, pieces: list[tuple[str, QTextCharFormat | None]]) -> None:
        """Show the texts of *pieces* one after the other, each in its format
        (None: the default); copying gives their joined text."""
        super().clear()  # type: ignore[misc]
        cursor = QTextCursor(self.document())  # type: ignore[attr-defined]
        cursor.beginEditBlock()
        for text, fmt in pieces:
            cursor.insertText(text, fmt if fmt is not None else QTextCharFormat())
        cursor.endEditBlock()
        self._remember("".join(text for text, _fmt in pieces))

    # -- reading -----------------------------------------------------------
    def _recorded(self) -> str | None:
        """The recorded string, None when the document no longer holds it."""
        if self._shown is None:
            return None
        if self.document().characterCount() != self._shown_chars:  # type: ignore[attr-defined]
            return None
        return self._shown

    def _document_text(self) -> str:
        """The document's own text, each block break as LF."""
        return self.document().toRawText().replace(_PARAGRAPH_SEPARATOR, "\n")  # type: ignore[attr-defined]

    def shown_text(self) -> str:
        """The whole text as shown, character for character."""
        recorded = self._recorded()
        return recorded if recorded is not None else self._document_text()

    def exact_text(self, start: int, end: int) -> str:
        """The part of shown_text() between document positions *start* and *end*."""
        text = self._recorded()
        if text is not None and self._line_starts is None:
            self._line_starts = _block_starts(text)
        blocks = self.document().blockCount()  # type: ignore[attr-defined]
        if text is not None and self._line_starts is not None and len(self._line_starts) == blocks:
            starts, wide = self._line_starts, self._wide
        else:
            text = self._document_text()
            starts, wide = _block_starts(text), _has_wide(text)
        first = self._index(text, starts, wide, start)
        return text[first:self._index(text, starts, wide, end)]

    def _index(self, text: str, starts: list[int], wide: bool, pos: int) -> int:
        block = self.document().findBlock(pos)  # type: ignore[attr-defined]
        first = starts[block.blockNumber()]
        units = pos - block.position()  # UTF-16 code units into the block
        if not wide:
            return first + units
        i = first
        while units > 0 and i < len(text):
            units -= 2 if ord(text[i]) > 0xFFFF else 1
            i += 1
        return i

    def selected_exact_text(self) -> str:
        cursor = self.textCursor()  # type: ignore[attr-defined]
        if not cursor.hasSelection():
            return ""
        return self.exact_text(cursor.selectionStart(), cursor.selectionEnd())

    def createMimeDataFromSelection(self) -> QMimeData:  # noqa: N802
        # Plain text only: a rich-text form would let a paste target take
        # HTML, which loses runs of spaces and line breaks.
        return _plain_mime(self.selected_exact_text())


# Qt (the clipboard, a drag) takes over the QMimeData returned above and
# deletes it when done. One made in Python (QMimeData()) has a Python
# wrapper that must outlive it, which ties it to the interpreter's exit
# order: the process crashed on exit. QAbstractItemModel.mimeData() makes a
# plain one in C++, owned by Qt from the start.
_MIME_FACTORY: QStringListModel | None = None


def _plain_mime(text: str) -> QMimeData:
    """A new QMimeData holding *text* as text/plain only, made and owned by Qt."""
    global _MIME_FACTORY
    if _MIME_FACTORY is None:
        _MIME_FACTORY = QStringListModel([""])
    mime = _MIME_FACTORY.mimeData([_MIME_FACTORY.index(0, 0)])
    for fmt in mime.formats():
        mime.removeFormat(fmt)
    mime.setText(text)
    return mime


def _block_starts(text: str) -> list[int]:
    """Where each of the document's blocks starts in *text*."""
    return [0] + [m.end() for m in _BLOCK_BREAK.finditer(text)]


_WIDE = re.compile("[\U00010000-\U0010FFFF]")


def _has_wide(text: str) -> bool:
    """Whether *text* has a character Qt counts as two positions (outside the BMP)."""
    return not text.isascii() and _WIDE.search(text) is not None


class ExactPlainTextEdit(ExactTextMixin, QPlainTextEdit):
    """A QPlainTextEdit whose copy is the text it was given, as it is."""

    def __init__(self, *args: Any) -> None:
        super().__init__(*args)
        if args and isinstance(args[0], str):
            self._remember(args[0])  # QPlainTextEdit(text, parent) sets it in C++


class ExactTextEdit(ExactTextMixin, QTextEdit):
    """A QTextEdit whose copy is the text it was given, as it is."""

    def __init__(self, *args: Any) -> None:
        super().__init__(*args)
        if args and isinstance(args[0], str):
            self._remember(None)  # QTextEdit(text) may read it as rich text
