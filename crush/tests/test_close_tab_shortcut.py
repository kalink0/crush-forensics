# SPDX-License-Identifier: Apache-2.0
"""Ctrl+W closes the current tab. Only with no tabs open does it offer to
close the window, and only on a Yes."""
from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import pytest
from PySide6.QtGui import QKeySequence
from shiboken6 import isValid
from PySide6.QtWidgets import QApplication, QLabel, QMessageBox
from crush.ui.plain_text import PlainMessageBox


class _Asked(list):  # type: ignore[type-arg]
    answer = QMessageBox.StandardButton.No


@pytest.fixture
def window(qapp: QApplication) -> Iterator[Any]:
    from crush.ui.main_window import MainWindow

    win = MainWindow()
    try:
        yield win
    finally:
        if isValid(win):
            win.close()


@pytest.fixture
def asked(monkeypatch: pytest.MonkeyPatch) -> _Asked:
    """Every question asked; answered with asked.answer."""
    calls = _Asked()

    def question(*args: Any, **kwargs: Any) -> QMessageBox.StandardButton:
        calls.append(args)
        return calls.answer

    monkeypatch.setattr(PlainMessageBox, "question", staticmethod(question))
    return calls


def test_ctrl_w_is_bound_to_close_tab(window: Any) -> None:
    assert window._close_tab_action.shortcut() == QKeySequence("Ctrl+W")
    assert window._close_window_action.shortcut().isEmpty()


def test_closes_current_tab_without_asking(window: Any, asked: _Asked) -> None:
    window.show()
    first = QLabel("a")
    window._viewer_tabs.addTab(first, "a")
    window._viewer_tabs.addTab(QLabel("b"), "b")
    window._viewer_tabs.setCurrentIndex(1)

    window._close_tab_or_window()

    assert window._viewer_tabs.count() == 1
    assert window._viewer_tabs.widget(0) is first
    assert asked == []
    assert window.isVisible()


def test_no_tabs_asks_and_no_keeps_window(window: Any, asked: _Asked) -> None:
    window.show()
    window._close_tab_or_window()

    assert len(asked) == 1
    assert window.isVisible()


def test_no_tabs_asks_and_yes_closes_window(window: Any, asked: _Asked) -> None:
    window.show()
    asked.answer = QMessageBox.StandardButton.Yes
    window._close_tab_or_window()

    assert len(asked) == 1
    assert not isValid(window) or not window.isVisible()
