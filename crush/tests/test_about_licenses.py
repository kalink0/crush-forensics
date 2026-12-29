# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Tests for the About dialog's Licenses tab."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
from PySide6.QtCore import QUrl
from PySide6.QtWidgets import QTabWidget, QTextBrowser

from crush.ui import about_dialog


def _licenses_tab(dialog: about_dialog.AboutDialog) -> QTextBrowser:
    tabs = dialog.findChild(QTabWidget)
    browser = tabs.widget(tabs.count() - 1)
    assert isinstance(browser, QTextBrowser)
    return browser


def test_from_source_there_is_no_list(qtbot) -> None:
    dialog = about_dialog.AboutDialog()
    qtbot.addWidget(dialog)
    assert "bundles nothing here" in _licenses_tab(dialog).toPlainText()


def test_build_lists_its_packages_and_links_the_texts(
    qtbot, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    folder = tmp_path / "licenses"
    folder.mkdir()
    (folder / "components.json").write_text(json.dumps([
        {"name": "Tool <b>", "version": "1.0", "license": "MIT", "url": "https://example.org"},
    ]), encoding="utf-8")
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "_MEIPASS", str(tmp_path), raising=False)
    opened: list[str] = []
    monkeypatch.setattr(about_dialog, "_open_link", opened.append)

    dialog = about_dialog.AboutDialog()
    qtbot.addWidget(dialog)
    browser = _licenses_tab(dialog)
    assert "Tool <b>" in browser.toPlainText() and "1.0" in browser.toPlainText()
    texts = (folder / "THIRD_PARTY_LICENSES.txt").as_uri()
    assert texts in browser.toHtml()
    browser.anchorClicked.emit(QUrl(texts))
    assert [QUrl(url) for url in opened] == [QUrl(texts)]
