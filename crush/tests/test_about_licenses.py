# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Tests for the About dialog's Licenses tab and the license documents it reads."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from crush.core import build_licenses
from crush.ui.about_dialog import AboutDialog, LicensesTab


@pytest.fixture
def build(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A packaged build with three components."""
    folder = tmp_path / "licenses"
    folder.mkdir()
    (folder / "THIRD_PARTY_LICENSES.txt").write_text(
        "head\nQt text 1\nQt text 2\nzlib text\nTool <b>text</b>\n", encoding="utf-8"
    )

    def entry(name: str, version: str, part_of: str, *texts: list[object]) -> dict[str, object]:
        return {"name": name, "version": version, "license": "MIT", "url": "https://example.org",
                "part_of": part_of, "copyright": "", "texts": list(texts)}

    (folder / "components.json").write_text(json.dumps([
        entry("Qt", "6", "", ["LICENSE", 1, 3], ["zlib", 3, 4]),
        entry("zlib", "", "Qt", ["zlib", 3, 4]),
        entry("Tool", "1.0", "", ["LICENSE", 4, 5]),
    ]), encoding="utf-8")
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "_MEIPASS", str(tmp_path), raising=False)
    return folder


def test_from_source_there_is_no_list(qtbot) -> None:
    assert build_licenses.load_components() == []
    tab = LicensesTab()
    qtbot.addWidget(tab)
    assert not hasattr(tab, "tree")


def test_texts_are_read_by_their_lines(build: Path) -> None:
    components = build_licenses.load_components()
    texts = build_licenses.LicenseTexts()
    assert [c.title for c in components] == ["Qt 6", "zlib", "Tool 1.0"]
    assert texts.of(components[0]) == "Qt text 1\nQt text 2\n\n\nzlib text"


def test_tab_lists_components_and_shows_the_selected_text(build: Path, qtbot) -> None:
    tab = LicensesTab()
    qtbot.addWidget(tab)
    assert [tab.tree.topLevelItem(i).text(0) for i in range(tab.tree.topLevelItemCount())] == ["Qt", "Tool"]
    assert tab.tree.topLevelItem(0).child(0).text(0) == "zlib"
    assert "Qt text 2" in tab.text.toPlainText()
    tab.tree.setCurrentItem(tab.tree.topLevelItem(1))
    assert tab.text.toPlainText() == "Tool 1.0\nMIT\nhttps://example.org\n\nTool <b>text</b>"


def test_dialog_opens(build: Path, qtbot) -> None:
    dialog = AboutDialog()
    qtbot.addWidget(dialog)
