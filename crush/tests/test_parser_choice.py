# SPDX-License-Identifier: Apache-2.0
"""A file's parser is chosen by its content; its name decides only for
formats whose valid files can lack a signature, and only when no parser
recognised the content (crush/core/registry.py). The analyst is told when a
file was opened by its name alone (crush/core/name_check.py)."""
from __future__ import annotations

from typing import Any, Callable

from PySide6.QtWidgets import QApplication

import crush.parsers  # noqa: F401 — registers the parsers
from crush.core.format_db import FormatDatabase
from crush.core.name_check import OPENED_BY_NAME, name_notices
from crush.core.registry import ParserRegistry
from crush.core.vfs import BytesVFS
from crush.parsers.json_parser import JsonParser
from crush.parsers.media_parser import MediaParser
from crush.parsers.sqlite_parser import SQLiteParser
from crush.tests.conftest import FIXTURES_DIR


def test_content_decides_over_the_name(
    qapp: QApplication, widgets: Callable[[Any], Any],
) -> None:
    from crush.ui.main_window import MainWindow

    vfs = BytesVFS((FIXTURES_DIR / "minimal.sqlite").read_bytes(), name="photo.jpg")
    node = vfs.root()
    win = widgets(MainWindow())
    shown: list[dict[str, Any]] = []
    update = win._props_panel.update_properties
    win._props_panel.update_properties = lambda n, meta, v: (shown.append(meta), update(n, meta, v))

    win._open_node(node, vfs)

    assert isinstance(ParserRegistry.best(node, vfs), SQLiteParser)
    assert f"[{SQLiteParser.DISPLAY_NAME}]" in win._status.currentMessage()
    assert OPENED_BY_NAME not in shown[-1]


def test_a_format_without_signature_opens_by_its_name_and_says_so() -> None:
    vfs = BytesVFS((FIXTURES_DIR / "mp3_without_id3.mp3").read_bytes(), name="voice.mp3")
    choice = ParserRegistry.choose(vfs.root(), vfs)
    assert isinstance(choice.parser, MediaParser)
    assert choice.by_name == ".mp3"

    notice = str(name_notices(choice, FormatDatabase.get())[OPENED_BY_NAME])
    assert notice == "Content not recognised — opened as MP3 Audio because of the extension .mp3"


def test_format_info_says_when_the_format_comes_from_the_name(
    qapp: QApplication, widgets: Callable[[Any], Any], monkeypatch: Any,
) -> None:
    from PySide6.QtWidgets import QLabel

    from crush.ui.main_window import MainWindow

    vfs = BytesVFS((FIXTURES_DIR / "mp3_without_id3.mp3").read_bytes(), name="voice.mp3")
    node = vfs.root()
    notice = str(name_notices(ParserRegistry.choose(node, vfs), FormatDatabase.get())[OPENED_BY_NAME])
    dialogs: list[Any] = []
    monkeypatch.setattr(
        "crush.ui.format_info_dialog.FormatInfoDialog.exec", lambda self: dialogs.append(self) or 0
    )
    win = widgets(MainWindow())
    shown: list[dict[str, Any]] = []
    update = win._props_panel.update_properties
    win._props_panel.update_properties = lambda n, meta, v: (shown.append(meta), update(n, meta, v))

    win._show_format_info(node, vfs)

    (dialog,) = dialogs
    assert any(label.text() == notice for label in dialog.findChildren(QLabel))
    assert shown[-1]["Format"] == "MP3 Audio"
    assert str(shown[-1][OPENED_BY_NAME]) == notice


def test_json_with_a_utf8_bom_is_recognised_and_read() -> None:
    vfs = BytesVFS(b'\xef\xbb\xbf{"a": [1, 2]}', name="export")
    node = vfs.root()
    parser = ParserRegistry.best(node, vfs)
    assert isinstance(parser, JsonParser)

    result = parser.parse(node, vfs)
    assert result.data == {"a": [1, 2]}
    assert result.viewer_hints["raw_text"].startswith("\ufeff")
