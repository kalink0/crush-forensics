# SPDX-License-Identifier: Apache-2.0
"""A file's parser is chosen by its content; its name decides only for
formats whose valid files can lack a signature, and only when no parser
recognised the content (crush/core/registry.py). The analyst is told when a
file was opened by its name alone and when its extension belongs to another
format than its content (crush/core/name_check.py)."""
from __future__ import annotations

from typing import Any, Callable

import pytest
from PySide6.QtWidgets import QApplication

import crush.parsers  # noqa: F401 — registers the parsers
from crush.core.format_db import FormatDatabase
from crush.core.name_check import NAME_AND_CONTENT, OPENED_BY_NAME, name_notices
from crush.core.registry import ParserRegistry
from crush.core.vfs import BytesVFS
from crush.parsers.image_parser import ImageParser
from crush.parsers.json_parser import JsonParser
from crush.parsers.media_parser import MediaParser
from crush.tests.conftest import FIXTURES_DIR


def _notices(vfs: BytesVFS) -> dict[str, Any]:
    node = vfs.root()
    return name_notices(
        node.extension, vfs.read(node), ParserRegistry.choose(node, vfs), FormatDatabase.get(),
    )


def test_content_decides_over_the_name_and_the_mismatch_is_said(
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

    assert type(ParserRegistry.best(node, vfs)).__name__ == "SQLiteParser"
    notice = str(shown[-1][NAME_AND_CONTENT])
    assert "JPEG Image (.jpg)" in notice and "the content is SQLite" in notice
    assert OPENED_BY_NAME not in shown[-1]
    assert notice in win._status.currentMessage()


def test_a_format_without_signature_opens_by_its_name_and_says_so() -> None:
    vfs = BytesVFS((FIXTURES_DIR / "mp3_without_id3.mp3").read_bytes(), name="voice.mp3")
    choice = ParserRegistry.choose(vfs.root(), vfs)
    assert isinstance(choice.parser, MediaParser)
    assert choice.by_name == ".mp3"

    notices = _notices(vfs)
    assert "opened as MP3 Audio because of the extension .mp3" in str(notices[OPENED_BY_NAME])
    assert NAME_AND_CONTENT not in notices


def test_a_signature_format_never_opens_by_its_name() -> None:
    vfs = BytesVFS((FIXTURES_DIR / "mp3_without_id3.mp3").read_bytes(), name="voice.jpg")
    choice = ParserRegistry.choose(vfs.root(), vfs)
    assert type(choice.parser).__name__ == "HexFallbackParser"
    assert choice.by_name == ""
    # formats.db lists MP3's frame syncs, so the notice can name it.
    notice = str(_notices(vfs)[NAME_AND_CONTENT])
    assert notice == "The name suggests JPEG Image (.jpg); the content is MP3 Audio"


@pytest.mark.parametrize("name", ["cache.zfg", "gv_db.dat"])
def test_an_unknown_or_generic_extension_gets_no_notice(name: str) -> None:
    # .zfg: not in formats.db. .dat: listed for Registry hives, ESE and
    # LMDB, but generic -- the name claims no format.
    vfs = BytesVFS((FIXTURES_DIR / "selftest" / "image.png").read_bytes(), name=name)
    assert isinstance(ParserRegistry.best(vfs.root(), vfs), ImageParser)
    assert _notices(vfs) == {}


def test_json_with_a_utf8_bom_is_recognised_and_read() -> None:
    vfs = BytesVFS(b'\xef\xbb\xbf{"a": [1, 2]}', name="export")
    node = vfs.root()
    parser = ParserRegistry.best(node, vfs)
    assert isinstance(parser, JsonParser)

    result = parser.parse(node, vfs)
    assert result.data == {"a": [1, 2]}
    assert result.viewer_hints["raw_text"].startswith("\ufeff")
