# SPDX-License-Identifier: Apache-2.0
"""Temp copies of evidence are removed: a parse's working folder when its
tab closes, the process's session folder at exit."""
from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from PySide6.QtWidgets import QApplication

from crush.core import tempdir
from crush.core.vfs import FileVFS
from crush.parsers.sqlite_parser import SQLiteParser
from crush.tests.conftest import FIXTURES_DIR


@pytest.fixture
def own_session(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Any:
    """Session bookkeeping of this test's own, so cleaning up never touches
    the session folder the rest of the run uses. Call it with the temp root
    once the window exists (a MainWindow applies the saved one)."""
    monkeypatch.setattr(tempdir, "_session_dirs", {})
    monkeypatch.setattr(tempdir, "_all_session_dirs", [])
    root = tmp_path / "temp"

    def use() -> Path:
        tempdir.configure(root)
        return root

    yield use
    tempdir.cleanup_session()
    tempdir.configure(None)


@pytest.mark.parametrize("always_hex", [False, True])
def test_closed_tab_removes_the_copies_and_exit_the_session_folder(
    qapp: QApplication, widgets: Any, own_session: Any, always_hex: bool,
) -> None:
    from crush.ui.main_window import MainWindow

    win = widgets(MainWindow())
    root = own_session()
    # Always Hex puts the viewer inside a wrapper: its closeEvent must run too.
    win._always_hex = always_hex
    vfs = FileVFS(FIXTURES_DIR / "wal_test.db")  # -wal and -shm next to it
    result = SQLiteParser().parse(vfs.root(), vfs)
    work = Path(result.data["__temp_dir"])
    session = tempdir.session_dir()
    assert work.parent == session and session.parent == root
    assert {"database.db", "database.db-wal", "database.db-shm"} <= {
        p.name for p in work.iterdir()
    }

    win._show_result(vfs.root(), result, vfs)
    assert win._viewer_tabs.count() == 1
    win._close_tab(0)
    assert not work.exists()

    leftover = tempdir.mkdtemp(prefix="crush-test-")  # e.g. a parse with no viewer
    tempdir.cleanup_session()
    assert not leftover.exists() and not session.exists()
