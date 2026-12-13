# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Tests for the overwrite-confirmation prompt in MainWindow._export_node
(crush/ui/main_window.py) — folder-based exports used to silently clobber an
existing same-named destination with no warning."""
from __future__ import annotations

from pathlib import Path

from PySide6.QtWidgets import QFileDialog, QMessageBox

from crush.core.vfs import DirectoryVFS
from crush.ui.main_window import MainWindow
from crush.ui.plain_text import PlainMessageBox


def _make_source(tmp_path: Path) -> tuple[Path, "DirectoryVFS"]:
    source_dir = tmp_path / "source"
    source_dir.mkdir()
    (source_dir / "file.txt").write_text("data")
    vfs = DirectoryVFS(source_dir)
    return source_dir, vfs


def test_export_node_asks_before_overwriting_existing_target(qapp, tmp_path, monkeypatch) -> None:
    source_dir, vfs = _make_source(tmp_path)
    dest_dir = tmp_path / "dest"
    dest_dir.mkdir()
    (dest_dir / source_dir.name).mkdir()  # pre-existing collision at dest/source

    monkeypatch.setattr(QFileDialog, "getExistingDirectory", lambda *a, **k: str(dest_dir))
    questions = []

    def fake_question(*args, **kwargs):
        questions.append(args)
        return QMessageBox.StandardButton.No

    monkeypatch.setattr(PlainMessageBox, "question", fake_question)

    win = MainWindow()
    try:
        win._export_node(vfs.root(), vfs)

        assert len(questions) == 1
        assert not win._thread_is_running(getattr(win, "_export_thread", None))
    finally:
        win.close()


def test_export_node_proceeds_when_overwrite_confirmed(qapp, qtbot, tmp_path, monkeypatch) -> None:
    source_dir, vfs = _make_source(tmp_path)
    dest_dir = tmp_path / "dest"
    dest_dir.mkdir()
    (dest_dir / source_dir.name).mkdir()

    monkeypatch.setattr(QFileDialog, "getExistingDirectory", lambda *a, **k: str(dest_dir))
    monkeypatch.setattr(PlainMessageBox, "question", lambda *a, **k: QMessageBox.StandardButton.Yes)

    win = MainWindow()
    try:
        win._export_node(vfs.root(), vfs)

        assert win._thread_is_running(win._export_thread)
        # Not QThread.wait(): the worker's finished -> thread.quit is
        # queued to this (main) thread, so a blocking wait always ran
        # into its full timeout. waitUntil keeps processing events.
        qtbot.waitUntil(
            lambda: not win._thread_is_running(win._export_thread), timeout=10_000
        )
        # Drain the queued cross-thread "finished" signal now, while our own
        # mocks above are still active, instead of leaving it pending for
        # whichever later, unrelated test's event loop happens to flush it
        # first (see conftest._no_real_external_open for what that caused).
        qapp.processEvents()
    finally:
        win.close()


def test_export_node_does_not_prompt_when_target_is_new(qapp, qtbot, tmp_path, monkeypatch) -> None:
    source_dir, vfs = _make_source(tmp_path)
    dest_dir = tmp_path / "dest"
    dest_dir.mkdir()  # empty — no collision

    monkeypatch.setattr(QFileDialog, "getExistingDirectory", lambda *a, **k: str(dest_dir))
    questions = []
    monkeypatch.setattr(PlainMessageBox, "question", lambda *a, **k: questions.append(a))

    win = MainWindow()
    try:
        win._export_node(vfs.root(), vfs)

        assert questions == []
        assert win._thread_is_running(win._export_thread)
        # Not QThread.wait(): the worker's finished -> thread.quit is
        # queued to this (main) thread, so a blocking wait always ran
        # into its full timeout. waitUntil keeps processing events.
        qtbot.waitUntil(
            lambda: not win._thread_is_running(win._export_thread), timeout=10_000
        )
        qapp.processEvents()
    finally:
        win.close()
