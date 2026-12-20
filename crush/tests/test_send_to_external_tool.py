# SPDX-License-Identifier: Apache-2.0
"""Send to ▸ <external tool> (MainWindow._send_to_external_tool): what is
copied, what the tool is started with, what is reported and logged, and
the copies removed when the window closes; plus the settings behind
Tools → External Tools… and Open With → Choose App…'s start."""
from __future__ import annotations

import logging
import zipfile
from pathlib import Path
from typing import Any

import pytest
from PySide6.QtCore import QSettings

from crush.core import external_tools as et
from crush.core import handover
from crush.core.external_tools import ExternalTool
from crush.core.load_phase import LoadCancelled
from crush.core.vfs import DirectoryVFS, VFSNode, ZipVFS
from crush.ui import extract_dialog
from crush.ui.main_window import MainWindow


_STARTED: list[_Process] = []


class _Process:
    """A started tool that ends when the test says so (or when it ends)."""

    pid = 1234

    def __init__(self) -> None:
        import threading

        self.code: int | None = None
        self._ended = threading.Event()
        _STARTED.append(self)

    def end(self, code: int) -> None:
        self.code = code
        self._ended.set()

    def wait(self) -> int:
        self._ended.wait(10)
        return self.code if self.code is not None else -1

    def poll(self) -> int | None:
        return self.code


class _Calls:
    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        import crush.ui.main_window as main_window

        self.warnings: list[str] = []
        self.launched: list[list[str]] = []
        self.fail_launch: OSError | None = None
        monkeypatch.setattr(
            main_window.PlainMessageBox, "warning",
            lambda parent, title, text, *a, **k: self.warnings.append(text),
        )

        self.outputs: list[Path] = []
        self.processes: list[_Process] = []

        def _launch(command: list[str], output: Path | None = None) -> _Process:
            if self.fail_launch is not None:
                raise self.fail_launch
            self.launched.append(list(command))
            if output is not None:
                self.outputs.append(output)
            process = _Process()
            self.processes.append(process)
            return process

        monkeypatch.setattr(et, "launch", _launch)
        monkeypatch.setattr(extract_dialog, "confirm_temp_space", lambda *a, **k: True)


@pytest.fixture(autouse=True)
def _end_started_tools() -> Any:
    """No watcher thread outlives its test."""
    yield
    for process in _STARTED:
        if process.code is None:
            process.end(0)
    _STARTED.clear()


@pytest.fixture
def win(qapp: Any, tmp_path: Path) -> Any:
    window = MainWindow()
    # The analyst's real settings stay untouched.
    window._settings = QSettings(str(tmp_path / "settings.ini"), QSettings.Format.IniFormat)
    yield window
    window.close()


@pytest.fixture
def program(tmp_path: Path) -> Path:
    exe = tmp_path / "tool"
    exe.write_bytes(b"")
    return exe


@pytest.fixture
def zip_vfs(tmp_path: Path) -> ZipVFS:
    path = tmp_path / "evidence.zip"
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("a/data.db", b"AAA")
        zf.writestr("b/data.db", b"BBBB")
        zf.writestr("c/sub/x.txt", b"x")
    return ZipVFS(path)


@pytest.fixture
def disk(tmp_path: Path) -> DirectoryVFS:
    root = tmp_path / "case"
    root.mkdir()
    (root / "one.db").write_bytes(b"1")
    (root / "two.db").write_bytes(b"2")
    return DirectoryVFS(root)


def _find(vfs: Any, path: str) -> VFSNode:
    node = vfs.root()
    for part in path.split("/"):
        node = next(c for c in node.children if c.name == part)
    return node


def _tool(program: Path, **kw: Any) -> ExternalTool:
    base: dict[str, Any] = {"name": "Viewer", "executable": str(program), "arguments": ("{path}",)}
    base.update(kw)
    return ExternalTool(**base)


def test_entry_on_disk_goes_as_its_own_path(
    win: Any, disk: DirectoryVFS, program: Path, monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    calls = _Calls(monkeypatch)
    node = _find(disk, "one.db")
    with caplog.at_level(logging.INFO):
        win._send_to_external_tool(_tool(program, arguments=("-r", "{path}")), [(node, disk)])
    assert calls.warnings == []
    assert calls.launched == [[str(program), "-r", node.path]]
    assert win._external_tool_dirs == []  # nothing copied
    assert "started (pid 1234)" in caplog.text


def test_always_copy_copies_an_entry_on_disk_too(
    win: Any, disk: DirectoryVFS, program: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = _Calls(monkeypatch)
    node = _find(disk, "one.db")
    win._send_to_external_tool(_tool(program, always_copy=True), [(node, disk)])
    [command] = calls.launched
    copy = Path(command[1])
    assert copy != Path(node.path) and copy.name == "one.db" and copy.read_bytes() == b"1"
    assert win._external_tool_dirs == [copy.parent]


def test_paths_gives_one_start_and_equal_names_keep_their_names(
    win: Any, zip_vfs: ZipVFS, program: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = _Calls(monkeypatch)
    entries = [(_find(zip_vfs, "a/data.db"), zip_vfs), (_find(zip_vfs, "b/data.db"), zip_vfs),
               (_find(zip_vfs, "c"), zip_vfs)]
    tool = _tool(program, arguments=("{paths}",), per_path_argument="--add",
                 accepts_folders=True)
    win._send_to_external_tool(tool, entries)
    [command] = calls.launched
    assert command[0] == str(program)
    assert command[1::2] == ["--add", "--add", "--add"]
    a, b, c = (Path(p) for p in command[2::2])
    assert (a.name, b.name, c.name) == ("data.db", "data.db", "c")
    assert a.read_bytes() == b"AAA" and b.read_bytes() == b"BBBB"
    assert (c / "sub" / "x.txt").read_bytes() == b"x"
    [tmp_dir] = win._external_tool_dirs
    assert {p.parent.parent for p in (a, b, c)} == {tmp_dir}  # each in its own folder


def test_path_starts_the_tool_once_per_entry_in_order(
    win: Any, disk: DirectoryVFS, program: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = _Calls(monkeypatch)
    one, two = _find(disk, "one.db"), _find(disk, "two.db")
    win._send_to_external_tool(_tool(program), [(one, disk), (two, disk)])
    assert calls.launched == [[str(program), one.path], [str(program), two.path]]


def test_missing_program_starts_and_copies_nothing(
    win: Any, zip_vfs: ZipVFS, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = _Calls(monkeypatch)
    missing = tmp_path / "gone"
    win._send_to_external_tool(_tool(missing), [(_find(zip_vfs, "a/data.db"), zip_vfs)])
    assert calls.launched == [] and win._external_tool_dirs == []
    assert len(calls.warnings) == 1 and str(missing) in calls.warnings[0]


def test_cancel_starts_nothing_and_says_nothing(
    win: Any, zip_vfs: ZipVFS, program: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = _Calls(monkeypatch)

    def _cancel(*a: Any, **k: Any) -> Any:
        raise LoadCancelled()

    monkeypatch.setattr(handover, "copy_jobs", _cancel)
    win._send_to_external_tool(_tool(program), [(_find(zip_vfs, "a/data.db"), zip_vfs)])
    assert calls.launched == [] and calls.warnings == [] and win._external_tool_dirs == []


def test_failed_copy_starts_nothing_and_says_why(
    win: Any, zip_vfs: ZipVFS, program: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = _Calls(monkeypatch)

    def _fail(*a: Any, **k: Any) -> Any:
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(handover, "copy_jobs", _fail)
    win._send_to_external_tool(_tool(program), [(_find(zip_vfs, "a/data.db"), zip_vfs)])
    assert calls.launched == []
    assert len(calls.warnings) == 1 and "No space left" in calls.warnings[0]


def test_failed_start_says_why(
    win: Any, disk: DirectoryVFS, program: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = _Calls(monkeypatch)
    calls.fail_launch = PermissionError(13, "Permission denied")
    win._send_to_external_tool(_tool(program), [(_find(disk, "one.db"), disk)])
    assert len(calls.warnings) == 1 and "Viewer" in calls.warnings[0]


def test_integrity_mode_logs_the_copies_hashes_and_the_mapping(
    win: Any, zip_vfs: ZipVFS, program: Path, monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    import hashlib

    _Calls(monkeypatch)
    win.session.integrity_mode = True
    node = _find(zip_vfs, "a/data.db")
    with caplog.at_level(logging.INFO):
        win._send_to_external_tool(_tool(program), [(node, zip_vfs)])
    assert f"INTEGRITY sha256={hashlib.sha256(b'AAA').hexdigest()}" in caplog.text
    assert f"Send to Viewer: {node.path} -> " in caplog.text


def test_integrity_mode_hashes_a_single_file_on_disk_only(
    win: Any, disk: DirectoryVFS, program: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    _Calls(monkeypatch)
    hashed: list[str] = []
    monkeypatch.setattr(win, "_hash_node_if_integrity", lambda node, vfs: hashed.append(node.name))
    one, two = _find(disk, "one.db"), _find(disk, "two.db")
    win._send_to_external_tool(_tool(program), [(one, disk)])
    assert hashed == ["one.db"]
    win._send_to_external_tool(_tool(program), [(one, disk), (two, disk)])
    assert hashed == ["one.db"]  # a multi-selection isn't, as for Peach


def test_copies_are_removed_on_close_and_a_failure_is_logged(
    win: Any, zip_vfs: ZipVFS, program: Path, monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    import shutil

    _Calls(monkeypatch)
    win._send_to_external_tool(_tool(program), [(_find(zip_vfs, "a/data.db"), zip_vfs)])
    [tmp_dir] = win._external_tool_dirs
    (tmp_dir / "tool-output.csv").write_text("written by the tool")
    win._remove_external_tool_copies()
    assert not tmp_dir.exists() and win._external_tool_dirs == []

    stuck = Path(str(tmp_dir) + "-stuck")
    stuck.mkdir()
    win._external_tool_dirs = [stuck]
    real_rmtree = shutil.rmtree

    def _rmtree(path: Any, *a: Any, **k: Any) -> None:
        handler = k.get("onexc") or k.get("onerror")
        error = PermissionError(13, "in use")
        handler(None, str(path), error if "onexc" in k else (type(error), error, None))

    monkeypatch.setattr(shutil, "rmtree", _rmtree)
    with caplog.at_level(logging.WARNING):
        win._remove_external_tool_copies()
    assert "not fully removed" in caplog.text and "in use" in caplog.text
    monkeypatch.setattr(shutil, "rmtree", real_rmtree)
    real_rmtree(stuck)


# -- settings ---------------------------------------------------------------------


def test_saved_tools_reach_the_menu(win: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    from crush.ui import external_tools_dialog

    tool = ExternalTool("ExifTool", "exiftool", ("{paths}",), accepts_folders=True)

    class _Dialog:
        DialogCode = external_tools_dialog.ExternalToolsDialog.DialogCode

        def __init__(self, parent: Any, tools: Any, problems: Any) -> None:
            pass

        def exec(self) -> Any:
            return self.DialogCode.Accepted

        def tools(self) -> list[ExternalTool]:
            return [tool]

        def deleteLater(self) -> None:
            pass

    monkeypatch.setattr(external_tools_dialog, "ExternalToolsDialog", _Dialog)
    win._configure_external_tools()
    assert win._fs_panel.external_tools() == ([tool], False)


def test_unreadable_stored_tools_are_marked(win: Any) -> None:
    win._settings.setValue(et.SETTINGS_KEY, "{broken")
    tools, problems = win._external_tools()
    assert tools == [] and len(problems) == 1
    assert win._fs_panel.external_tools() == ([], True)


def test_tools_menu_has_external_tools(win: Any) -> None:
    from PySide6.QtGui import QAction

    assert "External Tools…" in [a.text() for a in win.findChildren(QAction)]


# -- Open With → Choose App… -----------------------------------------------------


def test_choose_app_starts_without_the_appimage_library_path(
    win: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    import sys

    import crush.ui.main_window as main_window

    calls = _Calls(monkeypatch)
    monkeypatch.setattr(
        main_window.QFileDialog, "getOpenFileName", lambda *a, **k: ("/usr/bin/app", "")
    )
    target = tmp_path / "x.db"
    win._open_external_with_app(target)
    expected = (["open", "-a", "/usr/bin/app", str(target)] if sys.platform == "darwin"
                else ["/usr/bin/app", str(target)])
    assert calls.launched == [expected]  # through external_tools.launch


# -- the tool's output and exit ----------------------------------------------------


def _wait_for(qtbot: Any, caplog: pytest.LogCaptureFixture, text: str) -> None:
    qtbot.waitUntil(lambda: text in caplog.text, timeout=5_000)


def test_output_goes_to_a_kept_file_and_the_exit_code_to_the_log(
    win: Any, disk: DirectoryVFS, program: Path, monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture, qtbot: Any,
) -> None:
    calls = _Calls(monkeypatch)
    with caplog.at_level(logging.INFO):
        win._send_to_external_tool(_tool(program), [(_find(disk, "one.db"), disk)])
        [output] = calls.outputs
        assert output.exists() and output.name.startswith("crush-tool-output-")
        assert f"its output goes to {output}" in caplog.text
        calls.processes[0].end(0)
        _wait_for(qtbot, caplog, "ended with exit code 0")
    record = next(r for r in caplog.records if "ended with exit code" in r.getMessage())
    assert record.levelno == logging.INFO
    win._remove_external_tool_copies()
    assert output.exists()  # kept: not one of the copies
    output.unlink()


def test_a_failing_exit_code_is_a_warning(
    win: Any, disk: DirectoryVFS, program: Path, monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture, qtbot: Any,
) -> None:
    calls = _Calls(monkeypatch)
    with caplog.at_level(logging.INFO):
        win._send_to_external_tool(_tool(program), [(_find(disk, "one.db"), disk)])
        calls.processes[0].end(2)
        _wait_for(qtbot, caplog, "ended with exit code 2")
    record = next(r for r in caplog.records if "ended with exit code 2" in r.getMessage())
    assert record.levelno == logging.WARNING
    assert str(calls.outputs[0]) in record.getMessage()


def test_a_tool_still_running_at_close_is_logged_and_its_exit_isnt(
    win: Any, disk: DirectoryVFS, program: Path, monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    import time

    calls = _Calls(monkeypatch)
    with caplog.at_level(logging.INFO):
        win._send_to_external_tool(_tool(program), [(_find(disk, "one.db"), disk)])
        win._close_external_tool_log()
        assert "still running as the window closes" in caplog.text
        calls.processes[0].end(1)
        time.sleep(0.2)
    assert "ended with exit code" not in caplog.text


# -- rebuilding the path from the evidence -------------------------------------------


def _items(win: Any, entries: list[tuple[VFSNode, Any]]) -> Any:
    """The source items the menu hands over: each entry's path from its root."""
    def chain(node: VFSNode, vfs: Any) -> list[VFSNode]:
        found: list[VFSNode] = []

        def walk(current: VFSNode, above: list[VFSNode]) -> bool:
            if current is node:
                found.extend([*above, current])
                return True
            return current.is_dir and any(walk(c, [*above, current]) for c in current.children)

        walk(vfs.root(), [])
        return found

    return lambda: [win._fs_panel._zip_item_from_chain(n, v, chain(n, v)) for n, v in entries]


def test_rebuilt_path_puts_copies_under_their_path_from_the_root(
    win: Any, zip_vfs: ZipVFS, program: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = _Calls(monkeypatch)
    entries = [(_find(zip_vfs, "a/data.db"), zip_vfs), (_find(zip_vfs, "c/sub"), zip_vfs)]
    tool = _tool(program, arguments=("{paths}",), accepts_folders=True, keep_evidence_path=True)
    win._send_to_external_tool(tool, entries, _items(win, entries))
    [command] = calls.launched
    [tmp_dir] = win._external_tool_dirs
    a, sub = (Path(p) for p in command[1:])
    assert a.relative_to(tmp_dir).as_posix() == "a/data.db" and a.read_bytes() == b"AAA"
    assert sub.relative_to(tmp_dir).as_posix() == "c/sub"
    assert (sub / "x.txt").read_bytes() == b"x"


def test_rebuilt_path_passes_an_entry_inside_a_selected_folder_at_its_place(
    win: Any, zip_vfs: ZipVFS, program: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = _Calls(monkeypatch)
    entries = [(_find(zip_vfs, "c"), zip_vfs), (_find(zip_vfs, "c/sub/x.txt"), zip_vfs)]
    tool = _tool(program, arguments=("{paths}",), accepts_folders=True, keep_evidence_path=True)
    win._send_to_external_tool(tool, entries, _items(win, entries))
    [command] = calls.launched
    [tmp_dir] = win._external_tool_dirs
    folder, inner = (Path(p) for p in command[1:])
    assert inner == folder / "sub" / "x.txt" and inner.read_bytes() == b"x"
    assert not (tmp_dir / "c" / "sub" / "x (2).txt").exists()  # copied once, with its folder


def test_rebuilt_path_gives_each_source_its_own_folder(
    win: Any, zip_vfs: ZipVFS, tmp_path: Path, program: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = _Calls(monkeypatch)
    other = tmp_path / "other.zip"
    with zipfile.ZipFile(other, "w") as zf:
        zf.writestr("a/data.db", b"OTHER")
    other_vfs = ZipVFS(other)
    try:
        entries = [(_find(zip_vfs, "a/data.db"), zip_vfs), (_find(other_vfs, "a/data.db"), other_vfs)]
        tool = _tool(program, arguments=("{paths}",), keep_evidence_path=True)
        win._send_to_external_tool(tool, entries, _items(win, entries))
        [command] = calls.launched
        [tmp_dir] = win._external_tool_dirs
        first, second = (Path(p).relative_to(tmp_dir).as_posix() for p in command[1:])
        assert first.endswith("/a/data.db") and second.endswith("/a/data.db")
        assert first.split("/")[0] != second.split("/")[0]  # a folder per source
        assert Path(command[2]).read_bytes() == b"OTHER"
    finally:
        other_vfs.close()


def test_rebuilt_path_leaves_an_entry_on_disk_as_it_is(
    win: Any, disk: DirectoryVFS, program: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = _Calls(monkeypatch)
    node = _find(disk, "one.db")
    win._send_to_external_tool(_tool(program, keep_evidence_path=True), [(node, disk)])
    assert calls.launched == [[str(program), node.path]]
