# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Evidence names on the host filesystem (crush/core/host_paths.py).

Archive member names are kept as stored in the evidence tree -- `..`,
`a\\b`, `C:` stay node names. Every place that copies evidence to disk
(folder export, parser working copies, copies for external tools) must
keep each copy below its target folder and must not let two entries land
on one file. The archives are built here.
"""
from __future__ import annotations

import io
import tarfile
import zipfile
from pathlib import Path
from typing import Any

import pytest

import crush.core.peach_launcher as peach_launcher
from crush.core import tempdir
from crush.core.host_paths import HostTree, UnsafeHostPathError, copy_tree
from crush.core.vfs import VFS, VFSNode, open_vfs

# Member names that reach outside the folder they are copied to, on
# Linux/macOS ("..") or on Windows (backslash, rooted, drive).
_ESCAPING = {
    "db/../../../ESC_up.txt": b"up",
    "db/back\\..\\..\\ESC_back.txt": b"back",
    "db/\\rooted\\ESC_rooted.txt": b"rooted",
    "db/C:": b"drive",
}
# Names that are one host file once case is ignored, or once sanitized.
_CASE_COLLIDING = {
    "db/Case.txt": b"upper",
    "db/case.txt": b"lower",
}
_COLLIDING = {
    "db/a:b.txt": b"first",
    "db/a?b.txt": b"second",
    **_CASE_COLLIDING,
}
_LEVELDB = {
    "db/MANIFEST-000001": b"\x00" * 16,
    "db/CURRENT": b"MANIFEST-000001\n",
}
_MEMBERS = {**_LEVELDB, **_ESCAPING, **_COLLIDING}


def _zip(path: Path, members: dict[str, bytes]) -> Path:
    """Member names stored exactly as given: ZipInfo turns `\\` into `/` on
    Windows, so the name is set after it."""
    with zipfile.ZipFile(path, "w") as zf:
        for name, data in members.items():
            info = zipfile.ZipInfo("placeholder")
            info.filename = name
            zf.writestr(info, data)
    return path


def _tar(path: Path, members: dict[str, bytes]) -> Path:
    with tarfile.open(path, "w") as tf:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return path


def _7z(path: Path, members: dict[str, bytes]) -> Path:
    py7zr = pytest.importorskip("py7zr")
    with py7zr.SevenZipFile(path, "w") as zf:
        for name, data in members.items():
            zf.writestr(data, name)
    return path


_BUILDERS = {"zip": _zip, "tar": _tar, "7z": _7z}


@pytest.fixture(params=sorted(_BUILDERS))
def crafted(request: pytest.FixtureRequest, tmp_path: Path) -> Any:
    """(vfs, the db folder node, the folder the archive sits in, the file
    contents every copy of db must hold)."""
    kind = request.param
    members = dict(_MEMBERS)
    if kind == "7z":
        # py7zr checks each name against the host's path rules, on writing
        # and on reading: ".." is refused everywhere, ":" and "?" on
        # Windows. The 7z case covers what it takes on every platform:
        # names differing only in case.
        members = {**_LEVELDB, **_CASE_COLLIDING}
    archive = _BUILDERS[kind](tmp_path / f"evidence.{kind}", members)
    vfs = open_vfs(str(archive))
    db = next(c for c in vfs.root().children if c.name == "db")
    expected = {data for name, data in members.items() if name not in _LEVELDB}
    yield vfs, db, tmp_path, expected
    vfs.close()


class _Log:
    """Stands in for a window's logger: MainWindow sets up logging itself,
    so pytest's log capture doesn't see its records reliably."""

    def __init__(self) -> None:
        self.lines: list[str] = []

    def warning(self, msg: str, *args: Any) -> None:
        self.lines.append(msg % args)

    error = info = debug = warning


@pytest.fixture
def temp_root(tmp_path: Path) -> Any:
    root = tmp_path / "crush-temp"
    root.mkdir()
    tempdir.configure(root)
    yield root
    tempdir.configure(None)


def _files_outside(base: Path, allowed: Path) -> list[Path]:
    """Every file below *base* that is neither the evidence archive nor
    below *allowed*."""
    allowed = allowed.resolve()
    return sorted(
        p for p in base.rglob("*")
        if p.is_file() and not p.name.startswith("evidence.")
        and allowed not in p.resolve().parents
    )


def _renamed_leaves(expected: set[bytes]) -> set[str]:
    """The member names a copy of db must report as changed: the second of
    each colliding pair, and each sanitized name (when the archive holds
    them)."""
    names = {"case.txt"}
    if b"first" in expected:
        names |= {"a:b.txt", "a?b.txt"}
    return names


def _contents(folder: Path) -> list[bytes]:
    """The bytes of every file below *folder*, without an export's own lists."""
    return sorted(
        p.read_bytes() for p in folder.rglob("*")
        if p.is_file() and not p.name.startswith("crush-export-")
    )


def _node(root: VFSNode, *names: str) -> VFSNode:
    for name in names:
        root = next(c for c in root.children if c.name == name)
    return root


# ---------------------------------------------------------------------------
# HostTree
# ---------------------------------------------------------------------------

class TestHostTree:
    @pytest.mark.parametrize("name", ["..", ".", "", "a/../b", "..\\..\\x", "\\abs", "C:", "D:x"])
    def test_every_name_is_one_component_below_the_root(self, tmp_path: Path, name: str) -> None:
        tree = HostTree(tmp_path)
        path, changed = tree.child(tree.root, name, False)
        assert changed
        assert path.parent == tree.root
        assert path.name not in {"", ".", ".."}
        assert "\\" not in path.name and "/" not in path.name and ":" not in path.name

    def test_names_equal_once_sanitized_are_numbered(self, tmp_path: Path) -> None:
        tree = HostTree(tmp_path)
        first, _ = tree.child(tree.root, "a:b.txt", False)
        second, changed = tree.child(tree.root, "a?b.txt", False)
        assert (first.name, second.name) == ("a_b.txt", "a_b (2).txt")
        assert changed

    def test_names_differing_only_in_case_are_numbered(self, tmp_path: Path) -> None:
        tree = HostTree(tmp_path)
        tree.child(tree.root, "Report.pdf", False)
        second, changed = tree.child(tree.root, "report.pdf", False)
        assert second.name == "report (2).pdf"
        assert changed

    def test_composed_and_decomposed_unicode_are_one_name(self, tmp_path: Path) -> None:
        tree = HostTree(tmp_path)
        tree.child(tree.root, "café", False)
        second, _ = tree.child(tree.root, "café", False)
        assert second.name == "café (2)"

    def test_a_file_name_twice_is_two_files(self, tmp_path: Path) -> None:
        """An archive can hold one member name twice."""
        tree = HostTree(tmp_path)
        first, _ = tree.child(tree.root, "x.txt", False)
        second, _ = tree.child(tree.root, "x.txt", False)
        assert first != second

    def test_a_folder_name_twice_is_one_folder(self, tmp_path: Path) -> None:
        tree = HostTree(tmp_path)
        a, _ = tree.path(["d", "one.txt"])
        b, _ = tree.path(["d", "two.txt"])
        assert a.parent == b.parent == tree.root / "d"

    def test_a_folder_and_a_file_of_one_name_both_get_a_place(self, tmp_path: Path) -> None:
        tree = HostTree(tmp_path)
        file_path, _ = tree.path(["x"])
        below, _ = tree.path(["x", "y"])
        assert below.parent != file_path

    def test_unchanged_names_are_reported_unchanged(self, tmp_path: Path) -> None:
        tree = HostTree(tmp_path)
        path, changed = tree.path(["Library", "Preferences", "com.apple.x.plist"])
        assert not changed
        assert path == tree.root / "Library" / "Preferences" / "com.apple.x.plist"

    def test_a_parent_outside_the_root_is_refused(self, tmp_path: Path) -> None:
        tree = HostTree(tmp_path / "root")
        with pytest.raises(UnsafeHostPathError):
            tree.child(tmp_path, "x", False)


# ---------------------------------------------------------------------------
# Every place that copies evidence to disk, with crafted archives
# ---------------------------------------------------------------------------

def test_copy_tree_stays_below_its_target_and_keeps_every_file(crafted: Any) -> None:
    vfs, db, base, expected = crafted
    target = base / "a" / "b" / "c" / "out"
    renamed: list[tuple[str, Path]] = []
    copy_tree(db, vfs, target, renamed=lambda p, h: renamed.append((p, h)))
    assert _files_outside(base, target) == []
    assert expected <= set(_contents(target))
    # Every collision and every unsafe name is reported (the second of each
    # colliding pair, and each sanitized name).
    assert {p.rsplit("/", 1)[1] for p, _ in renamed} >= _renamed_leaves(expected)


def test_leveldb_working_copy_stays_in_the_temp_folder(
    crafted: Any, temp_root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from crush.parsers.leveldb_parser import LeveldbParser

    vfs, db, base, expected = crafted
    seen: dict[str, list[bytes]] = {}
    real = LeveldbParser._parse_tmp

    def capture(self: LeveldbParser, node: VFSNode, vfs: VFS, tmp_dir: Path) -> Any:
        seen["copied"] = _contents(tmp_dir)
        return real(self, node, vfs, tmp_dir)

    monkeypatch.setattr(LeveldbParser, "_parse_tmp", capture)
    parser = LeveldbParser()
    assert parser.can_parse_dir(db, vfs)
    try:
        parser.parse(db, vfs)
    except Exception:
        pass  # the crafted MANIFEST is no real one; only the copy matters here
    assert _files_outside(base, temp_root) == []
    assert expected <= set(seen["copied"])


def test_unified_log_extract_stays_below_its_target(crafted: Any) -> None:
    from crush.parsers.unified_log_parser import _export_dir_to_real_fs

    vfs, db, base, expected = crafted
    target = base / "a" / "b" / "c" / "logarchive"
    _export_dir_to_real_fs(db, vfs, target)
    assert _files_outside(base, target) == []
    assert expected <= set(_contents(target))


def test_unified_log_single_file_source_stays_in_its_temp_folder(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The tracev3 handed to the converter is named after the evidence,
    in a folder of its own -- not on the converter's output.csv."""
    from crush.parsers import unified_log_parser as ulp

    archive = _zip(tmp_path / "evidence.zip", {"../../output.csv": b"tracev3 bytes"})
    vfs = open_vfs(str(archive))
    try:
        node = _node(vfs.root(), "..", "..", "output.csv")
        binary = tmp_path / "fake-binary"
        binary.write_bytes(b"")
        commands: list[list[str]] = []

        def run(self: Any, cmd: list[str]) -> tuple[int, bytes]:
            commands.append(cmd)
            return 1, b"stub"

        monkeypatch.setattr(ulp.UnifiedLogConverter, "_select_binary", lambda self: binary)
        monkeypatch.setattr(ulp.UnifiedLogConverter, "_run_binary", run)
        temp = tmp_path / "temp"
        temp.mkdir()
        converter = ulp.UnifiedLogConverter(temp_dir=str(temp))
        with pytest.raises(RuntimeError):
            list(converter.stream_entries(node, vfs))
        cmd = commands[0]
        source = Path(cmd[cmd.index("-i") + 1])
        output = Path(cmd[cmd.index("-o") + 1])
        assert source != output
        assert source.parent.name == "source"
        assert temp.resolve() in source.resolve().parents
    finally:
        vfs.close()


def test_mmkv_working_copy_name_is_one_component(
    tmp_path: Path, temp_root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A name with backslashes, which Windows would take as a path. Built
    as a TAR: zipfile turns "\\" into "/" when it reads a member on
    Windows, tarfile keeps the name as stored on every platform."""
    from crush.parsers import mmkv_parser

    archive = _tar(tmp_path / "evidence.tar", {"back\\..\\..\\store": b"\x00" * 16})
    vfs = open_vfs(str(archive))
    paths: list[str] = []

    def read_entries(path: str, **_kw: Any) -> list[Any]:
        paths.append(path)
        return []

    monkeypatch.setattr(mmkv_parser, "read_entries", read_entries)
    try:
        node = _node(vfs.root(), "back\\..\\..\\store")
        try:
            mmkv_parser.MMKVParser().parse(node, vfs)
        except Exception:
            pass  # only where the copy went matters here
    finally:
        vfs.close()
    assert paths, "the working copy was never written"
    copy = Path(paths[0])
    assert "\\" not in copy.name and copy.name not in {"", ".", ".."}
    assert temp_root.resolve() in copy.resolve().parents


def test_external_tool_copies_stay_below_their_target(
    crafted: Any, temp_root: Path, qapp: Any, widgets: Any
) -> None:
    from crush.ui.main_window import MainWindow

    vfs, db, base, expected = crafted
    win = widgets(MainWindow())
    log = win._logger = _Log()
    whole = win._materialize_directory_node_for_external(db, vfs)
    matching = win._materialize_matching_files_for_external(db, vfs, ["ESC_*", "*.txt"])
    assert whole is not None and matching is not None
    assert _files_outside(base, temp_root) == []
    assert expected <= set(_contents(whole[0]))
    # Every member the patterns match: all but the one named "C:".
    assert expected - {b"drive"} <= set(_contents(matching[0]))
    changed = [line for line in log.lines if "Copy for an external tool: path changed" in line]
    for leaf in _renamed_leaves(expected):
        assert any(f"/{leaf} -> " in line for line in changed)


def test_biome_copy_for_peach_stays_below_its_target(
    tmp_path: Path, temp_root: Path, qapp: Any, widgets: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    from crush.ui.main_window import MainWindow

    archive = _zip(tmp_path / "evidence.zip", {
        "biome/streams/../../../../ESC_up.txt": b"up",
        "biome/streams/S/local/a:b": b"first",
        "biome/streams/S/local/a?b": b"second",
    })
    vfs = open_vfs(str(archive))
    captured: dict[str, Any] = {}
    monkeypatch.setattr(
        peach_launcher, "launch_peach",
        lambda sources, *, cleanup_dirs, override_path="": captured.update(sources=list(sources)),
    )
    try:
        root = _node(vfs.root(), "biome")
        selected = []

        def files(node: VFSNode) -> None:
            for child in node.children:
                if child.is_dir:
                    files(child)
                else:
                    selected.append(child)

        files(root)
        win = widgets(MainWindow())
        win._send_biome_to_peach(root, vfs, selected)
    finally:
        vfs.close()
    assert _files_outside(tmp_path, temp_root) == []
    assert set(_contents(captured["sources"][0])) == {b"up", b"first", b"second"}


# ---------------------------------------------------------------------------
# Folder export (QUAL-02): colliding names are numbered and listed
# ---------------------------------------------------------------------------

def test_folder_export_keeps_every_file_and_lists_the_renames(crafted: Any, qapp: Any) -> None:
    from crush.ui.main_window import _ExportWorker

    vfs, db, base, expected = crafted
    out = base / "export"
    out.mkdir()
    worker = _ExportWorker(vfs, db, str(out), integrity=True)
    done: list[tuple[str, int]] = []
    worker.finished.connect(lambda path, n: done.append((path, n)))
    worker._run()
    assert done and done[0][1] == 0
    target = Path(done[0][0])
    assert _files_outside(base, out) == []
    assert expected <= set(_contents(target))
    renames = (target / "crush-export-renames.txt").read_text(encoding="utf-8")
    if b"first" in expected:
        assert "a_b (2).txt\tnumbered, windows-safe" in renames
    assert "case (2).txt\tnumbered" in renames
    hashes = (target / "crush-export-hashes.txt").read_text(encoding="utf-8").splitlines()
    rel_paths = [line.split("  ", 2)[2] for line in hashes if not line.startswith("#")]
    assert len(rel_paths) == len(set(rel_paths))


def test_multi_export_numbers_colliding_paths(tmp_path: Path, qapp: Any) -> None:
    from crush.ui.main_window import _ExportMultiWorker

    archive = _zip(tmp_path / "evidence.zip", {
        "d/a:b.txt": b"first", "d/a?b.txt": b"second", "D/x.txt": b"other folder",
    })
    vfs = open_vfs(str(archive))
    try:
        entries = []
        for folder in vfs.root().children:
            for child in folder.children:
                entries.append((child, vfs, f"{folder.name}/{child.name}"))
        out = tmp_path / "export"
        out.mkdir()
        worker = _ExportMultiWorker(entries, str(out), integrity=False, filter_text="")
        done: list[tuple[str, int]] = []
        worker.finished.connect(lambda path, n: done.append((path, n)))
        worker._run()
    finally:
        vfs.close()
    root = Path(done[0][0])
    assert set(_contents(root)) == {b"first", b"second", b"other folder"}
    renames = (root / "crush-export-renames.txt").read_text(encoding="utf-8")
    assert "d/a?b.txt\t->\t" in renames and "D/x.txt\t->\t" in renames


# ---------------------------------------------------------------------------
# Save dialogs that suggest an evidence name
# ---------------------------------------------------------------------------

def test_pdf_attachment_save_dialog_suggests_one_file_name(
    qapp: Any, widgets: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    from crush.viewers import pdf_viewer

    suggested: list[str] = []

    def save_dialog(_parent: Any, _title: str, name: str, _filter: str) -> tuple[str, str]:
        suggested.append(name)
        return "", ""

    monkeypatch.setattr(pdf_viewer.QFileDialog, "getSaveFileName", save_dialog)
    view = widgets(pdf_viewer._PdfAttachmentsView([("../../C:\\evil.exe", b"x")]))
    view._export(0)
    assert len(suggested) == 1
    assert not any(ch in suggested[0] for ch in "/\\:")
    assert suggested[0].endswith("evil.exe")
