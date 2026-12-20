# SPDX-License-Identifier: Apache-2.0
"""Copies handed to external tools (crush/core/handover.py and
MainWindow._hand_over): sized first for the temp-space check, hashed in the
same pass in integrity mode, logged, and gone again on cancel or failure."""
from __future__ import annotations

import hashlib
import logging
from pathlib import Path
from typing import Any
import zipfile

import pytest

from crush.core import handover
from crush.core.handover import HandoverJob, copy_jobs, needed_bytes
from crush.core.load_phase import LoadCancelled
from crush.core.vfs import VFSNode, ZipVFS
from crush.core.vfs_stream import CopyCancelledError
from crush.ui import extract_dialog
from crush.ui.main_window import MainWindow

_FILES = {
    "private/var/mobile/Library/FrontBoard/applicationState.db": b"DBDATA",
    "private/var/mobile/Library/FrontBoard/applicationState.db-wal": b"WAL",
    "private/var/mobile/Media/DCIM/IMG_0001.jpg": b"irrelevant photo data",
    "private/var/db/diagnostics/Persist/0000.tracev3": b"trace",
    "private/var/db/diagnostics/Special/0001.tracev3": b"special",
    "private/var/db/uuidtext/AB/CDEF": b"uuid",
}


@pytest.fixture
def zip_vfs(tmp_path: Path) -> ZipVFS:
    path = tmp_path / "evidence.zip"
    with zipfile.ZipFile(path, "w") as zf:
        for name, data in _FILES.items():
            zf.writestr(name, data)
    return ZipVFS(path)


def _find(vfs: ZipVFS, path: str) -> VFSNode:
    node = vfs.root()
    for part in path.split("/"):
        node = next(c for c in node.children if c.name == part)
    return node


def _db_only(node: VFSNode) -> bool:
    return node.name.startswith("applicationState.db")


# -- Core ----------------------------------------------------------------------


def test_needed_bytes_counts_only_what_is_copied(zip_vfs: ZipVFS) -> None:
    root = _find(zip_vfs, "private")
    assert needed_bytes([HandoverJob(root, zip_vfs)]) == sum(len(d) for d in _FILES.values())
    assert needed_bytes([HandoverJob(root, zip_vfs, include=_db_only)]) == len(b"DBDATA") + len(b"WAL")


def test_needed_bytes_stops_its_walk_when_cancelled(zip_vfs: ZipVFS) -> None:
    root = _find(zip_vfs, "private")
    with pytest.raises(CopyCancelledError):
        needed_bytes([HandoverJob(root, zip_vfs, include=_db_only)], cancelled=lambda: True)
    # A whole folder is sized from the VFS's listing: nothing to walk or stop.
    assert needed_bytes([HandoverJob(root, zip_vfs)], cancelled=lambda: True) > 0


def test_copy_jobs_hashes_in_the_same_pass(zip_vfs: ZipVFS, tmp_path: Path) -> None:
    jobs = [
        HandoverJob(_find(zip_vfs, "private/var/db/diagnostics"), zip_vfs, "diagnostics"),
        HandoverJob(_find(zip_vfs, "private/var/db/uuidtext"), zip_vfs, "uuidtext"),
    ]
    files = copy_jobs(jobs, tmp_path / "out", hash_files=True)
    by_host = {f.host_path.relative_to(tmp_path / "out").as_posix(): f for f in files}
    assert set(by_host) == {
        "diagnostics/Persist/0000.tracev3", "diagnostics/Special/0001.tracev3", "uuidtext/AB/CDEF",
    }
    trace = by_host["diagnostics/Persist/0000.tracev3"]
    assert trace.sha256 == hashlib.sha256(b"trace").hexdigest()
    assert trace.size == 5 and trace.node.path.endswith("0000.tracev3")
    assert trace.host_path.read_bytes() == b"trace"


def test_copy_jobs_without_hashing(zip_vfs: ZipVFS, tmp_path: Path) -> None:
    files = copy_jobs([HandoverJob(_find(zip_vfs, "private"), zip_vfs, include=_db_only)], tmp_path)
    assert {f.sha256 for f in files} == {None}
    assert (tmp_path / "var/mobile/Library/FrontBoard/applicationState.db-wal").read_bytes() == b"WAL"


def test_copy_jobs_stays_in_its_folder(zip_vfs: ZipVFS, tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="leaves the hand-off folder"):
        copy_jobs([HandoverJob(_find(zip_vfs, "private"), zip_vfs, "../outside")], tmp_path)


def test_copy_jobs_stops_when_cancelled(zip_vfs: ZipVFS, tmp_path: Path) -> None:
    with pytest.raises(CopyCancelledError):
        copy_jobs([HandoverJob(_find(zip_vfs, "private"), zip_vfs)], tmp_path, cancelled=lambda: True)


# -- MainWindow ----------------------------------------------------------------


@pytest.fixture
def win(qapp: Any) -> Any:
    window = MainWindow()
    yield window
    window.close()


def test_run_analyzer_copy_checks_space_and_records_hashes(
    win: Any, zip_vfs: ZipVFS, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture,
) -> None:
    asked: list[int] = []

    def _space(parent: Any, settings: Any, needed: int, what: str) -> bool:
        asked.append(needed)
        return True

    monkeypatch.setattr(extract_dialog, "confirm_temp_space", _space)
    win.session.integrity_mode = True
    with caplog.at_level(logging.INFO):
        resolved = win._materialize_matching_files_for_external(
            _find(zip_vfs, "private"), zip_vfs, ["applicationState.db*"]
        )
    assert resolved is not None
    root, cleanup = resolved
    try:
        assert asked == [len(b"DBDATA") + len(b"WAL")]  # the space check saw what is copied
        assert sorted(p.name for p in root.rglob("*") if p.is_file()) == [
            "applicationState.db", "applicationState.db-wal",
        ]
        db = _find(zip_vfs, "private/var/mobile/Library/FrontBoard/applicationState.db")
        assert win.session.hashes.get(zip_vfs, db)["sha256"] == [hashlib.sha256(b"DBDATA").digest()]
        assert f"INTEGRITY sha256={hashlib.sha256(b'DBDATA').hexdigest()}" in caplog.text
        assert "Hand-off to Run Analyzer: 2 file(s), 9 B" in caplog.text
    finally:
        assert cleanup is not None
        import shutil
        shutil.rmtree(cleanup, ignore_errors=True)


def test_no_hashes_outside_integrity_mode(win: Any, zip_vfs: ZipVFS) -> None:
    win.session.integrity_mode = False
    resolved = win._materialize_directory_node_for_external(_find(zip_vfs, "private/var/db"), zip_vfs)
    assert resolved is not None
    source, cleanup = resolved
    assert (source / "diagnostics/Persist/0000.tracev3").read_bytes() == b"trace"
    node = _find(zip_vfs, "private/var/db/uuidtext/AB/CDEF")
    assert win.session.hashes.get(zip_vfs, node) == {}
    import shutil
    shutil.rmtree(cleanup, ignore_errors=True)


def _temp_dirs(monkeypatch: pytest.MonkeyPatch) -> list[Path]:
    from crush.core import tempdir

    made: list[Path] = []
    original = tempdir.mkdtemp

    def _tracking(*args: Any, **kwargs: Any) -> Path:
        path = original(*args, **kwargs)
        made.append(Path(path))
        return path

    monkeypatch.setattr(tempdir, "mkdtemp", _tracking)
    return made


def test_refused_space_check_writes_nothing(
    win: Any, zip_vfs: ZipVFS, monkeypatch: pytest.MonkeyPatch,
) -> None:
    made = _temp_dirs(monkeypatch)
    monkeypatch.setattr(extract_dialog, "confirm_temp_space", lambda *a: False)
    assert win._resolve_peach_source(_find(zip_vfs, "private/var/db/diagnostics"), zip_vfs) is None
    assert win._materialize_cancelled
    assert made == []


@pytest.mark.parametrize("raised, cancelled", [
    (OSError(28, "No space left on device"), False),
    (LoadCancelled(), True),
])
def test_failed_or_cancelled_copy_leaves_nothing(
    win: Any, zip_vfs: ZipVFS, monkeypatch: pytest.MonkeyPatch,
    raised: BaseException, cancelled: bool,
) -> None:
    made = _temp_dirs(monkeypatch)

    def _partway(jobs: Any, root: Path, **kwargs: Any) -> list[Any]:
        (root / "partial").write_bytes(b"half")
        raise raised

    monkeypatch.setattr(handover, "copy_jobs", _partway)
    # The iOS diagnostics + uuidtext hand-off once left its folder behind.
    assert win._resolve_peach_source(_find(zip_vfs, "private/var/db/diagnostics"), zip_vfs) is None
    assert win._materialize_cancelled is cancelled
    assert len(made) == 1 and not made[0].exists()


# -- Review of #229 ------------------------------------------------------------


class _Calls:
    """What Send to Peach showed and launched."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        import crush.core.peach_launcher as peach_launcher
        import crush.ui.main_window as main_window

        self.warnings: list[str] = []
        self.launched: list[list[Path]] = []
        monkeypatch.setattr(
            main_window.PlainMessageBox, "warning",
            lambda parent, title, text, *a, **k: self.warnings.append(text),
        )
        monkeypatch.setattr(
            peach_launcher, "launch_peach",
            lambda sources, *, cleanup_dirs, override_path="": self.launched.append(list(sources)),
        )


_LOGS = ("private/var/mobile/Media/DCIM/IMG_0001.jpg",
         "private/var/mobile/Library/FrontBoard/applicationState.db",
         "private/var/mobile/Library/FrontBoard/applicationState.db-wal")


def _cancel_at(monkeypatch: pytest.MonkeyPatch, index: int) -> list[int]:
    """Copy normally, but cancel the hand-off number *index* (0-based)."""
    real = handover.copy_jobs
    calls: list[int] = []

    def _copy(jobs: Any, root: Path, **kwargs: Any) -> Any:
        calls.append(len(calls))
        if len(calls) - 1 == index:
            (root / "partial").write_bytes(b"half")
            raise LoadCancelled()
        return real(jobs, root, **kwargs)

    monkeypatch.setattr(handover, "copy_jobs", _copy)
    return calls


def test_cancelled_single_send_is_not_an_error(
    win: Any, zip_vfs: ZipVFS, monkeypatch: pytest.MonkeyPatch,
) -> None:
    made = _temp_dirs(monkeypatch)
    calls = _Calls(monkeypatch)
    _cancel_at(monkeypatch, 0)
    win._send_to_peach(_find(zip_vfs, _LOGS[0]), zip_vfs)
    assert calls.warnings == [] and calls.launched == []
    assert len(made) == 1 and not made[0].exists()


@pytest.mark.parametrize("cancelled", [0, 1])
def test_cancel_stops_the_whole_batch(
    win: Any, zip_vfs: ZipVFS, monkeypatch: pytest.MonkeyPatch, cancelled: int,
) -> None:
    made = _temp_dirs(monkeypatch)
    calls = _Calls(monkeypatch)
    copies = _cancel_at(monkeypatch, cancelled)
    win._send_to_peach_batch([(_find(zip_vfs, p), zip_vfs) for p in _LOGS])
    assert calls.warnings == [] and calls.launched == []  # nothing sent, nothing reported
    assert len(copies) == cancelled + 1  # the sources after the cancelled one aren't copied
    assert made and not any(d.exists() for d in made)  # the copies made so far are gone


def _unwritable_temp(monkeypatch: pytest.MonkeyPatch, fail: set[int]) -> None:
    """tempdir.mkdtemp fails (read-only or full) on the calls in *fail*."""
    from crush.core import tempdir

    original = tempdir.mkdtemp
    count = [0]

    def _mkdtemp(*args: Any, **kwargs: Any) -> Path:
        count[0] += 1
        if count[0] - 1 in fail:
            raise PermissionError(13, "Permission denied", "temp")
        return original(*args, **kwargs)

    monkeypatch.setattr(tempdir, "mkdtemp", _mkdtemp)


def test_unwritable_temp_dir_is_reported(
    win: Any, zip_vfs: ZipVFS, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture,
) -> None:
    calls = _Calls(monkeypatch)
    _unwritable_temp(monkeypatch, {0})
    with caplog.at_level(logging.ERROR):
        win._send_to_peach(_find(zip_vfs, _LOGS[0]), zip_vfs)
    assert len(calls.warnings) == 1 and "Permission denied" in calls.warnings[0]  # says why
    assert calls.launched == []
    assert not win._materialize_cancelled
    assert "Hand-off to Peach failed" in caplog.text and "Permission denied" in caplog.text


def test_unwritable_temp_dir_does_not_end_the_batch(
    win: Any, zip_vfs: ZipVFS, monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = _Calls(monkeypatch)
    _unwritable_temp(monkeypatch, {0})
    win._send_to_peach_batch([(_find(zip_vfs, p), zip_vfs) for p in _LOGS])
    assert len(calls.launched) == 1 and len(calls.launched[0]) == 2  # the other two are sent
    assert len(calls.warnings) == 1 and f"{_LOGS[0].split('/')[-1]}: " in calls.warnings[0]
    assert "Permission denied" in calls.warnings[0]
    import shutil
    for source in calls.launched[0]:
        shutil.rmtree(source.parent, ignore_errors=True)


def test_hashes_recorded_with_one_panel_refresh(
    win: Any, zip_vfs: ZipVFS, monkeypatch: pytest.MonkeyPatch,
) -> None:
    refreshes: list[int] = []
    monkeypatch.setattr(win._props_panel, "refresh_hashes", lambda: refreshes.append(1))
    win.session.integrity_mode = True
    resolved = win._materialize_directory_node_for_external(_find(zip_vfs, "private"), zip_vfs)
    assert resolved is not None
    for path, data in _FILES.items():
        node = _find(zip_vfs, path)
        assert win.session.hashes.get(zip_vfs, node)["sha256"] == [hashlib.sha256(data).digest()]
    assert len(refreshes) == 1  # once for the hand-off, not once per file
    import shutil
    shutil.rmtree(resolved[1], ignore_errors=True)


# -- Follow-up of #229 ---------------------------------------------------------


def test_whole_folder_is_sized_without_walking_it() -> None:
    """A folder copied whole is sized by its VFS's total_size(); only a job
    that picks files walks the folder."""

    class _Folder:
        is_dir = True
        size = 0

        @property
        def children(self) -> list[Any]:
            raise AssertionError("walked the folder")

    class _VFS:
        def total_size(self, node: Any) -> int:
            return 123

    assert needed_bytes([HandoverJob(_Folder(), _VFS())]) == 123  # type: ignore[arg-type]


def _integrity_lines(caplog: pytest.LogCaptureFixture) -> list[str]:
    return [r.getMessage() for r in caplog.records if r.getMessage().startswith("INTEGRITY")]


def test_file_sent_from_an_archive_is_hashed_once(
    win: Any, zip_vfs: ZipVFS, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture,
) -> None:
    calls = _Calls(monkeypatch)
    win.session.integrity_mode = True
    with caplog.at_level(logging.INFO):
        win._open_node_mode_impl(_find(zip_vfs, _LOGS[1]), zip_vfs, "send_to_peach")
    assert len(calls.launched) == 1
    assert _integrity_lines(caplog) == [
        f"INTEGRITY sha256={hashlib.sha256(b'DBDATA').hexdigest()}  size=6  path={_find(zip_vfs, _LOGS[1]).path}"
    ]
    import shutil
    shutil.rmtree(calls.launched[0][0].parent, ignore_errors=True)


def test_file_sent_from_disk_is_hashed_once(
    win: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture,
) -> None:
    from crush.core.vfs import DirectoryVFS

    folder = tmp_path / "logs"
    folder.mkdir()
    (folder / "system.log").write_bytes(b"line")
    vfs = DirectoryVFS(folder)
    node = next(c for c in vfs.root().children if c.name == "system.log")
    calls = _Calls(monkeypatch)
    win.session.integrity_mode = True
    with caplog.at_level(logging.INFO):
        win._open_node_mode_impl(node, vfs, "send_to_peach")
    assert calls.launched == [[folder / "system.log"]]  # handed over as-is, not copied
    assert _integrity_lines(caplog) == [
        f"INTEGRITY sha256={hashlib.sha256(b'line').hexdigest()}  size=4  path={node.path}"
    ]


def test_biome_send_names_the_selection_and_says_why_it_failed(
    win: Any, zip_vfs: ZipVFS, monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = _Calls(monkeypatch)
    asked: list[str] = []

    def _space(parent: Any, settings: Any, needed: int, what: str) -> bool:
        asked.append(what)
        return True

    monkeypatch.setattr(extract_dialog, "confirm_temp_space", _space)
    _unwritable_temp(monkeypatch, {0})
    root = _find(zip_vfs, "private/var/db")
    selected = [_find(zip_vfs, "private/var/db/diagnostics/Persist/0000.tracev3")]
    win._send_biome_to_peach(root, zip_vfs, selected)
    assert asked == ["1 Biome file(s) from 'db'"]
    assert calls.launched == []
    assert len(calls.warnings) == 1 and "Permission denied" in calls.warnings[0]


def test_run_analyzer_failure_says_why(
    win: Any, zip_vfs: ZipVFS, monkeypatch: pytest.MonkeyPatch,
) -> None:
    import crush.ui.main_window as main_window

    calls = _Calls(monkeypatch)
    _unwritable_temp(monkeypatch, {0})
    monkeypatch.setattr(
        main_window.QInputDialog, "getItem", lambda *a, **k: ("Installed Applications (iOS) (get_installed_apps)", True)
    )
    module = {"id": "get_installed_apps", "name": "x", "paths": ["**/applicationState.db*"]}
    win._run_analyzer_pick_and_run(_find(zip_vfs, "private"), zip_vfs, [module])
    assert len(calls.warnings) == 1 and "Permission denied" in calls.warnings[0]
