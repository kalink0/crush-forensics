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
