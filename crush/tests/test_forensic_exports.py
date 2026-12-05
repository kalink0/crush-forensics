# SPDX-License-Identifier: Apache-2.0
"""Forensic checks of what Crush writes out of the evidence: the folder
export, the ZIP export and the Table Viewer's CSV export. The evidence stays
as it was, nothing is written beside it or outside the chosen target, every
selected file or row is in the export (or listed as not exported), and the
same export twice gives the same lists."""
from __future__ import annotations

import csv
import hashlib
import sqlite3
from pathlib import Path
from typing import Any

import pytest

import crush.viewers.table_viewer as tv_module
from crush.core.vfs import DirectoryVFS
from crush.parsers.sqlite_parser import SQLiteParser
from crush.ui.main_window import _ExportWorker, _ExportZipWorker, _zip_item
from crush.viewers.table_viewer import TableViewer

_FILES = {"a.txt": b"alpha", "sub/b.bin": bytes(range(256)) * 4, "sub/deeper/c.txt": b"gamma"}


def _evidence(tmp_path: Path) -> Path:
    src = tmp_path / "evidence"
    for rel, data in _FILES.items():
        path = src / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    return src


def _snapshot(root: Path) -> dict[str, tuple[bytes, int]]:
    """Every file under *root*: its bytes and modification time."""
    return {
        str(p.relative_to(root)): (p.read_bytes(), p.stat().st_mtime_ns)
        for p in sorted(root.rglob("*")) if p.is_file()
    }


def _names(root: Path) -> set[str]:
    return {str(p.relative_to(root)) for p in root.rglob("*")}


def _folder_export(src: Path, dest: Path) -> Path:
    dest.mkdir(parents=True, exist_ok=True)
    vfs = DirectoryVFS(src)
    worker = _ExportWorker(vfs, vfs.root(), str(dest), True)
    worker._run()
    worker.deleteLater()
    return dest / src.name


def _zip_export(src: Path, out: Path) -> None:
    out.parent.mkdir(parents=True, exist_ok=True)
    vfs = DirectoryVFS(src)
    _ExportZipWorker([_zip_item(vfs.root(), vfs)], str(out), "new", True).run()  # type: ignore[arg-type]


def _known_hash_lines() -> set[str]:
    return {
        f"{hashlib.sha256(data).hexdigest()}  {len(data)}  {rel}" for rel, data in _FILES.items()
    }


# -- folder export -------------------------------------------------------------------------


@pytest.mark.forensic(
    category="Source Immutability", subject="Folder export",
    desc="Exporting a folder leaves every evidence file's bytes and modification time unchanged",
)
def test_folder_export_does_not_modify_source(qapp: Any, tmp_path: Path) -> None:
    src = _evidence(tmp_path)
    before = _snapshot(src)
    _folder_export(src, tmp_path / "out")
    assert _snapshot(src) == before


@pytest.mark.forensic(
    category="No Side Effects", subject="Folder export",
    desc="A folder export writes only into the chosen folder: nothing beside the evidence",
)
def test_folder_export_writes_only_into_the_target(qapp: Any, tmp_path: Path) -> None:
    src = _evidence(tmp_path)
    before = _names(tmp_path)
    _folder_export(src, tmp_path / "out")
    assert {n for n in _names(tmp_path) - before if not n.startswith("out")} == set()


@pytest.mark.forensic(
    category="Known-output Verification", subject="Folder export",
    desc="The hash list of a folder export holds each file's known SHA-256, size and path",
)
def test_folder_export_hash_list_is_known(qapp: Any, tmp_path: Path) -> None:
    root = _folder_export(_evidence(tmp_path), tmp_path / "out")
    lines = set((root / "crush-export-hashes.txt").read_text(encoding="utf-8").splitlines())
    assert lines == _known_hash_lines()


@pytest.mark.forensic(
    category="Completeness", subject="Folder export",
    desc="Every file of the exported folder is in the export with its exact bytes",
)
def test_folder_export_is_complete(qapp: Any, tmp_path: Path) -> None:
    root = _folder_export(_evidence(tmp_path), tmp_path / "out")
    for rel, data in _FILES.items():
        assert (root / rel).read_bytes() == data


@pytest.mark.forensic(
    category="Reproducibility", subject="Folder export",
    desc="Exporting the same folder twice gives the same hash list and evidence times list",
)
def test_folder_export_is_reproducible(qapp: Any, tmp_path: Path) -> None:
    src = _evidence(tmp_path)
    first = _folder_export(src, tmp_path / "out1")
    second = _folder_export(src, tmp_path / "out2")
    for name in ("crush-export-hashes.txt", "crush-export-evidence-times.txt"):
        assert (first / name).read_text(encoding="utf-8") == (second / name).read_text(
            encoding="utf-8"
        )


# -- ZIP export ----------------------------------------------------------------------------


@pytest.mark.forensic(
    category="Source Immutability", subject="ZIP export",
    desc="Exporting into a ZIP archive leaves every evidence file's bytes and modification time unchanged",
)
def test_zip_export_does_not_modify_source(qapp: Any, tmp_path: Path) -> None:
    src = _evidence(tmp_path)
    before = _snapshot(src)
    _zip_export(src, tmp_path / "out" / "x.zip")
    assert _snapshot(src) == before


@pytest.mark.forensic(
    category="No Side Effects", subject="ZIP export",
    desc="A ZIP export writes only the archive and its lists into the chosen folder",
)
def test_zip_export_writes_only_into_the_target(qapp: Any, tmp_path: Path) -> None:
    src = _evidence(tmp_path)
    before = _names(tmp_path)
    _zip_export(src, tmp_path / "out" / "x.zip")
    assert {n for n in _names(tmp_path) - before if not n.startswith("out")} == set()


@pytest.mark.forensic(
    category="Completeness", subject="ZIP export",
    desc="Every file of the exported folder is in the archive with its exact bytes",
)
def test_zip_export_is_complete(qapp: Any, tmp_path: Path) -> None:
    import zipfile

    out = tmp_path / "out" / "x.zip"
    _zip_export(_evidence(tmp_path), out)
    with zipfile.ZipFile(out) as zf:
        for rel, data in _FILES.items():
            assert zf.read(f"evidence/{rel}") == data


@pytest.mark.forensic(
    category="Reproducibility", subject="ZIP export",
    desc="Exporting the same folder twice into a ZIP archive gives the same entry hashes",
)
def test_zip_export_is_reproducible(qapp: Any, tmp_path: Path) -> None:
    src = _evidence(tmp_path)
    lists = []
    for n in (1, 2):
        out = tmp_path / f"out{n}" / "x.zip"
        _zip_export(src, out)
        text = out.with_name("x.zip.crush-export-hashes.txt").read_text(encoding="utf-8")
        # The entries' lines; the archive's own hash depends on the time it was written.
        lists.append(sorted(ln for ln in text.splitlines() if ln.endswith(tuple(_FILES))))
    assert lists[0] == lists[1]
    assert {ln.replace("evidence/", "") for ln in lists[0]} == _known_hash_lines()


# -- Table CSV export ----------------------------------------------------------------------


def _db(tmp_path: Path, rows: int) -> Path:
    src = tmp_path / "evidence"
    src.mkdir()
    path = src / "app.db"
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT, b BLOB)")
    conn.executemany(
        "INSERT INTO t VALUES (?, ?, ?)", [(i, f"value {i}", bytes([i % 256]) * 3) for i in range(rows)]
    )
    conn.commit()
    conn.close()
    return path


def _csv_export(widgets: Any, db: Path, out: Path, monkeypatch: pytest.MonkeyPatch) -> list[list[str]]:
    vfs = DirectoryVFS(db.parent)
    node = next(c for c in vfs.root().children if c.name == db.name)
    tv: TableViewer = widgets(TableViewer(SQLiteParser().parse(node, vfs).data, source_name=db.name))
    tv._load_table("t")
    monkeypatch.setattr(tv_module.QFileDialog, "getSaveFileName", lambda *a, **k: (str(out), ""))
    monkeypatch.setattr(tv_module.QMessageBox, "information", lambda *a, **k: None)
    tv._export_csv()
    with out.open(encoding="utf-8", newline="") as f:
        return list(csv.reader(f))


@pytest.mark.forensic(
    category="Source Immutability", subject="Table CSV export",
    desc="Exporting every row of a table leaves the database file unchanged",
)
def test_csv_export_does_not_modify_source(
    qapp: Any, widgets: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = _db(tmp_path, 30)
    before = _snapshot(db.parent)
    monkeypatch.setattr("crush.parsers.sqlite_parser._ROW_LIMIT", 10)
    _csv_export(widgets, db, tmp_path / "out.csv", monkeypatch)
    assert _snapshot(db.parent) == before


@pytest.mark.forensic(
    category="Completeness", subject="Table CSV export",
    desc="A table the grid shows only the first rows of is exported with every row and complete BLOBs",
)
def test_csv_export_is_complete(
    qapp: Any, widgets: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import base64

    db = _db(tmp_path, 30)
    monkeypatch.setattr("crush.parsers.sqlite_parser._ROW_LIMIT", 10)
    rows = _csv_export(widgets, db, tmp_path / "out.csv", monkeypatch)
    assert len(rows) == 31
    assert rows[-1][1:] == ["29", "value 29", base64.b64encode(bytes([29]) * 3).decode()]


@pytest.mark.forensic(
    category="Reproducibility", subject="Table CSV export",
    desc="Exporting the same table twice gives the same CSV",
)
def test_csv_export_is_reproducible(
    qapp: Any, widgets: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = _db(tmp_path, 30)
    monkeypatch.setattr("crush.parsers.sqlite_parser._ROW_LIMIT", 10)
    first = _csv_export(widgets, db, tmp_path / "out1.csv", monkeypatch)
    second = _csv_export(widgets, db, tmp_path / "out2.csv", monkeypatch)
    assert first == second
