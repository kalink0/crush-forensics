# SPDX-License-Identifier: Apache-2.0
"""The evidence times list an export writes in integrity mode
(crush-export-evidence-times.txt): every time the evidence stores for each
exported file, its zone and where it is stored; a kind not stored is named."""
from __future__ import annotations

import os
import zipfile
from pathlib import Path
from typing import Any

from crush.core.export_times import EVIDENCE_TIMES_FILE
from crush.core.vfs import DirectoryVFS, ZipVFS
from crush.ui.main_window import _ExportMultiWorker, _ExportWorker, _ExportZipWorker, _zip_item

_MTIME = 1_600_000_000  # 2020-09-13 12:26:40 UTC


def _source(tmp_path: Path) -> DirectoryVFS:
    src = tmp_path / "case"
    src.mkdir()
    (src / "a.txt").write_bytes(b"alpha")
    os.utime(src / "a.txt", (_MTIME, _MTIME))
    return DirectoryVFS(src)


def _lines(path: Path) -> list[str]:
    return path.read_text(encoding="utf-8").splitlines()


def test_folder_export_lists_the_evidence_times(qapp: Any, tmp_path: Path) -> None:
    vfs = _source(tmp_path)
    dest = tmp_path / "out"
    dest.mkdir()
    worker = _ExportWorker(vfs, vfs.root(), str(dest), True)
    worker._run()
    worker.deleteLater()

    lines = _lines(dest / "case" / EVIDENCE_TIMES_FILE)
    assert "# exported path\tkind\tvalue\tzone\tsource\tnote" in lines
    assert any(ln.startswith("a.txt\tModified\t2020-09-13 12:26:40\tUTC\t") for ln in lines)
    kinds = [ln.split("\t")[1] for ln in lines if ln.startswith("a.txt\t")]
    assert {"Modified", "Accessed", "Changed", "Birth"} <= set(kinds)


def test_no_list_without_integrity_mode(qapp: Any, tmp_path: Path) -> None:
    vfs = _source(tmp_path)
    dest = tmp_path / "out"
    dest.mkdir()
    worker = _ExportWorker(vfs, vfs.root(), str(dest), False)
    worker._run()
    worker.deleteLater()
    assert not (dest / "case" / EVIDENCE_TIMES_FILE).exists()


def test_filtered_export_lists_the_evidence_times(qapp: Any, tmp_path: Path) -> None:
    vfs = _source(tmp_path)
    node = next(c for c in vfs.root().children if c.name == "a.txt")
    dest = tmp_path / "out"
    dest.mkdir()
    worker = _ExportMultiWorker([(node, vfs, "/a.txt")], str(dest), True, "a")
    worker._run()
    worker.deleteLater()

    (export_root,) = list(dest.iterdir())
    lines = _lines(export_root / EVIDENCE_TIMES_FILE)
    assert "# filter: a" in lines
    assert any(ln.startswith("a.txt\tModified\t2020-09-13 12:26:40\tUTC\t") for ln in lines)


def test_zip_export_lists_a_reading_with_no_zone_and_kinds_not_stored(
    qapp: Any, tmp_path: Path
) -> None:
    # The evidence is a ZIP: its member's DOS time is a reading with no zone,
    # and the member stores no other kind of time.
    evidence = tmp_path / "evidence.zip"
    with zipfile.ZipFile(evidence, "w") as zf:
        zf.writestr(zipfile.ZipInfo("m.txt", date_time=(2021, 5, 6, 7, 8, 10)), b"member")
    vfs = ZipVFS(str(evidence))
    node = next(c for c in vfs.root().children if c.name == "m.txt")
    out = tmp_path / "out" / "out.zip"
    out.parent.mkdir()
    worker = _ExportZipWorker([_zip_item(node, vfs)], str(out), "new", True)  # type: ignore[arg-type]
    worker.run()

    lines = _lines(out.with_name("out.zip.crush-export-evidence-times.txt"))
    member = [ln.split("\t") for ln in lines if ln.startswith("m.txt\t")]
    assert ["m.txt", "Modified", "2021-05-06 07:08:10", "as stored, no time zone"] in [
        fields[:4] for fields in member
    ]
    assert ["m.txt", "Birth", "not recorded", "", "", ""] in member
