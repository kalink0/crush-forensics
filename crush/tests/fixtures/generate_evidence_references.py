# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Dev-only: makes the evidence-reference fixtures (see
evidence_references_README.md). Not run by the tests.

    python generate_evidence_references.py OUT_DIR

writes OUT_DIR/ufd_references/ (a .ufd and a .ufdx naming files inside and
outside their folder) and OUT_DIR/itunes_backup_zip_duplicates.zip (an
iTunes backup in a ZIP holding one stored file twice and members whose
names change on the host). ZIP entries carry a fixed time, so the output is
the same on every run.
"""
from __future__ import annotations

import hashlib
import plistlib
import sqlite3
import sys
import tempfile
import warnings
import zipfile
from pathlib import Path

_TIME = (2026, 12, 31, 12, 0, 0)


def _write_zip(path: Path, members: list[tuple[str, bytes]]) -> None:
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")  # duplicate names are wanted here
        with zipfile.ZipFile(path, "w") as zf:
            for name, data in members:
                zf.writestr(zipfile.ZipInfo(name, _TIME), data)


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest().upper()


def _crlf(lines: list[str]) -> bytes:
    return ("\r\n".join(lines) + "\r\n").encode("ascii")


def _inner_ufd(report_sha: str) -> bytes:
    return _crlf([
        "[General]", "UfdVer=1.2", "", "[Dumps]", "FileDump=EXTRACTION_FFS.zip", "",
        "[FileDump]", "Type=ZIPfolder", "ZIPLogicalPath=Dump", "",
        "[SHA256]", f"report.txt={report_sha}",
    ])


def ufd_references(out: Path) -> None:
    root = out / "ufd_references"
    outside, case = root / "outside", root / "case"
    sub = case / "sub"
    for folder in (outside, sub):
        folder.mkdir(parents=True, exist_ok=True)
    _write_zip(outside / "EXTRACTION_FFS.zip", [("Dump/note.txt", b"outside the case folder")])
    _write_zip(sub / "EXTRACTION_FFS.zip", [("Dump/note.txt", b"inside the case folder")])
    (outside / "report.txt").write_bytes(b"outside the case folder\n")
    (sub / "report.txt").write_bytes(b"inside the case folder\n")
    out_sha, in_sha = _sha256(outside / "report.txt"), _sha256(sub / "report.txt")
    (outside / "outside.ufd").write_bytes(_inner_ufd(out_sha))
    (sub / "inner.ufd").write_bytes(_inner_ufd(in_sha))

    dumps = {
        "DotDot": r"..\outside\EXTRACTION_FFS.zip",
        "Rooted": r"\outside\EXTRACTION_FFS.zip",
        "Posix": "/outside/EXTRACTION_FFS.zip",
        "Drive": r"C:\Cases\EXTRACTION_FFS.zip",
        "DriveRelative": "C:EXTRACTION_FFS.zip",
        "Unc": r"\\server\share\EXTRACTION_FFS.zip",
        "DotSub": r".\sub\EXTRACTION_FFS.zip",
        "Sub": r"sub\EXTRACTION_FFS.zip",
    }
    lines = ["[General]", "UfdVer=1.2", "", "[Dumps]"]
    lines += [f"{key}={ref}" for key, ref in dumps.items()]
    for key in dumps:
        lines += ["", f"[{key}]", "Type=ZIPfolder", "ZIPLogicalPath=Dump"]
    lines += [
        "", "[SHA256]",
        rf"..\outside\report.txt={out_sha}",
        rf"\outside\report.txt={out_sha}",
        rf"C:\Cases\report.txt={out_sha}",
        rf"\\server\share\report.txt={out_sha}",
        rf"sub\report.txt={in_sha}",
        rf".\sub\report.txt={in_sha}",
    ]
    (case / "references.ufd").write_bytes(_crlf(lines))

    paths = [
        ("Logical", r"..\outside\outside.ufd"),
        ("Logical", r"C:\Cases\outside\outside.ufd"),
        ("Logical", r"\\server\share\outside\outside.ufd"),
        ("Logical", "/outside/outside.ufd"),
        ("FileSystemDump", r"sub\inner.ufd"),
        ("FileSystemDump", r".\sub\inner.ufd"),
    ]
    (case / "references.ufdx").write_bytes(_crlf([
        '<?xml version="1.0"?>',
        '<EvidenceCollection EvidenceID="0f1e2d3c">',
        '  <DeviceInfo Vendor="Google" Model="Pixel 7a" />',
        "  <Extractions>",
        *(f'    <Extraction TransferType="{kind}" Path="{path}" />' for kind, path in paths),
        "  </Extractions>",
        "</EvidenceCollection>",
    ]))


FILE_IDS = {
    "dup": "aa" + "1" * 38,
    "rewritten": "bb" + "2" * 38,
    "plain": "cc" + "3" * 38,
    "dotdot": "dd" + "4" * 38,
}


def itunes_backup_zip(out: Path) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        db = Path(tmp) / "Manifest.db"
        conn = sqlite3.connect(db)
        conn.execute("CREATE TABLE Files (fileID TEXT PRIMARY KEY, domain TEXT, "
                     "relativePath TEXT, flags INTEGER, file BLOB)")
        for name, file_id in FILE_IDS.items():
            conn.execute("INSERT INTO Files VALUES (?, ?, ?, ?, ?)",
                         (file_id, "HomeDomain", f"Library/{name}.txt", 1, b""))
        conn.commit()
        conn.close()
        manifest = db.read_bytes()
    _write_zip(out / "itunes_backup_zip_duplicates.zip", [
        ("backup/Manifest.db", manifest),
        ("backup/Info.plist", plistlib.dumps({"Product Name": "iPhone"})),
        ("backup/Manifest.plist", plistlib.dumps({"IsEncrypted": False})),
        ("backup/Status.plist", plistlib.dumps({"SnapshotState": "finished"})),
        ("backup/Status.plist", plistlib.dumps({"SnapshotState": "second copy"})),
        (f"backup/aa/{FILE_IDS['dup']}", b"first copy"),
        (f"backup/aa/{FILE_IDS['dup']}", b"second copy"),
        (f"backup/bb/{FILE_IDS['rewritten']}.", b"trailing dot"),
        (f"backup/cc/{FILE_IDS['plain']}", b"plain"),
        (f"backup/../dd/{FILE_IDS['dotdot']}", b"dot dot"),
    ])


if __name__ == "__main__":
    target = Path(sys.argv[1])
    ufd_references(target)
    itunes_backup_zip(target)
