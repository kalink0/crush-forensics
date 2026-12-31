# SPDX-License-Identifier: Apache-2.0
"""Files the evidence names on the host stay inside its folder.

A .ufd's dumps and hashes and a .ufdx's extractions that could name a file
outside the folder (a ".." segment, an absolute, drive or UNC path) are not
looked up and say so; an iTunes backup unpacked from a ZIP never shows a
member under another member's path. Fixtures: ufd_references/ and
itunes_backup_zip_duplicates.zip (see evidence_references_README.md).
"""
from __future__ import annotations

from pathlib import Path

import pytest

from crush.core.host_paths import OutsideFolderError, evidence_reference
from crush.core.ufd import UFDVFS, UFDXVFS
from crush.core.vfs import ITunesBackupVFS, VFSNode, open_itunes_backup_from_zip

FIXTURES = Path(__file__).parent / "fixtures"
CASE = FIXTURES / "ufd_references" / "case"


def _outside(ref: str) -> str:
    return (f'The reference "{ref}" isn\'t a path inside the folder of the file that holds it, '
            "so it was not looked up")


def _child(node: VFSNode, *names: str) -> VFSNode:
    for name in names:
        node = next(c for c in node.children if c.name == name)
    return node


def _no_lookup_outside(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Every path is_file() is asked about while the patch is active."""
    asked: list[str] = []
    real = Path.is_file

    def recording(self: Path) -> bool:
        asked.append(str(self))
        return real(self)

    monkeypatch.setattr(Path, "is_file", recording)
    return asked


REFUSED_DUMPS = {
    "DotDot": r"..\outside\EXTRACTION_FFS.zip",
    "Rooted": r"\outside\EXTRACTION_FFS.zip",
    "Posix": "/outside/EXTRACTION_FFS.zip",
    "Drive": r"C:\Cases\EXTRACTION_FFS.zip",
    "DriveRelative": "C:EXTRACTION_FFS.zip",
    "Unc": r"\\server\share\EXTRACTION_FFS.zip",
}


def test_ufd_dump_outside_its_folder_is_not_opened(monkeypatch: pytest.MonkeyPatch) -> None:
    asked = _no_lookup_outside(monkeypatch)
    vfs = UFDVFS(CASE / "references.ufd")
    monkeypatch.undo()
    try:
        root = vfs.root()
        assert [c.name for c in root.children] == [*REFUSED_DUMPS, "DotSub", "Sub"]
        for key, ref in REFUSED_DUMPS.items():
            folder = _child(root, key)
            assert str(folder.status) == _outside(ref)
            assert folder.children == []
        # Both spellings of a subfolder still resolve, to the ZIP inside it.
        for key in ("DotSub", "Sub"):
            assert vfs.read(_child(root, key, "note.txt")) == b"inside the case folder"
        assert not [p for p in asked if "outside" in p or "server" in p or "Cases" in p]
    finally:
        vfs.close()


def test_ufd_hash_outside_its_folder_is_a_failed_check_not_a_missing_file(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    vfs = UFDVFS(CASE / "references.ufd")
    try:
        asked = _no_lookup_outside(monkeypatch)
        result = vfs.verify_acquisition()
        monkeypatch.undo()
        entries = {e["name"]: e for e in result["recorded_files"]}
        for ref in (r"..\outside\report.txt", r"\outside\report.txt",
                    r"C:\Cases\report.txt", r"\\server\share\report.txt"):
            entry = entries[ref]
            assert entry["found"] is False and entry["match"] is False
            assert entry["computed"] is None
            assert str(entry["status"]) == _outside(ref)
        for ref in (r"sub\report.txt", r".\sub\report.txt"):
            entry = entries[ref]
            assert entry["found"] is True and entry["match"] is True
            assert "status" not in entry
        assert result["match"] is False
        assert not [p for p in asked if "outside" in p or "server" in p or "Cases" in p]
    finally:
        vfs.close()


REFUSED_EXTRACTIONS = [
    r"..\outside\outside.ufd",
    r"C:\Cases\outside\outside.ufd",
    r"\\server\share\outside\outside.ufd",
    "/outside/outside.ufd",
]


def test_ufdx_extraction_outside_its_folder_is_not_opened_and_fails_verify(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    asked = _no_lookup_outside(monkeypatch)
    vfs = UFDXVFS(CASE / "references.ufdx")
    monkeypatch.undo()
    try:
        root = vfs.root()
        refused_names = ["outside", "outside (2)", "outside (3)", "outside (4)"]
        assert [c.name for c in root.children] == [*refused_names, "sub", "sub (2)"]
        for name, ref in zip(refused_names, REFUSED_EXTRACTIONS):
            folder = _child(root, name)
            assert str(folder.status) == _outside(ref)
            assert folder.children == []
        for name in ("sub", "sub (2)"):
            assert vfs.read(_child(root, name, "FileDump", "note.txt")) == b"inside the case folder"
        assert not [p for p in asked if "outside" in p or "server" in p or "Cases" in p]

        result = vfs.verify_acquisition()
        entries = result["recorded_files"]
        for entry, name, ref in zip(entries, refused_names, REFUSED_EXTRACTIONS):
            assert entry["name"] == f"{name}/outside.ufd"
            assert entry["found"] is False and entry["match"] is False
            assert str(entry["status"]) == _outside(ref)
        assert [(e["name"], e["match"]) for e in entries[4:]] == [
            ("sub/report.txt", True), ("sub (2)/report.txt", True),
        ]
        assert result["match"] is False
    finally:
        vfs.close()


@pytest.mark.parametrize("ref", [
    "", "   ", "sub\\x\x00.zip", "C:x.zip", "..", "sub\\..\\x.zip", "sub/../x.zip",
    "... ", ".. \\x.zip",
])
def test_reference_that_could_leave_the_folder_is_refused(ref: str) -> None:
    with pytest.raises(OutsideFolderError):
        evidence_reference(CASE, ref)


def test_reference_inside_the_folder_resolves_or_is_missing() -> None:
    assert evidence_reference(CASE, r".\sub\report.txt") == CASE / "sub" / "report.txt"
    assert evidence_reference(CASE, "sub/report.txt") == CASE / "sub" / "report.txt"
    assert evidence_reference(CASE, r"sub\missing.txt") is None
    assert evidence_reference(CASE, "sub") is None  # a folder, not a file


# -- iTunes backup unpacked from a ZIP ------------------------------------------

DUP_ID = "aa" + "1" * 38
REWRITTEN_ID = "bb" + "2" * 38
DOTDOT_ID = "dd" + "4" * 38


def test_itunes_backup_from_zip_shows_each_member_only_at_its_stored_path() -> None:
    vfs = open_itunes_backup_from_zip(FIXTURES / "itunes_backup_zip_duplicates.zip", "backup/")
    try:
        assert isinstance(vfs, ITunesBackupVFS)
        library = _child(vfs.root(), "HomeDomain", "Library")
        dup = _child(library, "dup.txt")
        assert vfs.read(dup) == b"first copy"
        assert str(dup.status) == (
            f"The ZIP holds aa/{DUP_ID} 2 times; the first copy (archive order) is shown"
        )
        assert vfs.read(_child(library, "plain.txt")) == b"plain"
        # Stored only under a name that changes on the host: not read as
        # these fileIDs' content.
        for name in ("rewritten.txt", "dotdot.txt"):
            node = _child(library, name)
            assert str(node.status).startswith("No content stored in the backup")
            assert vfs.original_backup_path(node) is None
            with pytest.raises(FileNotFoundError):
                vfs.read(node)
        root_status = str(vfs.root().status)
        assert "The ZIP holds Status.plist 2 times; the first copy (archive order) is shown" in root_status
        assert (
            "2 member(s) of the ZIP have a name that would change on this computer, so they "
            f"were not read as backup files: bb/{REWRITTEN_ID}., ../dd/{DOTDOT_ID}"
        ) in root_status
    finally:
        vfs.close()
