# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Placing evidence names on the host filesystem.

Names in the evidence tree are shown as stored -- an archive member
`a/../../x` keeps nodes named `..`, a ZIP member `a\\b` or `C:` keeps one
node of that name. Whenever such a name becomes part of a path on the
analyst's machine (an export, a working copy for a parser, a folder handed
to an external tool), it goes through this module:

- safe_name() turns one name into one harmless path component;
- HostTree numbers names that would land on the same host entry, compared
  without case (NTFS, APFS and exFAT default to that), and checks that
  every path stays below its root;
- copy_tree() copies a VFS subtree below a host folder that way.

The other direction -- a file the evidence names on the host, relative to
the folder it lies in (a .ufd's dumps and hashes, a .ufdx's extractions) --
goes through evidence_reference(): a reference that could leave that folder
never reaches the filesystem.
"""
from __future__ import annotations

import hashlib
import os
import re
import unicodedata
from collections.abc import Callable, Sequence
from pathlib import Path, PurePath, PureWindowsPath
from typing import TYPE_CHECKING

from crush.core.vfs_stream import CopyCancelledError, HashingWriter, copy_stream

if TYPE_CHECKING:
    from crush.core.vfs import VFS, VFSNode

# Characters NTFS/Windows reject outright, plus C0 control characters.
# Sanitized unconditionally (not only when os.name == "nt") so an export
# also stays usable on exFAT/NTFS media mounted from Linux or macOS.
_WINDOWS_INVALID_CHARS_RE = re.compile(r'[<>:"|?*\x00-\x1f]')
_WINDOWS_RESERVED_STEMS = {
    "CON", "PRN", "AUX", "NUL",
    *(f"COM{i}" for i in range(10)),
    *(f"LPT{i}" for i in range(10)),
}


class UnsafeHostPathError(ValueError):
    """A host path built from an evidence name would leave its root."""


class OutsideFolderError(ValueError):
    """A reference the evidence holds could name a file outside the folder
    it is relative to; it is not looked up."""


def evidence_reference(folder: Path, ref: str) -> Path | None:
    """The regular file the evidence's reference *ref* names relative to
    *folder* (Windows or "/" separators, "." segments allowed), or None when
    there is none.

    Raises OutsideFolderError, before any filesystem access, for a
    reference that could lead outside *folder*: empty or blank, a NUL
    character, an anchor or drive (C:\\x, the drive-relative C:x,
    \\\\server\\share\\x -- a UNC path Windows would contact --, \\x, /x),
    or a ".." segment. A segment of only dots and spaces other than "." is
    refused too: Windows drops trailing dots and spaces from a path
    segment, so "... " can resolve to "..". *folder* itself is the
    examiner's choice and is not checked."""
    if not ref.strip() or "\x00" in ref:
        raise OutsideFolderError(ref)
    win = PureWindowsPath(ref)
    if win.anchor or win.drive:
        raise OutsideFolderError(ref)
    parts = win.parts
    if any(p != "." and not p.rstrip(". ") for p in parts):
        raise OutsideFolderError(ref)
    target = folder.joinpath(*parts)
    return target if target.is_file() else None


def safe_name(name: str) -> tuple[str, bool]:
    """Sanitize a single path component for cross-platform export.

    Returns (sanitized_name, was_changed) — callers must log/record any
    change themselves so a renamed export entry is never silent (forensic
    traceability back to the original evidence name).
    """
    original = name
    cleaned = name.replace("/", "_").replace("\\", "_")
    cleaned = _WINDOWS_INVALID_CHARS_RE.sub("_", cleaned)
    cleaned = cleaned.strip().rstrip(". ")
    if cleaned in {"", ".", ".."}:
        cleaned = "_"
    elif cleaned.split(".", 1)[0].upper() in _WINDOWS_RESERVED_STEMS:
        cleaned = f"_{cleaned}"
    return cleaned, cleaned != original


def _fold(name: str) -> str:
    """The form two names are compared in: without case, and with the
    composed/decomposed Unicode forms of one character taken as equal."""
    return unicodedata.normalize("NFC", name).casefold()


def _numbered(name: str, n: int, is_dir: bool) -> str:
    """`name (n)`, before the extension for a file -- as the ZIP export
    numbers its entries (_unique_arcname)."""
    if not is_dir:
        dot = name.rfind(".")
        if dot > 0:
            return f"{name[:dot]} ({n}){name[dot:]}"
    return f"{name} ({n})"


class HostTree:
    """Where the entries of one evidence subtree go below the host folder
    *root*.

    Each name is sanitized (safe_name); a name that would land on a host
    entry already handed out in the same folder -- the same after
    sanitizing, or differing only in case -- is numbered. A folder name
    asked for again in the same folder gets the same host folder, so the
    folders of several paths stay one folder; a file name asked for again
    is a second file (an archive can hold one name twice) and is numbered.
    """

    def __init__(self, root: Path) -> None:
        self._root = Path(os.path.abspath(root))
        # host folder -> folded host names handed out there
        self._taken: dict[Path, set[str]] = {}
        # (host folder, evidence folder name) -> host name
        self._folders: dict[tuple[Path, str], str] = {}

    @property
    def root(self) -> Path:
        return self._root

    def child(self, parent: Path, name: str, is_dir: bool) -> tuple[Path, bool]:
        """The host path for the evidence entry *name* in the host folder
        *parent* (the root, or a folder this tree handed out), and whether
        it differs from *name*."""
        parent = Path(os.path.abspath(parent))
        host_name = self._folders.get((parent, name)) if is_dir else None
        if host_name is None:
            base, _changed = safe_name(name)
            taken = self._taken.setdefault(parent, set())
            host_name, n = base, 2
            while _fold(host_name) in taken:
                host_name = _numbered(base, n, is_dir)
                n += 1
            taken.add(_fold(host_name))
            if is_dir:
                self._folders[(parent, name)] = host_name
        path = parent / host_name
        self._check_below_root(path, host_name)
        return path, host_name != name

    def path(self, parts: Sequence[str], is_dir: bool = False) -> tuple[Path, bool]:
        """The host path for an entry at the evidence path *parts* below
        the root (all but the last are folders), and whether any part of
        it differs from the evidence names."""
        current, changed = self._root, False
        for i, part in enumerate(parts):
            last = i == len(parts) - 1
            current, part_changed = self.child(current, part, is_dir if last else True)
            changed = changed or part_changed
        if current == self._root:
            current, part_changed = self.child(current, "", is_dir)
            changed = changed or part_changed
        return current, changed

    def _check_below_root(self, path: Path, host_name: str) -> None:
        if host_name in {"", ".", ".."} or len(PurePath(host_name).parts) != 1 or any(
            sep in host_name for sep in (os.sep, os.altsep, "/", "\\") if sep
        ):
            raise UnsafeHostPathError(f"not a single path component: {host_name!r}")
        resolved = os.path.abspath(path)
        if os.path.commonpath([str(self._root), resolved]) != str(self._root):
            raise UnsafeHostPathError(f"{resolved} is not below {self._root}")


def copy_tree(
    node: VFSNode,
    vfs: VFS,
    dest: Path,
    *,
    cancelled: Callable[[], bool] | None = None,
    include: Callable[[VFSNode], bool] | None = None,
    renamed: Callable[[str, Path], None] | None = None,
    copied: Copied | None = None,
) -> None:
    """Copy *node* to the host path *dest*: a file to that file, a folder's
    entries below that folder, each name through one HostTree rooted at
    *dest*. *dest* itself is the caller's (a fixed name, or one it
    sanitized).

    *include*, when given, picks the files to copy; folders are then made
    only above a copied file. *renamed(evidence path, host path)* is called
    for every entry whose host name differs from its evidence name.
    *cancelled()* turning true raises CopyCancelledError before the next
    file and between the chunks of a large one. *copied*, when given, hears
    of every file copied, with its size and (a Copied's *hash_files*) its
    SHA-256 from the same pass.
    """
    if not node.is_dir:
        if include is None or include(node):
            dest.parent.mkdir(parents=True, exist_ok=True)
            _copy_file(node, vfs, dest, cancelled, copied)
        return
    tree = HostTree(dest)
    if include is None:
        dest.mkdir(parents=True, exist_ok=True)
    _copy_children(node, vfs, tree, tree.root, False, cancelled, include, renamed, copied)


class Copied:
    """copy_tree's report of each file it copied: *on_file(node, host path,
    size, sha256)*, the SHA-256 only when *hash_files* (else None)."""

    def __init__(
        self,
        on_file: Callable[[VFSNode, Path, int, str | None], None],
        *,
        hash_files: bool = False,
    ) -> None:
        self.on_file = on_file
        self.hash_files = hash_files


def _copy_children(
    node: VFSNode,
    vfs: VFS,
    tree: HostTree,
    target: Path,
    above_changed: bool,
    cancelled: Callable[[], bool] | None,
    include: Callable[[VFSNode], bool] | None,
    renamed: Callable[[str, Path], None] | None,
    copied: Copied | None,
) -> None:
    for child in node.children:
        if cancelled is not None and cancelled():
            raise CopyCancelledError()
        if not child.is_dir and include is not None and not include(child):
            continue
        child_target, changed = tree.child(target, child.name, child.is_dir)
        if renamed is not None:
            if include is None and changed:
                renamed(child.path, child_target)
            elif include is not None and not child.is_dir and (changed or above_changed):
                # Folders are made only above a copied file, so each copied
                # file whose host path differs anywhere is reported instead.
                renamed(child.path, child_target)
        if child.is_dir:
            if include is None:
                child_target.mkdir(parents=True, exist_ok=True)
            _copy_children(
                child, vfs, tree, child_target, above_changed or changed,
                cancelled, include, renamed, copied,
            )
        else:
            child_target.parent.mkdir(parents=True, exist_ok=True)
            _copy_file(child, vfs, child_target, cancelled, copied)


def _copy_file(
    node: VFSNode,
    vfs: VFS,
    target: Path,
    cancelled: Callable[[], bool] | None = None,
    copied: Copied | None = None,
) -> None:
    hasher = hashlib.sha256() if copied is not None and copied.hash_files else None
    with vfs.open(node) as src, open(target, "wb") as dst:
        sink = HashingWriter(dst, hasher) if hasher is not None else dst
        size = copy_stream(src, sink, cancelled=cancelled)  # type: ignore[arg-type]
    if copied is not None:
        copied.on_file(node, target, size, hasher.hexdigest() if hasher is not None else None)
