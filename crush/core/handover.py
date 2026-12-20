# SPDX-License-Identifier: Apache-2.0
"""Copies of evidence handed to an external tool (Peach, Run Analyzer, ...).

Every hand-off copies the same way: what it needs is sized first (so the UI
can check the temp directory's free space before anything is written),
every file is copied with HostTree's safe names, and -- in integrity mode --
each file's SHA-256 comes from the same pass as its copy, to be logged and
recorded like Open External's. No UI here: crush/ui/main_window.py's
_hand_over() puts the space check, the busy dialog and the logging around it.
"""
from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from crush.core.host_paths import Copied, copy_tree
from crush.core.vfs import VFS, VFSNode
from crush.core.vfs_stream import CopyCancelledError


@dataclass(frozen=True)
class HandoverJob:
    """Copy *node* to *dest* below the hand-off folder ("" for the folder
    itself, e.g. "diagnostics" or "biome/streams"); with *include*, only the
    files it picks (folders are made above those only)."""

    node: VFSNode
    vfs: VFS
    dest: str = ""
    include: Callable[[VFSNode], bool] | None = None


@dataclass(frozen=True)
class HandedFile:
    """One file copied for the tool: from *node* (*vfs*) to *host_path*."""

    node: VFSNode
    vfs: VFS
    host_path: Path
    size: int
    sha256: str | None


def needed_bytes(
    jobs: Sequence[HandoverJob], *, cancelled: Callable[[], bool] | None = None,
) -> int:
    """What the copies will write: the size of every file the jobs copy.

    A whole folder is sized by its VFS's total_size(), which the VFS keeps
    from its listing, so no large tree is walked; only a job with *include*
    walks its folder, to size the files it picks. *cancelled()* turning
    true during that walk raises CopyCancelledError, as copy_jobs does."""
    total = 0
    for job in jobs:
        if job.include is None:
            total += max(job.vfs.total_size(job.node) if job.node.is_dir else job.node.size, 0)
            continue
        stack = [job.node]
        while stack:
            if cancelled is not None and cancelled():
                raise CopyCancelledError()
            node = stack.pop()
            if node.is_dir:
                stack.extend(node.children)
            elif job.include is None or job.include(node):
                total += max(node.size, 0)
    return total


def copy_jobs(
    jobs: Sequence[HandoverJob],
    root: Path,
    *,
    hash_files: bool = False,
    cancelled: Callable[[], bool] | None = None,
    renamed: Callable[[str, Path], None] | None = None,
) -> list[HandedFile]:
    """Copy every job below *root*; each file copied, in copy order."""
    files: list[HandedFile] = []
    for job in jobs:
        dest = root
        for part in PurePosixPath(job.dest).parts:
            if part in ("..", "/") or "\\" in part:
                raise ValueError(f"hand-off destination {job.dest!r} leaves the hand-off folder")
            dest = dest / part
        def on_file(
            node: VFSNode, host: Path, size: int, digest: str | None, vfs: VFS = job.vfs,
        ) -> None:
            files.append(HandedFile(node, vfs, host, size, digest))

        copied = Copied(on_file, hash_files=hash_files)
        copy_tree(
            job.node, job.vfs, dest,
            cancelled=cancelled, include=job.include, renamed=renamed, copied=copied,
        )
    return files
