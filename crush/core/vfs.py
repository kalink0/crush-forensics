"""Virtual Filesystem (VFS) abstraction.

All source types (ZIP archive, directory, future: AFF4, tar) are presented
through a single interface so viewers never need to know the origin.
"""
from __future__ import annotations

import contextlib
import gzip
import hashlib
import io
import logging
import os
import plistlib
import re
import shutil
import sqlite3
import stat
import sys
import tarfile
import threading
import time
import zipfile
import zlib
from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass, field
from io import BytesIO
from pathlib import Path
from typing import IO, TYPE_CHECKING, Any, Iterator, cast

from crush.core import tempdir
from crush.core.issues import ParseIssue, ParseIssueError
from crush.core.load_phase import count_entry
from crush.core.passwords import PasswordRequiredError, WrongPasswordError
from crush.core.stored_times import (
    MODIFIED,
    StoredTime,
    filetime_to_unix,
    first_instant,
    merge_local,
    zip_central_times,
    zip_local_times,
)
from crush.core.vfs_stream import (
    COPY_CHUNK,
    STREAM_THRESHOLD,
    IterStream,
    LockedStream,
    buffered,
)

_logger = logging.getLogger(__name__)

if TYPE_CHECKING:
    from crush.core import ios_keybag
    from crush.core.raw_image import VolumeSecrets

# android_backup_crypto and ios_keybag both import `cryptography`, whose
# compiled extension can fail to even load on some frozen macOS builds (a
# PyInstaller dylib-bundling quirk, not a Crush bug — see CHANGELOG). Both
# are therefore imported lazily, inside the methods that need them, so a
# broken build only fails when the user actually opens an Android/iTunes
# backup instead of crashing on startup for every source type.


class _AtimeRestoringIO:
    """Read-only file wrapper that restores atime after the file is closed (Windows).

    On Windows, os.utime() sets atime and mtime without touching ctime (creation
    time), so this is a clean atime-preserving read with no timestamp side-effects.

    Implements the full IO[bytes] interface by delegating to the wrapped file so
    that cast(IO[bytes], ...) is safe and all callers work without restriction.
    """

    def __init__(self, path: Path, f: IO[bytes], atime_ns: int, mtime_ns: int) -> None:
        self._path = path
        self._f = f
        self._atime_ns = atime_ns
        self._mtime_ns = mtime_ns

    # --- identity / metadata ---
    @property
    def name(self) -> str | int:
        return self._f.name

    @property
    def mode(self) -> str:
        return "rb"

    @property
    def closed(self) -> bool:
        return self._f.closed

    # --- positioning ---
    def seek(self, pos: int, whence: int = 0) -> int:
        return self._f.seek(pos, whence)

    def tell(self) -> int:
        return self._f.tell()

    def seekable(self) -> bool:
        return self._f.seekable()

    # --- reading ---
    def read(self, n: int = -1) -> bytes:
        return self._f.read(n)

    def readline(self, limit: int = -1) -> bytes:
        return self._f.readline(limit)

    def readlines(self, hint: int = -1) -> list[bytes]:
        return self._f.readlines(hint)

    def readable(self) -> bool:
        return True

    # --- writing (not supported) ---
    def write(self, s: bytes) -> int:
        raise io.UnsupportedOperation("write")

    def writelines(self, lines: list[bytes]) -> None:
        raise io.UnsupportedOperation("writelines")

    def writable(self) -> bool:
        return False

    def truncate(self, size: int | None = None) -> int:
        raise io.UnsupportedOperation("truncate")

    # --- misc ---
    def flush(self) -> None:
        self._f.flush()

    def fileno(self) -> int:
        return self._f.fileno()

    def isatty(self) -> bool:
        return False

    # --- iteration ---
    def __iter__(self) -> Iterator[bytes]:
        return iter(self._f)

    def __next__(self) -> bytes:
        return next(self._f)

    # --- context manager ---
    def __enter__(self) -> "_AtimeRestoringIO":
        return self

    def __exit__(self, *args: object) -> None:
        self._close()

    def close(self) -> None:
        self._close()

    def _close(self) -> None:
        self._f.close()
        try:
            os.utime(self._path, ns=(self._atime_ns, self._mtime_ns))
        except OSError as exc:
            _logger.warning("Could not restore the access time of %s: %s", self._path, exc)


def _read_noatime(path: Path) -> bytes:
    """Read a file without updating its atime where the OS supports it.

    Linux:   O_NOATIME flag; falls back to a plain read if the caller does not
             own the file or lacks CAP_FOWNER.
    Windows: save atime, read, restore atime via os.utime() (does not touch ctime).
    Others:  plain read.
    """
    if sys.platform == "linux":
        try:
            fd = os.open(str(path), os.O_RDONLY | os.O_NOATIME)
        except OSError:
            _logger.debug("O_NOATIME not permitted for %s; its access time may update", path)
            return path.read_bytes()
        with os.fdopen(fd, "rb") as f:
            return f.read()
    if sys.platform == "win32":
        st = path.stat()
        data = path.read_bytes()
        try:
            os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns))
        except OSError as exc:
            _logger.warning("Could not restore the access time of %s: %s", path, exc)
        return data
    return path.read_bytes()


def _open_noatime(path: Path) -> IO[bytes]:
    """Open a file for reading without updating its atime where the OS supports it.

    Linux:   O_NOATIME flag; falls back to a plain open if not permitted.
    Windows: returns an _AtimeRestoringIO that restores atime on close.
    Others:  plain open.
    """
    if sys.platform == "linux":
        try:
            fd = os.open(str(path), os.O_RDONLY | os.O_NOATIME)
        except OSError:
            _logger.debug("O_NOATIME not permitted for %s; its access time may update", path)
            return open(path, "rb")
        return os.fdopen(fd, "rb")
    if sys.platform == "win32":
        st = path.stat()
        return cast(IO[bytes], _AtimeRestoringIO(path, open(path, "rb"), st.st_atime_ns, st.st_mtime_ns))
    return open(path, "rb")


@dataclass
class VFSNode:
    """A single node in the virtual filesystem tree."""
    name: str
    path: str          # Full virtual path e.g. "/var/mobile/Library/SMS/sms.db"
    is_dir: bool
    size: int = 0
    # Instants (Unix seconds, UTC); None when the source gives none. 0.0 is
    # a time like any other: 1970-01-01 00:00:00 UTC.
    modified: float | None = None
    accessed: float | None = None
    changed: float | None = None
    birth: float | None = None
    children: list[VFSNode] = field(default_factory=list)
    # What the analyst must know about this entry that its name and bytes
    # don't show: a symbolic link, one of several entries stored under the
    # same name, a directory that couldn't be listed ... "" when nothing.
    status: str | ParseIssue = ""
    # Every timestamp as the source stores it, with where it comes from,
    # for sources that store more than one instant per kind or a reading
    # with no time zone (ZIP, FAT/exFAT). Empty: the floats above say it
    # all. modified then holds the first stored instant, or None when the
    # source stores only a reading.
    stored_times: list[StoredTime] = field(default_factory=list)

    def __post_init__(self) -> None:
        # A wait dialog's running count of entries listed (a no-op unless
        # a load on this thread reports progress).
        count_entry()

    @property
    def extension(self) -> str:
        return Path(self.name).suffix.lower()


class VFS(ABC):
    """Abstract virtual filesystem."""

    # Set by open_vfs() when the source didn't open the way its name or
    # content suggested (e.g. named .zip but no ZIP signature, a UFDR shown
    # as plain ZIP, a disk image that couldn't be read); the UI must
    # surface it.
    fallback_note: str | ParseIssue = ""
    # Said once when the source is loaded, not with every file opened from
    # it (e.g. that reading may update the evidence files' access times).
    load_note: str | ParseIssue = ""
    # Set by open_vfs() alongside fallback_note on a file opened as a single
    # file: the file, when its content says it is a disk image, for Open
    # Disk Image… -- a hint, never a probe. Not set after Open Disk Image…
    # itself failed on it.
    disk_image_path: Path | None = None
    # Likewise: the file, when it holds a ZIP after leading bytes, which
    # opens as that ZIP only when asked (embedded_zip).
    embedded_zip_path: Path | None = None

    @abstractmethod
    def root(self) -> VFSNode: ...

    @abstractmethod
    def read(self, node: VFSNode) -> bytes: ...

    @abstractmethod
    def open(self, node: VFSNode) -> IO[bytes]: ...

    def stored_times(self, node: VFSNode) -> list[StoredTime] | ParseIssue:
        """The node's stored timestamps, including those only read when
        asked (a ZIP member's local header) -- or why those couldn't be
        read. A ParseIssue never replaces node.stored_times: the caller
        shows both."""
        return node.stored_times

    def delegate(self, node: VFSNode) -> tuple[VFS, VFSNode]:
        """The VFS and node that actually hold *node*: itself, except in a
        source made of other sources' trees (a UFD's dumps), whose nodes
        stand for nodes of those. For what only one VFS type knows about
        its nodes (an iTunes backup's file IDs)."""
        return self, node

    def acquisition(self) -> str | None:
        """The reader's name for the forensic acquisition this source is
        (whose own recorded hashes Verify Acquisition Hash checks), or None
        when it is none."""
        return None

    def is_locked_volume(self, node: VFSNode) -> bool:
        """Whether *node* is an encrypted volume inside a disk image that a
        password, recovery password or key file may open (Unlock Volume…)."""
        return False

    def verify_acquisition(
        self, progress: Callable[[int, int], None] | None = None
    ) -> dict[str, Any]:
        """Recompute the acquisition's hashes and compare them to its own
        recorded ones. Only valid when acquisition() is not None."""
        raise ValueError("this source is not a forensic acquisition")

    def close(self) -> None:
        """Optional cleanup for VFS implementations."""
        return None

    @abstractmethod
    def file_count(self, node: VFSNode) -> int:
        """Return number of files under node (including the node if it's a file)."""
        ...

    @abstractmethod
    def total_size(self, node: VFSNode) -> int:
        """Return total size of files under node (including the node if it's a file)."""
        ...

    def peek(self, node: VFSNode, n: int = 32) -> bytes:
        """Return first n bytes for magic-byte sniffing."""
        with self.open(node) as src:
            return src.read(n)

    def peek_if_cached(self, node: VFSNode, n: int = 32) -> bytes | None:
        """The first n bytes when they can be had without waiting -- already
        in memory, or a bounded read that never queues behind a long
        extraction -- else None. For the UI thread (type labels): a source
        whose peek() may decompress a lot or wait on a lock held by a
        background pass returns None here, and the caller shows the entry
        as pending until the background type scan has read it."""
        return None

    def needs_prepare(self, node: VFSNode) -> bool:
        """True when opening *node* may first have to wait on the source
        (decompress, extract, or queue behind a background read) -- the UI
        then runs prepare() behind a "please wait" dialog first."""
        try:
            return self.peek_if_cached(node, SNIFF_BYTES) is None
        except Exception:  # noqa: BLE001 -- prepare()/the open itself reports it
            return True

    def prepare(self, node: VFSNode) -> None:
        """Do the waiting part of opening *node* ahead, off the UI thread:
        by default read its head (which the opening sniffs first)."""
        self.peek(node, SNIFF_BYTES)


def _atime_note(root: Path, not_owned: int) -> str | ParseIssue:
    """Why reading this source may update the evidence files' access
    times, or "" when Crush prevents it (see _read_noatime)."""
    if sys.platform == "win32":
        return ""  # restored after every read; a failure is logged per file
    if sys.platform != "linux":
        return ParseIssue("vfs.atime_platform")
    if _read_only_mount(root):
        return ""
    if os.geteuid() == 0 or not not_owned:
        return ""
    return ParseIssue("vfs.atime_not_owned", {"count": not_owned})


def _special_file_kind(mode: int) -> str:
    """"character device", "FIFO" ... for a mode that is neither a regular
    file, a directory nor a symbolic link."""
    for test, kind in (
        (stat.S_ISCHR, "character device"), (stat.S_ISBLK, "block device"),
        (stat.S_ISFIFO, "FIFO"), (stat.S_ISSOCK, "socket"),
    ):
        if test(mode):
            return kind
    return f"mode {stat.S_IFMT(mode):o}"


# Windows reparse tag of a junction (also of a volume mounted into a folder).
# Not in Python's stat module on other platforms.
_IO_REPARSE_TAG_MOUNT_POINT = 0xA0000003


def _is_link(st: os.stat_result) -> bool:
    """True for an lstat() result of a symbolic link, or of a Windows
    junction: lstat() reports a junction as a plain directory, and listing
    it lists its target."""
    if stat.S_ISLNK(st.st_mode):
        return True
    return getattr(st, "st_reparse_tag", 0) == _IO_REPARSE_TAG_MOUNT_POINT


def join_notes(notes: list[Any]) -> str | ParseIssue:
    """One note from several (empty ones dropped): "" for none, the note
    itself for one, else all of them joined with "; " when rendered."""
    kept = [n for n in notes if n]
    if not kept:
        return ""
    if len(kept) == 1:
        return cast("str | ParseIssue", kept[0])
    return ParseIssue("common.notes", {"notes": [
        n if isinstance(n, ParseIssue) else ParseIssue("common.library_error", detail=str(n))
        for n in kept
    ]})


# Statuses of an entry whose content is not read or not stored: its VFS
# serves no bytes for it (empty bytes, or a read error), so a hash or copy of
# it never stands for content. Kept next to where the codes are given.
NO_CONTENT_STATUSES: frozenset[str] = frozenset({
    "entry.unreadable",            # DirectoryVFS: lstat failed
    "entry.symlink_unreadable",    # DirectoryVFS: link target unreadable
    "entry.special_not_read",      # DirectoryVFS: FIFO/device/socket, never read
    "entry.special_stored",        # TAR: device/FIFO member, no content stored
    "entry.symlink_no_target",     # iTunes backup: link without a target
    "entry.no_backup_content",     # iTunes backup: no file in the backup
    "entry.backup_file_id_invalid",       # iTunes backup: fileID not looked up
    "entry.backup_file_link_unreadable",  # iTunes backup: link target unreadable
    "entry.raw_entry_unreadable",  # disk image: entry metadata unreadable
    "entry.raw_unreached",         # disk image: entry no listing reaches, not read
    "entry.symlink_raw",           # disk image: link target not decoded
    "entry.special_raw",           # disk image: special file
    "entry.streams_unlisted",      # disk image: streams could not be named
    "entry.stream_nothing_stored", # disk image: stream is all hole
    "entry.stream_no_reader",      # disk image: stream listed, not read
})


def has_no_content(node: VFSNode) -> bool:
    """True when *node*'s status (or one of its joined notes) says its
    content is not read or not stored -- see NO_CONTENT_STATUSES."""
    pending: list[Any] = [node.status]
    while pending:
        status = pending.pop()
        if not isinstance(status, ParseIssue):
            continue
        if status.code in NO_CONTENT_STATUSES:
            return True
        notes = status.params.get("notes") if status.code == "common.notes" else None
        if isinstance(notes, list):
            pending.extend(notes)
    return False


def _member_parts(name: str) -> list[str]:
    """Path components of an archive member name as stored: empty and "."
    components are dropped (a leading "./" or "/"), ".." and the leading
    dot of a name (".bashrc") are kept."""
    return [p for p in name.split("/") if p and p != "."]


def _free_sibling(nodes: dict[str, VFSNode], parent_path: str, name: str) -> tuple[str, str]:
    """Name and path for another entry stored under *name* in the same
    folder: "name (2)", "name (3)" ... (same scheme as $Recovered)."""
    k = 2
    while True:
        candidate = f"{name} ({k})"
        path = f"{parent_path.rstrip('/')}/{candidate}"
        if path not in nodes:
            return candidate, path
        k += 1


def _mark_duplicates(occurrences: dict[str, list[VFSNode]]) -> None:
    """Give every entry that shares its stored path with others a status
    saying so, numbered in archive order -- one is not the "real" one."""
    for same_name in occurrences.values():
        count = len(same_name)
        if count < 2:
            continue
        for k, node in enumerate(same_name, 1):
            note = ParseIssue("entry.duplicate", {"count": count, "k": k})
            node.status = join_notes([node.status, note])


class DirectoryVFS(VFS):
    """VFS backed by a plain directory on disk.

    Symbolic links (and Windows junctions) below the opened folder are shown
    as links (their target is their content) and never followed: following
    would show bytes from outside the opened folder, the target's
    bytes under the link's name, loop on a link to a parent folder, and fail
    on a broken link. A folder that can't be listed and an entry that can't
    be read stay in the tree with a status instead of failing the whole
    source. Special files (FIFO, device, socket) are never read -- reading a
    FIFO blocks forever.
    """

    def __init__(self, path: str | Path) -> None:
        self._root_path = Path(path)
        # Content that isn't read from the file itself: a link's target, or
        # nothing at all for a special file.
        self._stored_content: dict[str, bytes] = {}
        self._not_owned = 0
        self._euid = os.geteuid() if hasattr(os, "geteuid") else None
        self._tree = self._build_node(self._root_path, is_root=True)
        self.load_note = _atime_note(self._root_path, self._not_owned)
        self._file_counts: dict[str, int] = {}
        self._total_sizes: dict[str, int] = {}
        self._compute_file_counts(self._tree)
        self._compute_total_sizes(self._tree)

    def root(self) -> VFSNode:
        return self._tree

    def _build_node(self, path: Path, is_root: bool = False) -> VFSNode:
        name = path.name or str(path)
        try:
            # The opened folder itself may be reached through a link (the
            # analyst chose it); everything below is taken as stored.
            st = path.stat() if is_root else path.lstat()
        except OSError as exc:
            node = VFSNode(name=name, path=str(path), is_dir=False,
                           status=ParseIssue("entry.unreadable", detail=str(exc)))
            self._stored_content[node.path] = b""
            return node
        is_link = not is_root and _is_link(st)
        node = VFSNode(
            name=name,
            path=str(path),
            is_dir=stat.S_ISDIR(st.st_mode) and not is_link,
            size=st.st_size if stat.S_ISREG(st.st_mode) else 0,
            modified=st.st_mtime,
            accessed=st.st_atime,
            changed=st.st_ctime,
            birth=getattr(st, "st_birthtime", None),
        )
        if is_link:
            try:
                target = os.readlink(path)
            except OSError as exc:
                node.status = ParseIssue("entry.symlink_unreadable", detail=str(exc))
                self._stored_content[node.path] = b""
            else:
                node.status = ParseIssue("entry.symlink_folder", {"target": target})
                self._stored_content[node.path] = os.fsencode(target)
                node.size = len(self._stored_content[node.path])
        elif node.is_dir:
            try:
                children = [self._build_node(child) for child in path.iterdir()]
            except OSError as exc:
                node.status = ParseIssue("entry.folder_unlisted", detail=str(exc))
                children = []
            node.children = sorted(children, key=lambda n: (not n.is_dir, n.name.lower()))
        elif not stat.S_ISREG(st.st_mode):
            node.status = ParseIssue("entry.special_not_read", {"kind": _special_file_kind(st.st_mode)})
            self._stored_content[node.path] = b""
        elif self._euid is not None and st.st_uid != self._euid:
            self._not_owned += 1
        return node

    def read(self, node: VFSNode) -> bytes:
        stored = self._stored_content.get(node.path)
        if stored is not None:
            return stored
        return _read_noatime(Path(node.path))

    def open(self, node: VFSNode) -> IO[bytes]:
        stored = self._stored_content.get(node.path)
        if stored is not None:
            return BytesIO(stored)
        return _open_noatime(Path(node.path))

    def peek_if_cached(self, node: VFSNode, n: int = 32) -> bytes | None:
        return self.peek(node, n)  # a short read of a file on disk

    def file_count(self, node: VFSNode) -> int:
        return self._file_counts.get(node.path, 0)

    def total_size(self, node: VFSNode) -> int:
        return self._total_sizes.get(node.path, 0)

    def _compute_file_counts(self, node: VFSNode) -> int:
        if not node.is_dir:
            self._file_counts[node.path] = 1
            return 1
        total = 0
        for child in node.children:
            total += self._compute_file_counts(child)
        self._file_counts[node.path] = total
        return total

    def _compute_total_sizes(self, node: VFSNode) -> int:
        if not node.is_dir:
            self._total_sizes[node.path] = node.size
            return node.size
        total = 0
        for child in node.children:
            total += self._compute_total_sizes(child)
        self._total_sizes[node.path] = total
        return total


class ZipVFS(VFS):
    """VFS backed by a ZIP archive (iOS/Android full-fs extractions), encrypted or not.

    A single ZipFile handle is shared across threads and protected by
    _zf_lock.  open() returns a BytesIO so callers never hold the lock
    while processing file content.

    Two unrelated encryption schemes exist for ZIP: legacy "ZipCrypto"
    (weak, stdlib zipfile already reads it natively via pwd=) and WinZip
    AES (strong, marked by compress_type == 99 — stdlib can list such
    entries but has no decompressor for that type at all). Rather than
    replacing the well-tested stdlib zipfile — this is the single most
    heavily used VFS backend in the app — a `pyzipper.AESZipFile` handle is
    constructed lazily and only used for the specific entries that need it.
    """

    _WZ_AES_COMPRESS_TYPE = 99

    def __init__(
        self, path: str | Path, *, password: str = "", segments: list[Path] | None = None
    ) -> None:
        # For a split set, *path* is the final segment (used only for the
        # display name); the archive is read through a reassembled single-disk
        # stream over *segments*. See crush.core.split_zip.
        self._zip_path = Path(path)
        self._segments = segments
        self._split_source: Any = None
        if segments is not None:
            from crush.core import split_zip

            self._split_source = split_zip.open_split_zip_stream(segments)
            self._zf = zipfile.ZipFile(self._split_source, "r")
        else:
            self._zf = zipfile.ZipFile(self._zip_path, "r")
        self._password = password
        self._aes_zf: Any = None  # pyzipper.AESZipFile, constructed on first need
        self._zf_lock = threading.Lock()
        # virtual path -> index into infolist(): the exact entry, since a ZIP
        # may hold several entries under one name (open(name) gives the last).
        self._zip_entries: dict[str, int] = {}
        # Likewise for folders with a record of their own.
        self._dir_entries: dict[str, int] = {}
        # virtual path -> times incl. the local header's, read when first asked.
        self._local_times: dict[str, list[StoredTime] | ParseIssue] = {}
        self._tree = self._build_tree()
        self._validate_password_if_needed()
        self._file_counts: dict[str, int] = {}
        self._total_sizes: dict[str, int] = {}
        self._compute_file_counts(self._tree)
        self._compute_total_sizes(self._tree)

    def _validate_password_if_needed(self) -> None:
        """Header-level metadata (flag_bits) is readable without a password
        even for encrypted entries, so check upfront and fail immediately at
        open time — matching every other password-protected VFS in this
        module — rather than only when the user later opens a specific file.
        """
        encrypted = [i for i, info in enumerate(self._zf.infolist()) if info.flag_bits & 0x1]
        if not encrypted:
            return
        if not self._password:
            raise PasswordRequiredError(ParseIssue("password.zip_required", {"path": str(self._zip_path)}))
        try:
            with self._open_entry(encrypted[0]) as f:
                f.read()
        except RuntimeError as exc:
            raise WrongPasswordError(ParseIssue("password.zip_wrong")) from exc

    def _aes_zip(self) -> Any:
        if self._segments is not None:
            # pyzipper reads from a single file; a WinZip-AES member inside a
            # split set is surfaced explicitly rather than silently failing.
            raise WrongPasswordError(ParseIssue("password.zip_aes_split"))
        if self._aes_zf is None:
            import pyzipper

            self._aes_zf = pyzipper.AESZipFile(self._zip_path, "r")
        return self._aes_zf

    def _open_entry(self, index: int) -> IO[bytes]:
        """Open the infolist() entry at *index* -- by entry, not by name, so
        each of several same-named entries reads its own bytes."""
        pwd = self._password.encode("utf-8") if self._password else None
        info = self._zf.infolist()[index]
        if info.compress_type == self._WZ_AES_COMPRESS_TYPE:
            aes = self._aes_zip()
            return cast(IO[bytes], aes.open(aes.infolist()[index], pwd=pwd))
        return self._zf.open(info, pwd=pwd)

    def _build_tree(self) -> VFSNode:
        root = VFSNode(name=self._zip_path.name, path="/", is_dir=True)
        nodes: dict[str, VFSNode] = {"/": root}
        _offsets: dict[str, int] = {}  # virtual_path -> header_offset for storage-order prescan
        occurrences: dict[str, list[VFSNode]] = {}

        # Folders only implied by a member's path: they have no record of
        # their own, so no time either, until a record of their own comes.
        implied: set[str] = set()

        # Archive order, so same-named entries are numbered as stored.
        for index, info in enumerate(self._zf.infolist()):
            is_dir_entry = info.filename.endswith("/")
            parts = _member_parts(info.filename.rstrip("/"))
            if not parts:
                continue
            # A DOS date/time is a reading with no time zone: kept as stored,
            # never converted (an instant only comes from an extra field).
            times = zip_central_times(info.date_time, info.extra)
            for depth in range(1, len(parts)):
                virtual_path = "/" + "/".join(parts[:depth])
                if virtual_path not in nodes:
                    parent_path = "/" + "/".join(parts[: depth - 1]) if depth > 1 else "/"
                    node = VFSNode(name=parts[depth - 1], path=virtual_path, is_dir=True)
                    nodes[parent_path].children.append(node)
                    nodes[virtual_path] = node
                    implied.add(virtual_path)
            stored_path = "/" + "/".join(parts)
            parent_path = "/" + "/".join(parts[:-1]) if len(parts) > 1 else "/"
            name = parts[-1]
            if is_dir_entry:
                if stored_path not in nodes:
                    node = VFSNode(name=name, path=stored_path, is_dir=True)
                    nodes[parent_path].children.append(node)
                    nodes[stored_path] = node
                elif stored_path in implied:
                    # Its record comes after a member inside it.
                    node = nodes[stored_path]
                else:
                    continue
                implied.discard(stored_path)
                node.stored_times = times
                node.modified = first_instant(times)
                self._dir_entries[stored_path] = index
                continue
            virtual_path = stored_path
            if virtual_path in nodes:
                name, virtual_path = _free_sibling(nodes, parent_path, name)
            node = VFSNode(name=name, path=virtual_path, is_dir=False,
                           size=info.file_size, modified=first_instant(times),
                           stored_times=times)
            if info.create_system == 3 and stat.S_ISLNK(info.external_attr >> 16):
                node.status = ParseIssue("entry.symlink_stored_target")
            nodes[parent_path].children.append(node)
            nodes[virtual_path] = node
            occurrences.setdefault(stored_path, []).append(node)
            self._zip_entries[virtual_path] = index
            _offsets[virtual_path] = info.header_offset
        _mark_duplicates(occurrences)

        for node in nodes.values():
            node.children.sort(key=lambda n: (not n.is_dir, n.name.lower()))

        self._storage_ordered_nodes: list[VFSNode] = [
            nodes[vp] for vp, _ in sorted(_offsets.items(), key=lambda x: x[1])
        ]
        return root

    def root(self) -> VFSNode:
        return self._tree

    def storage_ordered_files(self) -> list[VFSNode]:
        """Return all file nodes sorted by their offset in the ZIP (sequential read order)."""
        return self._storage_ordered_nodes

    def stored_times(self, node: VFSNode) -> list[StoredTime] | ParseIssue:
        """The central directory's times plus what the member's local header
        adds (Info-ZIP keeps access and creation time only there). Read on
        first request, not when the archive opens: one seek per member."""
        entries = self._dir_entries if node.is_dir else self._zip_entries
        index = entries.get(node.path)
        if index is None:
            return node.stored_times
        cached = self._local_times.get(node.path)
        if cached is None:
            offset = self._zf.infolist()[index].header_offset
            try:
                if self._segments is not None:
                    # Offsets are absolute in the reassembled stream; the local
                    # header spans disks, so read it through that stream.
                    with self._zf_lock:
                        local = zip_local_times(cast(IO[bytes], self._zf.fp), offset)
                else:
                    with _open_noatime(self._zip_path) as f:
                        local = zip_local_times(f, offset)
            except OSError as exc:
                local = ParseIssue("time.zip_local_unreadable", detail=str(exc))
            cached = local if isinstance(local, ParseIssue) else merge_local(node.stored_times, local)
            self._local_times[node.path] = cached
        return cached

    def peek(self, node: VFSNode, n: int = 32) -> bytes:
        with self._zf_lock:
            try:
                with self._open_entry(self._zip_entry(node)) as f:
                    return f.read(n)
            except RuntimeError as exc:
                raise WrongPasswordError(ParseIssue("password.zip_wrong")) from exc

    def peek_if_cached(self, node: VFSNode, n: int = 32) -> bytes | None:
        # A member decompresses from its own start, so a peek is a short
        # read -- unless another thread holds the archive for a long read.
        if not self._zf_lock.acquire(blocking=False):
            return None
        try:
            with self._open_entry(self._zip_entry(node)) as f:
                return f.read(n)
        except RuntimeError as exc:
            raise WrongPasswordError(ParseIssue("password.zip_wrong")) from exc
        finally:
            self._zf_lock.release()

    def read(self, node: VFSNode) -> bytes:
        with self._zf_lock:
            try:
                with self._open_entry(self._zip_entry(node)) as f:
                    return f.read()
            except RuntimeError as exc:
                raise WrongPasswordError(ParseIssue("password.zip_wrong")) from exc

    def open(self, node: VFSNode) -> IO[bytes]:
        if node.size <= STREAM_THRESHOLD:
            return BytesIO(self.read(node))
        with self._zf_lock:
            try:
                inner = self._open_entry(self._zip_entry(node))
            except RuntimeError as exc:
                raise WrongPasswordError(ParseIssue("password.zip_wrong")) from exc
        return buffered(LockedStream(inner, self._zf_lock))

    def _zip_entry(self, node: VFSNode) -> int:
        index = self._zip_entries.get(node.path)
        if index is None:
            raise FileNotFoundError(f"Not in ZIP: {node.path}")
        return index

    def close(self) -> None:
        self._zf.close()
        if self._aes_zf is not None:
            self._aes_zf.close()
        if self._split_source is not None:
            self._split_source.close()

    def file_count(self, node: VFSNode) -> int:
        return self._file_counts.get(node.path, 0)

    def total_size(self, node: VFSNode) -> int:
        return self._total_sizes.get(node.path, 0)

    def _compute_file_counts(self, node: VFSNode) -> int:
        if not node.is_dir:
            self._file_counts[node.path] = 1
            return 1
        total = 0
        for child in node.children:
            total += self._compute_file_counts(child)
        self._file_counts[node.path] = total
        return total

    def _compute_total_sizes(self, node: VFSNode) -> int:
        if not node.is_dir:
            self._total_sizes[node.path] = node.size
            return node.size
        total = 0
        for child in node.children:
            total += self._compute_total_sizes(child)
        self._total_sizes[node.path] = total
        return total


class TarVFS(VFS):
    """VFS backed by a TAR archive (plain, gzip, bzip2, or xz compressed).

    Compressed tar files cannot seek randomly, so reads are serialized with a
    per-instance lock to allow safe concurrent peek() from multiple threads.

    A compressed tar has no index, and reaching a member means decompressing
    everything before it -- minutes for a member deep in a multi-GB archive.
    Building the tree already has to read the whole stream once, so that one
    pass also keeps the first _HEAD_CACHE_BYTES of every file; peek() is
    answered from them without touching the archive. Without this, the
    tree's per-row type detection (a peek per visible file, on the UI
    thread) froze the window for minutes on every folder opened.
    """

    _HEAD_CACHE_BYTES = 2048

    def __init__(self, path: str | Path) -> None:
        self._tar_path = Path(path)
        self._head_cache: dict[str, bytes] = {}
        self._tf = tarfile.open(str(self._tar_path), "r:*")
        self._tf_lock = threading.Lock()
        self._members: dict[str, tarfile.TarInfo] = {}
        # The member last brought within reach by prepare() (compressed TAR
        # only): (virtual path, its bytes, or a spool for a large one).
        self._staged: tuple[str, bytes | _SharedSpool] | None = None
        heads = self._read_compressed_heads(self._tar_path, self._tf)
        self._compressed = heads is not None
        self._tree = self._build_tree(heads)
        self._file_counts: dict[str, int] = {}
        self._total_sizes: dict[str, int] = {}
        self._compute_file_counts(self._tree)
        self._compute_total_sizes(self._tree)

    @classmethod
    def _read_compressed_heads(cls, path: Path, tf: tarfile.TarFile) -> dict[int, bytes] | None:
        """For a gzip/bzip2/xz tar: walk every member once (the same pass
        getmembers() makes, forward only) and keep the first bytes of each
        regular file. None for a plain tar, where random access is cheap and
        no cache is needed. Leaves *tf* with all members loaded."""
        with open(path, "rb") as f:
            magic = f.read(6)
        if not (magic[:2] == b"\x1f\x8b" or magic[:3] == b"BZh" or magic[:6] == b"\xfd7zXZ\x00"):
            return None
        # Keyed by the member's header offset, not its name: a TAR may hold
        # several members under one name.
        heads: dict[int, bytes] = {}
        while (member := tf.next()) is not None:
            if member.isfile():
                fh = tf.extractfile(member)
                if fh is not None:
                    heads[member.offset] = fh.read(cls._HEAD_CACHE_BYTES)
        return heads

    def _build_tree(self, heads: dict[int, bytes] | None = None) -> VFSNode:
        """Every member in archive order: several members under one name
        (appended updates) each get their own node, symbolic links show
        their target as content, hard links read their target's bytes, and
        special files (devices, FIFOs) stay visible with no content."""
        root = VFSNode(name=self._tar_path.name, path="/", is_dir=True)
        nodes: dict[str, VFSNode] = {"/": root}
        self._head_cache = {}
        # Content that isn't a member's data stream: a symbolic link's target,
        # or nothing for a special file.
        self._stored_content: dict[str, bytes] = {}
        occurrences: dict[str, list[VFSNode]] = {}
        by_name: dict[str, tarfile.TarInfo] = {}
        # Folders only implied by a member's path: no record, so no time.
        implied: set[str] = set()

        # Iterated, not getmembers(): the same members in the same order, but
        # each as its header is read, so a wait dialog's count moves while a
        # large (compressed) archive is listed.
        for member in self._tf:
            parts = _member_parts(member.name)
            if not parts:
                continue
            mtime = float(member.mtime)
            for depth in range(1, len(parts)):
                virtual_path = "/" + "/".join(parts[:depth])
                if virtual_path not in nodes:
                    parent_path = "/" + "/".join(parts[: depth - 1]) if depth > 1 else "/"
                    node = VFSNode(name=parts[depth - 1], path=virtual_path, is_dir=True)
                    nodes[parent_path].children.append(node)
                    nodes[virtual_path] = node
                    implied.add(virtual_path)
            stored_path = "/" + "/".join(parts)
            parent_path = "/" + "/".join(parts[:-1]) if len(parts) > 1 else "/"
            name = parts[-1]
            if member.isdir():
                if stored_path not in nodes:
                    node = VFSNode(name=name, path=stored_path, is_dir=True, modified=mtime)
                    nodes[parent_path].children.append(node)
                    nodes[stored_path] = node
                elif stored_path in implied:
                    # Its record comes after a member inside it.
                    nodes[stored_path].modified = mtime
                implied.discard(stored_path)
                continue
            virtual_path = stored_path
            if virtual_path in nodes:
                name, virtual_path = _free_sibling(nodes, parent_path, name)
            node = VFSNode(name=name, path=virtual_path, is_dir=False, modified=mtime)
            if member.isfile():
                node.size = member.size
                self._members[virtual_path] = member
                if heads is not None and member.offset in heads:
                    self._head_cache[virtual_path] = heads[member.offset]
            elif member.issym():
                target = member.linkname.encode("utf-8", "surrogateescape")
                node.size = len(target)
                node.status = ParseIssue("entry.symlink_target", {"target": member.linkname})
                self._stored_content[virtual_path] = target
            elif member.islnk():
                linked = by_name.get(member.linkname)
                node.size = linked.size if linked is not None else 0
                node.status = ParseIssue("entry.hard_link", {"target": member.linkname})
                self._members[virtual_path] = member
            else:
                kind = (
                    "character device" if member.ischr() else "block device" if member.isblk()
                    else "FIFO" if member.isfifo() else f"type {member.type!r}"
                )
                node.status = ParseIssue("entry.special_stored", {"kind": kind})
                self._stored_content[virtual_path] = b""
            by_name[member.name] = member
            nodes[parent_path].children.append(node)
            nodes[virtual_path] = node
            occurrences.setdefault(stored_path, []).append(node)
        _mark_duplicates(occurrences)

        for node in nodes.values():
            node.children.sort(key=lambda n: (not n.is_dir, n.name.lower()))
        return root

    def root(self) -> VFSNode:
        return self._tree

    def _staged_content(self, vpath: str) -> bytes | _SharedSpool | None:
        staged = self._staged
        return staged[1] if staged is not None and staged[0] == vpath else None

    def read(self, node: VFSNode) -> bytes:
        stored = self._stored_content.get(node.path)
        if stored is not None:
            return stored
        staged = self._staged_content(node.path)
        if isinstance(staged, bytes):
            return staged
        if staged is not None:
            return staged.pread(0, staged.size)
        member = self._members.get(node.path)
        if member is None:
            raise FileNotFoundError(f"Not in TAR: {node.path}")
        with self._tf_lock:
            f = self._tf.extractfile(member)
            if f is None:
                raise OSError(f"Cannot extract (symlink or special file): {node.path}")
            return f.read()

    def needs_prepare(self, node: VFSNode) -> bool:
        # Reaching a member of a compressed TAR means decompressing all that
        # precedes it; a plain one is read in place.
        return (
            self._compressed
            and node.path in self._members
            and self._staged_content(node.path) is None
        )

    def prepare(self, node: VFSNode) -> None:
        """Decompress *node* once, so that opening it right after doesn't
        decompress the archive up to it again: into memory, or a spool file
        for a large member. Only the last prepared member is kept."""
        if not self.needs_prepare(node):
            return
        member = self._members[node.path]
        with self._tf_lock:
            f = self._tf.extractfile(member)
            if f is None:
                raise OSError(f"Cannot extract (symlink or special file): {node.path}")
            with f:
                if node.size <= STREAM_THRESHOLD:
                    self._staged = (node.path, f.read())
                    return
                spool = tempdir.spool_file("crush-tar-")
                shutil.copyfileobj(f, spool, COPY_CHUNK)
        self._staged = (node.path, _SharedSpool(spool, spool.tell()))

    def peek(self, node: VFSNode, n: int = 32) -> bytes:
        stored = self._stored_content.get(node.path)
        if stored is not None:
            return stored[:n]
        member = self._members.get(node.path)
        if member is None:
            raise FileNotFoundError(f"Not in TAR: {node.path}")
        head = self._head_cache.get(node.path)
        if head is not None and (n <= len(head) or len(head) >= member.size):
            return head[:n]
        with self._tf_lock:
            f = self._tf.extractfile(member)
            if f is None:
                raise OSError(f"Cannot extract (symlink or special file): {node.path}")
            with f:
                return f.read(n)

    def peek_if_cached(self, node: VFSNode, n: int = 32) -> bytes | None:
        # Reaching a member of a compressed TAR means decompressing what
        # precedes it; only the heads kept while building the tree are free.
        # A plain TAR is read in place -- unless another thread holds it.
        stored = self._stored_content.get(node.path)
        if stored is not None:
            return stored[:n]
        member = self._members.get(node.path)
        head = self._head_cache.get(node.path)
        if member is not None and head is not None and (n <= len(head) or len(head) >= member.size):
            return head[:n]
        staged = self._staged_content(node.path)
        if staged is not None:
            return staged[:n] if isinstance(staged, bytes) else staged.pread(0, n)
        if self._compressed or member is None or not self._tf_lock.acquire(blocking=False):
            return None
        try:
            f = self._tf.extractfile(member)
            if f is None:
                return None
            with f:
                return f.read(n)
        finally:
            self._tf_lock.release()

    def open(self, node: VFSNode) -> IO[bytes]:
        staged = self._staged_content(node.path)
        if isinstance(staged, _SharedSpool):
            return staged.reader()
        if node.size <= STREAM_THRESHOLD or node.path in self._stored_content or staged is not None:
            return BytesIO(self.read(node))
        member = self._members.get(node.path)
        if member is None:
            raise FileNotFoundError(f"Not in TAR: {node.path}")
        with self._tf_lock:
            f = self._tf.extractfile(member)
        if f is None:
            raise OSError(f"Cannot extract (symlink or special file): {node.path}")
        return buffered(LockedStream(f, self._tf_lock))

    def close(self) -> None:
        self._tf.close()

    def file_count(self, node: VFSNode) -> int:
        return self._file_counts.get(node.path, 0)

    def total_size(self, node: VFSNode) -> int:
        return self._total_sizes.get(node.path, 0)

    def _compute_file_counts(self, node: VFSNode) -> int:
        if not node.is_dir:
            self._file_counts[node.path] = 1
            return 1
        total = 0
        for child in node.children:
            total += self._compute_file_counts(child)
        self._file_counts[node.path] = total
        return total

    def _compute_total_sizes(self, node: VFSNode) -> int:
        if not node.is_dir:
            self._total_sizes[node.path] = node.size
            return node.size
        total = 0
        for child in node.children:
            total += self._compute_total_sizes(child)
        self._total_sizes[node.path] = total
        return total


class GzipVFS(VFS):
    """VFS backed by a standalone gzip-compressed file (not a .tar.gz — a
    single compressed file, e.g. a rotated log like syslog.gz).

    Presents as a directory containing the one decompressed member. The
    member's name comes from the gzip header's stored original filename
    (FNAME flag, RFC 1952) when present, otherwise falls back to the
    archive's own name with .gz/.tgz stripped. Concatenated gzip members
    (RFC 1952 permits multiple streams back to back in one file) are
    decompressed in full, matching what the gzip module and `gzip -d` do —
    the size is computed from the actual decompressed bytes rather than the
    trailer's ISIZE field, which only covers the last member and wraps at
    4 GiB.
    """

    def __init__(self, path: str | Path) -> None:
        self._gz_path = Path(path)
        member_name, mtime = self._read_header_metadata()
        # One chunked pass computes the real decompressed size. The bytes are
        # only kept in memory while they stay under STREAM_THRESHOLD; a larger
        # member is re-decompressed from the file on demand instead.
        self._data: bytes | None = None
        kept: list[bytes] | None = []
        self._size = 0
        with gzip.open(self._gz_path, "rb") as f:
            while chunk := f.read(COPY_CHUNK):
                self._size += len(chunk)
                if kept is not None:
                    kept.append(chunk)
                    if self._size > STREAM_THRESHOLD:
                        kept = None
        if kept is not None:
            self._data = b"".join(kept)
        # A large member, once decompressed into a spool by prepare().
        self._staged: _SharedSpool | None = None
        self._member_path = f"/{member_name}"
        self._root = VFSNode(name=self._gz_path.name, path="/", is_dir=True)
        self._root.children.append(
            VFSNode(
                name=member_name,
                path=self._member_path,
                is_dir=False,
                size=self._size,
                modified=mtime,
                # RFC 1952 2.3.1: "MTIME = 0 means no time stamp is
                # available" -- said, so the empty field isn't read as unread.
                stored_times=[] if mtime is not None or not self._has_header else [
                    StoredTime(MODIFIED, ParseIssue("time.gzip_header"),
                               note=ParseIssue("time.gzip_mtime_zero")),
                ],
            )
        )

    def _read_header_metadata(self) -> tuple[str, float | None]:
        """Parse the gzip header (RFC 1952) for the original filename and
        mtime, without decompressing. mtime is None when the header stores
        0, which the RFC defines as no time stamp."""
        name = None
        mtime: float | None = None
        self._has_header = False
        with open(self._gz_path, "rb") as f:
            head = f.read(4096)
        if len(head) >= 10 and head[0:2] == b"\x1f\x8b":
            self._has_header = True
            flg = head[3]
            mtime_val = int.from_bytes(head[4:8], "little")
            if mtime_val:
                mtime = float(mtime_val)
            pos = 10
            if flg & 0x04 and len(head) >= pos + 2:  # FEXTRA
                xlen = int.from_bytes(head[pos:pos + 2], "little")
                pos += 2 + xlen
            if flg & 0x08 and 0 <= pos < len(head):  # FNAME
                end = head.find(b"\x00", pos)
                if end != -1:
                    try:
                        name = head[pos:end].decode("latin-1") or None
                    except Exception:
                        name = None
        if not name:
            stem = self._gz_path.name
            if stem.lower().endswith(".tgz"):
                name = stem[:-4] + ".tar"
            elif stem.lower().endswith(".gz"):
                name = stem[:-3]
            else:
                name = stem + ".out"
            if not name:
                name = "data"
        return name, mtime

    def root(self) -> VFSNode:
        return self._root

    def read(self, node: VFSNode) -> bytes:
        if node.path != self._member_path:
            raise FileNotFoundError(f"Not in gzip: {node.path}")
        if self._data is not None:
            return self._data
        if self._staged is not None:
            return self._staged.pread(0, self._staged.size)
        with gzip.open(self._gz_path, "rb") as f:
            return f.read()

    def open(self, node: VFSNode) -> IO[bytes]:
        if node.path != self._member_path:
            raise FileNotFoundError(f"Not in gzip: {node.path}")
        if self._data is not None:
            return BytesIO(self._data)
        if self._staged is not None:
            return self._staged.reader()
        return cast(IO[bytes], gzip.open(self._gz_path, "rb"))

    def peek_if_cached(self, node: VFSNode, n: int = 32) -> bytes | None:
        # The member starts at the start of the stream: a short read.
        return self.peek(node, n)

    def needs_prepare(self, node: VFSNode) -> bool:
        # A member too large to keep in memory is decompressed again on
        # every read; prepare() does that once, into a spool file.
        return node.path == self._member_path and self._data is None and self._staged is None

    def prepare(self, node: VFSNode) -> None:
        if not self.needs_prepare(node):
            return
        spool = tempdir.spool_file("crush-gz-")
        with gzip.open(self._gz_path, "rb") as f:
            shutil.copyfileobj(f, spool, COPY_CHUNK)
        self._staged = _SharedSpool(spool, spool.tell())

    def file_count(self, node: VFSNode) -> int:
        return 1

    def total_size(self, node: VFSNode) -> int:
        return self._size


class AndroidBackupVFS(TarVFS):
    """VFS backed by an `adb backup` container (.ab), encrypted or not.

    The .ab format is a text header (magic, version, compressed flag,
    encryption flag) followed by a single tar stream, optionally
    deflate-compressed and/or AES-256 encrypted (see
    `crush.core.android_backup_crypto` for the password-based key unwrap).

    The tar stream is decompressed/decrypted once, chunk by chunk, into an
    unlinked temp file (in the configured temp directory) and then handled
    identically to a plain TarVFS by reusing its tree-building and read
    logic. Nothing of the payload is held in RAM, so a multi-GB backup opens
    with bounded memory.
    """

    def __init__(self, path: str | Path, *, password: str = "") -> None:
        self._tar_path = Path(path)
        self._spool: IO[bytes] = tempdir.spool_file("crush-ab-")
        try:
            self._extract_tar_to(self._tar_path, password, self._spool)
            self._spool.seek(0)
            self._tf = tarfile.open(fileobj=self._spool, mode="r:")
        except BaseException:
            self._spool.close()
            raise
        self._tf_lock = threading.Lock()
        self._members: dict[str, tarfile.TarInfo] = {}
        self._staged = None
        self._compressed = False  # the tar stream now sits uncompressed in the spool
        self._tree = self._build_tree()
        self._file_counts: dict[str, int] = {}
        self._total_sizes: dict[str, int] = {}
        self._compute_file_counts(self._tree)
        self._compute_total_sizes(self._tree)

    def close(self) -> None:
        super().close()
        self._spool.close()

    @staticmethod
    def _read_chunks(f: IO[bytes]) -> Iterator[bytes]:
        while True:
            chunk = f.read(COPY_CHUNK)
            if not chunk:
                return
            yield chunk

    @staticmethod
    def _inflate(chunks: Iterator[bytes]) -> Iterator[bytes]:
        inflater = zlib.decompressobj()
        for chunk in chunks:
            out = inflater.decompress(chunk)
            if out:
                yield out
        tail = inflater.flush()
        if tail:
            yield tail

    @staticmethod
    def _extract_tar_to(path: Path, password: str, out: IO[bytes]) -> None:
        with open(path, "rb") as f:
            magic = f.readline().strip()
            if magic != b"ANDROID BACKUP":
                raise ParseIssueError(ParseIssue("vfs.ab_not_backup", {"path": str(path)}))
            version = int(f.readline().strip())
            compressed = f.readline().strip() == b"1"
            encryption = f.readline().strip()

            chunks: Iterator[bytes]
            if encryption == b"none":
                chunks = AndroidBackupVFS._read_chunks(f)
            else:
                if encryption != b"AES-256":
                    raise ParseIssueError(ParseIssue("vfs.ab_unsupported_encryption", {"value": repr(encryption)}))
                if not password:
                    raise PasswordRequiredError(ParseIssue("password.ab_required", {"path": str(path)}))

                user_salt = bytes.fromhex(f.readline().strip().decode("ascii"))
                checksum_salt = bytes.fromhex(f.readline().strip().decode("ascii"))
                rounds = int(f.readline().strip())
                user_iv = bytes.fromhex(f.readline().strip().decode("ascii"))
                master_key_blob = bytes.fromhex(f.readline().strip().decode("ascii"))

                from crush.core import android_backup_crypto

                master_key, master_iv = android_backup_crypto.unwrap_master_key(
                    password, user_salt, checksum_salt, rounds, user_iv, master_key_blob, version
                )
                chunks = android_backup_crypto.decrypt_payload_stream(
                    master_key, master_iv, AndroidBackupVFS._read_chunks(f)
                )
            if compressed:
                chunks = AndroidBackupVFS._inflate(chunks)
            for chunk in chunks:
                out.write(chunk)


def _clear_wal_header_flag(manifest_db: bytes) -> bytes:
    """Clear the WAL flag in a SQLite header so sqlite3's deserialize() can open it.

    Real-world Manifest.db files are commonly checkpointed WAL databases (file
    format read/write version = 2 at header offsets 18/19). sqlite3.Connection
    .deserialize() opens the buffer as a plain in-memory database and can't
    handle that mode — but since Manifest.db always travels without its `-wal`
    file, everything is already checkpointed into the main pages, so flipping
    the version bytes back to 1 (rollback journal) is safe and doesn't touch
    any actual table data.
    """
    if len(manifest_db) >= 20 and manifest_db[18] == 2 and manifest_db[19] == 2:
        manifest_db = manifest_db[:18] + b"\x01\x01" + manifest_db[20:]
    return manifest_db


class ITunesBackupVFS(VFS):
    """VFS backed by an iTunes/Finder iOS backup directory.

    A backup directory holds `Manifest.db` (SQLite table `Files`: fileID,
    domain, relativePath, flags) plus the actual file contents stored flat
    under the backup root, named by fileID (a SHA1 hash) — sharded into 256
    two-character subdirectories since iOS 10, flat before that. The virtual
    tree is built from `domain/relativePath` so it reads like the on-device
    filesystem instead of the flat on-disk fileID layout.

    Since iOS 10.2, `Manifest.db` itself is always AES encrypted (see
    `crush.core.ios_keybag`) regardless of whether the backup has a password;
    `password` only needs to be non-empty for backups with `IsEncrypted=True`.
    """

    _FLAG_DIR = 2  # iOS backup Files.flags: 1 = file, 2 = directory, 4 = symlink.
    _FLAG_SYMLINK = 4
    _FILE_ID = re.compile(r"[0-9a-fA-F]{40}")  # SHA-1 of "domain-relativePath"

    def __init__(
        self, path: str | Path, *, password: str = "", _cleanup_dir: Path | None = None
    ) -> None:
        self._backup_path = Path(path)
        self._password = password
        self._cleanup_dir = _cleanup_dir
        self._keybag: ios_keybag.BackupKeyBag | None = None

        self._file_locations: dict[str, Path] = {}
        self._file_protection: dict[str, tuple[int, bytes]] = {}
        self._stored_content: dict[str, bytes] = {}  # symbolic links: their target
        self._tree = self._build_tree()
        self._file_counts: dict[str, int] = {}
        self._total_sizes: dict[str, int] = {}
        self._compute_file_counts(self._tree)
        self._compute_total_sizes(self._tree)

    def _load_manifest_db_bytes(self) -> bytes:
        manifest_plist_path = self._backup_path / "Manifest.plist"
        manifest_plist: dict[str, object] = {}
        if manifest_plist_path.is_file():
            manifest_plist = plistlib.loads(manifest_plist_path.read_bytes())

        if manifest_plist.get("IsEncrypted", False) and not self._password:
            raise PasswordRequiredError(
                ParseIssue("password.itunes_required", {"path": str(self._backup_path)})
            )

        raw = (self._backup_path / "Manifest.db").read_bytes()
        if "BackupKeyBag" not in manifest_plist:
            return raw  # Pre-iOS-10.2 backup: Manifest.db was never encrypted.

        from crush.core import ios_keybag

        self._keybag = ios_keybag.BackupKeyBag(
            cast(bytes, manifest_plist["BackupKeyBag"]), self._password
        )
        manifest_key = self._keybag.unwrap_manifest_key(cast(bytes, manifest_plist["ManifestKey"]))
        return ios_keybag.aes_cbc_decrypt_and_unpad(manifest_key, raw)

    @property
    def password(self) -> str:
        """The password it was opened with ("" for none)."""
        return self._password

    def close(self) -> None:
        if self._cleanup_dir is not None:
            tempdir.remove(self._cleanup_dir)  # logs what it can't remove
            self._cleanup_dir = None

    def _build_tree(self) -> VFSNode:
        root = VFSNode(name=self._backup_path.name, path="/", is_dir=True)
        nodes: dict[str, VFSNode] = {"/": root}

        conn = sqlite3.connect(":memory:")
        try:
            conn.deserialize(_clear_wal_header_flag(self._load_manifest_db_bytes()))
            rows = conn.execute(
                "SELECT fileID, domain, relativePath, flags, file FROM Files"
            ).fetchall()
        finally:
            conn.close()

        for file_id, domain, relative_path, flags, file_blob in rows:
            raw_path = f"{domain}/{relative_path}" if relative_path else domain
            parts = [p for p in raw_path.split("/") if p]
            if not parts:
                continue
            is_leaf_dir = flags == self._FLAG_DIR
            virtual_path = "/"
            for depth, _ in enumerate(parts, 1):
                virtual_path = "/" + "/".join(parts[:depth])
                if virtual_path not in nodes:
                    is_dir = depth < len(parts) or is_leaf_dir
                    node = VFSNode(name=parts[depth - 1], path=virtual_path, is_dir=is_dir)
                    parent_path = "/" + "/".join(parts[: depth - 1]) if depth > 1 else "/"
                    nodes[parent_path].children.append(node)
                    nodes[virtual_path] = node
            if not is_leaf_dir and self._keybag is not None and file_blob:
                from crush.core import ios_keybag

                try:
                    protection = ios_keybag.extract_file_protection(file_blob)
                except Exception as exc:
                    # Malformed per-file metadata: the bytes can only be shown
                    # as stored -- which for an encrypted backup is ciphertext.
                    protection = None
                    nodes[virtual_path].status = ParseIssue(
                        "entry.file_key_unreadable", detail=str(exc),
                    )
                if protection is not None:
                    self._file_protection[virtual_path] = protection
            if flags == self._FLAG_SYMLINK:
                # A link has no content file in the backup; its target is
                # recorded in the file's metadata blob.
                node = nodes[virtual_path]
                target = None
                if file_blob:
                    from crush.core import ios_keybag

                    try:
                        target = ios_keybag.extract_symlink_target(file_blob)
                    except Exception:
                        target = None
                if target is None:
                    node.status = ParseIssue("entry.symlink_no_target")
                    self._stored_content[virtual_path] = b""
                else:
                    node.status = ParseIssue("entry.symlink_target", {"target": target})
                    self._stored_content[virtual_path] = target.encode("utf-8")
                node.size = len(self._stored_content[virtual_path])
            elif not is_leaf_dir:
                self._attach_stored_file(nodes[virtual_path], file_id)

        for node in nodes.values():
            node.children.sort(key=lambda n: (not n.is_dir, n.name.lower()))
        return root

    def _attach_stored_file(self, node: VFSNode, file_id: object) -> None:
        """Point *node* at the file storing its content in the backup, or give
        it a status saying why no content is read.

        fileID comes from the evidence. Only a SHA-1 hash is looked up: any
        other value could name a path outside the backup (absolute, with
        "../", or a UNC share that Windows would contact), so it never reaches
        the filesystem. A link (symbolic link or junction) in place of the
        stored file or its shard folder is shown with its target and never
        followed: following it would show bytes from outside the backup.
        """
        if not isinstance(file_id, str) or not self._FILE_ID.fullmatch(file_id):
            raw = file_id if isinstance(file_id, str) else repr(file_id)
            node.status = join_notes([
                node.status, ParseIssue("entry.backup_file_id_invalid", {"file_id": raw}),
            ])
            self._stored_content[node.path] = b""
            node.size = 0
            return
        # Sharded into "ab/ab..." since iOS 10, flat before.
        for parts in ((file_id[:2], file_id), (file_id,)):
            path = self._backup_path
            for i, part in enumerate(parts):
                path = path / part
                try:
                    st = path.lstat()
                except OSError:
                    break
                if _is_link(st):
                    self._attach_link(node, path)
                    return
                if i < len(parts) - 1:
                    if not stat.S_ISDIR(st.st_mode):
                        break
                elif stat.S_ISREG(st.st_mode):
                    node.size = st.st_size
                    self._file_locations[node.path] = path
                    return
        node.status = join_notes([
            node.status, ParseIssue("entry.no_backup_content", {"file_id": file_id}),
        ])

    def _attach_link(self, node: VFSNode, path: Path) -> None:
        """*node*'s stored file (or its shard folder) is a link: its target is
        the content, as for a link in a folder (DirectoryVFS)."""
        rel = path.relative_to(self._backup_path).as_posix()
        try:
            target = os.readlink(path)
        except OSError as exc:
            issue = ParseIssue("entry.backup_file_link_unreadable", {"path": rel}, detail=str(exc))
            self._stored_content[node.path] = b""
        else:
            issue = ParseIssue("entry.backup_file_linked", {"path": rel, "target": target})
            self._stored_content[node.path] = os.fsencode(target)
        node.status = join_notes([node.status, issue])
        node.size = len(self._stored_content[node.path])

    def note_zip_unpacking(self, unpacked: _ZipUnpacking) -> None:
        """A backup unpacked from a ZIP (open_itunes_backup_from_zip()):
        each file whose stored file the ZIP holds more than once says so;
        a duplicated path no file is stored under (Manifest.db, ...) and
        the members not unpacked are noted on the root."""
        on_nodes: set[str] = set()
        pending = [self._tree]
        while pending:
            node = pending.pop()
            pending.extend(node.children)
            rel = self.original_backup_path(node)
            count = unpacked.duplicates.get(rel) if rel is not None else None
            if count is not None:
                assert rel is not None
                node.status = join_notes([node.status, ParseIssue(
                    "vfs.itunes_zip_duplicate", {"path": rel, "count": count},
                )])
                on_nodes.add(rel)
        notes: list[Any] = [self._tree.status]
        notes.extend(
            ParseIssue("vfs.itunes_zip_duplicate", {"path": rel, "count": count})
            for rel, count in sorted(unpacked.duplicates.items()) if rel not in on_nodes
        )
        if unpacked.not_unpacked:
            notes.append(ParseIssue("vfs.itunes_zip_not_unpacked", {
                "count": len(unpacked.not_unpacked), "names": ", ".join(unpacked.not_unpacked),
            }))
        self._tree.status = join_notes(notes)

    def original_backup_path(self, node: VFSNode) -> str | None:
        """On-disk path (relative to the backup root) this node's content is
        actually stored under, e.g. "ab/ab54f7c9...e1" — the raw fileID-named
        file, before domain/relativePath resolution. None for directories or
        entries with no backing file (e.g. unresolved manifest rows). With
        "/" on every OS."""
        located = self._file_locations.get(node.path)
        if located is None:
            return None
        return located.relative_to(self._backup_path).as_posix()

    def root(self) -> VFSNode:
        return self._tree

    def read(self, node: VFSNode) -> bytes:
        stored = self._stored_content.get(node.path)
        if stored is not None:
            return stored
        located = self._file_locations.get(node.path)
        if located is None:
            raise FileNotFoundError(f"Not backed by a file in the backup: {node.path}")
        raw = _read_noatime(located)
        protection = self._file_protection.get(node.path)
        if protection is None or self._keybag is None:
            return raw
        protection_class, encryption_key_entry = protection
        file_key = self._keybag.unwrap_file_key(protection_class, encryption_key_entry)

        from crush.core import ios_keybag

        return ios_keybag.aes_cbc_decrypt_and_unpad(file_key, raw)

    def peek_if_cached(self, node: VFSNode, n: int = 32) -> bytes | None:
        # A plain backup file is a short read on disk; an encrypted one is
        # decrypted first (whole, up to STREAM_THRESHOLD).
        stored = self._stored_content.get(node.path)
        if stored is not None:
            return stored[:n]
        located = self._file_locations.get(node.path)
        if located is None:
            return None
        if self._file_protection.get(node.path) is not None and self._keybag is not None:
            return None
        with _open_noatime(located) as f:
            return f.read(n)

    def open(self, node: VFSNode) -> IO[bytes]:
        stored = self._stored_content.get(node.path)
        if stored is not None:
            return BytesIO(stored)
        located = self._file_locations.get(node.path)
        if located is None:
            raise FileNotFoundError(f"Not backed by a file in the backup: {node.path}")
        protection = self._file_protection.get(node.path)
        if protection is None or self._keybag is None:
            return _open_noatime(located)
        if located.stat().st_size <= STREAM_THRESHOLD:
            return BytesIO(self.read(node))
        protection_class, encryption_key_entry = protection
        file_key = self._keybag.unwrap_file_key(protection_class, encryption_key_entry)

        from crush.core import ios_keybag

        def make_iter() -> Iterator[bytes]:
            with _open_noatime(located) as f:
                yield from ios_keybag.aes_cbc_decrypt_stream(
                    file_key, iter(lambda: f.read(COPY_CHUNK), b"")
                )

        return buffered(IterStream(make_iter, node.size))

    def file_count(self, node: VFSNode) -> int:
        return self._file_counts.get(node.path, 0)

    def total_size(self, node: VFSNode) -> int:
        return self._total_sizes.get(node.path, 0)

    def _compute_file_counts(self, node: VFSNode) -> int:
        if not node.is_dir:
            self._file_counts[node.path] = 1
            return 1
        total = 0
        for child in node.children:
            total += self._compute_file_counts(child)
        self._file_counts[node.path] = total
        return total

    def _compute_total_sizes(self, node: VFSNode) -> int:
        if not node.is_dir:
            self._total_sizes[node.path] = node.size
            return node.size
        total = 0
        for child in node.children:
            total += self._compute_total_sizes(child)
        self._total_sizes[node.path] = total
        return total


# py7zr has no way to write directly into a caller-supplied buffer of unknown
# size, so BytesIOFactory needs a byte cap up front. Set it absurdly high so it
# never truncates a real file — see feedback_no_silent_limits in project memory.
_SEVENZIP_EXTRACT_LIMIT = 1 << 40  # 1 TiB

# Bounds peak memory for prefetch_all() (bulk decompression of every entry in
# one pass, to avoid re-decompressing shared solid blocks once per file).
# Archives above this size fall back to extracting one entry at a time —
# slower but bounded to whatever the caller actually reads, never skipped or
# truncated, just a different (still fully correct) code path.
_SEVENZIP_PREFETCH_SIZE_LIMIT = 1 << 30  # 1 GiB


def _make_7z_spool_factory() -> Any:
    """A py7zr WriterFactory that writes each extracted member into an
    unlinked temp file instead of memory. Built lazily so importing this
    module never requires py7zr."""
    from py7zr.io import Py7zIO, WriterFactory

    class _SpoolIO(Py7zIO):
        def __init__(self) -> None:
            self.fh = tempdir.spool_file("crush-7z-")

        def write(self, s: bytes | bytearray) -> int:
            return self.fh.write(s)

        def read(self, size: int | None = None) -> bytes:
            return self.fh.read(-1 if size is None else size)

        def seek(self, offset: int, whence: int = 0) -> int:
            return self.fh.seek(offset, whence)

        def flush(self) -> None:
            self.fh.flush()

        def size(self) -> int:
            pos = self.fh.tell()
            end = self.fh.seek(0, 2)
            self.fh.seek(pos)
            return end

    class _SpoolFactory(WriterFactory):
        def __init__(self) -> None:
            self._files: dict[str, _SpoolIO] = {}

        def create(self, filename: str) -> Py7zIO:
            spool = _SpoolIO()
            self._files[filename] = spool
            self.last = spool
            return spool

        def take(self, filename: str) -> IO[bytes]:
            spool = self._files[filename]
            spool.fh.seek(0)
            return spool.fh

    return _SpoolFactory()


class _SharedSpool:
    """One extracted entry in an unlinked temp file, read by any number of
    independent readers (each with its own position). The file closes when
    the last reference -- the owner's or a reader's -- goes away."""

    def __init__(self, fh: IO[bytes], size: int) -> None:
        self._fh = fh
        self._lock = threading.Lock()
        self.size = size

    def pread(self, offset: int, n: int) -> bytes:
        with self._lock:
            self._fh.seek(offset)
            return self._fh.read(n)

    def reader(self) -> IO[bytes]:
        return io.BufferedReader(_SharedSpoolReader(self), buffer_size=1 << 20)


class _SharedSpoolReader(io.RawIOBase):
    def __init__(self, spool: _SharedSpool) -> None:
        self._spool = spool
        self._pos = 0

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def readinto(self, b: Any) -> int:
        data = self._spool.pread(self._pos, len(b))
        b[: len(data)] = data
        self._pos += len(data)
        return len(data)

    def seek(self, offset: int, whence: int = 0) -> int:
        base = {0: 0, 1: self._pos, 2: self._spool.size}[whence]
        self._pos = max(0, base + offset)
        return self._pos

    def tell(self) -> int:
        return self._pos


# How much of each 7z entry peek() extracts and keeps: enough for every
# caller's sniff (type labels read 2048, archive sniffing SNIFF_BYTES).
_SEVENZIP_HEAD_BYTES = 4096


class _SevenZipStop(Exception):
    """Raised from a head writer to end a py7zr extraction early: the
    wanted heads are in, or the caller cancelled."""


def _make_7z_head_factory(n: int, stop_when: Callable[[list[Any]], bool]) -> Any:
    """A py7zr WriterFactory that keeps only the first *n* bytes of every
    product, in creation order, and discards the rest -- nothing is held in
    memory or spooled beyond that. After every write *stop_when(products)*
    decides whether to end the extraction there (_SevenZipStop), so a
    single peek doesn't decompress the rest of its solid block."""
    from py7zr.io import Py7zIO, WriterFactory

    class _HeadIO(Py7zIO):
        def __init__(self) -> None:
            self.head = bytearray()
            self.total = 0

        def write(self, s: bytes | bytearray) -> int:
            self.total += len(s)
            if len(self.head) < n:
                self.head += s[: n - len(self.head)]
            if stop_when(factory.products):
                raise _SevenZipStop
            return len(s)

        def read(self, size: int | None = None) -> bytes:
            return b""

        def seek(self, offset: int, whence: int = 0) -> int:
            return 0

        def flush(self) -> None:
            pass

        def size(self) -> int:
            return self.total

    class _HeadFactory(WriterFactory):
        def __init__(self) -> None:
            self.products: list[_HeadIO] = []

        def create(self, filename: str) -> Py7zIO:
            product = _HeadIO()
            self.products.append(product)
            return product

    factory = _HeadFactory()
    return factory


def _make_7z_sequence_factory(spool: bool) -> Any:
    """A py7zr WriterFactory that keeps every product in creation order
    (see SevenZipVFS._extract_entries): in memory, or each in an unlinked
    temp file when *spool* (large entries)."""
    from py7zr.io import Py7zBytesIO, WriterFactory

    spool_factory = _make_7z_spool_factory() if spool else None

    class _SequenceFactory(WriterFactory):
        def __init__(self) -> None:
            self.products: list[Any] = []

        def create(self, filename: str) -> Any:
            if spool_factory is not None:
                spool_factory.create(filename)
                product = spool_factory.last
                self.products.append(product.fh)
                return product
            product = Py7zBytesIO(filename, _SEVENZIP_EXTRACT_LIMIT)
            self.products.append(product)
            return product

    return _SequenceFactory()


class SevenZipVFS(VFS):
    """VFS backed by a 7z archive, encrypted or not.

    Unlike zipfile/tarfile, py7zr cannot open an arbitrary entry as an
    independent stream — solid compression blocks mean extracting any file
    requires a full pass over the archive, and the archive object must be
    reset() before the next operation. Reads are therefore fully serialized
    under a per-instance lock (the whole extract+reset cycle, not just the
    file object as in ZipVFS).

    py7zr handles the AES/PBKDF2 decryption itself; this class only needs to
    pass the password through and translate its exceptions to the shared
    PasswordRequiredError/WrongPasswordError contract. Two cases:
    - Header encryption (file listing itself is encrypted): py7zr raises
      PasswordRequired() at construction with no password, or a bare
      TypeError ("Unknown field: ...") with a wrong one — decrypting the
      header with the wrong AES key yields garbage that fails to parse as a
      valid 7z header structure, so py7zr has no way to tell "wrong
      password" apart from "corrupt file" there.
    - Content-only encryption: construction/listing always succeeds; a
      missing password raises PasswordRequired() at extract() time. A wrong
      one decrypts to garbage -- AES-CBC has no built-in integrity check the
      way RFC 3394 key-wrap does -- and *which* exception that garbage then
      trips is unstable across platforms/py7zr versions, same as the header
      case above: usually lzma.LZMAError ("Corrupt input data") when the
      garbage doesn't even decompress, but observed as py7zr's own
      CrcError on macOS CI when it happens to decompress into something
      that still fails the archive's own CRC32 check, and as EOFError
      ("Already at end of stream", about 1 in 250 random salts) when the
      garbage starts with an LZMA2 end marker and py7zr asks the finished
      decoder for more.
    """

    def __init__(self, path: str | Path, *, password: str = "") -> None:
        import py7zr

        self._path = Path(path)
        try:
            self._zf = py7zr.SevenZipFile(self._path, "r", password=password or None)
        except py7zr.exceptions.PasswordRequired as exc:
            raise PasswordRequiredError(ParseIssue("password.7z_required", {"path": str(path)})) from exc
        except (TypeError, py7zr.exceptions.Bad7zFile) as exc:
            # Decrypting the header with the wrong AES key yields garbage
            # that fails to parse as a valid 7z header structure -- py7zr
            # has no way to tell "wrong password" apart from "corrupt file"
            # here, and *which* parse step trips first (and so which
            # exception type surfaces) is not stable across py7zr versions
            # or even across archives on different platforms: observed as a
            # bare TypeError ("Unknown field: ...") on Linux and a
            # Bad7zFile ("end id expected but ... found") on Windows CI for
            # the same wrong-password fixture.
            if password:
                raise WrongPasswordError(ParseIssue("password.7z_wrong")) from exc
            raise
        self._zf_lock = threading.Lock()
        # virtual path -> stored filename, and its position in the archive's
        # entry list: several entries may share one filename, and py7zr
        # extracts them in archive order (see _extract_entries).
        self._entry_names: dict[str, str] = {}
        self._entry_order: dict[str, int] = {}
        self._entry_sizes: dict[str, int] = {}
        self._entry_block: dict[str, int | None] = {}
        # Foreground reads waiting for (or holding) the archive: the
        # background head pass steps aside for them (prefetch_heads).
        self._foreground = 0
        self._foreground_lock = threading.Lock()
        self._read_cache: dict[str, bytes] = {}  # by virtual path
        # First _SEVENZIP_HEAD_BYTES of entries peeked at, by virtual path.
        self._head_cache: dict[str, bytes] = {}
        # The large entry last brought within reach by prepare(): (virtual
        # path, unlinked spool file). Replacing it drops this reference;
        # the file closes once no reader still holds it.
        self._staged: tuple[str, _SharedSpool] | None = None
        self._tree = self._build_tree()
        self._validate_password_against_content()
        self._file_counts: dict[str, int] = {}
        self._total_sizes: dict[str, int] = {}
        self._compute_file_counts(self._tree)
        self._compute_total_sizes(self._tree)

    def _validate_password_against_content(self) -> None:
        """Header encryption already failed at construction if the password
        was missing/wrong. Content-only encryption doesn't block listing, so
        without this check a missing/wrong password would only surface later
        — confusingly, from a background type-detection prescan or when the
        user opens a specific file — instead of immediately at open time like
        every other password-protected VFS in this module.
        """
        if not self._entry_names:
            return
        from py7zr.io import NullIOFactory

        # The smallest entry is enough to prove the key works (all content
        # shares one), and is the cheapest to decompress. Its bytes are only
        # kept when small -- a huge first entry must not be pinned in RAM.
        sizes = {n.path: n.size for n in self._iter_files(self._tree)}
        # An empty entry has no data stream, so it proves nothing about the key.
        candidates = [vp for vp in self._entry_names if sizes.get(vp, 0) > 0] or list(self._entry_names)
        vpath = min(candidates, key=lambda vp: sizes.get(vp, 0))
        with self._zf_lock:
            if sizes.get(vpath, 0) <= STREAM_THRESHOLD:
                for vp, data in self._extract_bytes([vpath]).items():
                    self._read_cache[vp] = data
            else:
                self._extract([self._entry_names[vpath]], NullIOFactory())  # type: ignore[no-untyped-call]

    @staticmethod
    def _iter_files(node: VFSNode) -> Iterator[VFSNode]:
        stack = [node]
        while stack:
            cur = stack.pop()
            if cur.is_dir:
                stack.extend(cur.children)
            else:
                yield cur

    def _build_tree(self) -> VFSNode:
        root = VFSNode(name=self._path.name, path="/", is_dir=True)
        nodes: dict[str, VFSNode] = {"/": root}
        occurrences: dict[str, list[VFSNode]] = {}

        infos = self._zf.list()
        self._zf.reset()
        # Which solid block (py7zr "folder") holds each entry: the head pass
        # works block by block (see prefetch_heads). files and list() come
        # from the same header, in the same order.
        files = list(self._zf.files)
        aligned = len(files) == len(infos) and all(
            f.filename == i.filename for f, i in zip(files, infos)
        )
        folders = (
            [id(f.folder) if f.folder is not None else None for f in files]
            if aligned
            else [None] * len(infos)
        )
        # Each entry's own last-write FILETIME (UTC), or None when it stores
        # none: list() carries the previous entry's time on to such an entry.
        writes: list[int | None] | None = (
            [f.lastwritetime for f in files] if aligned else None
        )

        # Folders only implied by a member's path: no record, so no time.
        implied: set[str] = set()

        # Archive order, so same-named entries are numbered as stored.
        for order, info in enumerate(infos):
            parts = _member_parts(info.filename.rstrip("/"))
            if not parts:
                continue
            ts: float | None
            if writes is not None:
                ft = writes[order]
                ts = filetime_to_unix(int(ft)) if ft is not None else None
            else:
                # list()'s creationtime is the last-write time (UTC).
                ts = info.creationtime.timestamp() if info.creationtime else None
            for depth in range(1, len(parts)):
                virtual_path = "/" + "/".join(parts[:depth])
                if virtual_path not in nodes:
                    parent_path = "/" + "/".join(parts[: depth - 1]) if depth > 1 else "/"
                    node = VFSNode(name=parts[depth - 1], path=virtual_path, is_dir=True)
                    nodes[parent_path].children.append(node)
                    nodes[virtual_path] = node
                    implied.add(virtual_path)
            stored_path = "/" + "/".join(parts)
            parent_path = "/" + "/".join(parts[:-1]) if len(parts) > 1 else "/"
            name = parts[-1]
            if info.is_directory:
                if stored_path not in nodes:
                    node = VFSNode(name=name, path=stored_path, is_dir=True, modified=ts)
                    nodes[parent_path].children.append(node)
                    nodes[stored_path] = node
                elif stored_path in implied:
                    # Its record comes after a member inside it.
                    nodes[stored_path].modified = ts
                implied.discard(stored_path)
                continue
            virtual_path = stored_path
            if virtual_path in nodes:
                name, virtual_path = _free_sibling(nodes, parent_path, name)
            node = VFSNode(name=name, path=virtual_path, is_dir=False,
                           size=info.uncompressed, modified=ts)
            if info.is_symlink:
                node.status = ParseIssue("entry.symlink_stored_target")
            nodes[parent_path].children.append(node)
            nodes[virtual_path] = node
            occurrences.setdefault(stored_path, []).append(node)
            self._entry_names[virtual_path] = info.filename
            self._entry_order[virtual_path] = order
            self._entry_sizes[virtual_path] = info.uncompressed or 0
            self._entry_block[virtual_path] = folders[order]
        _mark_duplicates(occurrences)

        for node in nodes.values():
            node.children.sort(key=lambda n: (not n.is_dir, n.name.lower()))
        return root

    def root(self) -> VFSNode:
        return self._tree

    def _extract(self, targets: list[str], factory: Any) -> None:
        import lzma

        import py7zr

        try:
            self._zf.extract(targets=targets, factory=factory)
        except py7zr.exceptions.PasswordRequired as exc:
            raise PasswordRequiredError(ParseIssue("password.7z_required", {"path": str(self._path)})) from exc
        except (lzma.LZMAError, py7zr.exceptions.CrcError, EOFError) as exc:
            raise WrongPasswordError(ParseIssue("password.7z_wrong")) from exc
        finally:
            self._zf.reset()

    def _extract_entries(self, vpaths: list[str], spool: bool) -> dict[str, Any]:
        """Extract the entries behind *vpaths* in one pass and map each
        virtual path to its own product. Targets are filenames, so every
        entry stored under a requested filename comes out -- in archive
        order, which pairs each product with its entry even when several
        share one filename (py7zr renames the copies, so names can't)."""
        names = {self._entry_names[vp] for vp in vpaths}
        expected = sorted(
            (vp for vp, name in self._entry_names.items() if name in names),
            key=self._entry_order.__getitem__,
        )
        factory = _make_7z_sequence_factory(spool)
        self._extract(sorted(names), factory)
        if len(factory.products) != len(expected):
            raise OSError(
                f"7z extraction returned {len(factory.products)} entries, "
                f"expected {len(expected)} for {sorted(names)}"
            )
        return dict(zip(expected, factory.products))

    def _extract_bytes(self, vpaths: list[str]) -> dict[str, bytes]:
        return {vp: product.read() for vp, product in self._extract_entries(vpaths, spool=False).items()}

    def _staged_spool(self, vpath: str) -> _SharedSpool | None:
        staged = self._staged
        return staged[1] if staged is not None and staged[0] == vpath else None

    def read(self, node: VFSNode) -> bytes:
        if node.path not in self._entry_names:
            raise FileNotFoundError(f"Not in 7z: {node.path}")
        cached = self._read_cache.get(node.path)
        if cached is not None:
            return cached
        spool = self._staged_spool(node.path)
        if spool is not None:
            return spool.pread(0, spool.size)
        with self._foreground_hold():
            extracted = self._extract_bytes([node.path])
        for vp, data in extracted.items():
            if len(data) <= STREAM_THRESHOLD:
                self._read_cache[vp] = data
        return extracted[node.path]

    def open(self, node: VFSNode) -> IO[bytes]:
        if node.path in self._read_cache or node.size <= STREAM_THRESHOLD:
            return BytesIO(self.read(node))
        if node.path not in self._entry_names:
            raise FileNotFoundError(f"Not in 7z: {node.path}")
        spool = self._staged_spool(node.path)
        if spool is not None:
            return spool.reader()
        # py7zr can only decompress a member front to back, so a large one is
        # staged once in an unlinked temp file (bounded RAM, seekable).
        with self._foreground_hold():
            spools = self._extract_entries([node.path], spool=True)
        for vp, fh in spools.items():
            if vp != node.path:
                fh.close()
        fh = spools[node.path]
        fh.seek(0)
        return cast(IO[bytes], fh)

    def prepare(self, node: VFSNode) -> None:
        """Extract *node* once, so that opening it right after doesn't
        extract again: a small entry into the read cache, a large one into
        a spool file that stays staged until the next prepare(). Only the
        last prepared large entry is kept, so the temp directory holds at
        most one of them."""
        if node.path not in self._entry_names or node.path in self._read_cache:
            return
        if self._staged_spool(node.path) is not None:
            return
        if node.size <= STREAM_THRESHOLD:
            self.read(node)
            return
        with self._foreground_hold():
            spools = self._extract_entries([node.path], spool=True)
        for vp, fh in spools.items():
            if vp != node.path:
                fh.close()
        spool = _SharedSpool(spools[node.path], node.size)
        self._head_cache.setdefault(node.path, spool.pread(0, _SEVENZIP_HEAD_BYTES))
        self._staged = (node.path, spool)

    def needs_prepare(self, node: VFSNode) -> bool:
        # Every read of an entry not held yet extracts it, which may mean
        # decompressing all of its solid block that precedes it.
        return (
            node.path in self._entry_names
            and node.path not in self._read_cache
            and self._staged_spool(node.path) is None
        )

    def peek(self, node: VFSNode, n: int = 32) -> bytes:
        """The first *n* bytes, extracting no more of the archive than it
        takes to reach them: the extraction stops once they're in, and
        nothing beyond the head is held or spooled."""
        if node.path not in self._entry_names:
            raise FileNotFoundError(f"Not in 7z: {node.path}")
        cached = self.peek_if_cached(node, n)
        if cached is not None:
            return cached
        with self._foreground_hold():
            self._extract_heads([node.path], max(n, _SEVENZIP_HEAD_BYTES))
        return self._head_cache[node.path][:n]

    def peek_if_cached(self, node: VFSNode, n: int = 32) -> bytes | None:
        data = self._read_cache.get(node.path)
        if data is not None:
            return data[:n]
        head = self._head_cache.get(node.path)
        if head is not None and (n <= len(head) or len(head) >= node.size):
            return head[:n]
        return None

    def _extract_heads(
        self, vpaths: list[str], n: int, cancelled: Callable[[], bool] | None = None,
    ) -> bool:
        """Put the first *n* bytes of each of *vpaths* into the head cache
        in one pass, ending the extraction as soon as they're all in.
        Returns False when *cancelled* ended it first. Caller holds
        _zf_lock."""
        names = {self._entry_names[vp] for vp in vpaths}
        expected = sorted(
            (vp for vp, name in self._entry_names.items() if name in names),
            key=self._entry_order.__getitem__,
        )
        targets = set(vpaths)
        remaining = {i for i, vp in enumerate(expected) if vp in targets}
        need = [min(n, self._entry_sizes.get(vp, 0)) for vp in expected]
        state = {"cancelled": False, "swept": 0}

        def stop_when(products: list[Any]) -> bool:
            # Called on every write: only the product being written (and
            # any finished since the last call, e.g. empty ones) is looked at.
            if cancelled is not None and cancelled():
                state["cancelled"] = True
                return True
            current = len(products) - 1
            for i in range(state["swept"], current + 1):
                if i in remaining and len(products[i].head) >= need[i]:
                    remaining.discard(i)
            state["swept"] = current
            return not remaining

        factory = _make_7z_head_factory(n, stop_when)
        stopped = False
        try:
            self._extract(sorted(names), factory)
        except _SevenZipStop:
            stopped = True
        if not stopped and len(factory.products) != len(expected):
            raise OSError(
                f"7z extraction returned {len(factory.products)} entries, "
                f"expected {len(expected)} for {sorted(names)}"
            )
        for i, product in enumerate(factory.products):
            # A head is only kept once it's complete: the product being
            # written when the extraction stopped may be cut short.
            if len(product.head) >= need[i]:
                self._head_cache[expected[i]] = bytes(product.head)
        return not state["cancelled"]

    def prefetch_heads(self, cancelled: Callable[[], bool] | None = None) -> bool:
        """The heads of every entry not yet cached -- for the type scan of
        an archive too large for prefetch_all(). One extraction per solid
        block, ended as soon as that block's heads are in: a block is
        decompressed at most up to the head of its last entry, once,
        instead of once per entry (and a block holding one 46 GB file costs
        its first few KB, not 46 GB). Only _SEVENZIP_HEAD_BYTES per entry
        are kept.

        Background work: between blocks, and within one, it steps aside
        whenever a foreground read waits for the archive, and carries on
        with what's left after. Returns False when *cancelled* ended it."""
        blocks: dict[int | None, list[str]] = {}
        for vp in sorted(self._entry_names, key=self._entry_order.__getitem__):
            if vp not in self._read_cache and vp not in self._head_cache:
                blocks.setdefault(self._entry_block.get(vp), []).append(vp)

        def interrupted() -> bool:
            return (cancelled is not None and cancelled()) or self._foreground > 0

        for block in blocks.values():
            while True:
                if cancelled is not None and cancelled():
                    return False
                if self._foreground > 0:
                    time.sleep(0.05)
                    continue
                with self._zf_lock:
                    todo = [
                        vp for vp in block
                        if vp not in self._read_cache and vp not in self._head_cache
                    ]
                    if not todo or self._extract_heads(todo, _SEVENZIP_HEAD_BYTES, interrupted):
                        break
        return True

    @contextlib.contextmanager
    def _foreground_hold(self) -> Iterator[None]:
        """The archive, for a read someone is waiting on: the background
        head pass sees it and steps aside (prefetch_heads)."""
        with self._foreground_lock:
            self._foreground += 1
        try:
            with self._zf_lock:
                yield
        finally:
            with self._foreground_lock:
                self._foreground -= 1

    def prefetch_all(self) -> bool:
        """Batch-extract every not-yet-cached entry in a single archive pass.

        A solid 7z block gets decompressed once total instead of once per file
        it contains, which is what the type-detection prescan needs (it peeks
        every file). Skipped when the archive's total size exceeds
        _SEVENZIP_PREFETCH_SIZE_LIMIT — callers keep working either way since
        read() falls back to extracting one entry at a time.
        """
        if self.total_size(self._tree) > _SEVENZIP_PREFETCH_SIZE_LIMIT:
            return False
        missing = [vp for vp in self._entry_names if vp not in self._read_cache]
        if not missing:
            return True
        with self._zf_lock:
            self._read_cache.update(self._extract_bytes(missing))
        return True

    def close(self) -> None:
        self._zf.close()

    def file_count(self, node: VFSNode) -> int:
        return self._file_counts.get(node.path, 0)

    def total_size(self, node: VFSNode) -> int:
        return self._total_sizes.get(node.path, 0)

    def _compute_file_counts(self, node: VFSNode) -> int:
        if not node.is_dir:
            self._file_counts[node.path] = 1
            return 1
        total = 0
        for child in node.children:
            total += self._compute_file_counts(child)
        self._file_counts[node.path] = total
        return total

    def _compute_total_sizes(self, node: VFSNode) -> int:
        if not node.is_dir:
            self._total_sizes[node.path] = node.size
            return node.size
        total = 0
        for child in node.children:
            total += self._compute_total_sizes(child)
        self._total_sizes[node.path] = total
        return total


class RawImageVFS(VFS):
    """VFS backed by a raw disk image (.img/.dd/split .001 set), a forensic
    acquisition (EWF .E01 + segments, SMART, Ex01, AFF/AFD, AFF4), an Apple
    disk image or a virtual machine disk (VHD, VHDX, VMDK, QCOW), read in
    place via the vendored qnxprobe (+ ewfprobe) readers — no mounting, no
    admin rights, and only the files an examiner actually opens leave the
    image. *password* / *private_key* (a key file's path) open an encrypted
    container; see open_raw_image.

    One top-level child per volume qnxprobe finds (a partition table entry
    or a bare filesystem), named after qnxprobe's own LBA-based identity so
    two volumes can never collide. A volume whose filesystem qnxprobe
    recognises but cannot walk still appears, as a non-browsable leaf
    carrying its size, rather than being silently dropped — this project's
    standing rule is that unsupported content must always surface as an
    explicit status, never render as a silent empty/zero result.
    """

    def __init__(
        self, path: str | Path, *, password: str = "", private_key: str = "",
        secrets: VolumeSecrets | None = None,
    ) -> None:
        from crush.core.load_phase import PHASE_READ_FILESYSTEMS, report_phase, report_step
        from crush.core.raw_image import (
            VolumeSecrets,
            build_volume_node,
            open_raw_image,
            volume_facts,
        )

        self._path = Path(path)
        # Kept for opening the image again with more volume secrets
        # (with_volume_secrets); in memory only, never written anywhere.
        self._password = password
        self._private_key = private_key
        self._secrets = secrets or VolumeSecrets()
        self._handle = open_raw_image(
            self._path, password=password, private_key=private_key, secrets=self._secrets,
        )
        self._lock = threading.Lock()
        self._read_map: dict[str, Any] = {}
        # Entries whose filesystem stores more times than the listing reads
        # (ext, APFS, HFS+, Btrfs): read on first request, then kept.
        self._times_map: dict[str, tuple[Any, Any]] = {}
        self._times_read: dict[str, list[StoredTime] | ParseIssue] = {}
        self._volume_facts: dict[str, Any] = {}

        report_phase(PHASE_READ_FILESYSTEMS)
        root = VFSNode(name=self._path.name, path="/", is_dir=True)
        volumes = self._handle.volumes
        for number, vol in enumerate(volumes, 1):
            report_step(number, len(volumes))
            facts = volume_facts(vol, self._handle)
            node = build_volume_node(
                vol, self._read_map, facts, self._handle.size, times_map=self._times_map,
            )
            self._volume_facts[node.path] = facts
            root.children.append(node)
        root.children.sort(key=lambda n: (not n.is_dir, n.name.lower()))
        notes: list[ParseIssue] = []
        if self._handle.container:
            # The files the disk is read from: a differencing disk's content
            # comes partly from its parent, a file of another name.
            notes.append(ParseIssue("vfs.image_container", detail=self._handle.container))
        if self._handle.missing_pages:
            # Their bytes read as the bad-sector marker, which a file inside
            # would otherwise show as though the device had held it.
            notes.append(ParseIssue(
                "vfs.acquisition_missing_pages", {"count": f"{self._handle.missing_pages:,}"}
            ))
        padded = self._handle.padded_chunks
        if padded:
            # The listing read these with zeros where their data ran out, so a
            # name or a file read from them can be wrong.
            notes.append(ParseIssue("vfs.acquisition_padded_chunks", {
                "count": f"{len(padded):,}", "unit": padded[0]["unit"],
                "zeros": f"{sum(p['zeros'] for p in padded):,}",
            }))
        if notes:
            note = join_notes(notes)
            root.status = note
            self.load_note = note
        self._tree = root

        self._file_counts: dict[str, int] = {}
        self._total_sizes: dict[str, int] = {}
        self._compute_file_counts(self._tree)
        self._compute_total_sizes(self._tree)

    def root(self) -> VFSNode:
        return self._tree

    def stored_times(self, node: VFSNode) -> list[StoredTime] | ParseIssue:
        """Modified, accessed, changed and birth (HFS+ also backup) from the
        inode or catalog record, on ext, APFS, HFS+ and Btrfs: read on first
        request, not when the image opens (one record read per entry)."""
        from crush.core.raw_image import walker_stored_times

        held = self._times_map.get(node.path)
        if held is None:
            return node.stored_times
        cached = self._times_read.get(node.path)
        if cached is None:
            try:
                with self._lock:
                    times = walker_stored_times(*held)
            except Exception as exc:  # noqa: BLE001 -- shown, the listing's time stays
                cached = ParseIssue("time.raw_times_unreadable", detail=str(exc))
            else:
                # None: no record holds times for it; the listing's time stands
                cached = times if times is not None else node.stored_times
            self._times_read[node.path] = cached
        return cached

    def _resolve_entry(self, node: VFSNode) -> Any:
        from crush.core.raw_image import RawImageFileUnreadableError

        entry = self._read_map.get(node.path)
        if entry is None:
            raise RawImageFileUnreadableError(f"No such entry: {node.path}")
        return entry

    def _region_image(self, entry: Any) -> Any:
        """What a raw region reads from: the image as stored for one that is
        encrypted on the disk, else the image with the opened volumes."""
        if entry.as_stored and self._handle.stored is not None:
            return self._handle.stored
        return self._handle.image

    def read(self, node: VFSNode) -> bytes:
        from crush.core.raw_image import read_deleted_file, read_raw_region, read_walker_file

        entry = self._resolve_entry(node)
        if entry.stored is not None:
            return bytes(entry.stored)
        with self._lock:
            if entry.deleted is not None:
                return read_deleted_file(entry.walker, entry.deleted, entry.size)
            if entry.walker is None:
                # A volume qnxprobe recognises but can't walk (or doesn't
                # recognise at all) -- still fully readable as the raw bytes
                # of that region, never hidden.
                return read_raw_region(self._region_image(entry), entry.base, entry.size)
            data = read_walker_file(entry.walker, entry.node, entry.size, entry.stored_up_to)
            self._note_after_read(node, entry)
            return data

    def _stream_then_note(self, node: VFSNode, entry: Any) -> Iterator[bytes]:
        from crush.core.raw_image import stream_walker_file

        yield from stream_walker_file(entry.walker, entry.node, entry.size, entry.stored_up_to)
        self._note_after_read(node, entry)

    def _note_after_read(self, node: VFSNode, entry: Any) -> None:
        """Add to `node`'s status what the reader can say about the file only
        once it has been read in full (QNX6: blocks read as zeros because they
        had no pointer), once."""
        from crush.core.raw_image import after_read_notes

        notes = after_read_notes(entry.walker, entry.node, entry.size)
        status = node.status
        shown = (status.params.get("notes", []) if isinstance(status, ParseIssue)
                 and status.code == "common.notes" else [status])
        new = [n for n in notes if n not in shown]
        if new:
            node.status = join_notes([status, *new])

    def open(self, node: VFSNode) -> IO[bytes]:
        from crush.core.raw_image import (
            stream_deleted_file,
            stream_raw_region,
        )

        entry = self._resolve_entry(node)
        if entry.size <= STREAM_THRESHOLD:
            return BytesIO(self.read(node))

        def make_iter() -> Iterator[bytes]:
            if entry.deleted is not None:
                return stream_deleted_file(entry.walker, entry.deleted, entry.size)
            if entry.walker is None:
                return stream_raw_region(self._region_image(entry), entry.base, entry.size)
            return self._stream_then_note(node, entry)

        return buffered(IterStream(make_iter, entry.size, lock=self._lock))

    def peek(self, node: VFSNode, n: int = 32) -> bytes:
        from crush.core.raw_image import peek_deleted_file, peek_raw_region, peek_walker_file

        entry = self._resolve_entry(node)
        if entry.stored is not None:
            return bytes(entry.stored[:n])
        with self._lock:
            if entry.deleted is not None:
                return peek_deleted_file(entry.walker, entry.deleted, entry.size, n)
            if entry.walker is None:
                return peek_raw_region(self._region_image(entry), entry.base, entry.size, n)
            return peek_walker_file(entry.walker, entry.node, entry.size, n)

    def peek_if_cached(self, node: VFSNode, n: int = 32) -> bytes | None:
        # A live file's or a region's head is a short read; a recovered
        # deleted file may be rebuilt whole first (FAT, flash), and another
        # thread may hold the image for a long read.
        from crush.core.raw_image import peek_raw_region, peek_walker_file

        entry = self._read_map.get(node.path)
        if entry is None or entry.deleted is not None:
            return None
        if entry.stored is not None:
            return bytes(entry.stored[:n])
        if not self._lock.acquire(blocking=False):
            return None
        try:
            if entry.walker is None:
                return peek_raw_region(self._region_image(entry), entry.base, entry.size, n)
            return peek_walker_file(entry.walker, entry.node, entry.size, n)
        finally:
            self._lock.release()

    def close(self) -> None:
        self._handle.close()

    def volume_info(self, node: VFSNode) -> dict[str, Any] | None:
        """qnxprobe's own diagnosis for a node that needs an explicit status
        rather than looking like an ordinary, unremarkable file: a recovered
        deleted file, an unallocated gap, or a partition whose filesystem is
        recognised but has no walker, or isn't recognised at all. None for a
        normal, live, walker-backed file. This project's rule is that
        unsupported (and recovered-but-uncertain) content must always carry
        an explicit status.
        """
        from crush.core.raw_image import recovered_label

        entry = self._read_map.get(node.path)
        if entry is None or entry.stored is not None:
            return None
        if entry.deleted is not None:
            deleted = entry.deleted
            # A FAT32/FAT16/FAT12 delete zeroes the chain: qnxprobe then reads
            # the size from the first cluster on and says so in
            # assumed_contiguous. FAT and exFAT record nowhere whether a
            # cluster was reused after the file let go of it, so qnxprobe
            # (1.88) flags every recoverable FAT/exFAT entry, orphans included,
            # content_unverified: its bytes are a candidate.
            status: str | ParseIssue
            if not deleted.recoverable:
                status = ParseIssue("entry.not_recoverable", detail=str(deleted.reason))
            else:
                states = []
                if getattr(deleted, "content_unverified", False):
                    states.append(ParseIssue("entry.recovered_unverified"))
                if getattr(deleted, "assumed_contiguous", False):
                    states.append(ParseIssue("entry.recovered_assumed_contiguous"))
                status = join_notes(states) if states else ParseIssue("entry.recovered_intact")
            # A flash record's note says what the recovery had to decide
            # that the flash itself doesn't record (YAFFS2's size-0 header).
            recovery_note = getattr(deleted, "note", "")
            if recovery_note:
                status = join_notes([
                    status, ParseIssue("entry.recovery_note", detail=str(recovery_note)),
                ])
            # An NTFS record whose data attribute is in an extension record
            # that was not read holds no size (qnxprobe 1.88: size None); the
            # node shows 0 bytes, which is not the file's size.
            if getattr(deleted, "size", 0) is None:
                status = join_notes([status, ParseIssue("entry.recovered_size_unknown")])
            orphan = recovered_label(deleted) == "orphaned file"
            info: dict[str, Any] = {"kind": recovered_label(deleted), "note": status}
            # Only the flash records name the folder the file was deleted
            # from: "" is the volume root, None a folder no longer present.
            # An exFAT orphan's path starts at the first orphaned folder, not
            # at the root, and None there means no entry names its folder.
            if orphan:
                info["original_folder"] = (
                    ParseIssue("entry.orphan_folder_unnamed") if deleted.parent_path is None
                    else ParseIssue("entry.orphan_folder", {"path": deleted.parent_path})
                )
            elif hasattr(deleted, "parent_path"):
                info["original_folder"] = (
                    ParseIssue("entry.original_folder_gone") if deleted.parent_path is None
                    else "/" + deleted.parent_path
                )
            return info
        if entry.walker is not None:
            return None
        return {"kind": entry.kind, "note": entry.note}

    def node_info(self, node: VFSNode) -> dict[str, Any] | None:
        """What the reader reports about a top-level volume (its partition
        table entry, offset in the image, an LVM2 logical volume's layout and
        the copy it was read from, encryption, the reader's own detail), by
        Properties label; None for anything below a volume."""
        facts = self._volume_facts.get(node.path)
        return dict(facts.properties) if facts is not None else None

    def is_locked_volume(self, node: VFSNode) -> bool:
        facts = self._volume_facts.get(node.path)
        return bool(facts is not None and facts.locked)

    @property
    def volume_secrets(self) -> VolumeSecrets:
        """The secrets this source's encrypted volumes were tried with."""
        return self._secrets

    def with_volume_secrets(self, secrets: VolumeSecrets) -> RawImageVFS:
        """The same image opened again, its encrypted volumes tried with the
        secrets given so far and *secrets*. The unlock functions wrap the
        whole image, so the source is read anew; this one stays open."""
        return RawImageVFS(
            self._path, password=self._password, private_key=self._private_key,
            secrets=self._secrets.merged(secrets),
        )

    def acquisition(self) -> str | None:
        """ewfprobe's name for the container this source is ("EWF-E01",
        "EWF-S01", "EWF2-Ex01", "AFF", "AFD", "AFF4", "UDIF", "VHDX", ...;
        see RawImageHandle.acquisition), None for a raw image or split set."""
        return self._handle.acquisition

    def verify_acquisition(
        self, progress: Callable[[int, int], None] | None = None
    ) -> dict[str, Any]:
        """Recompute this acquisition's hashes and compare them to its own
        stored ones. Only valid when acquisition() is not None."""
        from crush.core.raw_image import verify_acquisition

        return verify_acquisition(self._handle, progress=progress)

    def file_count(self, node: VFSNode) -> int:
        return self._file_counts.get(node.path, 0)

    def total_size(self, node: VFSNode) -> int:
        return self._total_sizes.get(node.path, 0)

    def _compute_file_counts(self, node: VFSNode) -> int:
        if not node.is_dir:
            self._file_counts[node.path] = 1
            return 1
        total = 0
        for child in node.children:
            total += self._compute_file_counts(child)
        self._file_counts[node.path] = total
        return total

    def _compute_total_sizes(self, node: VFSNode) -> int:
        if not node.is_dir:
            self._total_sizes[node.path] = node.size
            return node.size
        total = 0
        for child in node.children:
            total += self._compute_total_sizes(child)
        self._total_sizes[node.path] = total
        return total


class LogicalEvidenceVFS(VFS):
    """VFS backed by logical evidence -- an EnCase L01 or an FTK Imager AD1
    set (AD-encrypted or not) -- read with the vendored ewfprobe: the files
    the examiner collected, as the set's own entry list holds them. See
    crush.core.logical_evidence for how entries are shown."""

    def __init__(self, path: str | Path, *, password: str = "", private_key: str = "") -> None:
        from crush.core.logical_evidence import build_tree, open_logical_evidence

        self._path = Path(path)
        self._handle = open_logical_evidence(
            self._path, password=password, private_key=private_key,
        )
        self._lock = threading.Lock()
        try:
            self._tree = build_tree(self._handle)
        except Exception:
            self._handle.close()
            raise
        # The files the set is read from, and what opened it when encrypted.
        if self._handle.container:
            note = ParseIssue("vfs.image_container", detail=self._handle.container)
            self._tree.status = note
            self.load_note = note
        self._file_counts: dict[str, int] = {}
        self._total_sizes: dict[str, int] = {}
        self._compute_file_counts(self._tree)
        self._compute_total_sizes(self._tree)

    def root(self) -> VFSNode:
        return self._tree

    def _entry(self, node: VFSNode) -> Any:
        from crush.core.logical_evidence import LogicalEntryUnreadableError

        entry = self._handle.entries.get(node.path)
        if entry is None:
            raise LogicalEntryUnreadableError(f"No such entry: {node.path}")
        return entry

    def read(self, node: VFSNode) -> bytes:
        from crush.core.logical_evidence import read_entry

        entry = self._entry(node)
        with self._lock:
            return read_entry(self._handle, entry)

    def open(self, node: VFSNode) -> IO[bytes]:
        from crush.core.logical_evidence import open_entry

        entry = self._entry(node)
        if node.size <= STREAM_THRESHOLD:
            return BytesIO(self.read(node))
        with self._lock:
            inner = open_entry(self._handle, entry)
        return buffered(LockedStream(inner, self._lock))

    def peek(self, node: VFSNode, n: int = 32) -> bytes:
        from crush.core.logical_evidence import open_entry

        entry = self._entry(node)
        with self._lock:
            with open_entry(self._handle, entry) as f:
                return bytes(f.read(n))

    def peek_if_cached(self, node: VFSNode, n: int = 32) -> bytes | None:
        # An entry's head is a short read, unless another thread holds the
        # set for a long one.
        from crush.core.logical_evidence import open_entry

        entry = self._handle.entries.get(node.path)
        if entry is None or not self._lock.acquire(blocking=False):
            return None
        try:
            with open_entry(self._handle, entry) as f:
                return bytes(f.read(n))
        except OSError:
            return None
        finally:
            self._lock.release()

    def node_info(self, node: VFSNode) -> dict[str, Any] | None:
        """What the set records about *node* beyond its name, size and
        times (recorded hashes, ...); None for a folder with no entry data."""
        from crush.core.logical_evidence import entry_info

        entry = self._handle.entries.get(node.path)
        return None if entry is None else entry_info(self._handle, entry)

    def acquisition(self) -> str | None:
        """ewfprobe's name for the set: "EWF-L01" or "AD1"."""
        return self._handle.kind

    def verify_acquisition(
        self, progress: Callable[[int, int], None] | None = None
    ) -> dict[str, Any]:
        """Recompute the set's own recorded hashes: the image hash (an AD1's
        is FTK Imager's, over its structure and its entries) and every
        entry's recorded MD5 and SHA-1.

        An AD1 doesn't hold its image hash: FTK Imager writes it to its log
        beside the image (<first file>.txt). "ad1_log" names the log the
        recorded hash was read from (None: not found), "ad1_log_expected"
        the name looked for -- a separate text file, which the analyst must
        be told.

        What the reader doesn't check is counted here, over the entries with
        data shown in the tree, so "all match" is never read as "all
        checked": "entry_count", "entry_md5_missing" (no recorded MD5) and
        "entry_sha1_missing" (no recorded SHA-1). An entry whose content the
        acquisition didn't collect (an EnCase folder recorded with its MD5
        but not its content) is skipped by the reader: it is in the reader's
        "entry_content_not_collected" and in neither missing count, so for
        each algorithm checked + missing + not collected = entry_count."""
        from crush.core.raw_image import verify_image

        with self._lock:
            result = verify_image(self._handle.image, progress)
            ad1 = getattr(self._handle.image, "ad1", None)
        if self._handle.kind == "AD1" and ad1 is not None:
            result["ad1_log"] = ad1.get("log")
            result["ad1_log_expected"] = Path(self._handle.image.paths[0]).name + ".txt"
        entries = list({id(e): e for e in self._handle.entries.values()}.values())
        # Only an L01 entry records whether its content was collected; an
        # AD1 item always holds it.
        collected = [e for e in entries if getattr(e, "content_collected", True)]
        result["entry_count"] = len(entries)
        result["entry_md5_missing"] = sum(1 for e in collected if not e.md5)
        result["entry_sha1_missing"] = sum(1 for e in collected if not e.sha1)
        return result

    def close(self) -> None:
        self._handle.close()

    def file_count(self, node: VFSNode) -> int:
        return self._file_counts.get(node.path, 0)

    def total_size(self, node: VFSNode) -> int:
        return self._total_sizes.get(node.path, 0)

    def _compute_file_counts(self, node: VFSNode) -> int:
        if not node.is_dir:
            self._file_counts[node.path] = 1
            return 1
        total = 0
        for child in node.children:
            total += self._compute_file_counts(child)
        self._file_counts[node.path] = total
        return total

    def _compute_total_sizes(self, node: VFSNode) -> int:
        if not node.is_dir:
            self._total_sizes[node.path] = node.size
            return node.size
        total = 0
        for child in node.children:
            total += self._compute_total_sizes(child)
        self._total_sizes[node.path] = total
        return total


class UFDRVFS(VFS):
    """VFS backed by a Cellebrite UFDR (Physical Analyzer report/delivery
    container). Browses the original device's file/folder tree, decoded
    from the container's embedded PostgreSQL dump -- see crush.core.ufdr
    for the format details and every fact this was verified against.

    Only the device filesystem is exposed here; Cellebrite's other ~185
    forensic tables (Contacts, Calls, Chats, ...) are out of scope.
    """

    def __init__(
        self, path: str | Path, *, password: str = "", segments: list[Path] | None = None
    ) -> None:
        from crush.core.ufdr import UFDRHandle, open_ufdr

        self._path = Path(path)
        self._handle: UFDRHandle = open_ufdr(self._path, password=password, segments=segments)
        self._zf_lock = threading.Lock()
        self._tree = self._handle.tree
        self._file_counts: dict[str, int] = {}
        self._total_sizes: dict[str, int] = {}
        self._compute_file_counts(self._tree)
        self._compute_total_sizes(self._tree)

    def root(self) -> VFSNode:
        return self._tree

    def read(self, node: VFSNode) -> bytes:
        if self._handle.is_empty(node):
            return b""
        # A pending MD5 check is settled with the bytes read here, not by a
        # second pass over the member.
        info = self._handle.resolve(node, confirm=False)
        with self._zf_lock:
            data = self._handle.read_member(info)
        if self._handle.is_unconfirmed(node):
            self._handle.confirm(node, hashlib.md5(data).hexdigest())
            # Raises if the recorded bytes are nowhere in the container.
            confirmed = self._handle.resolve(node)
            if confirmed is not info:  # found in another bucket
                with self._zf_lock:
                    data = self._handle.read_member(confirmed)
        return data

    def open(self, node: VFSNode) -> IO[bytes]:
        if node.size <= STREAM_THRESHOLD:
            return BytesIO(self.read(node))
        info = self._handle.resolve(node)
        with self._zf_lock:
            inner = self._handle.open_member(info)
        return buffered(LockedStream(inner, self._zf_lock))

    def peek(self, node: VFSNode, n: int = 32) -> bytes:
        if self._handle.is_empty(node):
            return b""
        info = self._handle.resolve(node, confirm=False)
        with self._zf_lock:
            return self._handle.peek_member(info, n)

    def peek_if_cached(self, node: VFSNode, n: int = 32) -> bytes | None:
        # A ZIP member decompresses from its own start: a short read, unless
        # another thread holds the container for a long one.
        if self._handle.is_empty(node):
            return b""
        info = self._handle.resolve(node, confirm=False)
        if not self._zf_lock.acquire(blocking=False):
            return None
        try:
            return self._handle.peek_member(info, n)
        finally:
            self._zf_lock.release()

    def node_info(self, node: VFSNode) -> dict[str, str] | None:
        """Cellebrite's own recorded MD5/SHA-256/category for *node*, plus an
        explicit status if its bytes aren't in the container; for a folder,
        its file count in the extraction and in this UFDR. See
        _enrich_with_format_info."""
        return self._handle.node_info(node)

    def close(self) -> None:
        self._handle.close()

    def file_count(self, node: VFSNode) -> int:
        return self._file_counts.get(node.path, 0)

    def total_size(self, node: VFSNode) -> int:
        return self._total_sizes.get(node.path, 0)

    def _compute_file_counts(self, node: VFSNode) -> int:
        if not node.is_dir:
            self._file_counts[node.path] = 1
            return 1
        total = 0
        for child in node.children:
            total += self._compute_file_counts(child)
        self._file_counts[node.path] = total
        return total

    def _compute_total_sizes(self, node: VFSNode) -> int:
        if not node.is_dir:
            self._total_sizes[node.path] = node.size
            return node.size
        total = 0
        for child in node.children:
            total += self._compute_total_sizes(child)
        self._total_sizes[node.path] = total
        return total


class BytesVFS(VFS):
    """VFS backed by a single in-memory bytes object (for artifact chaining)."""

    def __init__(self, data: bytes, name: str = "blob", path: str | None = None) -> None:
        self._data = data
        if path is None and name.startswith("/"):
            path = name
            name = name.rstrip("/").rsplit("/", 1)[-1] or "blob"
        self._root = VFSNode(
            name=name,
            path=path or f"/{name}",
            is_dir=False,
            size=len(data),
        )

    def root(self) -> VFSNode:
        return self._root

    def read(self, node: VFSNode) -> bytes:
        return self._data

    def open(self, node: VFSNode) -> IO[bytes]:
        return BytesIO(self._data)

    def peek_if_cached(self, node: VFSNode, n: int = 32) -> bytes | None:
        return self._data[:n]

    def file_count(self, node: VFSNode) -> int:
        return 1

    def total_size(self, node: VFSNode) -> int:
        return len(self._data)


def find_sibling(node: VFSNode, vfs: VFS, name_suffix: str) -> "VFSNode | None":
    """Find a sibling VFSNode whose name equals node.name + name_suffix.

    Path comparisons are done on a "/"-normalized form: ``DirectoryVFS`` builds
    ``node.path`` from ``str(Path(...))``, which uses backslashes on Windows,
    while archive-backed VFS implementations always use "/" — normalizing here
    lets the same lookup work against either.
    """
    target_name = node.name + name_suffix
    node_path = node.path.replace("\\", "/")
    parent_path = node_path.rsplit("/", 1)[0] or "/"
    target_path = (parent_path.rstrip("/") + "/" + target_name).replace("//", "/")
    return _find_node_by_path(vfs.root(), target_path)


def find_node(vfs: VFS, path: str) -> "VFSNode | None":
    """The node of *vfs* at *path* (a node.path), None when it has none."""
    return _find_node_by_path(vfs.root(), path.replace("\\", "/"))


def _find_node_by_path(node: VFSNode, path: str) -> "VFSNode | None":
    """Descend by matching path segments — touches only the nodes on the direct
    path from the root to the target (roughly tree depth), not every node in
    the tree. The previous version recursed into every child unconditionally,
    so looking up one sibling file cost a full traversal of the whole VFS —
    unnoticeable on a small source, but a real hit on a full filesystem
    extraction with hundreds of thousands of nodes.

    *path* is already "/"-normalized by the caller; node.path is normalized
    here for comparison (see find_sibling's docstring)."""
    node_path = node.path.replace("\\", "/")
    if node_path == path:
        return node
    node_prefix = node_path if node_path.endswith("/") else node_path + "/"
    if node_path != "/" and not path.startswith(node_prefix):
        return None  # target isn't under this subtree at all
    remainder = path[len(node_prefix):] if node_path != "/" else path.lstrip("/")
    next_name = remainder.split("/", 1)[0]
    for child in node.children:
        if child.name == next_name:
            return _find_node_by_path(child, path)
    return None


def resolve_relative_path(root: VFSNode, rel_path: str) -> "VFSNode | None":
    """Walk *root*'s children by name to find the node at *rel_path* (e.g.
    ``"Documents/chat.db"``, relative to *root* itself). Accepts both "/" and
    "\\" as separators, so a path typed on Windows still resolves. Returns
    None if any segment along the way isn't found — the caller must surface
    that explicitly rather than silently doing nothing (see
    feedback_explicit_unsupported_marking)."""
    parts = [p for p in re.split(r"[\\/]+", rel_path.strip()) if p not in ("", ".")]
    node = root
    for part in parts:
        found = next((child for child in node.children if child.name == part), None)
        if found is None:
            return None
        node = found
    return node


# Archive signatures at offset 0. ZIP: local file header, end of central
# directory (all an empty archive has) and the split/spanned-archive marker
# ahead of the first local header (PKWARE APPNOTE 4.3.7, 4.3.16, 8.5.3).
# 7z: signature header (7-Zip 7zFormat.txt). TAR: "ustar" at offset 257 in
# the first header block, POSIX ("ustar\0") and GNU ("ustar  \0") alike.
_ZIP_SIGNATURES = (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08PK\x03\x04")
_7Z_SIGNATURE = b"7z\xbc\xaf\x27\x1c"
_GZIP_MAGIC = b"\x1f\x8b"
_BZIP2_MAGIC = b"BZh"
_XZ_MAGIC = b"\xfd7zXZ\x00"
_ANDROID_BACKUP_MAGIC = b"ANDROID BACKUP"
SNIFF_BYTES = 512

# Names that announce an archive. Only used to say "named X, but it isn't"
# when the content disagrees -- and for pre-POSIX (V7) TAR, which has no
# magic, so its name is all there is to go by.
_NAMED_ARCHIVES = {".zip": "ZIP", ".7z": "7z", ".ufdr": "ZIP (UFDR)", ".gz": "gzip", ".ab": "Android backup"}
_TAR_SUFFIXES = (".tar", ".tgz", ".tbz2", ".txz", ".tar.gz", ".tar.bz2", ".tar.xz")


def archive_kind(head: bytes) -> str | None:
    """The browsable-source kind that a file's first bytes prove: "zip",
    "7z", "tar", "gzip" or "android_backup"; None otherwise. bzip2/xz give
    None -- only decompressing shows whether a TAR is inside. Needs up to
    SNIFF_BYTES of *head* (the TAR magic sits at offset 257)."""
    if head.startswith(_ZIP_SIGNATURES):
        return "zip"
    if head.startswith(_7Z_SIGNATURE):
        return "7z"
    if head[257:262] == b"ustar":
        return "tar"
    if head.startswith(_GZIP_MAGIC):
        return "gzip"
    # The first line, within 64 bytes (a file with no newline, e.g. a disk
    # image starting with zeros, must not be read whole to find out).
    if head[:64].split(b"\n", 1)[0].strip() == _ANDROID_BACKUP_MAGIC:
        return "android_backup"
    return None


def zip_leading_bytes(path: str | Path) -> int | None:
    """How many bytes precede a ZIP archive that is found through its end
    of central directory record rather than at offset 0 (self-extracting
    executable, ZIP appended to an image), or None when there is none or
    it holds no entries."""
    try:
        with zipfile.ZipFile(path) as zf:
            infos = zf.infolist()
    except (zipfile.BadZipFile, OSError, ValueError, EOFError, NotImplementedError):
        return None
    if not infos:
        return None
    return min(info.header_offset for info in infos) or None


def open_vfs(
    path: str | Path, *, password: str = "", embedded_zip: bool = False,
    as_disk_image: bool = False, private_key: str = "",
) -> VFS:
    """Factory — open the right VFS type for a source path, by its content
    (see _open_vfs), and note once if reading it may update the evidence's
    access times."""
    vfs = _open_vfs(
        path, password=password, embedded_zip=embedded_zip, as_disk_image=as_disk_image,
        private_key=private_key,
    )
    if not vfs.load_note:
        vfs.load_note = _source_atime_note(Path(path), vfs)
    return vfs


def _read_only_mount(path: Path) -> bool:
    if sys.platform == "win32":  # no statvfs on Windows
        return False
    try:
        return bool(os.statvfs(path).f_flag & os.ST_RDONLY)
    except OSError:
        return False


def _source_atime_note(path: Path, vfs: VFS) -> str | ParseIssue:
    """load_note for a single file opened directly (DirectoryVFS sets its
    own). Archives, backups and disk images get none: only the container's
    access time can change there, never that of the files inside it."""
    if not isinstance(vfs, FileVFS):
        return ""
    try:
        owner = path.stat().st_uid
    except OSError:
        return ""
    euid = os.geteuid() if hasattr(os, "geteuid") else None
    return _atime_note(path, 1 if euid is not None and owner != euid else 0)


def _open_vfs(
    path: str | Path, *, password: str = "", embedded_zip: bool = False,
    as_disk_image: bool = False, private_key: str = "",
) -> VFS:
    """Open the right VFS type for a source path, by its content.

    Archives and backups are recognised by their bytes; a name only counts
    for V7 TAR (no magic). A file named like an archive whose content isn't
    one opens as a single file, and its fallback_note says so.
    *embedded_zip* also opens a ZIP that follows leading bytes -- the
    explicit "Open in New Window" path; a plain open only notes it.

    A disk image is opened only when asked for (*as_disk_image*, the
    "Open Disk Image…" path). Recognising one means reading the partition
    table and filesystems, and for a file without either, scanning it for
    flash filesystems -- up to the whole file -- which every other file
    opened would pay for. Once asked, qnxprobe decides by content what the
    image holds; a file in which it finds nothing opens as a single file,
    and its fallback_note says why. An encrypted container raises the
    password errors (crush.core.passwords) until *password* or
    *private_key* (a key file's path) opens it.
    """
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"File no longer exists: {p}")
    if as_disk_image:
        from crush.core.raw_image import RawImageOpenError, sparse_bundle_kind, sparse_bundle_of

        # An Apple sparse bundle is a folder; like an AFD from any of its
        # .aff files, it opens whole from any file in it (its Info.plist, a
        # band) -- the one way to reach it from a file picker.
        bundle = p if p.is_dir() and sparse_bundle_kind(p) else None
        if bundle is None and p.is_file():
            bundle = sparse_bundle_of(p)
        if bundle is None and not p.is_file():
            raise ValueError(f"Not a file, can't be opened as a disk image: {p}")
        if bundle is None:
            # Logical evidence holds files, not a disk: it opens as the
            # source it is. An AD-encrypted set says which it holds only
            # once its password or key opened it.
            from crush.core.logical_evidence import NotLogicalEvidenceError
            from crush.core.raw_image import container_format

            kind = container_format(p)
            if kind in ("L01", "AD1", "AD_ENCRYPTED"):
                logical_notes: list[ParseIssue] = []
                try:
                    logical = _open_logical(p, password, private_key, logical_notes)
                except NotLogicalEvidenceError:
                    logical = None  # a disk inside: read below
                else:
                    if logical is None:
                        unread = FileVFS(p)
                        unread.fallback_note = join_notes(logical_notes)
                        return unread
                if logical is not None:
                    return logical
        try:
            image = RawImageVFS(bundle or p, password=password, private_key=private_key)
        except RawImageOpenError as exc:
            fallback: VFS = DirectoryVFS(p) if p.is_dir() else FileVFS(p)
            fallback.fallback_note = ParseIssue("vfs.not_disk_image", detail=str(exc))
            return fallback
        if bundle is not None and bundle != p:
            image.load_note = join_notes([
                ParseIssue("vfs.sparse_bundle_from_member", {
                    "file": p.relative_to(bundle).as_posix(), "bundle": bundle.name,
                }),
                image.load_note,
            ])
        return image
    if p.is_dir():
        if _is_itunes_backup_dir(p):
            return ITunesBackupVFS(p, password=password)
        directory = DirectoryVFS(p)
        from crush.core.raw_image import sparse_bundle_kind

        if sparse_bundle_kind(p):
            # Its files are the bundle's own parts, real files of the folder;
            # the disk they hold is read through Open Disk Image….
            directory.fallback_note = ParseIssue("vfs.sparse_bundle_folder")
        return directory
    if not p.is_file():
        raise ValueError(f"Unsupported source type: {p}")

    notes: list[ParseIssue] = []
    with open(p, "rb") as f:
        head = f.read(SNIFF_BYTES)
    ufd_source = _open_ufd_source(p, head, password, notes)
    if ufd_source is not None:
        return ufd_source
    kind = archive_kind(head)
    if kind != "zip":
        # The final segment of a split ZIP set begins mid-member (no ZIP
        # signature at offset 0), so it is recognised by name/structure, not
        # by its first bytes. A .z01 first segment already sniffs as ZIP.
        from crush.core.split_zip import SplitZipError, find_split_set

        try:
            if find_split_set(p) is not None:
                kind = "zip"
        except SplitZipError:
            kind = "zip"  # a split set with a missing part -- _open_zip reports it
    vfs: VFS | None = None
    if kind == "zip":
        vfs = _open_zip(p, password, notes)
    elif kind == "7z":
        vfs = _open_7z(p, password, notes)
    elif kind == "tar":
        vfs = _open_tar(p, ParseIssue("vfs.tar_signature_found"), notes)
    elif kind == "gzip":
        return TarVFS(p) if _is_gzip_wrapped_tar(p) else GzipVFS(p)
    elif kind == "android_backup":
        return AndroidBackupVFS(p, password=password)
    elif head.startswith((_BZIP2_MAGIC, _XZ_MAGIC)) and _is_compressed_tar(p):
        vfs = _open_tar(p, ParseIssue("vfs.compressed_tar_found"), notes)
    elif opens_as_logical_evidence(head):
        vfs = _open_logical(p, password, "", notes)
    elif p.name.lower().endswith(_TAR_SUFFIXES):
        # Pre-POSIX (V7) TAR has no magic; its name is all there is.
        vfs = _open_tar(p, ParseIssue("vfs.named_as", {"suffix": _tar_suffix(p)}), notes)
    if vfs is not None:
        vfs.fallback_note = join_notes(notes)
        return vfs

    label = _NAMED_ARCHIVES.get(p.suffix.lower())
    if label is not None and kind is None and not notes:
        notes.append(ParseIssue("vfs.named_but_not", {"suffix": p.suffix.lower(), "label": label}))
    leading: int | None = None
    if kind is None:
        leading = zip_leading_bytes(p)
        if leading is not None:
            if embedded_zip:
                zip_vfs = _open_zip(p, password, notes)
                if zip_vfs is not None:
                    zip_vfs.fallback_note = join_notes(
                        [ParseIssue("vfs.zip_opened_after", {"leading": leading}), *notes]
                    )
                    return zip_vfs
            else:
                notes.append(ParseIssue("vfs.contains_zip_after", {"leading": leading}))

    # Not probed as a disk image (see the docstring); a cheap hint only.
    hint = _disk_image_hint(p, head)
    if hint:
        notes.append(hint)
    vfs = FileVFS(p)
    vfs.fallback_note = join_notes(notes)
    if hint and not is_logical_evidence(head):
        vfs.disk_image_path = p
    if leading is not None and not embedded_zip:
        vfs.embedded_zip_path = p
    return vfs


def _open_ufd_source(p: Path, head: bytes, password: str, notes: list[ParseIssue]) -> VFS | None:
    """A Cellebrite UFD or UFDX opened as the extraction(s) it describes,
    recognised by content; None when *p* is neither, or (reason in
    *notes*) when it can't be read. Password errors propagate."""
    from crush.core.ufd import (
        UFDOpenError,
        UFDVFS,
        UFDXVFS,
        is_ufd,
        is_ufdx,
        looks_like_ufd,
        looks_like_ufdx,
    )

    try:
        if looks_like_ufdx(head) and is_ufdx(p):
            return UFDXVFS(p, password=password)
        if looks_like_ufd(head) and is_ufd(p):
            return UFDVFS(p, password=password)
    except UFDOpenError as exc:
        notes.append(ParseIssue("vfs.ufd_not_opened", detail=str(exc)))
    return None


def _open_split_zip(
    segments: list[Path], password: str, notes: list[ParseIssue]
) -> VFS | None:
    """A split (segmented) ZIP set, assembled into one logical archive:
    UFDRVFS when its layout is a UFDR's, else ZipVFS. Password errors
    propagate. The final segment is passed as the display path."""
    from crush.core.split_zip import open_split_zip_stream
    from crush.core.ufdr import _REQUIRED_MEMBERS, UFDROpenError

    final = segments[-1]
    with open_split_zip_stream(segments) as stream:
        with zipfile.ZipFile(stream) as probe:
            names = set(probe.namelist())
    is_ufdr = all(m in names for m in _REQUIRED_MEMBERS)
    if is_ufdr:
        try:
            return UFDRVFS(final, password=password, segments=segments)
        except UFDROpenError as exc:
            notes.append(ParseIssue("vfs.ufdr_as_zip", detail=str(exc)))
    try:
        return ZipVFS(final, password=password, segments=segments)
    except (zipfile.BadZipFile, OSError, ValueError, EOFError, NotImplementedError) as exc:
        if isinstance(exc, (PasswordRequiredError, WrongPasswordError)):
            raise
        notes.append(ParseIssue("vfs.zip_not_opened", detail=str(exc)))
        return None


def _open_zip(p: Path, password: str, notes: list[ParseIssue]) -> VFS | None:
    """UFDRVFS for a UFDR's layout, else ZipVFS; None (reason in *notes*)
    when the archive can't be read. Password errors propagate."""
    from crush.core.split_zip import SplitZipError, find_split_set
    from crush.core.ufdr import UFDROpenError, is_ufdr_zip

    try:
        segments = find_split_set(p)
    except SplitZipError as exc:
        notes.append(ParseIssue("vfs.split_zip_incomplete", detail=str(exc)))
        return None
    if segments is not None:
        return _open_split_zip(segments, password, notes)

    if is_ufdr_zip(p):
        try:
            return UFDRVFS(p, password=password)
        except UFDROpenError as exc:
            notes.append(ParseIssue("vfs.ufdr_as_zip", detail=str(exc)))
    try:
        zip_vfs = ZipVFS(p, password=password)
    except (zipfile.BadZipFile, OSError, ValueError, EOFError, NotImplementedError) as exc:
        if isinstance(exc, (PasswordRequiredError, WrongPasswordError)):
            raise
        notes.append(ParseIssue("vfs.zip_not_opened", detail=str(exc)))
        return None
    if is_aff4(p):
        # Its members are the container's own parts, real bytes of the file;
        # the disk they hold is read through Open Disk Image….
        notes.append(ParseIssue("vfs.aff4_as_zip"))
    return zip_vfs


def _open_7z(p: Path, password: str, notes: list[ParseIssue]) -> VFS | None:
    """SevenZipVFS; None (reason in *notes*) when the archive can't be
    read. Password errors propagate."""
    import py7zr

    try:
        return SevenZipVFS(p, password=password)
    except (py7zr.exceptions.ArchiveError, TypeError) as exc:
        notes.append(ParseIssue("vfs.7z_not_opened", detail=str(exc)))
        return None


def _open_tar(p: Path, what: ParseIssue, notes: list[ParseIssue]) -> VFS | None:
    try:
        return TarVFS(p)
    except (tarfile.TarError, OSError, EOFError) as exc:
        notes.append(ParseIssue("vfs.tar_not_opened", {"what": what}, detail=str(exc)))
        return None


def _tar_suffix(p: Path) -> str:
    name = p.name.lower()
    return next(s for s in sorted(_TAR_SUFFIXES, key=len, reverse=True) if name.endswith(s))


# Names that suggest a disk image, for the hint pointing at Open Disk Image…
# (never to decide anything): raw/dd images, the containers the image reader
# opens (acquisitions, Apple disk images, virtual machine disks), and dumps of
# the flash filesystems qnxprobe reads. `.bin` is left out: too many other
# files carry it. A numbered split-set segment (FTK-style `.001`..`.999`)
# counts too.
DISK_IMAGE_SUFFIXES = (
    ".img", ".dd", ".raw", ".e01", ".s01", ".ex01", ".aff", ".aff4",
    ".dmg", ".dmgpart", ".sparseimage", ".asif", ".vhd", ".vhdx", ".vmdk", ".qcow",
    ".qcow2",
    ".nand", ".ubi", ".ubifs", ".squashfs", ".sqsh", ".jffs2", ".yaffs2",
)


def is_logical_evidence(head: bytes) -> bool:
    """True when the first bytes are an L01/Lx01/AD1 signature -- logical
    evidence, which holds copies of files and is not a disk image."""
    from crush.core.raw_image import LOGICAL_EVIDENCE_SIGNATURES

    return head.startswith(LOGICAL_EVIDENCE_SIGNATURES)


def opens_as_logical_evidence(head: bytes) -> bool:
    """True for the logical evidence Crush opens by its first bytes: an L01
    or AD1 file (any file of a set). Lx01 isn't read; an AD-encrypted set
    shows what it holds only once opened (Open Disk Image… asks for its
    password)."""
    from crush.core.raw_image import OPENED_LOGICAL_SIGNATURES

    return head.startswith(OPENED_LOGICAL_SIGNATURES)


def _open_logical(
    p: Path, password: str, private_key: str, notes: list[ParseIssue]
) -> VFS | None:
    """LogicalEvidenceVFS; None (reason in *notes*) when the set can't be
    read. Password errors and NotLogicalEvidenceError propagate."""
    from crush.core.logical_evidence import LogicalEvidenceOpenError

    try:
        return LogicalEvidenceVFS(p, password=password, private_key=private_key)
    except LogicalEvidenceOpenError as exc:
        notes.append(ParseIssue("vfs.logical_not_opened", detail=str(exc)))
        return None


def is_aff4(path: str | Path) -> bool:
    """True when the ZIP at *path* is an AFF4 container, by the volume URI
    the AFF4 Standard has its writer record (the image reader's own test)."""
    from crush.core.raw_image import container_format

    return container_format(Path(path)) == "AFF4"


def looks_like_disk_image(
    name: str, head: bytes, path: Path | None = None
) -> ParseIssue | None:
    """What suggests that a file is a disk image -- a container the image
    reader recognises by content, a file of an Apple sparse bundle, a
    container's signature in its first bytes, an image extension, or a
    numbered segment of a split set -- as the hint's "what", or None.
    *path*, for a file on disk, lets the image reader's own recognition
    decide (it also reads a trailer, a ZIP's comment, a set's first file,
    the bundle's Info.plist); without it only the name and the first bytes
    already read are looked at. A hint, never a probe."""
    from crush.core.raw_image import (
        AD_ENCRYPTED_SIGNATURE,
        CONTAINER_HEAD_SIGNATURES,
        container_format,
        container_label,
        is_asif_head,
        sparse_bundle_of,
    )

    if is_logical_evidence(head):
        return None
    if path is not None:
        kind = container_format(path)
        if kind == "AD_ENCRYPTED":
            return ParseIssue("vfs.disk_image_hint_ad_encrypted")
        if kind is not None:
            return ParseIssue("vfs.disk_image_hint_container", {"label": container_label(kind)})
        bundle = sparse_bundle_of(path)
        if bundle is not None:
            return ParseIssue("vfs.disk_image_hint_bundle", {"bundle": bundle.name})
    elif head.startswith(AD_ENCRYPTED_SIGNATURE):
        return ParseIssue("vfs.disk_image_hint_ad_encrypted")
    elif head.startswith(CONTAINER_HEAD_SIGNATURES) or is_asif_head(head):
        # An ASIF's four signature bytes alone aren't enough (a raw file may
        # start with them): the reader's rule, with the header version, decides.
        return ParseIssue("vfs.disk_image_hint_acquisition")
    suffix = Path(name).suffix.lower()
    is_segment = len(suffix) == 4 and suffix[1:].isascii() and suffix[1:].isdigit()
    if suffix in DISK_IMAGE_SUFFIXES or is_segment:
        return ParseIssue("vfs.disk_image_hint_name")
    return None


def _disk_image_hint(path: Path, head: bytes) -> ParseIssue | None:
    """A note for a file opened as a single file that announces itself as
    a disk image (looks_like_disk_image), so the analyst knows Open Disk
    Image… exists for it -- or, for Lx01 logical evidence, that it isn't
    opened as what it is. None otherwise (an L01 or AD1 that didn't open
    already says why)."""
    if is_logical_evidence(head):
        return None if opens_as_logical_evidence(head) else ParseIssue("vfs.logical_evidence")
    what = looks_like_disk_image(path.name, head, path)
    if what is not None and what.code == "vfs.disk_image_hint_ad_encrypted":
        # It may hold logical evidence rather than a disk: said as such.
        return ParseIssue("vfs.ad_encrypted_hint")
    return ParseIssue("vfs.disk_image_hint", {"what": what}) if what else None


def is_browsable_source_file(path: str | Path) -> bool:
    """True when open_vfs() would open this on-disk file as a browsable
    source (archive, backup) rather than a single file -- the content-sniffed
    cases, plus a split ZIP set found by name/structure (its final segment has
    no archive signature at offset 0); extension-routed single archives are the
    caller's cheaper check. Mirrors open_vfs()'s own sniffing. A disk image
    isn't one of them: it opens only through Open Disk Image…."""
    p = Path(path)
    if not p.is_file():
        return False
    with open(p, "rb") as f:
        head = f.read(SNIFF_BYTES)
    if archive_kind(head) is not None or opens_as_logical_evidence(head):
        return True
    from crush.core.split_zip import SplitZipError, find_split_set

    try:
        # The final segment of a split ZIP set begins mid-member, so its first
        # bytes don't sniff as an archive; it is browsable all the same.
        if find_split_set(p) is not None:
            return True
    except SplitZipError:
        pass  # a split set, but incomplete -- open_vfs would not browse it
    from crush.core.ufd import is_ufd, is_ufdx, looks_like_ufd, looks_like_ufdx

    if (looks_like_ufdx(head) and is_ufdx(p)) or (looks_like_ufd(head) and is_ufd(p)):
        return True
    return head.startswith((_BZIP2_MAGIC, _XZ_MAGIC)) and _is_compressed_tar(p)


def _is_compressed_tar(path: Path) -> bool:
    """True if a bzip2- or xz-magic file decompresses to a TAR (ustar magic
    at offset 257) -- the bzip2/xz counterpart of _is_gzip_wrapped_tar."""
    import bz2
    import lzma

    try:
        with open(path, "rb") as f:
            is_bzip2 = f.read(3) == _BZIP2_MAGIC
    except OSError:
        return False
    opener = bz2.open if is_bzip2 else lzma.open
    try:
        with opener(path, "rb") as f:
            head = f.read(265)
    except (OSError, EOFError, lzma.LZMAError):
        return False
    return head[257:262] == b"ustar"


def _is_gzip_wrapped_tar(path: Path) -> bool:
    """True if a gzip-magic file decompresses to a TAR (ustar magic at
    offset 257) rather than an arbitrary single file — used to route a
    renamed or extensionless .tar.gz correctly, since a gzip-wrapped tar is
    indistinguishable from plain gzip by its outer magic bytes alone. A
    named .tar.gz/.tgz skips this (already routed to TarVFS by extension)."""
    try:
        with gzip.open(path, "rb") as f:
            head = f.read(265)
    except OSError:
        return False
    return head[257:262] == b"ustar"


def _is_itunes_backup_dir(path: Path) -> bool:
    """A backup folder has Manifest.db plus an Info.plist or Manifest.plist sibling."""
    return (path / "Manifest.db").is_file() and (
        (path / "Info.plist").is_file() or (path / "Manifest.plist").is_file()
    )


_HEX_SHARD_RE = re.compile(r"^[0-9a-fA-F]{2}$")


def _has_hex_shard_sibling(names: set[str], prefix: str) -> bool:
    """True if a two-hex-character subdirectory (the "ab/ab123..." fileID
    sharding real backups use since iOS 10) sits directly alongside
    Manifest.db — not just anywhere in the archive, but as an immediate
    sibling at the same directory level."""
    for name in names:
        if not name.startswith(prefix):
            continue
        top = name[len(prefix):].split("/", 1)[0]
        if _HEX_SHARD_RE.match(top):
            return True
    return False


def _manifest_plist_has_backup_keybag(zf: zipfile.ZipFile, manifest_plist_name: str) -> bool:
    """Every real Manifest.plist (encrypted backup or not) has a BackupKeyBag
    since iOS 10.2 — a name collision with some unrelated app's own
    Manifest.db/Info.plist won't also happen to have this exact key."""
    try:
        data = plistlib.loads(zf.read(manifest_plist_name))
    except Exception:
        return False
    return isinstance(data, dict) and "BackupKeyBag" in data


def detect_itunes_backup_in_zip(path: str | Path) -> str | None:
    """Return the in-zip directory prefix of a wrapped iTunes backup, or None.

    Filename matching alone is not enough — a full filesystem extraction can
    easily contain an unrelated app with its own "Manifest.db" sitting next
    to the "Info.plist" every app bundle has, which used to be a false
    positive here. Four signals are now required together: the three backup
    metadata files (Info.plist, Manifest.plist, Status.plist — not just one
    of two), a hex-sharded fileID subdirectory as an immediate sibling of
    Manifest.db, and Manifest.plist actually containing a BackupKeyBag (the
    one content check, cheap since it's a single small file).
    """
    with zipfile.ZipFile(path) as zf:
        prefixes = itunes_backup_prefixes(zf)
    return prefixes[0] if prefixes else None


def itunes_backup_prefixes(zf: zipfile.ZipFile) -> list[str]:
    """The in-zip directory prefix of every iTunes backup in *zf*, by the
    signals detect_itunes_backup_in_zip describes, sorted."""
    names = set(zf.namelist())
    found: list[str] = []
    for name in names:
        if not name.endswith("Manifest.db"):
            continue
        prefix = name[: -len("Manifest.db")]
        if not (
            f"{prefix}Info.plist" in names
            and f"{prefix}Manifest.plist" in names
            and f"{prefix}Status.plist" in names
        ):
            continue
        if not _has_hex_shard_sibling(names, prefix):
            continue
        if not _manifest_plist_has_backup_keybag(zf, f"{prefix}Manifest.plist"):
            continue
        found.append(prefix)
    return sorted(found)


def open_itunes_backup_from_zip(
    path: str | Path, prefix: str, *, password: str = "", fallback_password: str = ""
) -> ITunesBackupVFS:
    """Extract a wrapped iTunes backup out of a zip and open it.

    Only the backup's own members (those under *prefix*) are extracted --
    the ZIP may be a whole extraction of tens of GB around it -- after
    checking the temp directory has room for them, each at its stored path
    or not at all (see _unpack_backup_members(); the backup's root and the
    files concerned say what wasn't). The extracted copy is
    removed again when the returned VFS is closed. *fallback_password* is
    tried, on the same extracted copy, when *password* doesn't open it;
    the returned VFS's `password` says which one did.
    """
    with zipfile.ZipFile(path) as zf:
        members = [i for i in zf.infolist() if i.filename.startswith(prefix)]
        needed = sum(i.file_size for i in members)
        space = tempdir.check_space(needed)
        if not space.enough_space:
            raise OSError(ParseIssue("vfs.itunes_zip_no_space", {
                "needed": needed, "free": space.free, "location": str(space.location),
            }))
        tmp_dir = tempdir.mkdtemp(prefix="crush-itunes-backup-")
        try:
            backup_dir, unpacked = _unpack_backup_members(zf, members, prefix, tmp_dir)
        except Exception:
            tempdir.remove(tmp_dir)
            raise
    try:
        try:
            vfs = ITunesBackupVFS(backup_dir, password=password, _cleanup_dir=tmp_dir)
        except (PasswordRequiredError, WrongPasswordError):
            if not fallback_password:
                raise
            vfs = ITunesBackupVFS(backup_dir, password=fallback_password, _cleanup_dir=tmp_dir)
    except Exception:
        tempdir.remove(tmp_dir)
        raise
    vfs.note_zip_unpacking(unpacked)
    return vfs


@dataclass
class _ZipUnpacking:
    """What open_itunes_backup_from_zip() didn't unpack as stored: member
    paths (relative to the backup folder) the ZIP holds more than once, with
    their count, and members whose name changes on the host."""

    duplicates: dict[str, int] = field(default_factory=dict)
    not_unpacked: list[str] = field(default_factory=list)


def _unpack_backup_members(
    zf: zipfile.ZipFile, members: list[zipfile.ZipInfo], prefix: str, tmp_dir: Path,
) -> tuple[Path, _ZipUnpacking]:
    """The members below *prefix* unpacked into a folder in *tmp_dir*,
    through host_paths.HostTree: nothing overwrites anything, and a name is
    never rewritten into another member's path.

    Only a member whose host path is its stored path is unpacked -- the
    first copy of a path the ZIP holds more than once, nothing whose name
    has to be changed for the host (a ".." segment, a character Windows
    rejects, a trailing dot, a name differing only in case from one before
    it). A changed name would be a path the ZIP doesn't store; landing on a
    fileID path it would show bytes as a file they aren't stored as.
    Returns (backup folder, what wasn't unpacked)."""
    from crush.core.host_paths import HostTree, safe_name

    prefix_parts = _member_parts(prefix)
    folder_name = safe_name(prefix_parts[-1])[0] if prefix_parts else "backup"
    backup_dir = tmp_dir / folder_name
    backup_dir.mkdir()
    tree = HostTree(backup_dir)
    result = _ZipUnpacking()
    seen: dict[str, int] = {}
    for info in members:
        parts = _member_parts(info.filename[len(prefix):])
        if not parts:
            continue  # the backup folder's own entry
        stored = "/".join(parts)
        if any(safe_name(p)[1] for p in parts):
            # Never handed to the HostTree: its sanitized name must not take
            # the place of a member stored under that name.
            result.not_unpacked.append(stored)
            continue
        is_dir = info.is_dir()
        if not is_dir:
            seen[stored] = seen.get(stored, 0) + 1
            if seen[stored] > 1:
                continue  # a later copy: the first one is unpacked
        host, changed = tree.path(parts, is_dir=is_dir)
        if changed:
            result.not_unpacked.append(stored)
            continue
        if is_dir:
            host.mkdir(parents=True, exist_ok=True)
            continue
        host.parent.mkdir(parents=True, exist_ok=True)
        with zf.open(info) as src, open(host, "wb") as dst:
            shutil.copyfileobj(src, dst)
    result.duplicates = {p: n for p, n in seen.items() if n > 1}
    return backup_dir, result


class FileVFS(VFS):
    """VFS backed by a single file."""

    def __init__(self, path: str | Path) -> None:
        self._path = Path(path)
        stat = self._path.stat()
        self._root = VFSNode(
            name=self._path.name,
            path=str(self._path),
            is_dir=False,
            size=stat.st_size,
            modified=stat.st_mtime,
            accessed=stat.st_atime,
            changed=stat.st_ctime,
            birth=getattr(stat, "st_birthtime", None),
        )

    def root(self) -> VFSNode:
        return self._root

    def read(self, node: VFSNode) -> bytes:
        return _read_noatime(Path(node.path))

    def open(self, node: VFSNode) -> IO[bytes]:
        return _open_noatime(Path(node.path))

    def peek_if_cached(self, node: VFSNode, n: int = 32) -> bytes | None:
        return self.peek(node, n)  # a short read of a file on disk

    def file_count(self, node: VFSNode) -> int:
        return 1

    def total_size(self, node: VFSNode) -> int:
        return node.size
