# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Central temp-directory handling for every place Crush stages bytes on disk.

One user-configurable root (Tools -> Temp Directory...) replaces the
OS default everywhere a temporary file or directory is created. The OS
default is a poor choice for evidence-sized data: on many Linux systems
/tmp is a RAM-backed tmpfs, so "spilling to disk" would silently fill
memory instead.

The configured root is never silently replaced by another location: if it
cannot be created, callers get the OSError. Falling back to /tmp would move
multi-GB extractions into RAM behind the user's back.

Every entry is created inside one session folder per process
(``crush-session-<random>`` in the root). The folder is removed with all it
holds when the application quits (``cleanup_session``, also run via
``atexit``), so copies of evidence never stay on the examiner's machine
after a normal exit. A process that is killed leaves its folder behind.
"""
from __future__ import annotations

import atexit
import logging
import shutil
import sys
import tempfile
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import IO

from crush.core.sysmem import available_memory

_logger = logging.getLogger(__name__)

_configured_root: Path | None = None

# Root -> this process's session folder in it. A root changed mid-session
# gets a folder of its own; every one ever made is removed at exit.
_session_dirs: dict[Path, Path] = {}
_all_session_dirs: list[Path] = []
_session_lock = threading.Lock()
_atexit_registered = False

# Head-room kept free on top of the bytes about to be written.
_SPACE_MARGIN = 64 * 1024 * 1024

# A RAM-backed temp root only warns once the write would take more than this
# share of currently available memory; below it the copy is harmless.
_RAM_WARN_FRACTION = 0.25

_RAM_FS_TYPES = frozenset({"tmpfs", "ramfs"})


def configure(path: str | Path | None) -> None:
    """Set (or, with an empty value, clear) the configured temp root."""
    global _configured_root
    text = str(path).strip() if path is not None else ""
    _configured_root = Path(text).expanduser() if text else None


def configured_root() -> Path | None:
    return _configured_root


def root() -> Path:
    """The directory new temp files/directories are created in."""
    return _configured_root if _configured_root is not None else Path(tempfile.gettempdir())


def _ensure_root() -> Path:
    r = root()
    r.mkdir(parents=True, exist_ok=True)
    return r


def session_dir() -> Path:
    """This process's session folder in the current root, created on first
    use (and again if something outside Crush removed it)."""
    global _atexit_registered
    r = _ensure_root()
    with _session_lock:
        current = _session_dirs.get(r)
        if current is None or not current.is_dir():
            current = Path(tempfile.mkdtemp(prefix="crush-session-", dir=r))
            _session_dirs[r] = current
            _all_session_dirs.append(current)
            if not _atexit_registered:
                atexit.register(cleanup_session)
                _atexit_registered = True
        return current


def cleanup_session() -> None:
    """Remove every session folder this process created, with all it holds.
    What can't be removed (a file another program still holds open, on
    Windows) is logged and left."""
    with _session_lock:
        dirs = list(_all_session_dirs)
        _all_session_dirs.clear()
        _session_dirs.clear()
    for d in dirs:
        remove(d)


def remove(path: str | Path) -> bool:
    """Remove the temp file or folder *path*. True when it is gone (or was
    never there); every part that can't be removed is logged with its path
    and reason, and False is returned."""
    p = Path(path)
    errors: list[str] = []
    try:
        if p.is_dir() and not p.is_symlink():
            if sys.version_info >= (3, 12):
                shutil.rmtree(p, onexc=lambda _f, sub, exc: errors.append(f"{sub}: {exc}"))
            else:  # onexc is new in 3.12; onerror is deprecated there
                shutil.rmtree(p, onerror=lambda _f, sub, info: errors.append(f"{sub}: {info[1]}"))
        else:
            p.unlink(missing_ok=True)
    except OSError as exc:
        errors.append(f"{p}: {exc}")
    if errors:
        _logger.warning("Temp path not fully removed: %s (%s)", p, "; ".join(errors))
        return False
    return True


def _parent(kept: bool) -> Path:
    return _ensure_root() if kept else session_dir()


def mkdtemp(prefix: str = "crush-", *, kept: bool = False) -> Path:
    """A new temp folder in the session folder. *kept*: in the root itself
    instead, not removed at exit -- only for what another program removes
    once done with it, which may be after Crush has exited."""
    return Path(tempfile.mkdtemp(prefix=prefix, dir=_parent(kept)))


def mkstemp(prefix: str = "crush-", suffix: str = "", *, kept: bool = False) -> tuple[int, str]:
    """A new temp file in the session folder. *kept*: in the root itself
    instead, not removed at exit -- only for a file the log points the
    examiner to (an external tool's output)."""
    return tempfile.mkstemp(prefix=prefix, suffix=suffix, dir=_parent(kept))


def named_temporary_file(
    *, prefix: str = "crush-", suffix: str = "", delete: bool = False
) -> "tempfile._TemporaryFileWrapper[bytes]":
    return tempfile.NamedTemporaryFile(
        prefix=prefix, suffix=suffix, delete=delete, dir=session_dir()
    )


def temporary_directory(prefix: str = "crush-") -> "tempfile.TemporaryDirectory[str]":
    return tempfile.TemporaryDirectory(prefix=prefix, dir=session_dir())


def spool_file(prefix: str = "crush-spool-") -> IO[bytes]:
    """An unlinked read/write temp file that disappears once closed."""
    return tempfile.TemporaryFile(prefix=prefix, dir=session_dir())


# ---------------------------------------------------------------------------
# Free-space / RAM-backed checks
# ---------------------------------------------------------------------------


def _read_mountinfo() -> str:
    try:
        return Path("/proc/self/mountinfo").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _mem_available() -> int | None:
    return available_memory()


def _unescape_mount_field(value: str) -> str:
    # /proc escapes space, tab, newline and backslash as octal (\040, ...).
    out: list[str] = []
    i = 0
    while i < len(value):
        if value[i] == "\\" and len(value[i + 1 : i + 4]) == 3 and value[i + 1 : i + 4].isdigit():
            out.append(chr(int(value[i + 1 : i + 4], 8)))
            i += 4
        else:
            out.append(value[i])
            i += 1
    return "".join(out)


def _fs_type_for(target: str, mountinfo: str) -> str | None:
    """Filesystem type of the mount holding the absolute POSIX path *target*,
    from /proc/self/mountinfo text; the longest matching mount point wins."""
    best_len = -1
    best_type: str | None = None
    for line in mountinfo.splitlines():
        left, sep, right = line.partition(" - ")
        if not sep:
            continue
        left_fields = left.split()
        right_fields = right.split()
        if len(left_fields) < 5 or not right_fields:
            continue
        mount_point = _unescape_mount_field(left_fields[4])
        if target == mount_point or target.startswith(mount_point.rstrip("/") + "/"):
            if len(mount_point) > best_len:
                best_len = len(mount_point)
                best_type = right_fields[0]
    return best_type


def filesystem_type(path: Path) -> str | None:
    """Filesystem type of the mount that holds *path* (Linux only, else None)."""
    if not sys.platform.startswith("linux"):
        return None
    text = _read_mountinfo()
    if not text:
        return None
    try:
        target = str(path.resolve())
    except OSError:
        target = str(path)
    return _fs_type_for(target, text)


@dataclass(frozen=True)
class SpaceCheck:
    """Outcome of checking whether *needed* bytes fit in the temp root."""

    location: Path
    needed: int
    free: int
    ram_backed: bool
    ram_available: int | None

    @property
    def enough_space(self) -> bool:
        return self.free >= self.needed + _SPACE_MARGIN

    @property
    def ram_warning(self) -> bool:
        """RAM-backed root and the write would take a large share of memory."""
        if not self.ram_backed:
            return False
        if self.ram_available is None:
            return True
        return self.needed > self.ram_available * _RAM_WARN_FRACTION


def check_space(needed: int, at: Path | None = None) -> SpaceCheck:
    """Compare *needed* bytes against free space in the temp root.

    The root is created first when missing so the check reflects the real
    target instead of a parent directory.
    """
    location = at if at is not None else _ensure_root()
    free = shutil.disk_usage(location).free
    fs = filesystem_type(location)
    return SpaceCheck(
        location=location,
        needed=max(needed, 0),
        free=free,
        ram_backed=fs in _RAM_FS_TYPES,
        ram_available=_mem_available() if fs in _RAM_FS_TYPES else None,
    )
