# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""SQLite write-ahead log: header, frames, checksums and salts
(https://www.sqlite.org/fileformat2.html#walformat), the WAL-index header
of the -shm file (https://www.sqlite.org/walformat.html) and each page's
current version from the WAL."""
from __future__ import annotations

import struct
from dataclasses import dataclass
from functools import lru_cache
from typing import Any

from .status import Status

_WAL_MAGIC = (0x377F0682, 0x377F0683)
_WAL_HEADER_SIZE = 32
_WAL_FRAME_HEADER_SIZE = 24
_U32 = 0xFFFFFFFF


def _wal_checksum(
    buf: bytes, s0: int, s1: int, word_fmt: str
) -> tuple[int, int]:
    """SQLite's WAL checksum over *buf* (a multiple of 8 bytes), continuing
    from (s0, s1): for each pair of 32-bit words, s0 += x0 + s1 and
    s1 += x1 + s0, mod 2**32 (https://www.sqlite.org/fileformat2.html#walformat).
    *word_fmt* is "<II" or ">II", the word byte order the magic declares."""
    for x0, x1 in struct.iter_unpack(word_fmt, buf):
        s0 = (s0 + x0 + s1) & _U32
        s1 = (s1 + x1 + s0) & _U32
    return s0, s1


@lru_cache(maxsize=2)
def _wal_log_extent(data: bytes) -> tuple[bool, int, str, int]:
    """Where the log SQLite reads from *data* ends, by the spec's frame
    validity rules: a frame is valid only if its salts match the header's
    and its checksum matches the cumulative checksum over the header's
    first 24 bytes and every frame up to and including it. SQLite stops
    reading at the first invalid frame, and ignores the whole file if the
    header's own checksum doesn't match or its page size isn't a power of
    two from 512 to 65536 (as SQLite's own WAL recovery checks).

    Returns (header_ok, valid_frames, cause, cause_frame): if not
    *header_ok*, *cause* is "page_size" or "checksum" and nothing is valid.
    Otherwise *valid_frames* is the length of the valid prefix; *cause* is
    why the next frame is invalid ("salt" / "checksum", "" if the file
    simply ends) and *cause_frame* its 1-based number (0 if none). Cached
    because callers rebuild the page index per hex-sync lookup and the
    checksum covers every byte of the file. *data* must start with a valid
    magic and hold a full header.
    """
    magic, _version, page_size = struct.unpack_from(">III", data, 0)
    if not (512 <= page_size <= 65536 and page_size & (page_size - 1) == 0):
        return False, 0, "page_size", 0
    word_fmt = ">II" if magic & 1 else "<II"
    salts = data[16:24]
    s0, s1 = _wal_checksum(data[:24], 0, 0, word_fmt)
    if (s0, s1) != struct.unpack_from(">II", data, 24):
        return False, 0, "checksum", 0

    frame_size = _WAL_FRAME_HEADER_SIZE + page_size
    offset = _WAL_HEADER_SIZE
    valid = 0
    while offset + frame_size <= len(data):
        if data[offset + 8:offset + 16] != salts:
            return True, valid, "salt", valid + 1
        s0, s1 = _wal_checksum(data[offset:offset + 8], s0, s1, word_fmt)
        page_start = offset + _WAL_FRAME_HEADER_SIZE
        s0, s1 = _wal_checksum(data[page_start:page_start + page_size], s0, s1, word_fmt)
        if (s0, s1) != struct.unpack_from(">II", data, offset + 16):
            return True, valid, "checksum", valid + 1
        valid += 1
        offset += frame_size
    return True, valid, "", 0


def classify_wal_frames(
    data: bytes, problems: list[Status] | None = None
) -> tuple[int, list[dict[str, Any]]] | None:
    """Parse a -wal file's raw bytes into a full, classified frame list.

    Returns (page_size, frames), or None if *data* is too short or its
    magic doesn't match. Each frame dict: frame (1-based index), page,
    db_size, is_commit, salt_ok, offset (absolute, in *data*), tx
    (transaction number within the log SQLite reads, None outside it),
    status -- one of:
      "Active"      in the log, within the committed range, newest for its page
      "Superseded"  in the log, within the committed range, an older version
                    of a page a later frame also covers
      "Uncommitted" in the log but past its last commit frame -- captured
                    mid-transaction
      "Invalid"     salt-valid, but outside the log SQLite reads (its own
                    checksum, an earlier frame's or the header's doesn't
                    match, or an earlier frame's salts don't)
      "WAL slack"   salt-mismatch -- reused space from a previous WAL cycle
    -- and reason: a Status saying why an "Invalid" frame is outside the
    log, None for every other status.

    The log is the valid frame prefix per the spec (see _wal_log_extent()).
    Pass *problems* to get one status when the header checksum or page size
    is not valid, i.e. SQLite ignores the whole file and no frame is Active.

    The classification only ever depends on the -wal file's own bytes, so
    it is the same for a -wal read with its database and one read alone.
    """
    if len(data) < _WAL_HEADER_SIZE:
        return None
    magic = struct.unpack_from(">I", data, 0)[0]
    if magic not in _WAL_MAGIC:
        return None

    page_size = struct.unpack_from(">I", data, 8)[0]
    salt1 = struct.unpack_from(">I", data, 16)[0]
    salt2 = struct.unpack_from(">I", data, 20)[0]
    header_ok, valid_frames, cause, cause_frame = _wal_log_extent(bytes(data))
    if not header_ok and problems is not None:
        problems.append(
            Status("wal.header_page_size_invalid", {"page_size": page_size})
            if cause == "page_size"
            else Status("wal.header_checksum_mismatch")
        )

    frame_size = _WAL_FRAME_HEADER_SIZE + page_size
    offset = _WAL_HEADER_SIZE
    raw: list[dict[str, Any]] = []

    while page_size and offset + frame_size <= len(data):
        page_num = struct.unpack_from(">I", data, offset)[0]
        db_size  = struct.unpack_from(">I", data, offset + 4)[0]
        f_salt1  = struct.unpack_from(">I", data, offset + 8)[0]
        f_salt2  = struct.unpack_from(">I", data, offset + 12)[0]
        raw.append({
            "frame":     len(raw) + 1,
            "page":      page_num,
            "db_size":   db_size,
            "is_commit": db_size > 0,
            "salt_ok":   f_salt1 == salt1 and f_salt2 == salt2,
            "offset":    offset,
            "tx":        None,
            "status":    "",
            "reason":    None,
        })
        offset += frame_size

    log = raw[:valid_frames]

    # Transaction numbers, within the log only
    tx = 0
    for f in log:
        f["tx"] = tx + 1
        if f["is_commit"]:
            tx += 1

    # Last commit frame of the log
    last_commit_idx = -1
    for i, f in enumerate(log):
        if f["is_commit"]:
            last_commit_idx = i

    # For committed range: track last occurrence of each page → active
    page_latest: dict[int, int] = {}
    for i, f in enumerate(log[:last_commit_idx + 1]):
        page_latest[f["page"]] = i

    # Why a salt-valid frame past the log is not read
    if not header_ok:
        outside_reason = Status("wal.frame_after_header_mismatch")
    elif cause == "checksum":
        outside_reason = Status("wal.frame_after_checksum_mismatch", {"frame": cause_frame})
    else:
        outside_reason = Status("wal.frame_after_salt_mismatch", {"frame": cause_frame})

    # Classify
    for i, f in enumerate(raw):
        if not f["salt_ok"]:
            f["status"] = "WAL slack"
        elif i >= valid_frames:
            f["status"] = "Invalid"
            f["reason"] = (
                Status("wal.frame_checksum_mismatch")
                if header_ok and cause == "checksum" and f["frame"] == cause_frame
                else outside_reason
            )
        elif i > last_commit_idx:
            f["status"] = "Uncommitted"
        elif page_latest.get(f["page"]) == i:
            f["status"] = "Active"
        else:
            f["status"] = "Superseded"

    return page_size, raw


def wal_log_end(data: bytes) -> Status | None:
    """Where the log SQLite reads from a -wal file ends: at the frame whose
    salts or checksum don't match (that frame itself, not one after it),
    before frame 1 if the header isn't valid, or at the last full frame.
    None only if *data* isn't a WAL (see classify_wal_frames())."""
    if len(data) < _WAL_HEADER_SIZE or struct.unpack_from(">I", data, 0)[0] not in _WAL_MAGIC:
        return None
    header_ok, _valid, cause, cause_frame = _wal_log_extent(bytes(data))
    if not header_ok:
        return Status("wal.log_end_header")
    if cause == "salt":
        return Status("wal.log_end_salt", {"frame": cause_frame})
    if cause == "checksum":
        return Status("wal.log_end_checksum", {"frame": cause_frame})
    return Status("wal.log_end_file")


# The WAL-index header at the start of a -shm file (SQLite's wal.c, not part
# of the documented file format): WalIndexHdr (48 bytes) twice, at 0 and 48,
# then WalCkptInfo at 96. Every field is in the byte order of the device that
# wrote it.
_WALINDEX_VERSION = 3007000
_WALINDEX_HDR_SIZE = 48
_WALINDEX_CKPT_OFFSET = 96
_WALINDEX_MIN_SIZE = 132  # through WalCkptInfo.nBackfillAttempted


@dataclass(frozen=True)
class WalCheckpoint:
    """What a -shm file's WAL-index header says about the WAL read with it.

    *usable*: the header passed every check SQLite makes before using it
    (both copies identical, isInit set, version 3007000, header checksum),
    its salts are the WAL header's (same WAL generation), nBackfill doesn't
    exceed mxFrame and mxFrame is the last commit frame of the log SQLite
    reads from the WAL. Otherwise *reason* says which check failed. The
    header values are kept whenever the header could be decoded (also when
    it belongs to another WAL generation): they are bytes of the artifact.

    nBackfill: frames 1..nBackfill of the WAL are already copied into the
    database file by a checkpoint. Frames are counted from the start of the
    WAL file, 1-based -- the numbering classify_wal_frames() uses.
    """
    usable: bool
    reason: Status | None = None
    mx_frame: int | None = None
    n_backfill: int | None = None
    n_backfill_attempted: int | None = None
    big_endian: bool | None = None

    @property
    def backfilled(self) -> int:
        """The frames known to be in the database file (0 when not known)."""
        return (self.n_backfill or 0) if self.usable else 0

    def status(self) -> Status:
        """One status for the whole checkpoint state."""
        if not self.usable:
            return Status("wal.checkpoint_unknown", {"reason": self.reason})
        if self.backfilled:
            return Status("wal.checkpoint_frames", {"frames": self.backfilled})
        return Status("wal.checkpoint_none")

    def header_values(self) -> Status | None:
        """The decoded header values, None if the header couldn't be decoded."""
        if self.mx_frame is None:
            return None
        return Status("wal.shm_header_values", {
            "mx_frame": self.mx_frame, "n_backfill": self.n_backfill,
            "attempted": self.n_backfill_attempted,
            "order": "big-endian" if self.big_endian else "little-endian",
        })


def read_wal_index(shm: bytes | None, wal: bytes) -> WalCheckpoint:
    """Decode the WAL-index header of *shm* (a -shm file's bytes as
    acquired, None if there is none) and check it against *wal* (the -wal
    file's bytes), as SQLite's walIndexTryHdr() and walIndexReadHdr() do.
    Read it before any sqlite3 connection opens a copy: SQLite's WAL-index
    recovery rewrites the -shm (and resets nBackfill)."""
    def unusable(code: str, params: dict[str, Any] | None = None, **values: Any) -> WalCheckpoint:
        return WalCheckpoint(False, Status(code, params or {}), **values)

    if shm is None:
        return unusable("wal.shm_missing")
    if len(shm) < _WALINDEX_MIN_SIZE:
        return unusable("wal.shm_too_short", {"size": len(shm), "needed": _WALINDEX_MIN_SIZE})
    if shm[:_WALINDEX_HDR_SIZE] != shm[_WALINDEX_HDR_SIZE:2 * _WALINDEX_HDR_SIZE]:
        return unusable("wal.shm_copies_differ")
    if shm[12] == 0:
        return unusable("wal.shm_not_init")
    if struct.unpack_from("<I", shm, 0)[0] == _WALINDEX_VERSION:
        order = "<"
    elif struct.unpack_from(">I", shm, 0)[0] == _WALINDEX_VERSION:
        order = ">"
    else:
        return unusable("wal.shm_version", {"version": struct.unpack_from("<I", shm, 0)[0]})
    # walChecksumBytes() with nativeCksum: words in the writer's byte order
    if _wal_checksum(shm[:40], 0, 0, order + "II") != struct.unpack_from(order + "II", shm, 40):
        return unusable("wal.shm_checksum")
    mx_frame = struct.unpack_from(order + "I", shm, 16)[0]
    n_backfill = struct.unpack_from(order + "I", shm, _WALINDEX_CKPT_OFFSET)[0]
    attempted = struct.unpack_from(order + "I", shm, _WALINDEX_CKPT_OFFSET + 32)[0]
    values: dict[str, Any] = {
        "mx_frame": mx_frame, "n_backfill": n_backfill, "n_backfill_attempted": attempted,
        "big_endian": order == ">",
    }
    # aSalt holds the WAL header's bytes 16..24 as they are (no byte swap)
    if len(wal) < _WAL_HEADER_SIZE or shm[32:40] != wal[16:24]:
        return unusable("wal.shm_other_generation", **values)
    if n_backfill > mx_frame:
        return unusable("wal.shm_backfill_beyond", {"n_backfill": n_backfill, "mx_frame": mx_frame},
                        **values)
    classified = classify_wal_frames(wal)
    last_commit = max(
        (f["frame"] for f in (classified[1] if classified else []) if f["tx"] is not None and f["is_commit"]),
        default=0,
    )
    if mx_frame != last_commit:
        return unusable("wal.shm_mx_frame_mismatch", {"mx_frame": mx_frame, "last_commit": last_commit},
                        **values)
    return WalCheckpoint(True, None, **values)


def build_wal_page_index(wal_data: bytes | None, page_size: int) -> dict[int, tuple[int, bytes]]:
    """Return {page_num: (data_offset, page bytes)} for every "Active"
    frame of classify_wal_frames() -- each page's latest version up to the
    last commit frame of the log SQLite reads (uncommitted, invalid and
    slack frames never go in). Like build_wal_page_overlay() below, but
    also keeps each page's absolute byte offset *within wal_data* (the
    frame's data section, right after its 24-byte header). locate_cell()
    needs that offset to give ranges in the -wal file itself, not just to
    know a page's current content.

    Frames are laid out by the page size the WAL header declares; *page_size*
    (the database's) only gates whether there is anything to resolve.
    """
    index: dict[int, tuple[int, bytes]] = {}
    if not wal_data or not page_size:
        return index
    classified = classify_wal_frames(wal_data)
    if classified is None:
        return index
    wal_page_size, frames = classified
    for f in frames:
        if f["status"] == "Active":
            data_offset = f["offset"] + _WAL_FRAME_HEADER_SIZE
            index[f["page"]] = (data_offset, wal_data[data_offset: data_offset + wal_page_size])
    return index


def build_wal_page_overlay(wal_data: bytes | None, page_size: int) -> dict[int, bytes]:
    """Return {page_num: page bytes} for every "Active" WAL frame (see
    build_wal_page_index()) -- each page's latest committed version.

    A page's *logical* current content is its base-file copy unless a later,
    not-yet-checkpointed WAL frame overrides it -- which is exactly what a
    live SQLite connection already returns transparently for any query, WAL
    or no WAL. Code that instead reads a database file's raw bytes directly
    (as recovery scanners of freed space do, without sqlite3) sees only the
    frozen base-file state and silently misses -- or reports as still-live
    -- whatever the WAL has since changed. Passing this overlay's bytes for
    a page number, falling back to the base file otherwise, closes that gap
    without needing sqlite3 at all.
    """
    return {pn: data for pn, (_offset, data) in build_wal_page_index(wal_data, page_size).items()}
