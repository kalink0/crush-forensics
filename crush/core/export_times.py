# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""The evidence times of exported files, for the list an export in integrity
mode writes beside the hash list -- no Qt dependency.

Each exported file gets one line per time its source stores, as the
Properties panel shows them: every stored value of a kind, its zone (UTC, or
a reading as stored with no time zone), where it is stored and what else to
know about it. A MACB kind the source doesn't store is listed as "not
recorded", so a missing time is never just a missing line. English, as the
other lists an export writes.
"""
from __future__ import annotations

from crush.core.issues import ParseIssue, render_value
from crush.core.stored_times import (
    ACCESSED,
    BACKUP,
    BIRTH,
    CHANGED,
    EXTRA_KINDS,
    KINDS,
    MODIFIED,
    StoredTime,
)
from crush.core.ts_decode import unix_to_utc
from crush.core.vfs import VFS, VFSNode

EVIDENCE_TIMES_FILE = "crush-export-evidence-times.txt"

_KIND_NAMES = {
    MODIFIED: "Modified",
    ACCESSED: "Accessed",
    CHANGED: "Changed",
    BIRTH: "Birth",
    BACKUP: "Backup",
}

_UTC = "UTC"
_NO_ZONE = "as stored, no time zone"
_NOT_RECORDED = "not recorded"

HEADER = [
    "# Times of the exported files as the evidence stores them.",
    "# zone: UTC, or a reading as stored with no time zone (e.g. ZIP DOS time, FAT/exFAT).",
    "# A kind the source does not store is listed as \"not recorded\".",
    "# The exported files themselves carry the time of the export, not these times.",
    "# exported path\tkind\tvalue\tzone\tsource\tnote",
]


def _instant(seconds: float) -> tuple[str, str]:
    """(value, note) for an instant: whole seconds in UTC, as the
    Properties panel shows it."""
    ts = unix_to_utc(seconds)
    if ts is None:
        return repr(seconds), "out of range"
    return ts.strftime("%Y-%m-%d %H:%M:%S"), ""


def _clean(text: str) -> str:
    """One field: a tab or line break in a text would split the line."""
    return text.replace("\t", " ").replace("\r", " ").replace("\n", " ")


def _line(path: str, kind: str, value: str, zone: str, source: str, note: str) -> str:
    return "\t".join(_clean(f) for f in (path, _KIND_NAMES[kind], value, zone, source, note))


def _stored_lines(path: str, times: list[StoredTime]) -> list[str]:
    lines: list[str] = []
    extra = [k for k in EXTRA_KINDS if any(t.kind == k for t in times)]
    for kind in (*KINDS, *extra):
        rows = [t for t in times if t.kind == kind]
        if not rows:
            lines.append(_line(path, kind, _NOT_RECORDED, "", "", ""))
            continue
        for t in rows:
            notes: list[str] = []
            if t.utc is not None:
                value, range_note = _instant(t.utc)
                zone = _UTC
                if range_note:
                    notes.append(range_note)
            elif t.reading:
                value, zone = t.reading, _NO_ZONE
            else:
                value, zone = "", ""
            if t.note is not None:
                notes.append(render_value(t.note))
            lines.append(_line(path, kind, value, zone, render_value(t.source), "; ".join(notes)))
    return lines


def _instant_lines(path: str, node: VFSNode) -> list[str]:
    lines: list[str] = []
    for kind, seconds in (
        (MODIFIED, node.modified), (ACCESSED, node.accessed),
        (CHANGED, node.changed), (BIRTH, node.birth),
    ):
        if seconds is None:
            lines.append(_line(path, kind, _NOT_RECORDED, "", "", ""))
            continue
        value, note = _instant(seconds)
        lines.append(_line(path, kind, value, _UTC, "", note))
    return lines


def evidence_time_lines(vfs: VFS, node: VFSNode, path: str) -> list[str]:
    """The lines for one exported file, *path* being where the export put
    it (as in the hash list)."""
    read = vfs.stored_times(node)
    not_read = read if isinstance(read, ParseIssue) else None
    stored = node.stored_times if isinstance(read, ParseIssue) else read
    lines = _stored_lines(path, stored) if stored else _instant_lines(path, node)
    if not_read is not None:
        # What was listed is what the entry carried; the source's own
        # reading of more times failed, and why is said with it.
        lines.append("\t".join([
            _clean(path), "", "", "", "", _clean(f"more times not read: {render_value(not_read)}"),
        ]))
    return lines


def evidence_times_text(header_notes: list[str], lines: list[str]) -> str:
    """The whole list: *header_notes* (comment lines about this export,
    e.g. that it was cancelled), the header, then *lines*."""
    return "\n".join([*header_notes, *HEADER, *lines]) + "\n"
