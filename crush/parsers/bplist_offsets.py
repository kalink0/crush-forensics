# SPDX-License-Identifier: Apache-2.0
"""Where each value of a binary plist is in the file, for Show Hex.

ccl_bplist (crush/third_party/ccl_bplist) returns values only. This reads
the same file's trailer and offset table, works out the bytes of every
object (its marker, length and payload, or a container's object
references), and walks the object graph from the top object exactly as
ccl_bplist builds its result: a dict keeps each key at its first position
and its last value. Paths are the tree's paths as TreeViewer builds them
(a dict key or a list index per level; ("value",) for a top-level scalar).

The walk is checked against the loaded value at every step; if they ever
disagree, there are no ranges and an issue says where. Bytes inside a data
value (a plist embedded in it, shown decoded below it) get no ranges here.
"""
from __future__ import annotations

from bisect import bisect_right
from dataclasses import dataclass, field
import datetime
import struct
from typing import Any

from crush.core.issues import ParseIssue, exception_detail

ByteRange = tuple[int, int]
Path = tuple[str, ...]
ByteRangesByPath = dict[Path, dict[str, Any]]

_TRAILER_SIZE = 32
_HEADER = b"bplist00"


class _Mismatch(Exception):
    """The walk and the loaded value disagree at *path* (the message says
    how, for a debugger; the issue names the path only)."""

    def __init__(self, path: Path, reason: str) -> None:
        super().__init__(reason)
        self.path = path


@dataclass
class OffsetIndex:
    """Which tree row an offset in the file belongs to: the first path that
    shows the object (or the dict key) holding that byte. Called by the
    tree's hex pane when a byte is clicked."""

    starts: list[int] = field(default_factory=list)
    ends: list[int] = field(default_factory=list)
    paths: list[Path] = field(default_factory=list)

    def __call__(self, offset: int) -> Path | None:
        i = bisect_right(self.starts, offset) - 1
        if i >= 0 and offset < self.ends[i]:
            return self.paths[i]
        return None


@dataclass
class BplistOffsets:
    ranges: ByteRangesByPath
    index: OffsetIndex
    issue: ParseIssue | None = None


class _Reader:
    def __init__(self, raw: bytes) -> None:
        if raw[:8] != _HEADER or len(raw) < len(_HEADER) + _TRAILER_SIZE:
            raise ValueError("not a bplist00 file")
        self.raw = raw
        (self.offset_size, self.ref_size, count, self.top, table_at) = struct.unpack(
            ">6xBBQQQ", raw[-_TRAILER_SIZE:]
        )
        size = self.offset_size
        trailer_at = len(raw) - _TRAILER_SIZE
        if not size or not self.ref_size or table_at + count * size > trailer_at or self.top >= count:
            raise ValueError("the trailer's offset table doesn't fit the file")
        self.offsets = [
            int.from_bytes(raw[table_at + i * size: table_at + (i + 1) * size], "big")
            for i in range(count)
        ]
        if any(not len(_HEADER) <= o < table_at for o in self.offsets):
            raise ValueError("an object offset points outside the object area")
        self._spans: dict[int, ByteRange] = {}

    def _count(self, at: int) -> tuple[int, int]:
        """(count, where the payload starts) of the object whose marker is at *at*."""
        low = self.raw[at] & 0x0F
        if low != 0x0F:
            return low, at + 1
        int_marker = self.raw[at + 1]
        if int_marker & 0xF0 != 0x10:
            raise ValueError(f"long count at {at} not followed by an int")
        n = 2 ** (int_marker & 0x0F)
        return int.from_bytes(self.raw[at + 2: at + 2 + n], "big"), at + 2 + n

    def refs(self, obj: int) -> list[int]:
        at = self.offsets[obj]
        kind = self.raw[at] >> 4
        count, start = self._count(at)
        if kind == 0xD:
            count *= 2  # the key references, then the value references
        size = self.ref_size
        return [
            int.from_bytes(self.raw[start + i * size: start + (i + 1) * size], "big")
            for i in range(count)
        ]

    def kind(self, obj: int) -> int:
        return self.raw[self.offsets[obj]] >> 4

    def span(self, obj: int) -> ByteRange:
        """The bytes of object *obj* itself: marker, length and payload (a
        container's object references, not the objects they point at)."""
        cached = self._spans.get(obj)
        if cached is not None:
            return cached
        at = self.offsets[obj]
        marker = self.raw[at]
        kind, low = marker >> 4, marker & 0x0F
        if kind in (0x1, 0x2):  # int, real
            end = at + 1 + 2 ** low
        elif marker == 0x33:  # date
            end = at + 9
        elif kind in (0x4, 0x5, 0x6):  # data, ASCII, UTF-16
            count, start = self._count(at)
            end = start + count * (2 if kind == 0x6 else 1)
        elif kind == 0x8:  # UID
            end = at + 1 + low + 1
        elif kind in (0xA, 0xC, 0xD):  # array, set, dict
            count, start = self._count(at)
            end = start + count * self.ref_size * (2 if kind == 0xD else 1)
        else:  # null, booleans, fill, and markers ccl_bplist reads as None
            end = at + 1
        if end > len(self.raw):
            raise ValueError(f"object {obj} at {at} runs past the end of the file")
        self._spans[obj] = (at, end)
        return at, end

    def key(self, obj: int) -> Any:
        """A dict key's value, as ccl_bplist decodes it (keys are strings in
        practice; other scalars are read too, containers can't be keys)."""
        at = self.offsets[obj]
        marker = self.raw[at]
        kind = marker >> 4
        if kind in (0x5, 0x6):
            count, start = self._count(at)
            if kind == 0x5:
                return self.raw[start:start + count].decode("ascii")
            return self.raw[start:start + count * 2].decode("utf_16_be")
        if kind == 0x1:
            n = 2 ** (marker & 0x0F)
            return int.from_bytes(self.raw[at + 1: at + 1 + n], "big", signed=n > 1)  # as ccl_bplist: 1 byte unsigned
        if marker in (0x08, 0x09):
            return marker == 0x09
        if marker == 0x00:
            return None
        if kind == 0x4:
            count, start = self._count(at)
            return self.raw[start:start + count]
        raise ValueError(f"dict key object {obj} at {at} has an unsupported type")


def _put(ranges: ByteRangesByPath, path: Path, main: ByteRange, *extra: ByteRange) -> None:
    # The value first: the hex pane scrolls to the first range.
    ranges[path] = {"byte_range": main, "highlight_ranges": [main, *extra]}


def _looks_like(kind: int, value: Any) -> bool:
    """Whether a scalar object of *kind* can be *value* as loaded."""
    if isinstance(value, (dict, list)):
        return False
    if kind == 0x4:
        return isinstance(value, bytes)
    if kind in (0x5, 0x6):
        return isinstance(value, str)
    if kind == 0x1:
        return isinstance(value, int) and not isinstance(value, bool)
    if kind == 0x2:
        return isinstance(value, float)
    if kind == 0x3:
        return isinstance(value, datetime.datetime) or value is None
    return True  # null/bool/UID/unknown markers: nothing to tell apart here


def bplist_offsets(raw: bytes, loaded: Any) -> BplistOffsets:
    """Byte ranges for the tree of *loaded* (ccl_bplist's result for *raw*).
    Never raises: when they can't be worked out, empty ranges and the issue."""
    try:
        reader = _Reader(raw)
        ranges: ByteRangesByPath = {}
        spans: dict[int, Path] = {}  # object -> first path that shows it
        key_spans: dict[int, Path] = {}
        _walk_top(reader, loaded, ranges, spans, key_spans)
    except _Mismatch as exc:
        return BplistOffsets({}, OffsetIndex(), ParseIssue("plist.offsets_mismatch", {
            "path": "/".join(exc.path) or "/",
        }))
    except (ValueError, IndexError, UnicodeDecodeError, struct.error, RecursionError) as exc:
        return BplistOffsets({}, OffsetIndex(), ParseIssue(
            "plist.offsets_unavailable", detail=exception_detail(exc) or type(exc).__name__,
        ))
    owners = {**{o: p for o, p in key_spans.items() if o not in spans}, **spans}
    entries = sorted((reader.span(o), p) for o, p in owners.items())
    index = OffsetIndex(
        [s for (s, _e), _p in entries], [e for (_s, e), _p in entries], [p for _r, p in entries],
    )
    return BplistOffsets(ranges, index)


def _walk_top(
    reader: _Reader, loaded: Any, ranges: ByteRangesByPath,
    spans: dict[int, Path], key_spans: dict[int, Path],
) -> None:
    top = reader.top
    if reader.kind(top) in (0xA, 0xC, 0xD):
        # The top-level container has no row: its children are the top rows.
        _walk_children(reader, top, loaded, (), ranges, spans, key_spans)
    else:
        _walk(reader, top, loaded, ("value",), ranges, spans, key_spans)


def _walk(
    reader: _Reader, obj: int, value: Any, path: Path, ranges: ByteRangesByPath,
    spans: dict[int, Path], key_spans: dict[int, Path], key_obj: int | None = None,
) -> None:
    span = reader.span(obj)
    if key_obj is None:
        _put(ranges, path, span)
    else:
        _put(ranges, path, span, reader.span(key_obj))
        key_spans.setdefault(key_obj, path)
    spans.setdefault(obj, path)
    kind = reader.kind(obj)
    if kind in (0xA, 0xC, 0xD):
        _walk_children(reader, obj, value, path, ranges, spans, key_spans)
    elif not _looks_like(kind, value):
        raise _Mismatch(path, f"{type(value).__name__} where the file has marker 0x{kind:X}")


def _walk_children(
    reader: _Reader, obj: int, value: Any, path: Path, ranges: ByteRangesByPath,
    spans: dict[int, Path], key_spans: dict[int, Path],
) -> None:
    refs = reader.refs(obj)
    if reader.kind(obj) == 0xD:
        if not isinstance(value, dict):
            raise _Mismatch(path, f"{type(value).__name__} where the file has a dict")
        half = len(refs) // 2
        last: dict[Any, int] = {}  # key -> its last entry, as ccl_bplist keeps it
        for i in range(half):
            last[reader.key(refs[i])] = i
        if list(last) != list(value):
            raise _Mismatch(path, "the dict's keys differ")
        for key, i in last.items():
            _walk(reader, refs[half + i], value[key], path + (str(key),), ranges,
                  spans, key_spans, key_obj=refs[i])
        return
    if not isinstance(value, list) or len(value) != len(refs):
        raise _Mismatch(path, f"{type(value).__name__} where the file has {len(refs)} items")
    for i, ref in enumerate(refs):
        _walk(reader, ref, value[i], path + (str(i),), ranges, spans, key_spans)
