# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Reader for Hive boxes (Dart/Flutter: isar/hive 2.x and Hive CE).

Written from the Dart sources, not from another reader:
  - isar/hive v2.2.3: lib/src/binary/binary_writer_impl.dart,
    binary_reader_impl.dart, frame.dart, backend/vm/storage_backend_vm.dart,
    crypto/hive_aes_cipher.dart, crypto/aes_cbc_pkcs7.dart, adapters/
  - hive_ce 2.26.5 (the same files plus registry/type_registry_impl.dart);
    the type-ID history was compared across hive_ce 2.3.0 - 2.21.0.

A box file is a sequence of frames without a file header:
  uint32 LE frame length (includes itself and the CRC)
  key: type 0 = uint32 LE; type 1 = uint8 length + UTF-8 bytes
  value: absent for a deletion frame; else a type ID and its data
         (with encryption: 16-byte IV + AES-256-CBC/PKCS7 ciphertext of it)
  uint32 LE CRC32 over everything before it, seeded with 0, or with
  CRC32(SHA-256(key)) when the box is encrypted.

Reading follows Hive's BinaryReaderImpl.readFrame from offset 0. Where Hive
stops (frame length < 8, frame past the end of the file, CRC mismatch, fewer
than 4 bytes left) the walk stops too, with the offset and the reason: that
is where Hive's crash recovery truncates the file the next time the app opens
the box. Where Hive raises an error instead (unknown key type, a key running
past the frame), the walk stops as well and says so. Frames after the stop
are found by scanning for CRC-valid frames; they are a heuristic, marked as
"Recovered", and never part of the live view or its counts.

Values are decoded only by their declared type ID. Custom (app-defined) type
IDs have no schema in the file. For them a hive_generator-style reading
(field count, then field index + value per field, or one enum byte, or no
payload for an ignored type) is offered as a heuristic, only when it accounts
for the value up to the frame end; otherwise the raw bytes are shown with the
reason.

Hive CE stores integers as float64, DateTime (type 18) as float64
milliseconds since the Unix epoch (with the microseconds as fraction from
hive_ce 2.21) plus an isUtc byte, legacy DateTime (type 16) as float64
milliseconds only, Duration (type 20) as float64 milliseconds.
"""
from __future__ import annotations

import datetime as _dt
import hashlib
import json
import math
import struct
import zlib
from dataclasses import dataclass, field
from typing import Any, Callable

from crush.core.issues import ParseIssue

KEY_UINT = 0
KEY_UTF8 = 1

# Built-in value type IDs (FrameValueType in hive_ce frame.dart).
T_NULL = 0
T_INT = 1
T_DOUBLE = 2
T_BOOL = 3
T_STRING = 4
T_BYTES = 5
T_INT_LIST = 6
T_DOUBLE_LIST = 7
T_BOOL_LIST = 8
T_STRING_LIST = 9
T_LIST = 10
T_MAP = 11
T_HIVE_LIST = 12
T_INT_SET = 13
T_DOUBLE_SET = 14
T_STRING_SET = 15
T_DATETIME_LEGACY = 16
T_BIGINT = 17
T_DATETIME = 18
T_SET = 19
T_DURATION = 20
T_EXTENSION = 21

# Type IDs below this are reserved for Hive; app types are stored as
# declared ID + 32 (TypeRegistryImpl.reservedTypeIds).
RESERVED_TYPE_IDS = 32
# hive_ce extended IDs: 256..319 are reserved for Hive's own extended types,
# an app ID declared above 223 is stored as declared + 96.
_EXT_INTERNAL_FIRST = 256
_EXT_EXTERNAL_FIRST = 320
_EXT_EXTERNAL_OFFSET = 96

TYPE_NAMES: dict[int, str] = {
    T_NULL: "null",
    T_INT: "int",
    T_DOUBLE: "double",
    T_BOOL: "bool",
    T_STRING: "String",
    T_BYTES: "Uint8List",
    T_INT_LIST: "List<int>",
    T_DOUBLE_LIST: "List<double>",
    T_BOOL_LIST: "List<bool>",
    T_STRING_LIST: "List<String>",
    T_LIST: "List",
    T_MAP: "Map",
    T_HIVE_LIST: "HiveList",
    T_INT_SET: "Set<int>",
    T_DOUBLE_SET: "Set<double>",
    T_STRING_SET: "Set<String>",
    T_DATETIME_LEGACY: "DateTime (legacy, no isUtc)",
    T_BIGINT: "BigInt",
    T_DATETIME: "DateTime",
    T_SET: "Set",
    T_DURATION: "Duration",
}

_EPOCH = _dt.datetime(1970, 1, 1, tzinfo=_dt.timezone.utc)
_MIN_FRAME = 8          # BinaryReaderImpl.readFrame: "frame length should be at least 8 bytes"
_AES_BLOCK = 16


def type_name(type_id: int) -> str:
    """Display name of a stored type ID (built-in name or the app ID it encodes)."""
    if type_id in TYPE_NAMES:
        return TYPE_NAMES[type_id]
    declared = declared_type_id(type_id)
    if declared is not None:
        return f"custom type {type_id} (declared {declared})"
    return f"type {type_id}"


def declared_type_id(stored: int) -> int | None:
    """The ID an app declared for a stored custom type ID, or None for
    built-in and reserved IDs."""
    if RESERVED_TYPE_IDS <= stored < _EXT_INTERNAL_FIRST:
        return stored - RESERVED_TYPE_IDS
    if stored >= _EXT_EXTERNAL_FIRST:
        return stored - _EXT_EXTERNAL_OFFSET
    return None


def stored_type_id(buf: bytes, start: int, end: int) -> int | None:
    """The type ID a value starts with, following a type-ID extension."""
    if start >= end:
        return None
    if buf[start] == T_EXTENSION and start + 3 <= end:
        return int(struct.unpack_from("<H", buf, start + 1)[0])
    return buf[start]


def key_crc(key: bytes) -> int:
    """CRC seed of an encrypted box: CRC32 of SHA-256(key) (HiveAesCipher)."""
    return zlib.crc32(hashlib.sha256(key).digest())


# ---------------------------------------------------------------------------
# Value text
# ---------------------------------------------------------------------------

def double_text(v: float) -> str:
    """A double as Dart prints it for the special values; repr otherwise."""
    if math.isnan(v):
        return "NaN"
    if math.isinf(v):
        return "Infinity" if v > 0 else "-Infinity"
    return repr(v)


def instant_text(us: int) -> str | None:
    """UTC instant of *us* microseconds since the Unix epoch, or None when
    it is outside what Python's datetime can show (years 1..9999)."""
    try:
        moment = _EPOCH + _dt.timedelta(microseconds=us)
    except OverflowError:
        return None
    return moment.strftime("%Y-%m-%d %H:%M:%S.%f") + " UTC"


def duration_text(us: int) -> str:
    sign = "-" if us < 0 else ""
    rest = abs(us)
    days, rest = divmod(rest, 86_400_000_000)
    hours, rest = divmod(rest, 3_600_000_000)
    minutes, rest = divmod(rest, 60_000_000)
    seconds, micros = divmod(rest, 1_000_000)
    body = f"{hours:02d}:{minutes:02d}:{seconds:02d}.{micros:06d}"
    return f"{sign}{days}d {body}" if days else f"{sign}{body}"


def _quoted(text: str) -> str:
    return json.dumps(text, ensure_ascii=False)


# ---------------------------------------------------------------------------
# Value nodes
# ---------------------------------------------------------------------------
#
# A decoded value is a plain dict (built off the UI thread, read by the
# viewer):
#   type_id   stored type ID (after a type-ID extension), None for raw bytes
#   type      display name
#   start/end offsets in the value buffer (file offsets when not encrypted)
#   text      one-line representation; strings unquoted at the top level
#   inner     the same representation as used inside a container
#   children  [{"label": str, "node": node}] for containers / fields
#   facts     plain facts (numbers, flags) for the detail view
#   issue     ParseIssue for something about this value, or None
#   heuristic True when this node or one below it rests on a custom-type
#             interpretation without schema
#   interpretations  for a custom value: the alternative readings that
#             cover the same bytes (each a node)
#   content   for a String or Uint8List: (start, end) of its bytes without
#             Hive's type ID and length -- what Inspect Value opens


def _node(
    type_id: int | None, start: int, end: int, text: str, inner: str | None = None, *,
    children: list[dict[str, Any]] | None = None, facts: dict[str, Any] | None = None,
    issue: ParseIssue | None = None, heuristic: bool = False,
    eq: Any = None,
) -> dict[str, Any]:
    kids = children or []
    return {
        "type_id": type_id,
        "type": type_name(type_id) if type_id is not None else "raw bytes",
        "start": start,
        "end": end,
        "text": text,
        "inner": inner if inner is not None else text,
        "children": kids,
        "facts": facts or {},
        "issue": issue,
        "heuristic": heuristic or any(c["node"]["heuristic"] for c in kids),
        "_eq": eq,
    }


class _NoEq:
    """Dart == for objects compared by identity: never equal to another."""


def _dart_eq_key(node: dict[str, Any]) -> Any:
    """A hashable stand-in for Dart's == on a decoded map key / set element.

    Numbers compare by value (1 == 1.0, -0.0 == 0.0, NaN never equal);
    strings, bools, null, BigInt by value; DateTime by instant and isUtc;
    Duration by microseconds. Lists, maps, sets, byte lists, HiveLists and
    app objects compare by identity in Dart (hive_generator classes don't
    override ==), so they never repeat.
    """
    eq = node.get("_eq")
    return eq if eq is not None else _NoEq()


def _repeat_note(items: list[dict[str, Any]], kind: str) -> ParseIssue | None:
    groups: dict[Any, list[int]] = {}
    for i, n in enumerate(items):
        k = _dart_eq_key(n)
        if isinstance(k, _NoEq):
            continue
        groups.setdefault(k, []).append(i)
    repeated = [g for g in groups.values() if len(g) > 1]
    if not repeated:
        return None
    text = "; ".join(", ".join(f"#{i}" for i in g) for g in repeated)
    code = "hive.map_repeated_keys" if kind == "map" else "hive.set_repeated_elements"
    return ParseIssue(code, {"groups": text})


# ---------------------------------------------------------------------------
# Value decoder
# ---------------------------------------------------------------------------

# One way of reading a value: the node, where it ends, and how many distinct
# readings (counting custom-type alternatives inside it) end at that offset.
_Alt = tuple[dict[str, Any], int, int]


class _Decoder:
    """Decodes values from *buf* within [.., limit).

    value(pos) returns every way the value starting at *pos* can be read,
    one entry per distinct end offset. Built-in types have at most one;
    custom types without schema can have several (see _custom). Results are
    memoised per offset, so nested custom values don't multiply the work.
    """

    def __init__(self, buf: bytes, limit: int) -> None:
        self.buf = buf
        self.limit = limit
        self._memo: dict[int, list[_Alt]] = {}
        # (offset, issue) of every failed reading; the furthest one is the
        # reason shown when nothing reads.
        self.errors: list[tuple[int, ParseIssue]] = []
        self.first_custom: tuple[int, int] | None = None

    # -- primitives ---------------------------------------------------------

    def _fail(self, pos: int, issue: ParseIssue) -> list[_Alt]:
        self.errors.append((pos, issue))
        return []

    def _need(self, pos: int, n: int) -> bool:
        return n >= 0 and pos + n <= self.limit

    def _u8(self, pos: int) -> int:
        return self.buf[pos]

    def _u16(self, pos: int) -> int:
        return int(struct.unpack_from("<H", self.buf, pos)[0])

    def _u32(self, pos: int) -> int:
        return int(struct.unpack_from("<I", self.buf, pos)[0])

    def _f64(self, pos: int) -> float:
        return float(struct.unpack_from("<d", self.buf, pos)[0])

    def _past_end(self, pos: int, what: str, need: int) -> list[_Alt]:
        return self._fail(pos, ParseIssue("hive.value_past_end", {
            "what": what, "offset": pos, "need": need, "left": max(self.limit - pos, 0),
        }))

    # -- entry --------------------------------------------------------------

    def value(self, pos: int) -> list[_Alt]:
        if pos in self._memo:
            return self._memo[pos]
        self._memo[pos] = []  # guards against re-entry at the same offset
        result = self._value(pos)
        self._memo[pos] = result
        return result

    def _value(self, pos: int) -> list[_Alt]:
        start = pos
        if not self._need(pos, 1):
            return self._past_end(pos, "type ID", 1)
        type_id = self._u8(pos)
        pos += 1
        extended = False
        if type_id == T_EXTENSION:
            if not self._need(pos, 2):
                return self._past_end(pos, "extended type ID", 2)
            type_id = self._u16(pos)
            pos += 2
            extended = True
        alts = self._typed(type_id, start, pos)
        if extended:
            for node, _end, _count in alts:
                node["facts"]["type ID extension"] = True
        return alts

    def _typed(self, t: int, start: int, pos: int) -> list[_Alt]:
        if t == T_NULL:
            return [(_node(t, start, pos, "null", eq=("null",)), pos, 1)]
        if t in (T_INT, T_DOUBLE, T_DATETIME_LEGACY, T_DURATION):
            if not self._need(pos, 8):
                return self._past_end(pos, type_name(t), 8)
            f = self._f64(pos)
            return [(self._float_node(t, start, pos + 8, f), pos + 8, 1)]
        if t == T_BOOL:
            if not self._need(pos, 1):
                return self._past_end(pos, "bool", 1)
            b = self._u8(pos)
            facts = {"stored byte": b} if b > 1 else {}
            text = "true" if b > 0 else "false"
            return [(_node(t, start, pos + 1, text, facts=facts, eq=("bool", b > 0)), pos + 1, 1)]
        if t == T_STRING:
            r = self._string(pos)
            if r is None:
                return []
            s, end = r
            node = _node(t, start, end, s, _quoted(s), eq=("str", s))
            node["content"] = (pos + 4, end)
            return [(node, end, 1)]
        if t == T_BYTES:
            if not self._need(pos, 4):
                return self._past_end(pos, "byte list length", 4)
            n = self._u32(pos)
            if not self._need(pos + 4, n):
                return self._past_end(pos + 4, "byte list", n)
            data = bytes(self.buf[pos + 4:pos + 4 + n])
            text = data.hex(" ")
            node = _node(t, start, pos + 4 + n, text, f"<{text}>", facts={"length": n})
            node["content"] = (pos + 4, pos + 4 + n)
            return [(node, pos + 4 + n, 1)]
        if t in (T_INT_LIST, T_INT_SET, T_DOUBLE_LIST, T_DOUBLE_SET):
            return self._float_list(t, start, pos)
        if t == T_BOOL_LIST:
            return self._bool_list(start, pos)
        if t in (T_STRING_LIST, T_STRING_SET):
            return self._string_list(t, start, pos)
        if t in (T_LIST, T_SET):
            return self._dyn_list(t, start, pos)
        if t == T_MAP:
            return self._map(start, pos)
        if t == T_HIVE_LIST:
            return self._hive_list(start, pos)
        if t == T_BIGINT:
            return self._bigint(start, pos)
        if t == T_DATETIME:
            if not self._need(pos, 9):
                return self._past_end(pos, "DateTime", 9)
            return [(self._datetime_node(start, pos), pos + 9, 1)]
        if declared_type_id(t) is not None:
            return self._custom(t, start, pos)
        return self._fail(start, ParseIssue("hive.type_reserved", {"type_id": t, "offset": start}))

    # -- scalars ------------------------------------------------------------

    def _float_node(self, t: int, start: int, end: int, f: float) -> dict[str, Any]:
        facts: dict[str, Any] = {"float64": double_text(f)}
        if t == T_DOUBLE:
            eq = ("num", f) if not math.isnan(f) else None
            return _node(t, start, end, double_text(f), facts=facts, eq=eq)
        if not math.isfinite(f):
            # Dart's double.toInt() throws on NaN/Infinity: no writer stores
            # these under an integer-based type.
            return _node(t, start, end, double_text(f), facts=facts,
                         issue=ParseIssue("hive.int_not_finite", {"type": type_name(t)}))
        if t == T_INT:
            i = int(f)  # Dart readInt: readDouble().toInt(), truncation toward zero
            if i != f:
                facts["fraction dropped by Hive"] = True
            return _node(t, start, end, str(i), facts=facts, eq=("num", i))
        if t == T_DATETIME_LEGACY:
            ms = int(f)
            text = instant_text(ms * 1000)
            facts["milliseconds since epoch"] = ms
            if text is None:
                return _node(t, start, end, f"{ms} ms", facts=facts,
                             issue=ParseIssue("hive.time_out_of_range"), eq=("dt", ms * 1000, False))
            return _node(t, start, end, f"{text} (no isUtc stored)", facts=facts,
                         eq=("dt", ms * 1000, False))
        # Duration: DurationAdapter.read -- truncate to ms, fraction = µs.
        ms = int(f)
        us = ms * 1000 + round((f - ms) * 1000)
        facts["microseconds"] = us
        return _node(t, start, end, duration_text(us), facts=facts, eq=("dur", us))

    def _datetime_node(self, start: int, pos: int) -> dict[str, Any]:
        f = self._f64(pos)
        utc_byte = self._u8(pos + 8)
        is_utc = utc_byte > 0
        facts: dict[str, Any] = {"float64": double_text(f), "isUtc": is_utc}
        if utc_byte > 1:
            facts["stored isUtc byte"] = utc_byte
        if not math.isfinite(f):
            return _node(T_DATETIME, start, pos + 9, double_text(f), facts=facts,
                         issue=ParseIssue("hive.int_not_finite", {"type": "DateTime"}))
        # DateTimeWithTimezoneAdapter.read (hive_ce 2.21+): floor to ms,
        # fraction = µs. For whole-millisecond values (all older writers)
        # this equals readInt().
        ms = math.floor(f)
        us = ms * 1000 + round((f - ms) * 1000)
        facts["microseconds since epoch"] = us
        text = instant_text(us)
        flag = "isUtc: true" if is_utc else "isUtc: false"
        if text is None:
            return _node(T_DATETIME, start, pos + 9, f"{us} µs · {flag}", facts=facts,
                         issue=ParseIssue("hive.time_out_of_range"), eq=("dt", us, is_utc))
        return _node(T_DATETIME, start, pos + 9, f"{text} · {flag}", facts=facts,
                     eq=("dt", us, is_utc))

    def _string(self, pos: int) -> tuple[str, int] | None:
        if not self._need(pos, 4):
            self._past_end(pos, "string length", 4)
            return None
        n = self._u32(pos)
        if not self._need(pos + 4, n):
            self._past_end(pos + 4, "string", n)
            return None
        raw = bytes(self.buf[pos + 4:pos + 4 + n])
        try:
            return raw.decode("utf-8"), pos + 4 + n
        except UnicodeDecodeError as exc:
            self._fail(pos + 4, ParseIssue("hive.string_not_utf8", {"offset": pos + 4}, detail=str(exc)))
            return None

    def _bigint(self, start: int, pos: int) -> list[_Alt]:
        if not self._need(pos, 1):
            return self._past_end(pos, "BigInt length", 1)
        n = self._u8(pos)
        if not self._need(pos + 1, n):
            return self._past_end(pos + 1, "BigInt digits", n)
        raw = bytes(self.buf[pos + 1:pos + 1 + n])
        try:
            text = raw.decode("utf-8")
            value = int(text, 10)
        except (UnicodeDecodeError, ValueError) as exc:
            return self._fail(pos + 1, ParseIssue("hive.bigint_invalid", {"offset": pos + 1}, detail=str(exc)))
        return [(_node(T_BIGINT, start, pos + 1 + n, text, eq=("big", value)), pos + 1 + n, 1)]

    # -- typed lists --------------------------------------------------------

    def _float_list(self, t: int, start: int, pos: int) -> list[_Alt]:
        if not self._need(pos, 4):
            return self._past_end(pos, f"{type_name(t)} length", 4)
        n = self._u32(pos)
        if not self._need(pos + 4, n * 8):
            return self._past_end(pos + 4, type_name(t), n * 8)
        elem_t = T_INT if t in (T_INT_LIST, T_INT_SET) else T_DOUBLE
        items = []
        p = pos + 4
        for _ in range(n):
            items.append(self._float_node(elem_t, p, p + 8, self._f64(p)))
            p += 8
        return [self._container(t, start, p, items)]

    def _bool_list(self, start: int, pos: int) -> list[_Alt]:
        if not self._need(pos, 4):
            return self._past_end(pos, "List<bool> length", 4)
        n = self._u32(pos)
        if not self._need(pos + 4, n):
            return self._past_end(pos + 4, "List<bool>", n)
        items = []
        p = pos + 4
        for _ in range(n):
            b = self._u8(p)
            facts = {"stored byte": b} if b > 1 else {}
            items.append(_node(T_BOOL, p, p + 1, "true" if b else "false", facts=facts,
                               eq=("bool", b > 0)))
            p += 1
        return [self._container(T_BOOL_LIST, start, p, items)]

    def _string_list(self, t: int, start: int, pos: int) -> list[_Alt]:
        if not self._need(pos, 4):
            return self._past_end(pos, f"{type_name(t)} length", 4)
        n = self._u32(pos)
        items = []
        p = pos + 4
        for _ in range(n):
            r = self._string(p)
            if r is None:
                return []
            s, end = r
            item = _node(T_STRING, p, end, s, _quoted(s), eq=("str", s))
            item["content"] = (p + 4, end)
            items.append(item)
            p = end
        return [self._container(t, start, p, items)]

    def _container(self, t: int, start: int, end: int, items: list[dict[str, Any]]) -> tuple[dict[str, Any], int, int]:
        kids = [{"label": f"[{i}]", "node": n} for i, n in enumerate(items)]
        is_set = t in (T_INT_SET, T_DOUBLE_SET, T_STRING_SET, T_SET)
        open_, close = ("{", "}") if is_set else ("[", "]")
        text = open_ + ", ".join(n["inner"] for n in items) + close
        issue = _repeat_note(items, "set") if is_set else None
        return (_node(t, start, end, text, children=kids, facts={"count": len(items)},
                      issue=issue), end, 1)

    # -- dynamic containers -------------------------------------------------

    def _sequence(self, pos: int, n: int) -> dict[int, tuple[Any, int]]:
        """All ways to read *n* consecutive values from *pos*: end offset ->
        (linked list of nodes, number of readings). One representative per
        end offset; the count says how many readings end there."""
        states: dict[int, tuple[Any, int]] = {pos: (None, 1)}
        for _ in range(n):
            nxt: dict[int, tuple[Any, int]] = {}
            for p, (chain, count) in states.items():
                for node, end, c in self.value(p):
                    if end in nxt:
                        nxt[end] = (nxt[end][0], nxt[end][1] + count * c)
                    else:
                        nxt[end] = ((node, chain), count * c)
            states = nxt
            if not states:
                break
        return states

    @staticmethod
    def _unchain(chain: Any) -> list[Any]:
        out = []
        while chain is not None:
            out.append(chain[0])
            chain = chain[1]
        out.reverse()
        return out

    def _dyn_list(self, t: int, start: int, pos: int) -> list[_Alt]:
        if not self._need(pos, 4):
            return self._past_end(pos, f"{type_name(t)} length", 4)
        n = self._u32(pos)
        alts: list[_Alt] = []
        for end, (chain, count) in self._sequence(pos + 4, n).items():
            node, _, _ = self._container(t, start, end, self._unchain(chain))
            alts.append((node, end, count))
        return alts

    def _map(self, start: int, pos: int) -> list[_Alt]:
        if not self._need(pos, 4):
            return self._past_end(pos, "Map length", 4)
        n = self._u32(pos)
        alts: list[_Alt] = []
        for end, (chain, count) in self._sequence(pos + 4, 2 * n).items():
            flat = self._unchain(chain)
            keys, values = flat[0::2], flat[1::2]
            kids = []
            parts = []
            for i, (k, v) in enumerate(zip(keys, values)):
                kids.append({"label": f"#{i} key", "node": k})
                kids.append({"label": f"#{i} value", "node": v})
                parts.append(f"{k['inner']}: {v['inner']}")
            node = _node(T_MAP, start, end, "{" + ", ".join(parts) + "}", children=kids,
                         facts={"count": n}, issue=_repeat_note(keys, "map"))
            alts.append((node, end, count))
        return alts

    def _hive_list(self, start: int, pos: int) -> list[_Alt]:
        if not self._need(pos, 5):
            return self._past_end(pos, "HiveList header", 5)
        n = self._u32(pos)
        name_len = self._u8(pos + 4)
        p = pos + 5
        if not self._need(p, name_len):
            return self._past_end(p, "HiveList box name", name_len)
        # String.fromCharCodes on the bytes: one character per byte.
        box = bytes(self.buf[p:p + name_len]).decode("latin-1")
        p += name_len
        keys = []
        for _ in range(n):
            r = read_key(self.buf, p, self.limit)
            if isinstance(r, ParseIssue):
                return self._fail(p, r)
            key, key_text, end = r
            eq = ("num", key) if isinstance(key, int) else ("str", key)
            keys.append(_node(None, p, end, key_text, eq=eq))
            p = end
        kids = [{"label": f"[{i}]", "node": k} for i, k in enumerate(keys)]
        text = f"HiveList(box: {box}, keys: [" + ", ".join(k["text"] for k in keys) + "])"
        return [(_node(T_HIVE_LIST, start, p, text, children=kids,
                       facts={"box": box, "count": n}), p, 1)]

    # -- custom types -------------------------------------------------------

    def _custom(self, t: int, start: int, pos: int) -> list[_Alt]:
        """Readings of an app-defined type without its adapter.

        hive_generator writes a class as uint8 field count followed by
        (uint8 field index, value) per field, an enum as one byte, and
        Hive.ignoreTypeId writes no payload. Each reading that fits is an
        alternative; readings ending at the same offset are merged into one
        node listing them. All are heuristics."""
        if self.first_custom is None:
            self.first_custom = (t, start)
        by_end: dict[int, list[tuple[dict[str, Any], int]]] = {}

        # Ignored type: no payload.
        by_end.setdefault(pos, []).append((self._custom_node(
            t, start, pos, "no payload", "ignored type (no payload)", []), 1))

        # Enum: one byte.
        if self._need(pos, 1):
            b = self._u8(pos)
            by_end.setdefault(pos + 1, []).append((self._custom_node(
                t, start, pos + 1, f"enum index {b}", "enum (one byte)", [],
                facts={"enum byte": b}), 1))

        # Class: field count + (index, value) pairs.
        if self._need(pos, 1):
            nfields = self._u8(pos)
            states: dict[int, tuple[Any, int]] = {pos + 1: (None, 1)}
            for _ in range(nfields):
                nxt: dict[int, tuple[Any, int]] = {}
                for p, (chain, count) in states.items():
                    if not self._need(p, 1):
                        continue
                    idx = self._u8(p)
                    for node, end, c in self.value(p + 1):
                        entry = ((idx, node), chain)
                        if end in nxt:
                            nxt[end] = (nxt[end][0], nxt[end][1] + count * c)
                        else:
                            nxt[end] = (entry, count * c)
                states = nxt
                if not states:
                    break
            for end, (chain, count) in states.items():
                fields = self._unchain(chain)
                kids = [{"label": f"field {idx}", "node": node} for idx, node in fields]
                text = "{" + ", ".join(f"{idx}: {node['inner']}" for idx, node in fields) + "}"
                by_end.setdefault(end, []).append((self._custom_node(
                    t, start, end, text, "class (field count + index/value pairs)", kids,
                    facts={"field count": nfields}), count))

        alts: list[_Alt] = []
        for end, readings in by_end.items():
            if len(readings) == 1:
                node, count = readings[0]
                alts.append((node, end, count))
                continue
            first = readings[0][0]
            merged = dict(first)
            merged["interpretations"] = [r[0] for r in readings]
            merged["text"] = " | ".join(r[0]["text"] for r in readings)
            merged["inner"] = merged["text"]
            alts.append((merged, end, sum(c for _, c in readings)))
        return alts

    def _custom_node(
        self, t: int, start: int, end: int, body: str, layout: str,
        kids: list[dict[str, Any]], facts: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        declared = declared_type_id(t)
        f = {"declared type ID": declared, "layout (heuristic)": layout}
        f.update(facts or {})
        label = f"type {t} (declared {declared})"
        node = _node(t, start, end, f"{label} {body}", children=kids, facts=f, heuristic=True)
        node["inner"] = node["text"]
        return node


def raw_custom_node(buf: bytes, t: int, start: int, payload: int, end: int, issue: ParseIssue) -> dict[str, Any]:
    """A custom value shown as its raw payload bytes."""
    data = bytes(buf[payload:end])
    declared = declared_type_id(t)
    text = f"type {t} (declared {declared}) <{data.hex(' ')}>"
    return _node(t, start, end, text, facts={"declared type ID": declared, "payload length": len(data)},
                 issue=issue)


# ---------------------------------------------------------------------------
# Keys and frames
# ---------------------------------------------------------------------------

def read_key(buf: bytes, pos: int, limit: int) -> tuple[int | str, str, int] | ParseIssue:
    """Read a frame key (BinaryReaderImpl.readKey) -> (key, text, end) or the
    reason it can't be read (Hive raises an error in these cases)."""
    if pos >= limit:
        return ParseIssue("hive.key_past_end", {"offset": pos})
    kt = buf[pos]
    if kt == KEY_UINT:
        if pos + 5 > limit:
            return ParseIssue("hive.key_past_end", {"offset": pos})
        k = int(struct.unpack_from("<I", buf, pos + 1)[0])
        return k, str(k), pos + 5
    if kt == KEY_UTF8:
        if pos + 2 > limit:
            return ParseIssue("hive.key_past_end", {"offset": pos})
        n = buf[pos + 1]
        if pos + 2 + n > limit:
            return ParseIssue("hive.key_past_end", {"offset": pos})
        raw = bytes(buf[pos + 2:pos + 2 + n])
        try:
            s = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            return ParseIssue("hive.key_not_utf8", {"offset": pos + 2}, detail=str(exc))
        return s, s, pos + 2 + n
    return ParseIssue("hive.key_type_unknown", {"key_type": kt, "offset": pos})


def aes_shaped(length: int) -> bool:
    """True when *length* is what HiveAesCipher produces: a 16-byte IV plus
    at least one 16-byte block."""
    return length >= 2 * _AES_BLOCK and length % _AES_BLOCK == 0


def decrypt_value(key: bytes, data: bytes) -> bytes | ParseIssue:
    """HiveAesCipher.decrypt: IV = first 16 bytes, AES-256-CBC, PKCS7 checked
    as aes_cbc_pkcs7.dart does (pad byte 0 is accepted, > 16 or unequal pad
    bytes are rejected)."""
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    if not aes_shaped(len(data)):
        return ParseIssue("hive.cipher_length", {"length": len(data)})
    iv, body = data[:_AES_BLOCK], data[_AES_BLOCK:]
    dec = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    plain = dec.update(body) + dec.finalize()
    pad = plain[-1]
    if pad > _AES_BLOCK or any(b != pad for b in plain[len(plain) - pad:]):
        return ParseIssue("hive.padding_invalid")
    return plain[:len(plain) - pad]


@dataclass
class FrameRead:
    """One frame as read (live chain or recovered)."""

    offset: int
    length: int
    crc_seed: str                 # "zero", "key", or "unchecked" (unverified_chain)
    key: int | str
    key_text: str
    key_type: int
    key_end: int
    deleted: bool
    value_start: int
    value_end: int


@dataclass
class Stop:
    offset: int
    reason: ParseIssue
    # "recovery": Hive's crash recovery truncates the file here on the next
    # open; "error": Hive raises an error and doesn't open the box.
    hive_behaviour: str
    declared_length: int | None = None


def _check_frame(
    data: bytes, pos: int, seeds: list[tuple[str, int]],
) -> tuple[int, str] | Stop:
    """Frame length and the seed whose CRC matches, or the Stop Hive makes."""
    size = len(data)
    left = size - pos
    if left < 4:
        return Stop(pos, ParseIssue("hive.stop_trailing", {"count": left}), "recovery")
    length = int(struct.unpack_from("<I", data, pos)[0])
    if length < _MIN_FRAME:
        return Stop(pos, ParseIssue("hive.stop_length_small", {"length": length}), "recovery", length)
    if length > left:
        return Stop(pos, ParseIssue("hive.stop_past_eof", {"length": length, "left": left}),
                    "recovery", length)
    (crc,) = struct.unpack_from("<I", data, pos + length - 4)
    body = data[pos:pos + length - 4]
    for name, seed in seeds:
        if zlib.crc32(body, seed) == crc:
            return length, name
    return Stop(pos, ParseIssue("hive.stop_crc", {"length": length}), "recovery", length)


def parse_frame(data: bytes, pos: int, length: int, seed: str) -> FrameRead | Stop:
    """Key and value span of a CRC-valid frame."""
    limit = pos + length - 4
    r = read_key(data, pos + 4, limit)
    if isinstance(r, ParseIssue):
        return Stop(pos, r, "error", length)
    key, key_text, key_end = r
    return FrameRead(
        offset=pos, length=length, crc_seed=seed, key=key, key_text=key_text,
        key_type=data[pos + 4], key_end=key_end, deleted=key_end == limit,
        value_start=key_end, value_end=limit,
    )


def seeds_for(cipher_key: bytes | None) -> list[tuple[str, int]]:
    """CRC seeds to try: 0 without a key; with a key, the key CRC first and
    then 0 (hive_ce BinaryReaderImpl.readFrame falls back to 0 for frames
    IsolatedHive wrote before hive_ce 2.18)."""
    if cipher_key is None:
        return [("zero", 0)]
    return [("key", key_crc(cipher_key)), ("zero", 0)]


def walk(data: bytes, cipher_key: bytes | None = None) -> tuple[list[FrameRead], Stop | None]:
    """Follow the frame chain from offset 0 as Hive does."""
    seeds = seeds_for(cipher_key)
    frames: list[FrameRead] = []
    pos = 0
    while pos < len(data):
        chk = _check_frame(data, pos, seeds)
        if isinstance(chk, Stop):
            return frames, chk
        length, seed = chk
        fr = parse_frame(data, pos, length, seed)
        if isinstance(fr, Stop):
            return frames, fr
        frames.append(fr)
        pos += length
    return frames, None


def unverified_chain(data: bytes, start: int) -> tuple[list[FrameRead], Stop | None]:
    """Frames from *start* on that may belong to an encrypted box read
    without its key: followed by their length fields only, since their CRC
    (seeded with the key) can't be checked.

    A frame is taken when its length fits the file, its key reads and its
    value is absent (deletion) or has the shape HiveAesCipher writes (16-byte
    IV + whole AES blocks), and when it fails the CRC with seed 0 -- a frame
    that passes it is not key-seeded (the seed-0 frames are what carve()
    finds). The first frame that doesn't fit ends the chain; Stop says where
    and why, None when the chain reaches exactly the end of the file."""
    frames: list[FrameRead] = []
    size = len(data)
    pos = start
    while pos < size:
        left = size - pos
        if left < 4:
            return frames, Stop(pos, ParseIssue("hive.stop_trailing", {"count": left}), "recovery")
        length = int(struct.unpack_from("<I", data, pos)[0])
        if length < _MIN_FRAME:
            return frames, Stop(pos, ParseIssue("hive.stop_length_small", {"length": length}),
                                "recovery", length)
        if length > left:
            return frames, Stop(pos, ParseIssue("hive.stop_past_eof", {"length": length, "left": left}),
                                "recovery", length)
        (crc,) = struct.unpack_from("<I", data, pos + length - 4)
        if zlib.crc32(data[pos:pos + length - 4], 0) == crc:
            return frames, Stop(pos, ParseIssue("hive.unverified_seed_zero", {"length": length}),
                                "recovery", length)
        fr = parse_frame(data, pos, length, "unchecked")
        if isinstance(fr, Stop):
            return frames, fr
        value_len = fr.value_end - fr.value_start
        if not fr.deleted and not aes_shaped(value_len):
            return frames, Stop(pos, ParseIssue("hive.unverified_not_aes", {"length": value_len}),
                                "recovery", length)
        frames.append(fr)
        pos += length
    return frames, None


def carve(data: bytes, start: int, cipher_key: bytes | None = None) -> list[FrameRead]:
    """Every CRC-valid frame from *start* on (heuristic).

    Every offset is tried, also inside frames already found, so a frame
    lying within another one's bytes is reported too."""
    seeds = seeds_for(cipher_key)
    size = len(data)
    found: list[FrameRead] = []
    unpack = struct.unpack_from
    for pos in range(start, size - _MIN_FRAME + 1):
        kt = data[pos + 4] if pos + 4 < size else None
        if kt not in (KEY_UINT, KEY_UTF8):
            continue
        (length,) = unpack("<I", data, pos)
        if length < 10 or length > size - pos:
            continue
        (crc,) = unpack("<I", data, pos + length - 4)
        body = data[pos:pos + length - 4]
        seed_name = None
        for name, seed in seeds:
            if zlib.crc32(body, seed) == crc:
                seed_name = name
                break
        if seed_name is None:
            continue
        fr = parse_frame(data, pos, length, seed_name)
        if isinstance(fr, FrameRead):
            found.append(fr)
    return found


# ---------------------------------------------------------------------------
# Value of a frame
# ---------------------------------------------------------------------------

@dataclass
class ValueRead:
    node: dict[str, Any] | None
    issues: list[ParseIssue] = field(default_factory=list)
    candidates: int = 0           # readings that end at the frame end
    plain: bytes | None = None    # decrypted value bytes (encrypted boxes)
    decrypted: bool = False


def decode_value(buf: bytes, start: int, limit: int) -> ValueRead:
    """Decode the value in buf[start:limit] (Hive reads one value and
    ignores bytes after it)."""
    dec = _Decoder(buf, limit)
    try:
        alts = dec.value(start)
    except RecursionError:
        return ValueRead(None, [ParseIssue("common.nesting_limit")])
    exact = [a for a in alts if a[1] == limit]
    if exact:
        node, _end, count = exact[0]
        vr = ValueRead(node, candidates=count)
        if count > 1:
            vr.issues.append(ParseIssue("hive.several_readings", {"count": count}))
        return vr
    plain_alts = [a for a in alts if not a[0]["heuristic"]]
    if plain_alts:
        # Built-in types only: Hive reads exactly this and skips the rest.
        node, end, _count = plain_alts[0]
        return ValueRead(node, [ParseIssue("hive.trailing_value_bytes", {
            "count": limit - end, "offset": end,
        })], candidates=1)
    top = buf[start] if start < limit else None
    t = top
    payload = start + 1
    if top == T_EXTENSION and start + 3 <= limit:
        t = int(struct.unpack_from("<H", buf, start + 1)[0])
        payload = start + 3
    if t is not None and declared_type_id(t) is not None:
        if dec.first_custom is not None and dec.first_custom[1] == start:
            issue = ParseIssue("hive.custom_no_reading", {"type_id": t})
            return ValueRead(raw_custom_node(buf, t, start, payload, limit, issue), [issue])
    if dec.first_custom is not None:
        ct, coff = dec.first_custom
        issue = ParseIssue("hive.custom_nested_unresolved", {"type_id": ct, "offset": coff})
        return ValueRead(None, [issue])
    if dec.errors:
        dec.errors.sort(key=lambda e: e[0])
        return ValueRead(None, [dec.errors[-1][1]])
    return ValueRead(None, [ParseIssue("hive.value_undecodable")])


# What the registry peeks anyway; the length check below uses no more.
_HEAD_BYTES = 256
# Value sizes after the type ID byte that the head alone determines.
_FIXED_VALUE_SIZE = {
    T_NULL: 0, T_INT: 8, T_DOUBLE: 8, T_BOOL: 1, T_DATETIME_LEGACY: 8,
    T_DATETIME: 9, T_DURATION: 8,
}


def _frame_length_from_head(head: bytes, declared: int) -> int | None:
    """The frame length the first frame's key and value imply, when the head
    holds enough to tell (fixed-size values, String / Uint8List / BigInt by
    their length field); None when only the whole frame can tell (lists,
    maps, custom types, or a key reaching past the head).

    A Hive writer stores no bytes after the value, so a declared length that
    differs rules the file out before the frame is read."""
    r = read_key(head, 4, len(head))
    if isinstance(r, ParseIssue):
        return None
    key_end = r[2]
    if key_end + 4 == declared:
        return declared  # deletion frame
    if key_end >= len(head):
        return None
    t = head[key_end]
    if t in _FIXED_VALUE_SIZE:
        return key_end + 1 + _FIXED_VALUE_SIZE[t] + 4
    if t in (T_STRING, T_BYTES) and key_end + 5 <= len(head):
        n = int(struct.unpack_from("<I", head, key_end + 1)[0])
        return key_end + 5 + n + 4
    if t == T_BIGINT and key_end + 2 <= len(head):
        return key_end + 2 + head[key_end + 1] + 4
    if RESERVED_TYPE_IDS > t > T_EXTENSION:
        return -1  # reserved type ID: no Hive writer stores it
    return None


def first_frame_is_hive(read: Callable[[int, int], bytes], size: int) -> bool:
    """Content check for an unencrypted box: the first frame is complete,
    its CRC32 with seed 0 matches, its key reads, and its value (if any)
    reads up to the frame end by its declared type.

    The value check keeps out files of the same shape (a tdlib binlog entry
    also is length + data + CRC32): those read as a key and a value with
    bytes left over, which Hive's writer never produces."""
    if size < 10:
        return False
    head = read(0, min(size, _HEAD_BYTES))
    if len(head) < 10:
        return False
    length = int(struct.unpack_from("<I", head, 0)[0])
    if length < 10 or length > size or head[4] not in (KEY_UINT, KEY_UTF8):
        return False
    expected = _frame_length_from_head(head, length)
    if expected is not None and expected != length:
        return False
    frame = read(0, length)
    if len(frame) != length:
        return False
    chk = _check_frame(frame, 0, [("zero", 0)])
    if isinstance(chk, Stop):
        return False
    fr = parse_frame(frame, 0, length, "zero")
    if isinstance(fr, Stop):
        return False
    if fr.deleted:
        return True
    vr = decode_value(frame, fr.value_start, fr.value_end)
    if vr.node is None:
        return False
    return not any(i.code == "hive.trailing_value_bytes" for i in vr.issues)
