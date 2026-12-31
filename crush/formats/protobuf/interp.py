# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Candidate readings of a Protobuf field value (heuristic, see README.md).

The wire type says how many bytes a value has, not what it means. For each
wire type every plausible reading is computed, so all candidates are visible
without a schema. Timestamp readings are only offered inside fixed windows
(about 2000 ... 2100, bounds below); outside them the reading isn't listed.

Each reading is an Interpretation: a stable `code` (README.md lists every
code), an English `label` and the `value` as text.
"""
from __future__ import annotations

import math
import struct
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from fractions import Fraction
from typing import NamedTuple

_UNIX_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)

# Seconds between Unix epoch (1970-01-01) and Cocoa epoch (2001-01-01)
_COCOA_OFFSET = 978_307_200

# Seconds between Unix epoch (1970-01-01) and Windows FILETIME epoch (1601-01-01)
_FILETIME_OFFSET = 11_644_473_600

# Plausible Unix-second range: 2000-01-01 … 2100-01-01
_UNIX_S_MIN = 946_684_800
_UNIX_S_MAX = 4_102_444_800

# Plausible Cocoa-second range: 2001-01-01 00:00:01 … 2101-01-01. The lower
# bound is one second after the Cocoa epoch: a small integer in an 8-byte
# field reads as a tiny subnormal double (5 -> 2.5e-323), and no real Cocoa
# timestamp lies in the first second of 2001.
_COCOA_MIN = 1.0
_COCOA_MAX = 3_155_673_600.0

# Plausible Chrome/WebKit microsecond range (µs since 1601-01-01): 2000-01-01 … 2101-01-05
_CHROME_MIN = 12_591_158_400_000_000
_CHROME_MAX = 15_778_800_000_000_000

# Integer timestamps counted in sub-second ticks: (code, label, ticks per
# second, epoch offset to Unix in seconds). Each is checked against the same
# 2000 … 2100 window; the windows don't overlap.
_TICK_FORMATS: list[tuple[str, str, int, int]] = [
    ("unix_ms", "Unix timestamp (ms)", 1_000, 0),
    ("unix_us", "Unix timestamp (µs)", 1_000_000, 0),
    ("filetime", "Windows FILETIME (100 ns)", 10_000_000, _FILETIME_OFFSET),
]


class Interpretation(NamedTuple):
    """One candidate reading: stable code, English label, value as text."""

    code: str
    label: str
    value: str


def interpret_varint(value: int) -> list[Interpretation]:
    """All plausible interpretations of a varint field value."""
    out: list[Interpretation] = []

    out.append(Interpretation("uint64", "uint64", f"{value}"))

    signed = value if value < (1 << 63) else value - (1 << 64)
    if signed != value:
        out.append(Interpretation("int64", "int64", f"{signed}"))

    zigzag = (value >> 1) ^ -(value & 1)
    out.append(Interpretation("sint64_zigzag", "sint64 (zigzag)", f"{zigzag}"))

    if value in (0, 1):
        out.append(Interpretation("bool", "bool", "true" if value else "false"))

    if _UNIX_S_MIN <= value <= _UNIX_S_MAX:
        out.append(Interpretation("unix_s", "Unix timestamp (s)", _fmt_ts(value)))

    if _CHROME_MIN <= value <= _CHROME_MAX:
        out.append(_chrome(value))

    out.extend(_tick_interpretations(value))
    return out


def interpret_fixed64(raw: bytes) -> list[Interpretation]:
    """All plausible interpretations of an 8-byte fixed field."""
    if len(raw) != 8:
        return []
    out: list[Interpretation] = []

    uint64 = int.from_bytes(raw, "little", signed=False)
    int64 = int.from_bytes(raw, "little", signed=True)
    double = struct.unpack("<d", raw)[0]

    out.append(Interpretation("uint64", "uint64", f"{uint64}"))
    if int64 != uint64:
        out.append(Interpretation("int64", "int64", f"{int64}"))

    if not math.isnan(double) and not math.isinf(double):
        out.append(Interpretation("double", "double", repr(double)))
        if _COCOA_MIN <= double <= _COCOA_MAX:
            out.append(
                Interpretation("cocoa", "Cocoa timestamp", _fmt_double_ts(double, _COCOA_OFFSET))
            )
        if _UNIX_S_MIN <= double <= _UNIX_S_MAX:
            out.append(
                Interpretation(
                    "unix_double_s", "Unix timestamp (double, s)", _fmt_double_ts(double, 0)
                )
            )

    if _UNIX_S_MIN <= uint64 <= _UNIX_S_MAX:
        out.append(Interpretation("unix_uint64_s", "Unix timestamp (uint64, s)", _fmt_ts(uint64)))

    if _CHROME_MIN <= uint64 <= _CHROME_MAX:
        out.append(_chrome(uint64))

    out.extend(_tick_interpretations(uint64))
    return out


def interpret_fixed32(raw: bytes) -> list[Interpretation]:
    """All plausible interpretations of a 4-byte fixed field."""
    if len(raw) != 4:
        return []
    out: list[Interpretation] = []

    uint32 = int.from_bytes(raw, "little", signed=False)
    int32 = int.from_bytes(raw, "little", signed=True)
    float32 = struct.unpack("<f", raw)[0]

    out.append(Interpretation("uint32", "uint32", f"{uint32}"))
    if int32 != uint32:
        out.append(Interpretation("int32", "int32", f"{int32}"))

    if not math.isnan(float32) and not math.isinf(float32):
        out.append(Interpretation("float", "float", repr(float32)))

    if _UNIX_S_MIN <= uint32 <= _UNIX_S_MAX:
        out.append(Interpretation("unix_uint32_s", "Unix timestamp (uint32, s)", _fmt_ts(uint32)))

    return out


def _chrome(value: int) -> Interpretation:
    """Chrome/WebKit microseconds since 1601-01-01, exact to the µs."""
    return Interpretation(
        "chrome_us",
        "Chrome/WebKit timestamp (µs)",
        _fmt_ticks(value, 1_000_000, _FILETIME_OFFSET),
    )


def _tick_interpretations(value: int) -> list[Interpretation]:
    """Sub-second-tick timestamp candidates (_TICK_FORMATS) for *value*,
    shown down to the format's own resolution."""
    out: list[Interpretation] = []
    for code, label, per_second, offset in _TICK_FORMATS:
        low = (_UNIX_S_MIN + offset) * per_second
        high = (_UNIX_S_MAX + offset) * per_second
        if low <= value <= high:
            out.append(Interpretation(code, label, _fmt_ticks(value, per_second, offset)))
    return out


def unix_to_utc(seconds: float) -> datetime | None:
    """Unix seconds as an aware UTC datetime, or ``None`` if datetime can't
    represent them (outside year 1 - 9999, NaN, inf).

    epoch + timedelta rather than datetime.fromtimestamp(): the latter calls
    the OS's C library, which on Windows rejects negative (pre-1970) and
    far-future timestamps, and without tz= converts to local time.
    """
    try:
        return _UNIX_EPOCH + timedelta(seconds=seconds)
    except (OverflowError, ValueError, TypeError):
        return None


def _fmt_ticks(value: int, per_second: int, offset: int) -> str:
    """*value* ticks of 1/*per_second* s since an epoch *offset* seconds
    before Unix's, with the fraction kept exactly (integer arithmetic, no
    float rounding)."""
    whole, frac = divmod(value, per_second)
    dt = unix_to_utc(whole - offset)
    if dt is None:
        return f"{value}"
    digits = len(str(per_second)) - 1
    return f"{dt.strftime('%Y-%m-%d %H:%M:%S')}.{frac:0{digits}d} UTC"


def _fmt_double_ts(seconds: float, offset: int) -> str:
    """A double counting seconds since an epoch *offset* seconds after
    Unix's, from the double's shortest repr (the digits it holds), with as
    many fraction digits as those digits have and none for a whole second."""
    exact = Fraction(Decimal(repr(seconds))) + offset
    whole = math.floor(exact)
    dt = unix_to_utc(whole)
    if dt is None:
        return f"{seconds}"
    text = dt.strftime("%Y-%m-%d %H:%M:%S")
    fraction = exact - whole
    if fraction:
        text += "." + _fraction_digits(fraction)
    return text + " UTC"


def _fraction_digits(fraction: Fraction) -> str:
    """The decimal digits of 0 < *fraction* < 1, exactly. *fraction* comes
    from a decimal repr, so its expansion terminates."""
    den = fraction.denominator
    twos = fives = 0
    while den % 2 == 0:
        den //= 2
        twos += 1
    while den % 5 == 0:
        den //= 5
        fives += 1
    places = max(twos, fives)
    return str(fraction.numerator * 10**places // fraction.denominator).zfill(places)


def _fmt_ts(unix_seconds: float) -> str:
    """Whole Unix seconds as ``YYYY-MM-DD HH:MM:SS UTC`` (the integer-second
    readings), or the number itself where datetime can't represent it."""
    dt = unix_to_utc(unix_seconds)
    if dt is None:
        return f"{unix_seconds}"
    return dt.strftime("%Y-%m-%d %H:%M:%S UTC")
