# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Time values as stored, with their calendar reading.

JavaScript Dates (and IndexedDB Date keys) are milliseconds since
1970-01-01T00:00:00Z as an IEEE double; the stored double is always kept.
The calendar reading uses epoch + timedelta (portable; no fromtimestamp()).
NaN is JS "Invalid Date"; values outside what datetime holds get a status
instead of an exception.
"""
from __future__ import annotations

import math
from datetime import datetime, timedelta, timezone

from crush.formats.indexeddb.status import Status

_UNIX_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
_WINDOWS_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)


def iso_utc(dt: datetime) -> str:
    """ISO 8601 in UTC with milliseconds when present, microseconds when
    there are any below the millisecond."""
    if dt.microsecond % 1000:
        text = dt.strftime("%Y-%m-%dT%H:%M:%S.%f")
    elif dt.microsecond:
        text = dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}"
    else:
        text = dt.strftime("%Y-%m-%dT%H:%M:%S")
    year = dt.year
    if year < 1000:  # strftime pads inconsistently across platforms
        text = f"{year:04d}" + text[text.index("-"):]
    return text + "Z"


def js_ms_to_iso(ms: float) -> tuple[str | None, Status | None]:
    """The UTC calendar reading of a JS time value, or the status why there
    is none."""
    if math.isnan(ms):
        return None, Status("value.invalid_date")
    if math.isinf(ms):
        return None, Status("value.date_out_of_range", {"ms": "Infinity" if ms > 0 else "-Infinity"})
    try:
        return iso_utc(_UNIX_EPOCH + timedelta(milliseconds=ms)), None
    except (OverflowError, ValueError):
        return None, Status("value.date_out_of_range", {"ms": repr(ms)})


def unix_us_to_iso(us: int) -> tuple[str | None, Status | None]:
    """Microseconds since 1970-01-01 UTC (NSPR PRTime, e.g. PR_Now())."""
    try:
        return iso_utc(_UNIX_EPOCH + timedelta(microseconds=us)), None
    except (OverflowError, ValueError):
        return None, Status("value.date_out_of_range", {"us": us})


def windows_us_to_iso(us: int) -> tuple[str | None, Status | None]:
    """Microseconds since 1601-01-01 UTC (Chromium base::Time internal value)."""
    try:
        return iso_utc(_WINDOWS_EPOCH + timedelta(microseconds=us)), None
    except (OverflowError, ValueError):
        return None, Status("value.date_out_of_range", {"us": us})
