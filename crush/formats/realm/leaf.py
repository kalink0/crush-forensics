# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Leaf value readers for one column type each (integers, bools,
strings/binaries, timestamps, fixed bytes, Decimal128, links, floats,
TypedLink), and the byte ranges of their values."""
from __future__ import annotations

import decimal
import math
import struct
import uuid as _uuid_mod
from datetime import datetime, timedelta, timezone
from typing import Any

from .array import (
    _elem_bytes,
    _parse_array_header,
    _read_ref,
    _read_scalar_leaf,
    _read_uint_array,
    _scalar_leaf_ranges,
)
from .status import Status

# Stands in the place of a String/Binary value whose end offset is before
# its start, leaves no room for a String's terminating zero, or lies past
# the blob: Realm Core reads such a value without a check
# (ArrayStringLong::get, ArraySmallBlobs::get), so there are no real bytes
# to show.
INVALID_STRING_OFFSETS = "<invalid string offsets>"


def _decode_text(raw: bytes) -> str | bytes:
    """A String value's bytes as text, or the bytes themselves when they
    aren't valid UTF-8 (the value's type says which)."""
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return bytes(raw)


def _blob_slice_valid(prev: int, end: int, blob_len: int, *, is_string: bool) -> bool:
    """True when blob[prev:end] is a value Realm Core can read: end not
    before prev, not past the blob, and for a String at least one byte (its
    terminating zero)."""
    if end > blob_len:
        return False
    return end > prev if is_string else end >= prev


def _read_array_int_null(
    data: bytes, ref: int, file_size: int,
) -> list[int | None] | None:
    """Decode a Realm ArrayIntNull: a flat array of N+1 values where slot[0]
    is a file-chosen null sentinel and slots[1..N] are the row values;
    value == sentinel means NULL (array_integer.hpp: null_value() reads
    slot 0 directly — it is not a fixed/assumed constant like INT_MAX).
    Also used to decode the nullable "seconds" sub-array of a Timestamp.
    """
    hdr = _parse_array_header(data, ref)
    if hdr is None or hdr["has_refs"]:
        return None
    count = hdr["Element count (size)"]
    if count == 0:
        return []
    vals = _read_scalar_leaf(data, ref, file_size)
    if not vals:
        return None
    sentinel = vals[0]
    return [None if v == sentinel else v for v in vals[1:]]


def _read_array_bool(
    data: bytes, ref: int, file_size: int, nullable: bool,
) -> list[bool | None] | None:
    """Decode a Realm ArrayBool/ArrayBoolNull: a flat array; for the
    nullable variant, NULL is signalled by the value being *exactly* 3,
    not "any value >= 2" (array_bool.hpp: null_value = 3).
    """
    hdr = _parse_array_header(data, ref)
    if hdr is None or hdr["has_refs"]:
        return None
    count = hdr["Element count (size)"]
    if count == 0:
        return []
    vals = _read_scalar_leaf(data, ref, file_size)
    if vals is None:
        return None
    if nullable:
        return [None if v == 3 else bool(v) for v in vals]
    return [bool(v) for v in vals]


def _read_array_string_short(
    data: bytes, ref: int, hdr: dict[str, Any], *, is_string: bool, nullable: bool,
) -> list[Any]:
    """ArrayStringShort: fixed W-byte slots; last byte of each slot is a pad
    count. pad == W → NULL, else content length = (W-1) - pad
    (array_string_short.hpp: get()/get(header,...)).
    """
    width = hdr["width"]
    count = hdr["Element count (size)"]
    empty: Any = "" if is_string else b""
    if width == 0:
        return [None if nullable else empty] * count
    payload_start = ref + 8
    results: list[Any] = []
    for i in range(count):
        off = payload_start + i * width
        entry = data[off : off + width]
        if len(entry) < width:
            results.append(None)
            continue
        pad = entry[width - 1]
        if pad == width:
            results.append(None if nullable else empty)
            continue
        length = (width - 1) - pad
        raw = entry[:length] if length > 0 else b""
        results.append(_decode_text(raw) if is_string else bytes(raw))
    return results


def _read_array_small_blobs(
    data: bytes, ref: int, hdr: dict[str, Any], file_size: int, *, is_string: bool,
    problems: list[Status] | None = None,
) -> list[Any] | None:
    """ArraySmallBlobs: 3-entry [offsets, blob, nulls]. offsets[i] is the
    cumulative END position of row i's bytes in blob (begin = offsets[i-1],
    or 0 for i=0) — not a start-offset with a NUL-terminator scan. nulls[i]
    nonzero means row i is NULL (a plain int array, not necessarily 1-bit
    wide). String rows carry a trailing '\\0' in blob that is stripped;
    Binary rows do not (array_blobs_small.hpp). A row whose offsets don't
    give a readable slice (_blob_slice_valid) is INVALID_STRING_OFFSETS,
    with ``string_offsets_invalid {offset, row}`` in *problems* (offset:
    the offsets array, row: the position in it).
    """
    if hdr["Element count (size)"] != 3:
        return None
    eb = _elem_bytes(hdr)
    if eb < 1:
        return None
    offs_ref = _read_ref(data, ref + 8, 0, eb)
    blob_ref = _read_ref(data, ref + 8, 1, eb)
    nulls_ref = _read_ref(data, ref + 8, 2, eb)

    offsets = _read_uint_array(data, offs_ref, problems)
    nulls = _read_uint_array(data, nulls_ref, problems)

    blob_hdr = _parse_array_header(data, blob_ref)
    blob = b""
    if blob_hdr is not None:
        blob_size = blob_hdr["Element count (size)"]
        blob = data[blob_ref + 8 : blob_ref + 8 + blob_size]

    results: list[Any] = []
    prev = 0
    for i, end in enumerate(offsets):
        is_null = nulls[i] != 0 if i < len(nulls) else False
        if is_null:
            results.append(None)
        elif not _blob_slice_valid(prev, end, len(blob), is_string=is_string):
            results.append(INVALID_STRING_OFFSETS)
            if problems is not None:
                problems.append(
                    Status("string_offsets_invalid", {"offset": offs_ref, "row": i})
                )
        else:
            chunk = blob[prev:end]
            if is_string:
                if chunk.endswith(b"\x00"):
                    chunk = chunk[:-1]
                results.append(_decode_text(chunk))
            else:
                results.append(bytes(chunk))
        prev = end
    return results


def _read_array_big_blobs(
    data: bytes, ref: int, hdr: dict[str, Any], file_size: int, *, is_string: bool,
) -> list[Any]:
    """ArrayBigBlobs: a flat ref array; each element is a ref to its own
    standalone blob array elsewhere in the file, or 0 for NULL
    (array_blobs_big.hpp: get()/get(header,...)). Used once a value is too
    large for the shared small-blobs layout (e.g. long email bodies).
    """
    eb = _elem_bytes(hdr)
    count = hdr["Element count (size)"]
    results: list[Any] = []
    if eb < 1:
        return [None] * count
    for i in range(count):
        blob_ref = _read_ref(data, ref + 8, i, eb)
        if blob_ref <= 0 or blob_ref >= file_size:
            results.append(None)
            continue
        blob_hdr = _parse_array_header(data, blob_ref)
        if blob_hdr is None:
            results.append(None)
            continue
        size = blob_hdr["Element count (size)"]
        chunk = data[blob_ref + 8 : blob_ref + 8 + size]
        if is_string:
            if chunk.endswith(b"\x00"):
                chunk = chunk[:-1]
            results.append(_decode_text(chunk))
        else:
            results.append(bytes(chunk))
    return results


def _read_array_string_or_binary(
    data: bytes,
    ref: int,
    file_size: int,
    *,
    is_string: bool,
    nullable: bool,
    problems: list[Status] | None = None,
) -> list[Any] | None:
    """Decode a Realm String or Binary column leaf.

    String and Binary share *identical* on-disk storage (ArrayString::get,
    array_string.hpp:146-161) — the only real distinguishing signal is the
    column's declared type, not the array's shape. Dispatch is purely on
    the array header's own flags (already decoded by _parse_array_header):

        has_refs=False                → ArrayStringShort (inline)
        has_refs=True, context=False  → ArraySmallBlobs (offsets/blob/nulls)
        has_refs=True, context=True   → ArrayBigBlobs (per-row ref to a blob)
    """
    hdr = _parse_array_header(data, ref)
    if hdr is None:
        return None
    if not hdr["has_refs"]:
        return _read_array_string_short(data, ref, hdr, is_string=is_string, nullable=nullable)
    if not hdr["context_flag"]:
        return _read_array_small_blobs(
            data, ref, hdr, file_size, is_string=is_string, problems=problems,
        )
    return _read_array_big_blobs(data, ref, hdr, file_size, is_string=is_string)


def _read_array_timestamp(data: bytes, ref: int, file_size: int) -> list[str | None] | None:
    """Decode a Realm ArrayTimestamp: 2-entry [seconds_ref, nanoseconds_ref].
    seconds is itself an ArrayIntNull; nanoseconds is a plain non-nullable
    array (array_timestamp.cpp: create()/init_from_mem()).
    """
    hdr = _parse_array_header(data, ref)
    if hdr is None or not hdr["has_refs"] or hdr["Element count (size)"] != 2:
        return None
    eb = _elem_bytes(hdr)
    if eb < 1:
        return None
    secs_ref = _read_ref(data, ref + 8, 0, eb)
    nanos_ref = _read_ref(data, ref + 8, 1, eb)

    secs = _read_array_int_null(data, secs_ref, file_size)
    if secs is None:
        return None

    nanos: list[int | None] | None = None
    nanos_hdr = _parse_array_header(data, nanos_ref)
    if nanos_hdr is not None and not nanos_hdr["has_refs"]:
        nanos = _read_scalar_leaf(data, nanos_ref, file_size)

    result: list[str | None] = []
    for i, s in enumerate(secs):
        if s is None:
            result.append(None)
            continue
        ns = (nanos[i] if nanos and i < len(nanos) else None) or 0
        result.append(_decode_timestamp_ns(int(s), ns))
    return result


def _read_array_fixed_bytes(
    data: bytes, ref: int, file_size: int, elem_size: int,
) -> list[bytes | str | None] | None:
    """Decode a Realm ArrayFixedBytes[Null] leaf: elements are packed in
    blocks of 8, with 1 extra null-bitvector byte prefixing each block
    (array_fixed_bytes.hpp: Pos::get_pos/is_null, s_block_size). Used for
    ObjectId (elem_size=12) and UUID (elem_size=16); nullability is encoded
    the same way regardless of whether the column itself is nullable.
    Returns raw per-element bytes, `None` for a genuine null (the
    null-bitvector bit set), or a "<...>" marker string when the payload
    is simply too short to hold this element (truncated/corrupt data) --
    that case must not look like a real null, so callers must not blindly
    treat every non-bytes entry as one; they pass the marker through as-is.
    """
    hdr = _parse_array_header(data, ref)
    if hdr is None or hdr["has_refs"]:
        return None
    total_bytes = hdr["Element count (size)"]
    if total_bytes <= 0:
        return []
    block_size = elem_size * 8 + 1
    data_bytes = total_bytes - -(-total_bytes // block_size)  # total - ceil(total/block_size)
    n = max(data_bytes // elem_size, 0)
    payload = data[ref + 8 : ref + 8 + total_bytes]
    results: list[bytes | str | None] = []
    truncated = "<fixed_bytes: truncated>"
    for i in range(n):
        block_idx, offset = divmod(i, 8)
        base = block_idx * block_size
        if base >= len(payload):
            results.append(truncated)
            continue
        bitvec = payload[base]
        if bitvec & (1 << offset):
            results.append(None)
            continue
        start = base + 1 + offset * elem_size
        val = payload[start : start + elem_size]
        results.append(val if len(val) == elem_size else truncated)
    return results


def _format_uuid(raw: bytes) -> str:
    try:
        return str(_uuid_mod.UUID(bytes=raw))
    except Exception:
        return raw.hex()


def _decode_bid(raw_int: int, total_bits: int) -> str:
    """Decode an IEEE 754-2008 BID (binary integer decimal) value — the
    encoding Realm's Decimal128 uses (array_decimal128.hpp: Bid64/Bid128).

    Per IEEE 754-2008 §3.5.2, the g_width bits after the sign are NOT laid
    out as "5-bit combination field, then exponent-continuation field"
    contiguously -- two earlier versions of this function assumed that and
    were both wrong. The real layout (confirmed 2026-09-01 by brute-force
    solving against two real realm-js-produced Bid64 values after neither
    prior version reproduced them): combination-field bits G0 and G1 sit at
    the very top (right after sign), then the exponent-continuation field,
    then combination-field bits G2/G3/G4 sit at the *bottom*, immediately
    adjacent to the trailing significand T -- i.e. G0G1 and G2G3G4 are not
    contiguous with each other. So in the common case (G0G1 != 11):
    `biased_exponent = g >> 3` (the top g_width-3 bits, i.e. G0G1 directly
    followed by the continuation field) and the coefficient's top 3 bits
    are simply `g & 0b111` (G2G3G4, concatenated with T) -- no separate
    "MSD lookup" needed. When G0G1 == 11 (not the inf/nan case), the
    exponent is `(g >> 1) & 0x3FF` and the coefficient's top nibble is the
    fixed prefix "100" + G4 (giving MSD 8 or 9).

    Verified: decoded two real Bid64 values from a realm-js-produced file
    ("12345.6789" and "-99.99", format 24) byte-for-byte against the SDK's
    own Decimal128.toString() -- both earlier versions produced garbage
    (e.g. "3.377699843984661E-303" for the first), this version reproduces
    both exactly. Also verified against an MSD-8/9 value
    ("89999999999999.5") and a 34-significant-digit value forcing the full
    Bid128 (16-byte) form. The *storage* format (word order, low/high
    word placement for Bid128) is confirmed from Realm Core source
    separately (see _read_array_mixed).
    """
    if total_bits == 64:
        g_width, t_width, bias = 13, 50, 398
    elif total_bits == 128:
        g_width, t_width, bias = 17, 110, 6176
    else:
        return f"<decimal128 unsupported width {total_bits}b>"

    sign = (raw_int >> (total_bits - 1)) & 1
    g = (raw_int >> t_width) & ((1 << g_width) - 1)
    t = raw_int & ((1 << t_width) - 1)

    top4 = (g >> (g_width - 4)) & 0b1111  # G0 G1 G2 G3
    if top4 == 0b1111:
        g4 = (g >> (g_width - 5)) & 1
        if g4:
            return "NaN"
        return "-Infinity" if sign else "Infinity"

    top2 = g >> (g_width - 2)  # G0 G1
    if top2 != 0b11:
        biased_exponent = g >> 3
        msd = g & 0b111
    else:
        biased_exponent = (g >> 1) & ((1 << (g_width - 3)) - 1)
        g4 = g & 1
        msd = 8 | g4

    coefficient = msd * (1 << t_width) + t
    exponent = biased_exponent - bias

    # decimal128's coefficient needs up to 34 significant digits -- Python's
    # ambient decimal context defaults to 28 and .scaleb() is a
    # context-rounded operation, which silently truncated Bid128 values
    # past 28 digits until this was caught against a real 34-digit
    # realm-js-produced value. Build the Decimal directly from its
    # (sign, digits, exponent) tuple instead, which is exact and ignores
    # context precision entirely.
    digits = tuple(int(d) for d in str(coefficient)) if coefficient else (0,)
    value = decimal.Decimal((sign, digits, exponent))
    return str(value)


def _read_array_decimal128(data: bytes, ref: int, file_size: int) -> list[str | None] | None:
    """Decode a Realm ArrayDecimal128 leaf: element width 0/4/8/16 bytes
    selects no payload/Bid32/Bid64/Bid128 (array_decimal128.hpp: get()). Bid64 and
    Bid128 (the common cases) are decoded via _decode_bid; Bid32 is rare
    enough that it is surfaced as labeled raw bytes rather than a from-memory
    guess at its (differently-sized) combination field.

    Width 0 holds no bytes: every element is Decimal128 0 when the array's
    context flag is set, else null (array_decimal128.cpp: insert() sets the
    flag for "zero width should be interpreted as 0", upgrade_leaf() fills
    from width 0 with 0 or null by that flag).
    """
    hdr = _parse_array_header(data, ref)
    if hdr is None or hdr["has_refs"]:
        return None
    width = hdr["width"]
    count = hdr["Element count (size)"]
    if width == 0:
        return ["0" if hdr["context_flag"] else None] * count
    payload_start = ref + 8
    results: list[str | None] = []
    for i in range(count):
        off = payload_start + i * width
        raw = data[off : off + width]
        if len(raw) < width:
            results.append(None)
            continue
        if width == 16:
            results.append(_decode_bid(int.from_bytes(raw, "little"), 128))
        elif width == 8:
            results.append(_decode_bid(int.from_bytes(raw, "little"), 64))
        else:
            results.append(f"<decimal128 raw {width}B: {raw.hex()}>")
    return results


def _read_array_link(data: bytes, ref: int, file_size: int) -> list[int | None] | None:
    """Decode a Realm ArrayKey (single Link column): a flat array where the
    stored value is the target ObjKey + 1, so that 0 can represent NULL
    (array_key.hpp: ArrayKeyBase<1>::get/set — adj=1 for cluster-leaf storage).
    """
    hdr = _parse_array_header(data, ref)
    if hdr is None or hdr["has_refs"]:
        return None
    vals = _read_scalar_leaf(data, ref, file_size)
    if vals is None:
        return None
    return [None if v is None or v == 0 else v - 1 for v in vals]


def _read_array_float(data: bytes, ref: int, file_size: int) -> list[float | None] | None:
    """Decode a Realm BasicArray<float|double>: a flat array of native
    IEEE754 values (array_basic_tpl.hpp: get() = reinterpret_cast<T*>).
    NULL is represented as NaN, matching all real Float/Double values
    (null.hpp: is_null_float / array_basic.hpp: is_null()).
    """
    hdr = _parse_array_header(data, ref)
    if hdr is None or hdr["has_refs"] or hdr["width"] not in (4, 8):
        return None
    count = hdr["Element count (size)"]
    if count == 0:
        return []
    fmt = "<f" if hdr["width"] == 4 else "<d"
    elem_size = hdr["width"]
    payload_start = ref + 8
    results: list[float | None] = []
    for i in range(count):
        off = payload_start + i * elem_size
        chunk = data[off : off + elem_size]
        if len(chunk) < elem_size:
            results.append(None)
            continue
        val = struct.unpack(fmt, chunk)[0]
        results.append(None if math.isnan(val) else val)
    return results


def _read_array_typed_link(data: bytes, ref: int, file_size: int) -> list[str | None] | None:
    """Decode a Realm ArrayTypedLink: a flat array of (table_key+1,
    obj_key+1) int64 pairs — 2*size elements total, table_key==0 means NULL
    (array_typed_link.hpp: ArrayTypedLink::get/is_null). TableKey is not
    resolved to a table name here (that requires the Group's table-key
    array, not yet mapped from source) — shown as the raw numeric key.
    """
    hdr = _parse_array_header(data, ref)
    if hdr is None or hdr["has_refs"]:
        return None
    vals = _read_scalar_leaf(data, ref, file_size)
    if not vals or len(vals) % 2 != 0:
        return None
    results: list[str | None] = []
    for i in range(0, len(vals), 2):
        tk, ok = vals[i], vals[i + 1]
        if not tk:
            results.append(None)
            continue
        table_key = (int(tk) - 1) & 0x7FFFFFFF
        obj_key = int(ok) - 1 if ok is not None else None
        results.append(f"Obj(table_key={table_key}, key={obj_key})")
    return results


_UNIX_EPOCH_UTC = datetime(1970, 1, 1, tzinfo=timezone.utc)


def _decode_timestamp(val: int) -> str:
    """Convert a Realm Timestamp value (whole seconds since the Unix epoch)
    to a readable UTC string.

    Used for OldDateTime, which stores whole seconds; a Timestamp's
    (seconds, nanoseconds) pair goes through _decode_timestamp_ns. The unit
    is known from the spec, not guessed from magnitude. Negative values
    (dates before 1970) are valid and decoded the same way, not just
    positive/"plausible" ones.

    Computed via epoch + timedelta rather than datetime.fromtimestamp():
    fromtimestamp() delegates to the platform C library (gmtime/localtime),
    and Windows' CRT rejects negative and far-future timestamps that glibc
    accepts fine (OSError: [Errno 22] Invalid argument) — pure Python
    date arithmetic gives the same, platform-independent result everywhere.
    Falls back to the raw integer string only if it's outside what
    datetime can represent at all (year 1 - 9999).
    """
    try:
        dt = _UNIX_EPOCH_UTC + timedelta(seconds=val)
        return dt.strftime("%Y-%m-%d %H:%M:%S UTC")
    except (OverflowError, ValueError):
        return str(val)


_NS_PER_S = 1_000_000_000


def _decode_timestamp_ns(seconds: int, nanoseconds: int) -> str:
    """A Realm Timestamp (seconds, nanoseconds) as UTC text.

    Realm Core (timestamp.hpp) gives both parts the same sign, nanoseconds
    in (-1e9, 1e9), so the instant is exactly seconds * 1e9 + nanoseconds
    nanoseconds. Floor division splits it into a whole second and a
    non-negative fraction, so an instant before 1970 gets the right second.
    Text: ``YYYY-MM-DD HH:MM:SS.nnnnnnnnn UTC`` with a fraction,
    ``YYYY-MM-DD HH:MM:SS UTC`` without. Outside years 1 to 9999: the
    stored integers, ``"<seconds>s <nanoseconds>ns"`` (e.g.
    ``"253402300800s 5ns"``), or only the seconds as text when the
    nanoseconds are 0 (e.g. ``"-62135596801"``).
    Computed via epoch + timedelta, never fromtimestamp() (see
    _decode_timestamp).
    """
    sec, frac = divmod(seconds * _NS_PER_S + nanoseconds, _NS_PER_S)
    try:
        dt = _UNIX_EPOCH_UTC + timedelta(seconds=sec)
    except (OverflowError, ValueError):
        return f"{seconds}s {nanoseconds}ns" if nanoseconds else str(seconds)
    text = dt.strftime("%Y-%m-%d %H:%M:%S")
    return f"{text}.{frac:09d} UTC" if frac else f"{text} UTC"


def _array_int_null_ranges(
    data: bytes, ref: int, file_size: int,
) -> list[tuple[int, int] | None] | None:
    """Mirrors _read_array_int_null: row i's range is slot i+1 of the same
    flat array (slot 0 is the null-sentinel, not a row's own value)."""
    hdr = _parse_array_header(data, ref)
    if hdr is None or hdr["has_refs"]:
        return None
    count = hdr["Element count (size)"]
    if count == 0:
        return []
    ranges = _scalar_leaf_ranges(data, ref, file_size)
    if not ranges:
        return None
    return ranges[1:]


def _array_string_short_ranges(ref: int, hdr: dict[str, Any]) -> list[tuple[int, int] | None]:
    """Mirrors _read_array_string_short: fixed W-byte slots."""
    width = hdr["width"]
    count = hdr["Element count (size)"]
    if width == 0:
        return [None] * count
    payload_start = ref + 8
    return [
        (payload_start + i * width, payload_start + (i + 1) * width) for i in range(count)
    ]


def _array_small_blobs_ranges(
    data: bytes, ref: int, hdr: dict[str, Any], problems: list[Status] | None = None,
    *, is_string: bool,
) -> list[tuple[int, int] | None] | None:
    """Mirrors _read_array_small_blobs: row i's bytes are blob[prev:end],
    from the offsets sub-array -- a null row (nulls[i] nonzero) and a row
    with invalid offsets have no bytes of their own to point at."""
    if hdr["Element count (size)"] != 3:
        return None
    eb = _elem_bytes(hdr)
    if eb < 1:
        return None
    offs_ref = _read_ref(data, ref + 8, 0, eb)
    blob_ref = _read_ref(data, ref + 8, 1, eb)
    nulls_ref = _read_ref(data, ref + 8, 2, eb)
    offsets = _read_uint_array(data, offs_ref, problems)
    nulls = _read_uint_array(data, nulls_ref, problems)
    blob_hdr = _parse_array_header(data, blob_ref)
    blob_len = (
        len(data[blob_ref + 8 : blob_ref + 8 + blob_hdr["Element count (size)"]])
        if blob_hdr is not None else 0
    )
    ranges: list[tuple[int, int] | None] = []
    prev = 0
    for i, end in enumerate(offsets):
        is_null = nulls[i] != 0 if i < len(nulls) else False
        if not is_null and not _blob_slice_valid(prev, end, blob_len, is_string=is_string):
            ranges.append(None)
            if problems is not None:
                problems.append(
                    Status("string_offsets_invalid", {"offset": offs_ref, "row": i})
                )
        else:
            ranges.append(
                None if is_null or end == prev else (blob_ref + 8 + prev, blob_ref + 8 + end)
            )
        prev = end
    return ranges


def _array_big_blobs_ranges(
    data: bytes, ref: int, hdr: dict[str, Any], file_size: int,
) -> list[tuple[int, int] | None]:
    """Mirrors _read_array_big_blobs: row i's bytes are the standalone blob
    array its own ref points to."""
    eb = _elem_bytes(hdr)
    count = hdr["Element count (size)"]
    if eb < 1:
        return [None] * count
    ranges: list[tuple[int, int] | None] = []
    for i in range(count):
        blob_ref = _read_ref(data, ref + 8, i, eb)
        if blob_ref <= 0 or blob_ref >= file_size:
            ranges.append(None)
            continue
        blob_hdr = _parse_array_header(data, blob_ref)
        if blob_hdr is None:
            ranges.append(None)
            continue
        size = blob_hdr["Element count (size)"]
        ranges.append((blob_ref + 8, blob_ref + 8 + size))
    return ranges


def _array_string_or_binary_ranges(
    data: bytes, ref: int, file_size: int, problems: list[Status] | None = None,
    *, is_string: bool,
) -> list[tuple[int, int] | None] | None:
    """Mirrors _read_array_string_or_binary's header-driven dispatch."""
    hdr = _parse_array_header(data, ref)
    if hdr is None:
        return None
    if not hdr["has_refs"]:
        return _array_string_short_ranges(ref, hdr)
    if not hdr["context_flag"]:
        return _array_small_blobs_ranges(data, ref, hdr, problems, is_string=is_string)
    return _array_big_blobs_ranges(data, ref, hdr, file_size)


def _array_timestamp_ranges(
    data: bytes, ref: int, file_size: int,
) -> list[list[tuple[int, int]] | None] | None:
    """Mirrors _read_array_timestamp: row i's bytes are its seconds slot
    (ArrayIntNull) plus, when present, its nanoseconds slot -- two
    independent flat arrays, so up to 2 ranges per row."""
    hdr = _parse_array_header(data, ref)
    if hdr is None or not hdr["has_refs"] or hdr["Element count (size)"] != 2:
        return None
    eb = _elem_bytes(hdr)
    if eb < 1:
        return None
    secs_ref = _read_ref(data, ref + 8, 0, eb)
    nanos_ref = _read_ref(data, ref + 8, 1, eb)

    secs_ranges = _array_int_null_ranges(data, secs_ref, file_size)
    if secs_ranges is None:
        return None

    nanos_ranges: list[tuple[int, int] | None] | None = None
    nanos_hdr = _parse_array_header(data, nanos_ref)
    if nanos_hdr is not None and not nanos_hdr["has_refs"]:
        nanos_ranges = _scalar_leaf_ranges(data, nanos_ref, file_size)

    result: list[list[tuple[int, int]] | None] = []
    for i, sr in enumerate(secs_ranges):
        if sr is None:
            result.append(None)
            continue
        row: list[tuple[int, int]] = [sr]
        if nanos_ranges and i < len(nanos_ranges) and nanos_ranges[i] is not None:
            row.append(nanos_ranges[i])  # type: ignore[arg-type]
        result.append(row)
    return result


def _array_float_ranges(
    data: bytes, ref: int, file_size: int,
) -> list[tuple[int, int] | None] | None:
    """Mirrors _read_array_float: flat fixed-width (4/8B) array."""
    hdr = _parse_array_header(data, ref)
    if hdr is None or hdr["has_refs"] or hdr["width"] not in (4, 8):
        return None
    count = hdr["Element count (size)"]
    if count == 0:
        return []
    elem_size = hdr["width"]
    payload_start = ref + 8
    return [
        (payload_start + i * elem_size, payload_start + (i + 1) * elem_size)
        for i in range(count)
    ]


def _array_decimal128_ranges(
    data: bytes, ref: int, file_size: int,
) -> list[tuple[int, int] | None] | None:
    """Mirrors _read_array_decimal128: element width 0/4/8/16B."""
    hdr = _parse_array_header(data, ref)
    if hdr is None or hdr["has_refs"]:
        return None
    width = hdr["width"]
    count = hdr["Element count (size)"]
    if width == 0:
        return [None] * count
    payload_start = ref + 8
    return [
        (payload_start + i * width, payload_start + (i + 1) * width) for i in range(count)
    ]


def _array_fixed_bytes_ranges(
    data: bytes, ref: int, file_size: int, elem_size: int,
) -> list[tuple[int, int] | None] | None:
    """Mirrors _read_array_fixed_bytes: elements packed in blocks of 8,
    with 1 null-bitvector byte prefixing each block. A genuine null still
    gets a range (its own dedicated bytes, even if they just encode
    "null") -- only a payload too short to hold this element (truncation)
    gets None, matching the decoder's own truncation handling.
    """
    hdr = _parse_array_header(data, ref)
    if hdr is None or hdr["has_refs"]:
        return None
    total_bytes = hdr["Element count (size)"]
    if total_bytes <= 0:
        return []
    block_size = elem_size * 8 + 1
    data_bytes = total_bytes - -(-total_bytes // block_size)
    n = max(data_bytes // elem_size, 0)
    ranges: list[tuple[int, int] | None] = []
    for i in range(n):
        block_idx, offset = divmod(i, 8)
        base = block_idx * block_size
        if base >= total_bytes:
            ranges.append(None)
            continue
        start = base + 1 + offset * elem_size
        if start + elem_size > total_bytes:
            ranges.append(None)
            continue
        ranges.append((ref + 8 + start, ref + 8 + start + elem_size))
    return ranges


def _array_typed_link_ranges(
    data: bytes, ref: int, file_size: int,
) -> list[tuple[int, int] | None] | None:
    """Mirrors _read_array_typed_link: 2 contiguous int64 elements per row
    (table_key+1, obj_key+1) -- one merged range spanning both."""
    hdr = _parse_array_header(data, ref)
    if hdr is None or hdr["has_refs"]:
        return None
    elem_ranges = _scalar_leaf_ranges(data, ref, file_size)
    if not elem_ranges or len(elem_ranges) % 2 != 0:
        return None
    result: list[tuple[int, int] | None] = []
    for i in range(0, len(elem_ranges), 2):
        a, b = elem_ranges[i], elem_ranges[i + 1]
        result.append((a[0], b[1]) if a is not None and b is not None else None)
    return result
