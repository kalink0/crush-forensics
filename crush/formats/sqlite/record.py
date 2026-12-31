# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""SQLite varint and record format (serial types), per
https://www.sqlite.org/fileformat2.html#varint and #record_format."""
from __future__ import annotations

import struct
from typing import Any


# ---------------------------------------------------------------------------
# Varint
# ---------------------------------------------------------------------------

def _read_varint(data: bytes, offset: int) -> tuple[int, int]:
    """Return (value, bytes_consumed) for the SQLite varint at *offset*."""
    result = 0
    for i in range(9):
        byte = data[offset + i]
        if i < 8:
            result = (result << 7) | (byte & 0x7F)
            if not (byte & 0x80):
                return result, i + 1
        else:
            # 9th byte: all 8 bits contribute
            result = (result << 8) | byte
            return result, 9
    return result, 9  # unreachable but satisfies type checker


# ---------------------------------------------------------------------------
# Record format
# ---------------------------------------------------------------------------

def _decode_record(payload: bytes) -> list[Any]:
    """Decode a SQLite record payload into a list of Python values.

    Overflow payloads are not followed — values that would require an
    overflow page are returned as the sentinel string '<OVERFLOW>'. A TEXT
    value that isn't valid UTF-8 is returned as its exact stored bytes: an
    application can bind arbitrary bytes as TEXT (WebKit's IndexedDB keys),
    and a lossy decode would lose them.
    """
    if not payload:
        return []

    hdr_size, consumed = _read_varint(payload, 0)
    pos = consumed
    serial_types: list[int] = []
    while pos < hdr_size:
        stype, n = _read_varint(payload, pos)
        serial_types.append(stype)
        pos += n

    values: list[Any] = []
    body_pos = hdr_size
    for stype in serial_types:
        if stype == 0:
            values.append(None)
        elif stype == 1:
            if body_pos + 1 > len(payload):
                values.append("<TRUNCATED>")
            else:
                values.append(struct.unpack_from(">b", payload, body_pos)[0])
            body_pos += 1
        elif stype == 2:
            if body_pos + 2 > len(payload):
                values.append("<TRUNCATED>")
            else:
                values.append(struct.unpack_from(">h", payload, body_pos)[0])
            body_pos += 2
        elif stype == 3:
            if body_pos + 3 > len(payload):
                values.append("<TRUNCATED>")
            else:
                raw = payload[body_pos:body_pos + 3]
                v = int.from_bytes(raw, "big", signed=True)
                values.append(v)
            body_pos += 3
        elif stype == 4:
            if body_pos + 4 > len(payload):
                values.append("<TRUNCATED>")
            else:
                values.append(struct.unpack_from(">i", payload, body_pos)[0])
            body_pos += 4
        elif stype == 5:
            if body_pos + 6 > len(payload):
                values.append("<TRUNCATED>")
            else:
                raw = payload[body_pos:body_pos + 6]
                v = int.from_bytes(raw, "big", signed=True)
                values.append(v)
            body_pos += 6
        elif stype == 6:
            if body_pos + 8 > len(payload):
                values.append("<TRUNCATED>")
            else:
                values.append(struct.unpack_from(">q", payload, body_pos)[0])
            body_pos += 8
        elif stype == 7:
            if body_pos + 8 > len(payload):
                values.append("<TRUNCATED>")
            else:
                values.append(struct.unpack_from(">d", payload, body_pos)[0])
            body_pos += 8
        elif stype == 8:
            values.append(0)
        elif stype == 9:
            values.append(1)
        elif stype >= 12 and stype % 2 == 0:
            length = (stype - 12) // 2
            if length == 0:
                values.append(b"")
            elif body_pos + length > len(payload):
                values.append("<OVERFLOW>")
            else:
                values.append(bytes(payload[body_pos:body_pos + length]))
            body_pos += length
        elif stype >= 13 and stype % 2 == 1:
            length = (stype - 13) // 2
            if length == 0:
                values.append("")
            elif body_pos + length > len(payload):
                values.append("<OVERFLOW>")
            else:
                raw_text = bytes(payload[body_pos:body_pos + length])
                try:
                    values.append(raw_text.decode("utf-8"))
                except UnicodeDecodeError:
                    values.append(raw_text)
            body_pos += length
        else:
            values.append(None)  # reserved serial types 10, 11

    return values


def _serial_type_len(stype: int) -> int:
    """Return the on-disk byte length of a SQLite record serial type.

    A standalone length table, not reused *by* _decode_record() itself (that
    function's per-branch unpacking is left untouched to avoid any risk of
    changing its already-shipped decoding behavior) -- kept here purely so
    _record_field_ranges() below can locate each column's bytes without
    re-decoding its value. Must stay in sync with _decode_record()'s branches
    (see https://www.sqlite.org/fileformat2.html#record_format).
    """
    if stype in (0, 8, 9):
        return 0
    if stype == 1:
        return 1
    if stype == 2:
        return 2
    if stype == 3:
        return 3
    if stype == 4:
        return 4
    if stype == 5:
        return 6
    if stype in (6, 7):
        return 8
    if stype >= 12 and stype % 2 == 0:
        return (stype - 12) // 2
    if stype >= 13 and stype % 2 == 1:
        return (stype - 13) // 2
    return 0  # reserved serial types 10, 11


def _record_field_ranges(payload: bytes) -> list[tuple[int, int]]:
    """Return each column's (start, end) byte range *within payload* --
    companion to _decode_record(), which returns values but discards where
    each field's bytes actually live. Used by locate_cell() to highlight one
    specific column's on-disk bytes.
    """
    if not payload:
        return []

    hdr_size, consumed = _read_varint(payload, 0)
    pos = consumed
    serial_types: list[int] = []
    while pos < hdr_size:
        stype, n = _read_varint(payload, pos)
        serial_types.append(stype)
        pos += n

    ranges: list[tuple[int, int]] = []
    body_pos = hdr_size
    for stype in serial_types:
        length = _serial_type_len(stype)
        ranges.append((body_pos, body_pos + length))
        body_pos += length
    return ranges
