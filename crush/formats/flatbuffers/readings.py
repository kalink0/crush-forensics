# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Candidate readings of a 1-, 2-, 4- or 8-byte scalar slot (heuristic, see
README.md).

1 and 2 bytes: always this module's readings. 4 and 8 bytes: the readings
of the *scalar_readings* callable the caller passes (Crush passes the
Protobuf package's fixed32/fixed64 readings, which add timestamp
candidates); without one, this module's type readings, with the same codes
and labels as the Protobuf package's.
"""
from __future__ import annotations

import math
import struct
from collections.abc import Callable, Sequence
from typing import Any, NamedTuple


class Interpretation(NamedTuple):
    """One candidate reading: stable code, English label, value as text."""

    code: str
    label: str
    value: str


# (raw: bytes) -> readings with .code, .label, .value, for 4- and 8-byte slots.
ScalarReadings = Callable[[bytes], Sequence[Any]]


def interpret_scalar(raw: bytes, scalar_readings: ScalarReadings | None = None) -> list[Any]:
    """Every reading of a 1-, 2-, 4- or 8-byte little-endian scalar slot:
    unsigned and signed integer, bool (1 byte, 0/1); for 4 and 8 bytes the
    readings of *scalar_readings*, or without it unsigned and signed
    integer and float/double."""
    width = len(raw)
    if width in (4, 8):
        if scalar_readings is not None:
            return list(scalar_readings(raw))
        return _type_readings(raw)
    out: list[Any] = []
    unsigned = int.from_bytes(raw, "little", signed=False)
    signed = int.from_bytes(raw, "little", signed=True)
    out.append(Interpretation(f"uint{width * 8}", f"uint{width * 8}", f"{unsigned}"))
    if signed != unsigned:
        out.append(Interpretation(f"int{width * 8}", f"int{width * 8}", f"{signed}"))
    if width == 1 and unsigned in (0, 1):
        out.append(Interpretation("bool", "bool", "true" if unsigned else "false"))
    return out


def _type_readings(raw: bytes) -> list[Any]:
    """uint32/int32/float or uint64/int64/double of 4 or 8 bytes: the
    integer readings always (the signed one where it differs), the float
    reading where it is neither NaN nor infinite (Python repr())."""
    bits = len(raw) * 8
    unsigned = int.from_bytes(raw, "little", signed=False)
    signed = int.from_bytes(raw, "little", signed=True)
    real = struct.unpack("<f" if bits == 32 else "<d", raw)[0]
    real_code = "float" if bits == 32 else "double"
    out: list[Any] = [Interpretation(f"uint{bits}", f"uint{bits}", f"{unsigned}")]
    if signed != unsigned:
        out.append(Interpretation(f"int{bits}", f"int{bits}", f"{signed}"))
    if not math.isnan(real) and not math.isinf(real):
        out.append(Interpretation(real_code, real_code, repr(real)))
    return out
