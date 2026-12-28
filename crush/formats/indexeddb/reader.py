# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""A cursor over bytes with the integer encodings the serializations use.

Every read past the end raises DecodeError(decode.truncated) with the offset,
so a decoder never reads beyond its data and never pads silently.
"""
from __future__ import annotations

import struct

from crush.formats.indexeddb.status import truncated


class Reader:
    """Reads *data* from *pos*; offsets are relative to *data*."""

    def __init__(self, data: bytes, pos: int = 0, end: int | None = None) -> None:
        self.data = data
        self.pos = pos
        self.end = len(data) if end is None else end

    def remaining(self) -> int:
        return self.end - self.pos

    def at_end(self) -> bool:
        return self.pos >= self.end

    def peek(self) -> int | None:
        return self.data[self.pos] if self.pos < self.end else None

    def byte(self) -> int:
        if self.pos >= self.end:
            raise truncated(self.pos, 1)
        b = self.data[self.pos]
        self.pos += 1
        return b

    def take(self, n: int) -> bytes:
        if n < 0 or self.pos + n > self.end:
            raise truncated(self.pos, n)
        out = self.data[self.pos:self.pos + n]
        self.pos += n
        return out

    def varint(self, max_bits: int = 64) -> int:
        """Base-128 little-endian varint (protobuf style). Bits beyond
        *max_bits* are dropped the way the writers' readers drop them
        (V8 ReadVarintLoop: stops after sizeof(T)+1 bytes)."""
        value = 0
        shift = 0
        start = self.pos
        while True:
            if self.pos >= self.end:
                raise truncated(start, self.pos - start + 1)
            b = self.data[self.pos]
            if shift < max_bits:
                value |= (b & 0x7F) << shift
                shift += 7
            else:
                # V8 returns here without consuming this byte.
                return value & ((1 << max_bits) - 1)
            self.pos += 1
            if not b & 0x80:
                return value & ((1 << max_bits) - 1)

    def zigzag32(self) -> int:
        u = self.varint(32)
        value = (u >> 1) ^ -(u & 1)
        return value

    def f64_le(self) -> float:
        return float(struct.unpack("<d", self.take(8))[0])

    def f64_be(self) -> float:
        return float(struct.unpack(">d", self.take(8))[0])

    def u32_le(self) -> int:
        return int(struct.unpack("<I", self.take(4))[0])

    def u64_le(self) -> int:
        return int(struct.unpack("<Q", self.take(8))[0])

    def u32_be(self) -> int:
        return int(struct.unpack(">I", self.take(4))[0])

    def u64_be(self) -> int:
        return int(struct.unpack(">Q", self.take(8))[0])
