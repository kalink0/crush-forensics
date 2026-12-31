# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""The Group's free list: positions, sizes and versions of freed blocks."""
from __future__ import annotations

from typing import Any

from .array import _elem_bytes, _parse_array_header, _read_ref, _read_uint_array


def _extract_free_list(
    data: bytes, root_offset: int, file_size: int
) -> list[dict[str, Any]]:
    """Extract the Realm free-space list from a root reference array.

    Realm's Group node stores three parallel arrays at child indices 3/4/5:
      child[3] — file positions of freed blocks
      child[4] — byte sizes of freed blocks
      child[5] — database version when each block was freed

    Returns a list of dicts with keys:
      offset, size, version, array_header (or None), bytes
    """
    root_hdr = _parse_array_header(data, root_offset)
    if root_hdr is None or not root_hdr["has_refs"]:
        return []
    ref_eb = _elem_bytes(root_hdr)
    if ref_eb < 1 or root_hdr["Element count (size)"] < 6:
        return []
    payload_start = root_offset + 8
    pos_off = _read_ref(data, payload_start, 3, ref_eb)
    sz_off  = _read_ref(data, payload_start, 4, ref_eb)
    ver_off = _read_ref(data, payload_start, 5, ref_eb)

    positions = _read_uint_array(data, pos_off)
    sizes     = _read_uint_array(data, sz_off)
    versions  = _read_uint_array(data, ver_off)

    entries: list[dict[str, Any]] = []
    for i, (pos, sz) in enumerate(zip(positions, sizes)):
        if pos <= 0 or sz <= 0 or pos + sz > len(data):
            continue
        block = data[pos : pos + sz]
        arr_hdr = _parse_array_header(data, pos)
        entries.append({
            "index": i,
            "offset": pos,
            "size": sz,
            "version": versions[i] if i < len(versions) else None,
            "array_header": arr_hdr,
            "bytes": block,
        })
    return entries
