# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""The Group's free list: positions, sizes and versions of freed blocks."""
from __future__ import annotations

from typing import Any

from .array import _elem_bytes, _parse_array_header, _read_ref, _read_uint_array
from .status import Status


def _extract_free_list(
    data: bytes, root_offset: int, file_size: int
) -> tuple[list[dict[str, Any]], list[Status]]:
    """Extract the Realm free-space list from a root reference array.

    Realm's Group node stores three parallel arrays at child indices 3/4/5:
      child[3] — file positions of freed blocks
      child[4] — byte sizes of freed blocks
      child[5] — database version when each block was freed

    Returns (entries, statuses). Each entry is a dict with keys:
      index, offset, size, version (None when the versions array is
      shorter), array_header (or None), bytes, status
    An entry whose position/size doesn't name a block inside the file
    (position or size 0, or the block running past the end) keeps its
    place with array_header None, bytes b"" and status
    ``freed_block_out_of_range {offset, size, file_size}``; every other
    entry has status None.

    statuses holds ``array_truncated {offset, declared, read}`` for each
    of the three arrays that the file ends inside (fewer values read than
    its header declares), and ``free_list_length_mismatch {positions,
    sizes, versions}`` (the three counts read) when the arrays differ in
    length: a position or size without a partner can't form an entry.
    """
    root_hdr = _parse_array_header(data, root_offset)
    if root_hdr is None or not root_hdr["has_refs"]:
        return [], []
    ref_eb = _elem_bytes(root_hdr)
    if ref_eb < 1 or root_hdr["Element count (size)"] < 6:
        return [], []
    payload_start = root_offset + 8
    pos_off = _read_ref(data, payload_start, 3, ref_eb)
    sz_off  = _read_ref(data, payload_start, 4, ref_eb)
    ver_off = _read_ref(data, payload_start, 5, ref_eb)

    statuses: list[Status] = []
    positions = _read_uint_array(data, pos_off, statuses)
    sizes     = _read_uint_array(data, sz_off, statuses)
    versions  = _read_uint_array(data, ver_off, statuses)

    if not len(positions) == len(sizes) == len(versions):
        statuses.append(Status("free_list_length_mismatch", {
            "positions": len(positions), "sizes": len(sizes), "versions": len(versions),
        }))

    entries: list[dict[str, Any]] = []
    for i, (pos, sz) in enumerate(zip(positions, sizes)):
        version = versions[i] if i < len(versions) else None
        if pos <= 0 or sz <= 0 or pos + sz > len(data):
            entries.append({
                "index": i,
                "offset": pos,
                "size": sz,
                "version": version,
                "array_header": None,
                "bytes": b"",
                "status": Status(
                    "freed_block_out_of_range",
                    {"offset": pos, "size": sz, "file_size": len(data)},
                ),
            })
            continue
        block = data[pos : pos + sz]
        arr_hdr = _parse_array_header(data, pos)
        entries.append({
            "index": i,
            "offset": pos,
            "size": sz,
            "version": version,
            "array_header": arr_hdr,
            "bytes": block,
            "status": None,
        })
    return entries, statuses
