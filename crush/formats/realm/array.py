# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Realm arrays: the 8-byte array header, element widths, refs, integer
leaves and B+tree leaf walks, and the byte ranges of scalar leaves."""
from __future__ import annotations

from typing import Any

from .status import Status

# width_ndx (bits [2:0] of array flags byte) → element width value
# Scheme 0: width is in bits.  Scheme 1: width is in bytes.
_WIDTH_TABLE = [0, 1, 2, 4, 8, 16, 32, 64]


# ---------------------------------------------------------------------------
# Array header (8 bytes)
# ---------------------------------------------------------------------------

def _parse_array_header(data: bytes, offset: int = 0) -> dict[str, Any] | None:
    """Parse a Realm 8-byte array header at *offset* inside *data*.

    Array header layout:
        [0:4]  checksum   — always 0x41414141 ("AAAA")
        [4]    flags      — 5 bit-groups (see below)
        [5:8]  size       — big-endian uint24: number of elements in payload

    Flags byte (MSB = bit 7):
        bit 7       is_inner_bptree_node
        bit 6       has_refs  (1 = Reference Array; payload = file offsets)
        bit 5       context_flag  (purpose unclear)
        bits [4:3]  width_scheme  (0=bits, 1=bytes, 2=size-only)
        bits [2:0]  width_ndx  → _WIDTH_TABLE lookup

    Payload size formulas (before 8-byte alignment):
        scheme 0:  ceil(width_bits * size / 8)
        scheme 1:  width_bytes * size
        scheme 2:  size
    """
    if offset < 0 or len(data) < offset + 8:
        return None
    chunk = data[offset : offset + 8]
    if chunk[0:4] != b"\x41\x41\x41\x41":
        return None

    flags = chunk[4]
    size = int.from_bytes(chunk[5:8], "big")

    is_inner = bool((flags >> 7) & 1)
    has_refs = bool((flags >> 6) & 1)
    context_flag = bool((flags >> 5) & 1)
    width_scheme = (flags >> 3) & 3
    width_ndx = flags & 7
    width = _WIDTH_TABLE[width_ndx]

    if width_scheme == 0:
        payload_bytes = (width * size + 7) // 8 if width > 0 else 0
    elif width_scheme == 1:
        payload_bytes = width * size
    else:
        payload_bytes = size

    payload_bytes_aligned = (payload_bytes + 7) & ~7

    return {
        "Checksum": "AAAA (0x41414141)",
        "Flags (raw)": f"0x{flags:02x} (0b{flags:08b})",
        "is_inner_bptree_node": is_inner,
        "has_refs": has_refs,
        "context_flag": context_flag,
        "width_scheme": width_scheme,
        "width_ndx": width_ndx,
        "width": width,
        "Element count (size)": size,
        "Payload bytes (raw)": payload_bytes,
        "Payload bytes (aligned)": payload_bytes_aligned,
        "Total array bytes": 8 + payload_bytes_aligned,
    }


def _elem_bytes(arr_hdr: dict[str, Any]) -> int:
    """Return element size in bytes for an already-decoded array header."""
    scheme = arr_hdr["width_scheme"]
    width = arr_hdr["width"]
    if scheme == 0:
        return width // 8 if width >= 8 else 0
    if scheme == 1:
        return int(width)
    return 0  # scheme 2: variable / size-only


def _read_ref(data: bytes, payload_start: int, index: int, elem_bytes: int) -> int:
    """Read one little-endian integer from an array payload at *index*."""
    off = payload_start + index * elem_bytes
    if elem_bytes < 1 or off + elem_bytes > len(data):
        return -1
    return int.from_bytes(data[off : off + elem_bytes], "little")


# ---------------------------------------------------------------------------
# Schema extraction
# ---------------------------------------------------------------------------

def _read_uint_array(
    data: bytes, offset: int, problems: list[Status] | None = None,
) -> list[int]:
    """Read all unsigned integer values from a Realm integer array at *offset*.

    Width 0 holds *count* values, all 0: Realm sizes an integer array by
    the largest value it has held and stores no payload bytes for width 0
    (array_direct.hpp: get_direct<0> is 0). When the data ends before the
    declared count, the values read so far are returned and
    ``array_truncated {offset, declared, read}`` goes to *problems*.
    """
    hdr = _parse_array_header(data, offset)
    if not hdr:
        return []
    count = hdr["Element count (size)"]
    width = hdr["width"]
    scheme = hdr["width_scheme"]
    if count == 0:
        return []
    if width == 0 and scheme in (0, 1):
        return [0] * count
    payload = data[offset + 8:]
    vals: list[int] = []
    if scheme == 0:
        # bit-packed
        for i in range(count):
            bit_off = i * width
            byte_off = bit_off // 8
            eb = (width + 7) // 8
            if byte_off + eb > len(payload):
                break
            v = int.from_bytes(payload[byte_off : byte_off + eb], "little")
            mask = (1 << width) - 1
            vals.append((v >> (bit_off % 8)) & mask)
    elif scheme == 1:
        eb = width
        for i in range(count):
            if (i + 1) * eb > len(payload):
                break
            vals.append(int.from_bytes(payload[i * eb : (i + 1) * eb], "little"))
    else:
        return vals
    if len(vals) < count and problems is not None:
        problems.append(
            Status("array_truncated", {"offset": offset, "declared": count, "read": len(vals)})
        )
    return vals


# ---------------------------------------------------------------------------
# BPlusTree traversal — List / Set (and LinkList) columns
# ---------------------------------------------------------------------------
#
# Each row of a List/Set column owns an *independent* BPlusTree<T> holding
# its elements (list.hpp: Lst<T>::m_tree; collection_parent.hpp:
# CollectionParent::get_collection_ref — a plain ref per row, 0 = empty
# collection, read directly from the cluster's column-data array like any
# other flat ref array).
#
# BPlusTree<T>'s own inner-node layout (bplustree.cpp: BPlusTreeInner) is
# *not* the same as ClusterNodeInner:
#   element[0]        = tagged "elements per child" (compact form), or a
#                        ref to an m_offsets array of per-child start
#                        offsets (general form) — distinguished by the
#                        RefOrTagged tag bit, not by zero/nonzero
#   element[1..N]      = child node refs (get_bp_node_ref(ndx)=get(ndx+1))
#   element[N+1] (last) = tagged total subtree size (get_tree_size=back()>>1)
# i.e. get_node_size() = Array::size() - 2 (2 bookkeeping slots, not 3).

def _walk_bplustree_leaves(
    data: bytes,
    root_ref: int,
    file_size: int,
    problems: list[Status] | None = None,
    _visited: set[int] | None = None,
    _depth: int = 0,
    _base_offset: int | None = 0,
) -> list[tuple[int, int | None]]:
    """Recursively resolve a BPlusTree<T> root to its ordered leaf arrays.

    Returns (leaf_ref, offset) pairs; leaf_ref points directly to a leaf
    array in the *same* per-type format used for regular cluster columns
    (e.g. ArrayKey for a List<Link>'s elements), so leaves are decoded by
    reusing _decode_column_values with the collection's element type.

    offset is the index of the leaf's first element in the whole tree.
    An inner node with an m_offsets array gives child i>0 the offset
    m_offsets[i-1] (bplustree.cpp: get_child_offset); a child whose entry
    is not in the file gets offset None (and so does everything below
    it), and ``bptree_offsets_missing {offset, children}`` goes to
    *problems*, next to the ``array_truncated`` of the offsets array.
    """
    if _depth > 32 or root_ref <= 0 or root_ref >= file_size:
        return []
    if _visited is None:
        _visited = set()
    if root_ref in _visited:
        return []
    _visited.add(root_ref)

    hdr = _parse_array_header(data, root_ref)
    if hdr is None:
        return []
    if not hdr["is_inner_bptree_node"]:
        return [(root_ref, _base_offset)]

    eb = _elem_bytes(hdr)
    if eb < 1:
        return []
    count = hdr["Element count (size)"]
    if count < 2:
        return []
    num_children = count - 2

    elem0_raw = _read_ref(data, root_ref + 8, 0, eb)
    is_compact = elem0_raw >= 0 and (elem0_raw & 1) != 0
    elems_per_child = (elem0_raw >> 1) if is_compact else 0
    explicit_offsets: list[int] | None = None
    if not is_compact and elem0_raw > 0:
        explicit_offsets = _read_uint_array(data, elem0_raw, problems)

    leaves: list[tuple[int, int | None]] = []
    missing = 0
    for i in range(num_children):
        child_ref = _read_ref(data, root_ref + 8, i + 1, eb)
        if child_ref <= 0 or child_ref >= file_size:
            continue
        child_rel_offset: int | None
        if explicit_offsets is None:
            child_rel_offset = i * elems_per_child
        elif i == 0:
            child_rel_offset = 0
        elif i - 1 < len(explicit_offsets):
            child_rel_offset = explicit_offsets[i - 1]
        else:
            child_rel_offset = None
            missing += 1
        child_base = (
            None if _base_offset is None or child_rel_offset is None
            else _base_offset + child_rel_offset
        )
        leaves.extend(
            _walk_bplustree_leaves(
                data, child_ref, file_size, problems, _visited, _depth + 1, child_base,
            )
        )
    if missing and problems is not None:
        problems.append(
            Status("bptree_offsets_missing", {"offset": root_ref, "children": missing})
        )
    return leaves


# ---------------------------------------------------------------------------
# Primitive value decoders — each implements exactly one real Realm Array
# class. No structural guessing: the caller already knows which one to call
# from the column's declared type (see _extract_column_info / _decode_column_values).
# ---------------------------------------------------------------------------

def _read_scalar_leaf(
    data: bytes,
    col_offset: int,
    file_size: int,
) -> list[int | None] | None:
    """Parse a flat, non-nullable Realm scalar array (ArrayInteger / boolean
    bit-packed / any plain has_refs=False integer array — also reused as the
    generic reader for colkeys, type codes, offsets, and key arrays).

        width=1, scheme=0  → 1 bit per row, returned as plain int (0/1) --
          width is a storage-size detail (Realm sizes an array from the
          largest value it ever held), not the column's declared type, so
          an Int column can legitimately end up 1-bit wide too. Callers
          that want real Bool semantics convert explicitly themselves
          (see type_code == 1 in _decode_column_values /
          _decode_pre_cluster_column_values) -- this function never
          decides that on the caller's behalf (issue #55: a 1-bit-wide
          Int column was decoding as True/False, found on a real file).
        width=2/4, scheme=0 → packed sub-byte unsigned integers
        width=8/16/32/64, scheme=0 or scheme=1 → little-endian integers
          (byte-aligned widths are reinterpreted as signed int64_t, matching
          Realm's actual column storage, so values stay within qlonglong
          range for Qt)

    Returns a list of values (``None`` where data is unreadable), or ``None``
    if the node does not look like a scalar leaf.
    """
    hdr = _parse_array_header(data, col_offset)
    if hdr is None:
        return None

    count = hdr["Element count (size)"]
    width = hdr["width"]
    scheme = hdr["width_scheme"]
    payload_start = col_offset + 8

    if count == 0:
        return []

    if scheme == 0:
        if width == 0:
            return [0] * count
        payload = data[payload_start : payload_start + hdr["Payload bytes (raw)"]]
        if width == 1:
            # Width is a storage detail, not the column's declared type --
            # Realm sizes an integer array from the largest value it has
            # ever had to hold, so an Int column whose values all happen
            # to fit in one bit gets a 1-bit array too. Returning bool()
            # here unconditionally used to make every 1-bit-wide Int
            # column decode as True/False instead of 1/0 (found on a real
            # Houseparty app file, issue #55 -- e.g. a minute-counter
            # column silently becoming "True"). Callers that actually want
            # bool (the real Bool column dispatch) already wrap the
            # result in bool() themselves; this stays a plain int so every
            # *other* caller isn't silently mistyped.
            result: list[int | None] = []
            for i in range(count):
                byte_i, bit_i = divmod(i, 8)
                if byte_i < len(payload):
                    result.append((payload[byte_i] >> bit_i) & 1)
                else:
                    result.append(None)
            return result
        if width in (2, 4, 8, 16, 32, 64):
            mask = (1 << width) - 1
            sign_bit = (1 << (width - 1)) if width >= 8 else 0
            result = []
            for i in range(count):
                bit_pos = i * width
                byte_pos = bit_pos // 8
                bit_off = bit_pos % 8
                needed = (bit_off + width + 7) // 8
                if byte_pos + needed > len(payload):
                    result.append(None)
                    continue
                raw = 0
                for b in range(needed):
                    raw |= payload[byte_pos + b] << (b * 8)
                val = (raw >> bit_off) & mask
                if sign_bit and val >= sign_bit:
                    val -= (1 << width)
                result.append(val)
            return result

    elif scheme == 1:
        eb = int(width)
        if eb < 1 or eb > 8:
            return None
        result = []
        for i in range(count):
            off = payload_start + i * eb
            if off + eb > len(data):
                result.append(None)
            else:
                # signed=True: Realm uses int64_t for all integer columns
                result.append(int.from_bytes(data[off : off + eb], "little", signed=True))
        return result

    return None


# ---------------------------------------------------------------------------
# Byte-provenance decoders — siblings of the value decoders above, computed
# independently (re-deriving offsets from the same header fields, never
# reusing a value decoder's internal state) so this section stays purely
# additive: a bug here can affect only where the Hex pane highlights, never
# what a value actually decodes to. See PRIORITY TODO: value byte
# provenance for the wider plan this implements the Realm half of.
# ---------------------------------------------------------------------------

def _ref_target_extent(data: bytes, ref: int) -> tuple[int, int] | None:
    """Byte range of one Realm array node's own header + immediate payload
    (not recursively its children, if it's an inner B+-tree node) -- used
    to point at "where a List/Set/Dictionary's own top structure lives" as
    a single, unambiguous (if coarse) location, without walking every leaf
    of a row's own nested tree.
    """
    hdr = _parse_array_header(data, ref)
    if hdr is None:
        return None
    return (ref, ref + 8 + hdr["Payload bytes (raw)"])


def _scalar_leaf_ranges(
    data: bytes, col_offset: int, file_size: int,
) -> list[tuple[int, int] | None] | None:
    """Byte range of each element in a flat Realm scalar array (mirrors
    _read_scalar_leaf's index math). Bit-packed sub-byte storage (width < 8,
    scheme 0 -- common for small Int/Bool/Link columns, e.g. a sequential
    primary key) still gets a range: the single byte containing that row's
    bits. That byte may be shared with neighboring rows (up to 8/width rows
    pack into one byte), but it is never a guess -- those bits really are
    in there -- and byte is the hex view's own display granularity, so
    there is no narrower unit to point at. None only for width == 0 (no
    storage at all -- every value is the implicit constant 0).
    """
    hdr = _parse_array_header(data, col_offset)
    if hdr is None:
        return None
    count = hdr["Element count (size)"]
    if count == 0:
        return []
    width = hdr["width"]
    scheme = hdr["width_scheme"]
    payload_start = col_offset + 8
    if scheme == 0 and 0 < width < 8:
        return [
            (
                payload_start + (i * width) // 8,
                payload_start + (i * width) // 8 + 1,
            )
            for i in range(count)
        ]
    eb = _elem_bytes(hdr)
    if eb < 1:
        return [None] * count
    return [
        (payload_start + i * eb, payload_start + (i + 1) * eb) for i in range(count)
    ]
