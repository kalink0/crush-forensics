# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Cluster/ClusterTree rows (file format 10 and later): cluster walk,
row keys, Mixed values, List/Set/Dictionary collections, the per-column
dispatch from the declared type, and table extraction."""
from __future__ import annotations

import struct
from typing import Any

from .array import (
    _elem_bytes,
    _parse_array_header,
    _read_ref,
    _read_scalar_leaf,
    _read_uint_array,
    _ref_target_extent,
    _scalar_leaf_ranges,
    _walk_bplustree_leaves,
)
from .group import (
    _REALM_COL_TYPES,
    _TABLE_KEY_NULL,
    _extract_column_info,
    _extract_column_names,
    _read_opposite_table_keys,
    describe_column_type,
)
from .leaf import (
    _array_decimal128_ranges,
    _array_fixed_bytes_ranges,
    _array_float_ranges,
    _array_int_null_ranges,
    _array_string_or_binary_ranges,
    _array_timestamp_ranges,
    _array_typed_link_ranges,
    INVALID_STRING_OFFSETS,
    _decode_bid,
    _decode_text,
    _decode_timestamp_ns,
    _format_uuid,
    _read_array_bool,
    _read_array_decimal128,
    _read_array_fixed_bytes,
    _read_array_float,
    _read_array_int_null,
    _read_array_link,
    _read_array_string_or_binary,
    _read_array_timestamp,
    _read_array_typed_link,
)
from .status import Status


# ---------------------------------------------------------------------------
# ClusterTree traversal
# ---------------------------------------------------------------------------
#
# Realm's Cluster leaf (cluster.hpp) stores: child[0] = key array (tagged
# integer -> compact sequential keys, row count = raw >> 1; or a ref to an
# explicit ArrayUnsigned of local key values), child[1..] = column data,
# one slot per column at index (colkey.index + 1) (s_first_col_index=1).
#
# Once a table outgrows one leaf, its ClusterTree root becomes a
# ClusterNodeInner (cluster_tree.cpp) with a *fixed* layout:
#   child[0] = key-offsets ref, or 0 for "compact" (uniformly-sized) children
#   child[1] = tagged sub_tree_depth
#   child[2] = tagged sub_tree_size (total row count of this subtree)
#   child[3..] = child node refs (each may itself be a leaf or inner node —
#                determined by that child's own is_inner_bptree_node flag)
# Child key-space offsets: explicit (child[0] ref) values are absolute
# per-child offsets; compact form computes offset = child_index << shift,
# shift = sub_tree_depth * node_shift_factor. node_shift_factor is 8 for the
# default REALM_MAX_BPNODE_SIZE > 256 build (true for all mainstream Realm
# SDKs); the alternate value (2) is a debug-only build config and is not
# handled here.

_NODE_SHIFT_FACTOR = 8


def _walk_cluster_leaves(
    data: bytes,
    root_ref: int,
    file_size: int,
    problems: list[Status] | None = None,
    _visited: set[int] | None = None,
    _depth: int = 0,
    _base_offset: int | None = 0,
) -> list[tuple[int, int | None]]:
    """Recursively resolve a ClusterTree root to its ordered leaf Clusters.

    Returns a list of (leaf_ref, key_offset) pairs, in key order. key_offset
    is the absolute base to add to each leaf row's local key value to
    recover its real ObjKey (cluster.hpp Cluster::get_real_key).

    An inner node with a key-offsets array takes child i's offset from
    entry i (cluster_tree.cpp: m_keys.get(i)); only a node without one uses
    i << shift. A child whose entry is not in the file gets key_offset
    None (and so does everything below it), and
    ``cluster_key_offsets_missing {offset, children}`` goes to *problems*,
    next to the ``array_truncated`` of the key-offsets array.
    """
    if _depth > 32 or root_ref <= 0 or root_ref >= file_size:
        return []
    if _visited is None:
        _visited = set()
    if root_ref in _visited:
        return []
    _visited.add(root_ref)

    hdr = _parse_array_header(data, root_ref)
    if hdr is None or not hdr["has_refs"]:
        return []
    if not hdr["is_inner_bptree_node"]:
        return [(root_ref, _base_offset)]

    eb = _elem_bytes(hdr)
    if eb < 1:
        return []
    count = hdr["Element count (size)"]

    keys_ref = _read_ref(data, root_ref + 8, 0, eb)
    explicit_offsets: list[int] | None = (
        _read_uint_array(data, keys_ref, problems) if keys_ref > 0 else None
    )

    depth_raw = _read_ref(data, root_ref + 8, 1, eb)
    sub_tree_depth = (depth_raw >> 1) if depth_raw >= 0 else 1
    shift = max(sub_tree_depth, 0) * _NODE_SHIFT_FACTOR

    leaves: list[tuple[int, int | None]] = []
    missing = 0
    for i in range(3, count):
        child_ref = _read_ref(data, root_ref + 8, i, eb)
        if child_ref <= 0 or child_ref >= file_size:
            continue
        child_idx = i - 3
        child_rel_offset: int | None
        if explicit_offsets is None:
            child_rel_offset = child_idx << shift
        elif child_idx < len(explicit_offsets):
            child_rel_offset = explicit_offsets[child_idx]
        else:
            child_rel_offset = None
            missing += 1
        child_base = (
            None if _base_offset is None or child_rel_offset is None
            else _base_offset + child_rel_offset
        )
        leaves.extend(
            _walk_cluster_leaves(
                data, child_ref, file_size, problems, _visited, _depth + 1, child_base,
            )
        )
    if missing and problems is not None:
        problems.append(
            Status("cluster_key_offsets_missing", {"offset": root_ref, "children": missing})
        )
    return leaves


def _read_cluster_key_info(
    data: bytes, cluster_ref: int, cluster_eb: int, file_size: int,
    problems: list[Status] | None = None,
) -> tuple[int | None, list[int | None] | None]:
    """Decode a leaf Cluster's child[0] key slot.

    Returns (row_count, local_key_values). child[0] is either a tagged
    integer (RefOrTagged compact form — row count = raw >> 1, local keys are
    implicitly 0..row_count-1) or a ref to a real ArrayUnsigned of explicit
    local key values (cluster.hpp Cluster::init, node_size_from_header).
    A key the explicit array doesn't give (the file ends inside it, or the
    array can't be read at all) is None, and
    ``cluster_keys_unreadable {offset, rows}`` goes to *problems*.
    """
    raw = _read_ref(data, cluster_ref + 8, 0, cluster_eb)
    if raw < 0:
        return None, None
    if raw & 1:
        count = raw >> 1
        return count, list(range(count))
    if raw == 0 or raw >= file_size:
        return None, None
    hdr = _parse_array_header(data, raw)
    if hdr is None or hdr["has_refs"]:
        return None, None
    count = hdr["Element count (size)"]
    values = _read_scalar_leaf(data, raw, file_size)
    if values is None:
        if count and problems is not None:
            problems.append(Status("cluster_keys_unreadable", {"offset": raw, "rows": count}))
        return count, None
    unreadable = sum(1 for v in values if v is None)
    if unreadable and problems is not None:
        problems.append(Status("cluster_keys_unreadable", {"offset": raw, "rows": unreadable}))
    return count, list(values)


def _derive_row_count(
    data: bytes,
    col_data_ref: int,
    num_cols: int,
    cd_eb: int,
    file_size: int,
) -> int | None:
    """Corruption-recovery fallback, used only when a leaf's key slot
    (child[0], handled by _read_cluster_key_info) cannot be read at all —
    e.g. a corrupt or partially-overwritten file; the primary, spec-driven
    read has already failed by the time this runs.

    This is not shape-guessing: in a well-formed Cluster leaf every scalar
    column array holds exactly one entry per row, so all of them share the
    same declared Element count — that equality is a real structural
    invariant of cluster.hpp, not an assumption about what the data
    "usually" looks like. Taking the most common count is a vote across
    those redundant, independently-stored copies to recover the true count
    even if corruption skewed a minority of them — the same logic as
    reconstructing a value from redundant/parity copies. The caller flags
    the affected table's row_count as estimated (row_count_estimated) so
    this is never presented to the analyst as an authoritative figure.
    """
    from collections import Counter
    counts: list[int] = []
    for c_idx in range(num_cols):
        col_ref = _read_ref(data, col_data_ref + 8, c_idx, cd_eb)
        if col_ref <= 0 or col_ref >= file_size:
            continue
        hdr = _parse_array_header(data, col_ref)
        if hdr and not hdr["has_refs"]:
            counts.append(hdr["Element count (size)"])
    if not counts:
        return None
    return Counter(counts).most_common(1)[0][0]


def _read_collection_column(
    data: bytes,
    col_ref: int,
    file_size: int,
    element_type: int,
    nullable: bool,
    problems: list[Status] | None = None,
) -> list[list[Any]] | None:
    """Decode a List/Set column: a flat ref array, one ref per row, each
    pointing to that row's own BPlusTree<T> root (0 = empty collection).
    Each row's elements are decoded by reusing _decode_column_values on
    every leaf of that row's tree, with the collection's element type.
    A ref array of width 0 holds no bytes: every ref is 0, an empty
    collection per row (array_direct.hpp: get_direct<0> is 0).
    """
    hdr = _parse_array_header(data, col_ref)
    if hdr is None or not hdr["has_refs"]:
        return None
    count = hdr["Element count (size)"]
    if hdr["width"] == 0:
        return [[] for _ in range(count)]
    eb = _elem_bytes(hdr)
    if eb < 1:
        return None

    element_info = {
        "type_code": element_type,
        "nullable": nullable,
        "is_list": False,
        "is_dictionary": False,
        "is_set": False,
    }

    # A LinkList/Set<Link>'s elements are NOT the same on-disk shape as a
    # top-level Link column's own cluster-slot value: the +1/0=null "adj"
    # trick (array_key.hpp, ArrayKeyBase<1>) exists specifically to let a
    # ref-shaped cluster slot distinguish "empty" from "target ObjKey 0" --
    # inside a LinkList's own dedicated BPlusTree<ObjKey> there is no such
    # ambiguity, so elements are plain 0-based ObjKeys with no adjustment
    # (mirrors the pre-Cluster LinkList finding: link_view.hpp's per-element
    # storage is unadjusted even though LinkColumnBase's own is). Routing
    # element_type==12 through _decode_column_values would wrongly apply
    # the single-Link decoder's -1/null-at-0 logic here -- confirmed wrong
    # against a real realm-js-produced file (issue #55 follow-up testing).
    is_link_element = element_type == 12

    results: list[list[Any]] = []
    for i in range(count):
        row_ref = _read_ref(data, col_ref + 8, i, eb)
        if row_ref <= 0 or row_ref >= file_size:
            results.append([])
            continue
        values: list[Any] = []
        for leaf_ref, _off in _walk_bplustree_leaves(data, row_ref, file_size, problems):
            if is_link_element:
                leaf_vals = _read_scalar_leaf(data, leaf_ref, file_size)
            else:
                leaf_vals = _decode_column_values(
                    data, leaf_ref, file_size, element_info, problems=problems,
                )
            if leaf_vals:
                values.extend(leaf_vals)
        results.append(values)
    return results


def _read_dictionary_column(
    data: bytes,
    col_ref: int,
    file_size: int,
    key_type: int | None,
    problems: list[Status] | None = None,
) -> list[dict[Any, Any]] | None:
    """Decode a Dictionary<K,Mixed> column: a flat ref array, one ref per
    row (0 = empty/no dictionary), each pointing directly to that row's own
    2-slot "dictionary top" array — no indirection (dictionary.cpp:
    `if (ref) { m_dictionary_top->init_from_ref(ref); m_keys->init_from_parent();
    m_values->init_from_parent(); }`).

    Slot 0 of that array is a BPlusTree<K> root for the keys, slot 1 a
    BPlusTree<Mixed> root for the values (dictionary.cpp constructor:
    `m_keys->set_parent(m_dictionary_top.get(), 0);
    m_values->set_parent(m_dictionary_top.get(), 1);` — values are always
    Mixed-typed regardless of the declared key type). The two trees are
    paired by identical index position, not an explicit key->value link
    (dictionary.cpp: `REALM_ASSERT(m_keys->size() == m_values->size())`).

    *key_type* is the DataType read from the spec's m_types array by the
    caller (_extract_column_info) — dispatched through the same
    _decode_column_values used for regular columns, since DataType and
    ColumnType share the same integer values for scalar types. Returns
    None (not a per-row failure) if the key type could not be determined,
    since keys cannot be decoded at all without it. Per-instance decoding
    (the 2-slot top array itself) is shared with Dictionaries nested
    inside a Mixed value via _read_dictionary_at_ref. A ref array of
    width 0 holds no bytes: every ref is 0, no dictionary in any row.
    """
    hdr = _parse_array_header(data, col_ref)
    if hdr is None or not hdr["has_refs"]:
        return None
    count = hdr["Element count (size)"]
    if hdr["width"] == 0:
        return [{} for _ in range(count)]
    if key_type is None:
        return None
    eb = _elem_bytes(hdr)
    if eb < 1:
        return None

    results: list[dict[Any, Any]] = []
    for i in range(count):
        top_ref = _read_ref(data, col_ref + 8, i, eb)
        results.append(
            _read_dictionary_at_ref(data, top_ref, file_size, key_type, problems=problems)
        )
    return results


# Mixed's composite-value encoding (array_mixed.hpp): each m_composite
# entry packs (payload_or_inline_value << 8) | (payload_idx << 5) | (data_type+1).
_MIXED_DATA_TYPE_MASK = 0b0001_1111
_MIXED_PAYLOAD_IDX_MASK = 0b1110_0000
_MIXED_DATA_SHIFT = 8


_MIXED_MAX_NEST_DEPTH = 16  # guard against a corrupt/malicious Mixed<->collection reference chain


def _read_array_mixed(
    data: bytes, ref: int, file_size: int, _nest_depth: int = 0,
    problems: list[Status] | None = None,
) -> list[Any] | None:
    """Decode a Realm ArrayMixed leaf (array_mixed.hpp/.cpp).

    Outer array slots: [0]=m_composite (one packed int64 per row — see the
    _MIXED_* constants above), [1]=m_ints (single-int64 payloads: Int
    overflow/Float/Double bit patterns/Link), [2]=m_int_pairs (2 int64s per
    payload: Timestamp secs+nanos, Decimal128 low+high 64-bit words,
    TypedLink table+obj key), [3]=m_strings (String/Binary/ObjectId/UUID
    raw bytes, ArrayString-shaped so the trailing zero-terminator is
    stripped the same way a real string column strips it), [4]=m_refs
    (List/Set/Dictionary held *inside* a Mixed — array_mixed.hpp's
    payload_idx enum: payload_idx_ref=4 selects this array; data_type.hpp
    defines type_List=19/type_Set=20/type_Dictionary=21 as regular
    DataType values beyond the scalar ones, which is exactly what lands in
    this dispatch's data_type field).

    List/Set-in-Mixed always has Mixed-typed elements (no static element
    type exists once nested in a Mixed) and its ref points directly at a
    BPlusTree<Mixed> root — the same shape _read_collection_column decodes
    per-row for a top-level List/Set column, just entered directly since
    here there is exactly one collection per Mixed value.

    Dictionary-in-Mixed is always String-keyed: dictionary.cpp's ref-only
    constructor (`Dictionary(Allocator&, ColKey, ref_type)`, used when
    there is no owning Spec column to consult) initializes
    `m_key_type(type_String)` unconditionally — confirmed from that
    constructor's body, not assumed.

    Geospatial (type_Geospatial=22) has no case in array_mixed.cpp's
    store() at all — it isn't a distinct low-level Mixed payload here, so
    any occurrence falls through to the same "unsupported type" marker as
    a genuinely unknown value, never silently.

    NOTE: no Mixed-typed column or list has appeared in a real file this
    parser has been run against yet, only hand-built synthetic fixtures
    matching the on-disk format spec — dispatch here is still entirely
    from the format spec, not guessed. The Decimal128 word order
    (w[0]=low, w[1]=high) is confirmed, not assumed: array_mixed.cpp's
    write path does `m_int_pairs.add(t.raw()->w[0]); m_int_pairs.add(t.raw()->w[1]);`,
    and decimal128.hpp's own accessors read `get_coefficient_low()` from
    w[0] and `get_coefficient_high()` from w[1].
    """
    hdr = _parse_array_header(data, ref)
    if hdr is None or not hdr["has_refs"] or hdr["Element count (size)"] < 4:
        return None
    eb = _elem_bytes(hdr)
    if eb < 1:
        return None

    composite_ref = _read_ref(data, ref + 8, 0, eb)
    ints_ref = _read_ref(data, ref + 8, 1, eb)
    pairs_ref = _read_ref(data, ref + 8, 2, eb)
    strings_ref = _read_ref(data, ref + 8, 3, eb)
    refs_ref = _read_ref(data, ref + 8, 4, eb) if hdr["Element count (size)"] >= 5 else 0

    composite = _read_scalar_leaf(data, composite_ref, file_size)
    if composite is None:
        return None

    ints = _read_scalar_leaf(data, ints_ref, file_size) if 0 < ints_ref < file_size else None
    pairs = _read_scalar_leaf(data, pairs_ref, file_size) if 0 < pairs_ref < file_size else None
    refs = _read_scalar_leaf(data, refs_ref, file_size) if 0 < refs_ref < file_size else None
    raw_strings: list[Any] | None = None
    if 0 < strings_ref < file_size:
        raw_strings = _read_array_string_or_binary(
            data, strings_ref, file_size, is_string=False, nullable=False, problems=problems,
        )

    def ref_payload(idx: int) -> int | None:
        if not refs or idx >= len(refs):
            return None
        v = refs[idx]
        return int(v) if v is not None else None

    def string_payload(idx: int) -> bytes | None:
        if not raw_strings or idx >= len(raw_strings):
            return None
        raw = raw_strings[idx]
        if not isinstance(raw, (bytes, bytearray)):
            return None  # null, or INVALID_STRING_OFFSETS (see invalid_offsets)
        # The shared m_strings array always stores values the same way a
        # real string column does (trailing zero-terminator included).
        return bytes(raw[:-1]) if raw.endswith(b"\x00") else bytes(raw)

    def invalid_offsets(idx: int) -> bool:
        return (
            raw_strings is not None and 0 <= idx < len(raw_strings)
            and raw_strings[idx] == INVALID_STRING_OFFSETS
        )

    def pair_payload(idx: int) -> tuple[int, int] | None:
        if not pairs or idx * 2 + 1 >= len(pairs):
            return None
        a, b = pairs[idx * 2], pairs[idx * 2 + 1]
        return (0 if a is None else int(a), 0 if b is None else int(b))

    def int_payload(idx: int) -> int | None:
        if not ints or idx >= len(ints):
            return None
        v = ints[idx]
        return int(v) if v is not None else None

    results: list[Any] = []
    for val in composite:
        if not val:
            results.append(None)
            continue
        val = int(val)
        data_type = (val & _MIXED_DATA_TYPE_MASK) - 1
        payload_idx_flag = (val & _MIXED_PAYLOAD_IDX_MASK) >> 5
        payload_val = val >> _MIXED_DATA_SHIFT

        # By this point `val` is non-zero (the genuine-null case was already
        # handled by `if not val` above), so a payload helper returning None
        # from here on can only mean its index couldn't be resolved (a
        # corrupt/out-of-range payload_idx) -- never a legitimate null. Each
        # branch below must say so explicitly rather than silently emitting
        # None, which would be indistinguishable from a real null value.
        missing = f"<mixed: unresolved payload index for type_{data_type}>"
        if data_type in (2, 4, 15, 17) and invalid_offsets(payload_val):
            results.append(INVALID_STRING_OFFSETS)
            continue

        if data_type == 0:  # Int
            if payload_idx_flag == 0:
                results.append(payload_val)
            else:
                iv = int_payload(payload_val)
                results.append(iv if iv is not None else missing)
        elif data_type == 1:  # Bool
            results.append(payload_val != 0)
        elif data_type == 9:  # Float
            iv = int_payload(payload_val)
            results.append(
                struct.unpack("<f", (iv & 0xFFFFFFFF).to_bytes(4, "little"))[0]
                if iv is not None else missing
            )
        elif data_type == 10:  # Double
            iv = int_payload(payload_val)
            results.append(
                struct.unpack("<d", (iv & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "little"))[0]
                if iv is not None else missing
            )
        elif data_type == 2:  # String
            raw = string_payload(payload_val)
            results.append(_decode_text(raw) if raw is not None else missing)
        elif data_type == 4:  # Binary
            raw = string_payload(payload_val)
            results.append(raw if raw is not None else missing)
        elif data_type == 8:  # Timestamp
            pair = pair_payload(payload_val)
            results.append(_decode_timestamp_ns(pair[0], pair[1]) if pair else missing)
        elif data_type == 15:  # ObjectId
            raw = string_payload(payload_val)
            results.append(raw.hex() if raw is not None else missing)
        elif data_type == 11:  # Decimal128
            pair = pair_payload(payload_val)
            if pair:
                low, high = pair[0] & 0xFFFFFFFFFFFFFFFF, pair[1] & 0xFFFFFFFFFFFFFFFF
                results.append(_decode_bid(low | (high << 64), 128))
            else:
                results.append(missing)
        elif data_type == 12:  # Link
            iv = int_payload(payload_val)
            results.append(iv if iv is not None else missing)
        elif data_type == 16:  # TypedLink
            pair = pair_payload(payload_val)
            if pair:
                results.append(f"Obj(table_key={pair[0]}, key={pair[1]})")
            else:
                results.append(missing)
        elif data_type == 17:  # UUID
            raw = string_payload(payload_val)
            results.append(_format_uuid(raw) if raw is not None else missing)
        elif data_type in (19, 20):  # List, Set (elements are always Mixed once nested)
            r = ref_payload(payload_val)
            if r is None:
                results.append(missing)
            elif _nest_depth >= _MIXED_MAX_NEST_DEPTH:
                results.append(f"<mixed: nesting depth limit ({_MIXED_MAX_NEST_DEPTH}) reached>")
            else:
                results.append(
                    _read_collection_at_ref(data, r, file_size, _nest_depth + 1, problems)
                )
        elif data_type == 21:  # Dictionary (always String-keyed -- see docstring)
            r = ref_payload(payload_val)
            if r is None:
                results.append(missing)
            elif _nest_depth >= _MIXED_MAX_NEST_DEPTH:
                results.append(f"<mixed: nesting depth limit ({_MIXED_MAX_NEST_DEPTH}) reached>")
            else:
                results.append(
                    _read_dictionary_at_ref(data, r, file_size, 2, _nest_depth + 1, problems)
                )
        else:
            results.append(f"<mixed: unsupported type_{data_type}>")
    return results


def _read_collection_at_ref(
    data: bytes, row_ref: int, file_size: int, _nest_depth: int,
    problems: list[Status] | None = None,
) -> list[Any]:
    """Decode one List/Set instance held inside a Mixed value, from its
    BPlusTree<Mixed> root ref. Same on-disk shape as a top-level List/Set
    column's per-row ref (_read_collection_column) — entered directly here
    since there is exactly one collection per Mixed value, not one per
    Cluster row.
    """
    if row_ref <= 0 or row_ref >= file_size:
        return []
    element_info = {
        "type_code": 6, "nullable": False, "is_list": False,
        "is_dictionary": False, "is_set": False,
    }
    values: list[Any] = []
    for leaf_ref, _off in _walk_bplustree_leaves(data, row_ref, file_size, problems):
        leaf_vals = _decode_column_values(
            data, leaf_ref, file_size, element_info, _nest_depth, problems=problems,
        )
        if leaf_vals:
            values.extend(leaf_vals)
    return values


def _read_dictionary_at_ref(
    data: bytes, top_ref: int, file_size: int, key_type: int, _nest_depth: int = 0,
    problems: list[Status] | None = None,
) -> dict[Any, Any]:
    """Decode one Dictionary instance from its 2-slot "dictionary top" ref
    (dictionary.cpp: slot 0 = keys BPlusTree root, slot 1 = values
    BPlusTree<Mixed> root, paired by index). Shared by top-level Dictionary
    columns (_read_dictionary_column, key type read from the spec's
    m_types) and Dictionaries held inside a Mixed value (_read_array_mixed,
    key type always String — see its docstring).
    """
    if top_ref <= 0 or top_ref >= file_size:
        return {}
    top_hdr = _parse_array_header(data, top_ref)
    if top_hdr is None or not top_hdr["has_refs"] or top_hdr["Element count (size)"] < 2:
        return {}
    top_eb = _elem_bytes(top_hdr)
    if top_eb < 1:
        return {}
    keys_root = _read_ref(data, top_ref + 8, 0, top_eb)
    values_root = _read_ref(data, top_ref + 8, 1, top_eb)

    key_info = {
        "type_code": key_type, "nullable": False, "is_list": False,
        "is_dictionary": False, "is_set": False,
    }
    value_info = {
        "type_code": 6, "nullable": False, "is_list": False,
        "is_dictionary": False, "is_set": False,
    }

    keys: list[Any] = []
    if 0 < keys_root < file_size:
        for leaf_ref, _off in _walk_bplustree_leaves(data, keys_root, file_size, problems):
            leaf_vals = _decode_column_values(
                data, leaf_ref, file_size, key_info, problems=problems,
            )
            if leaf_vals:
                keys.extend(leaf_vals)

    values: list[Any] = []
    if 0 < values_root < file_size:
        for leaf_ref, _off in _walk_bplustree_leaves(data, values_root, file_size, problems):
            leaf_vals = _decode_column_values(
                data, leaf_ref, file_size, value_info, _nest_depth, problems=problems,
            )
            if leaf_vals:
                values.extend(leaf_vals)

    # keys/values are two independently-walked BPlusTrees paired by index
    # position (see docstring above) -- if they come out mismatched in
    # length (corruption, a partially-failed leaf decode), that's a real
    # structural problem and must not look like this key's value simply
    # decoded to a legitimate null.
    return {
        (key if key is not None else f"<null key {j}>"): (
            values[j] if j < len(values) else "<dictionary: value tree shorter than keys tree>"
        )
        for j, key in enumerate(keys)
    }


def _collection_column_ranges(
    data: bytes, col_ref: int, file_size: int,
) -> list[tuple[int, int] | None] | None:
    """Coarse byte-provenance for a List/Set column: row i's range is its
    own collection's top array node (header + immediate payload), not a
    per-element decomposition -- walking every element's own nested
    BPlusTree is real extra work left for a later increment (see PRIORITY
    TODO: value byte provenance). Still an unambiguous, non-guessed
    location, just coarser-grained than a scalar cell. A ref array of
    width 0 has no bytes, so None per row.
    """
    hdr = _parse_array_header(data, col_ref)
    if hdr is None or not hdr["has_refs"]:
        return None
    count = hdr["Element count (size)"]
    if hdr["width"] == 0:
        return [None] * count
    eb = _elem_bytes(hdr)
    if eb < 1:
        return None
    ranges: list[tuple[int, int] | None] = []
    for i in range(count):
        row_ref = _read_ref(data, col_ref + 8, i, eb)
        ranges.append(_ref_target_extent(data, row_ref) if 0 < row_ref < file_size else None)
    return ranges


def _dictionary_column_ranges(
    data: bytes, col_ref: int, file_size: int,
) -> list[tuple[int, int] | None] | None:
    """Coarse byte-provenance for a Dictionary column: row i's range is its
    own 2-slot "dictionary top" array (see _read_dictionary_column) -- same
    coarse-grained tradeoff as _collection_column_ranges (None per row for
    a ref array of width 0).
    """
    hdr = _parse_array_header(data, col_ref)
    if hdr is None or not hdr["has_refs"]:
        return None
    count = hdr["Element count (size)"]
    if hdr["width"] == 0:
        return [None] * count
    eb = _elem_bytes(hdr)
    if eb < 1:
        return None
    ranges: list[tuple[int, int] | None] = []
    for i in range(count):
        top_ref = _read_ref(data, col_ref + 8, i, eb)
        ranges.append(_ref_target_extent(data, top_ref) if 0 < top_ref < file_size else None)
    return ranges


def _array_mixed_ranges(
    data: bytes, ref: int, file_size: int, problems: list[Status] | None = None,
) -> list[list[tuple[int, int]] | None] | None:
    """Byte-provenance for a Mixed column, mirroring _read_array_mixed's
    dispatch. Every row always gets its own composite-selector cell's
    range (each row has one dedicated slot there, unlike the shared
    sub-columns below it) -- for inline-encoded values (Int/Bool whose
    payload_idx_flag is 0) that slot IS the whole value already. For
    indirected types, a second range covering the resolved payload cell is
    added on top when resolvable (List/Set/Dictionary point at their
    collection's own top structure, same coarse treatment as
    _collection_column_ranges/_dictionary_column_ranges).
    """
    hdr = _parse_array_header(data, ref)
    if hdr is None or not hdr["has_refs"] or hdr["Element count (size)"] < 4:
        return None
    eb = _elem_bytes(hdr)
    if eb < 1:
        return None

    composite_ref = _read_ref(data, ref + 8, 0, eb)
    ints_ref = _read_ref(data, ref + 8, 1, eb)
    pairs_ref = _read_ref(data, ref + 8, 2, eb)
    strings_ref = _read_ref(data, ref + 8, 3, eb)
    refs_ref = _read_ref(data, ref + 8, 4, eb) if hdr["Element count (size)"] >= 5 else 0

    composite = _read_scalar_leaf(data, composite_ref, file_size)
    composite_ranges = _scalar_leaf_ranges(data, composite_ref, file_size)
    if composite is None or composite_ranges is None:
        return None

    int_ranges = (
        _scalar_leaf_ranges(data, ints_ref, file_size) if 0 < ints_ref < file_size else None
    )
    pair_ranges = (
        _scalar_leaf_ranges(data, pairs_ref, file_size) if 0 < pairs_ref < file_size else None
    )
    ref_vals = (
        _read_scalar_leaf(data, refs_ref, file_size) if 0 < refs_ref < file_size else None
    )
    string_ranges = (
        _array_string_or_binary_ranges(data, strings_ref, file_size, problems, is_string=False)
        if 0 < strings_ref < file_size else None
    )

    def pair_range(idx: int) -> tuple[int, int] | None:
        if not pair_ranges or idx * 2 + 1 >= len(pair_ranges):
            return None
        a, b = pair_ranges[idx * 2], pair_ranges[idx * 2 + 1]
        return (a[0], b[1]) if a is not None and b is not None else None

    results: list[list[tuple[int, int]] | None] = []
    for i, val in enumerate(composite):
        if not val:
            results.append(None)
            continue
        composite_range = composite_ranges[i]
        row: list[tuple[int, int]] = [composite_range] if composite_range is not None else []
        val = int(val)
        data_type = (val & _MIXED_DATA_TYPE_MASK) - 1
        payload_idx_flag = (val & _MIXED_PAYLOAD_IDX_MASK) >> 5
        payload_val = val >> _MIXED_DATA_SHIFT

        extra: tuple[int, int] | None = None
        if data_type in (0, 9, 10, 12) and payload_idx_flag != 0:  # Int overflow/Float/Double/Link
            if int_ranges and payload_val < len(int_ranges):
                extra = int_ranges[payload_val]
        elif data_type in (2, 4, 15, 17):  # String/Binary/ObjectId/UUID
            if string_ranges and payload_val < len(string_ranges):
                extra = string_ranges[payload_val]
        elif data_type in (8, 11, 16):  # Timestamp/Decimal128/TypedLink
            extra = pair_range(payload_val)
        elif data_type in (19, 20, 21):  # List/Set/Dictionary
            if ref_vals and payload_val < len(ref_vals):
                target = ref_vals[payload_val]
                if target:
                    extra = _ref_target_extent(data, int(target))
        if extra is not None:
            row.append(extra)
        results.append(row if row else None)
    return results


def _decode_column_value_ranges(
    data: bytes,
    col_ref: int,
    file_size: int,
    info: dict[str, Any],
    problems: list[Status] | None = None,
) -> list[Any] | None:
    """Byte-provenance sibling of _decode_column_values -- same dispatch,
    computed independently (re-parsing headers, not sharing state with the
    value decoders) so this stays a purely additive, zero-risk addition
    alongside the already-verified value decode path. Returns one entry
    per row, aligned with _decode_column_values' output: a single
    (start, end) range, a list of ranges (a value split across more than
    one physical array -- Timestamp, Mixed), or None where no unambiguous
    range could be resolved.
    """
    if info["is_dictionary"]:
        return _dictionary_column_ranges(data, col_ref, file_size)

    type_code = info["type_code"]

    if info["is_list"] or info["is_set"] or type_code == 13:
        return _collection_column_ranges(data, col_ref, file_size)

    if type_code == 0:  # Int
        if info["nullable"]:
            return _array_int_null_ranges(data, col_ref, file_size)
        return _scalar_leaf_ranges(data, col_ref, file_size)
    if type_code == 1:  # Bool
        return _scalar_leaf_ranges(data, col_ref, file_size)
    if type_code in (2, 4):  # String, Binary
        return _array_string_or_binary_ranges(
            data, col_ref, file_size, problems, is_string=(type_code == 2),
        )
    if type_code == 8:  # Timestamp
        return _array_timestamp_ranges(data, col_ref, file_size)
    if type_code in (9, 10):  # Float, Double
        return _array_float_ranges(data, col_ref, file_size)
    if type_code == 11:  # Decimal128
        return _array_decimal128_ranges(data, col_ref, file_size)
    if type_code == 12:  # Link
        return _scalar_leaf_ranges(data, col_ref, file_size)
    if type_code == 15:  # ObjectId
        return _array_fixed_bytes_ranges(data, col_ref, file_size, 12)
    if type_code == 17:  # UUID
        return _array_fixed_bytes_ranges(data, col_ref, file_size, 16)
    if type_code == 6:  # Mixed
        return _array_mixed_ranges(data, col_ref, file_size, problems)
    if type_code == 16:  # TypedLink
        return _array_typed_link_ranges(data, col_ref, file_size)
    return None


def _decode_column_values(
    data: bytes,
    col_ref: int,
    file_size: int,
    info: dict[str, Any],
    _nest_depth: int = 0,
    *,
    problems: list[Status] | None = None,
) -> list[Any] | None:
    """Dispatch to the exact decoder for one column's leaf array, based on
    its declared (type, nullable, collection) from the colkey — no
    structural guessing. *_nest_depth* only matters for Mixed columns: it
    is threaded through to _read_array_mixed, which increments it each
    time it descends into a List/Set/Dictionary held *inside* a Mixed
    value, so a corrupt or maliciously crafted chain of
    Mixed-holding-collection-holding-Mixed-... cannot recurse unbounded
    (see _MIXED_MAX_NEST_DEPTH).
    """
    if info["is_dictionary"]:
        return _read_dictionary_column(
            data, col_ref, file_size, info.get("dictionary_key_type"), problems,
        )

    type_code = info["type_code"]
    nullable = info["nullable"]

    # type_code 13 is Realm's on-disk LinkList marker — not a named constant
    # in the modern ColumnType enum (it predates unified Collections) but
    # still the real value stored in the colkey; always paired with the
    # List attribute bit in practice. Verified against poczta.realm.
    if info["is_list"] or info["is_set"] or type_code == 13:
        element_type = 12 if type_code == 13 else type_code
        return _read_collection_column(
            data, col_ref, file_size, element_type, nullable, problems,
        )

    if type_code == 0:  # Int
        if nullable:
            return _read_array_int_null(data, col_ref, file_size)
        return _read_scalar_leaf(data, col_ref, file_size)
    if type_code == 1:  # Bool
        return _read_array_bool(data, col_ref, file_size, nullable)
    if type_code in (2, 4):  # String, Binary
        return _read_array_string_or_binary(
            data, col_ref, file_size, is_string=(type_code == 2), nullable=nullable,
            problems=problems,
        )
    if type_code == 8:  # Timestamp
        return _read_array_timestamp(data, col_ref, file_size)
    if type_code in (9, 10):  # Float, Double
        return _read_array_float(data, col_ref, file_size)
    if type_code == 11:  # Decimal128
        return _read_array_decimal128(data, col_ref, file_size)
    if type_code == 12:  # Link (single)
        return _read_array_link(data, col_ref, file_size)
    if type_code == 15:  # ObjectId
        raw = _read_array_fixed_bytes(data, col_ref, file_size, 12)
        return None if raw is None else [v.hex() if isinstance(v, bytes) else v for v in raw]
    if type_code == 17:  # UUID
        raw = _read_array_fixed_bytes(data, col_ref, file_size, 16)
        return None if raw is None else [_format_uuid(v) if isinstance(v, bytes) else v for v in raw]
    if type_code == 6:  # Mixed
        return _read_array_mixed(data, col_ref, file_size, _nest_depth, problems)
    if type_code == 16:  # TypedLink
        return _read_array_typed_link(data, col_ref, file_size)
    return None  # unknown type code


# ---------------------------------------------------------------------------
# Table data extraction
# ---------------------------------------------------------------------------

def _table_failed(table_name: str, reason: Status | None) -> Status:
    """One table's failure, rendered as "<table>: <reason>"."""
    return Status("table_failed", {"table": table_name, "reason": reason})


def _dedupe_statuses(problems: list[Status]) -> list[Status]:
    """One status per (code, offset, row), in first-seen order: the value
    and the byte-range decoders read the same arrays, so each problem is
    found twice."""
    seen: set[tuple[str, Any, Any]] = set()
    out: list[Status] = []
    for status in problems:
        key = (status.code, status.params.get("offset"), status.params.get("row"))
        if key in seen:
            continue
        seen.add(key)
        out.append(status)
    return out


def _extract_table_data(
    data: bytes,
    root_offset: int,
    schema: list[str | None],
    file_size: int,
    table_key_map: dict[int, str] | None = None,
) -> tuple[list[dict[str, Any]], list[Status] | None]:
    """Walk each table's ClusterTree and decode its rows.

    Path: root_offset → child[1] (table refs) → table_node → child[2]
    (ClusterTree root) → (recursively, via _walk_cluster_leaves) leaf
    Cluster(s) → column data arrays → decoded values, per column dispatched
    by its declared (type, nullable, collection) from the colkeys array
    (_extract_column_info / _decode_column_values) — not by shape-guessing.
    A table whose ClusterTree spans multiple leaves (more rows than fit in
    one Cluster) has its leaves' column values concatenated in key order.

    *table_key_map* (from _build_table_key_map), if given, is used to
    resolve each Link/LinkList column's target table name via
    _read_opposite_table_keys — exposed per table as "column_target_tables".

    Returns (tables, reason) -- tables is a list of dicts {name, row_count,
    columns, column_names, column_types, column_target_tables,
    unsupported_columns, obj_keys, statuses} (columns is {user_col_idx:
    [values]}; a column that doesn't decode in a leaf has
    "<unsupported: type>" for each of that leaf's rows and is named in
    unsupported_columns; statuses lists what stopped short while decoding
    that table -- array_truncated, string_offsets_invalid,
    cluster_key_offsets_missing, cluster_keys_unreadable,
    bptree_offsets_missing -- and is empty when nothing did; a row whose
    key offset or key is not in the file has obj_key None); reason is None
    only when every
    table in *schema* decoded (a removed table's slot, None in *schema*, is
    skipped: it holds no table), otherwise a list of Statuses, one
    "class_name: specific cause" (table_failed) per failed table, or
    a single structural issue -- mirrors the pre-Cluster
    path's own (result, reason) contract (see
    _extract_pre_cluster_tables_data) so a genuine structural failure here
    is never left as a silent, unexplained empty table list either
    (feedback_explicit_unsupported_marking).
    """
    root_hdr = _parse_array_header(data, root_offset)
    if root_hdr is None or not root_hdr["has_refs"]:
        return [], [Status("group_top_malformed")]

    root_eb = _elem_bytes(root_hdr)
    if root_eb < 1 or root_hdr["Element count (size)"] < 2:
        return [], [Status("group_no_table_refs_slot")]

    table_refs_off = _read_ref(data, root_offset + 8, 1, root_eb)
    if table_refs_off <= 0 or table_refs_off >= file_size:
        return [], [Status("table_refs_ref_invalid")]

    tr_hdr = _parse_array_header(data, table_refs_off)
    if tr_hdr is None or not tr_hdr["has_refs"]:
        return [], [Status("table_refs_malformed")]
    tr_eb = _elem_bytes(tr_hdr)
    num_tables = tr_hdr["Element count (size)"]

    tables: list[dict[str, Any]] = []
    failures: list[Status] = []

    for t_idx in range(num_tables):
        slot_name = schema[t_idx] if t_idx < len(schema) else f"table[{t_idx}]"
        if slot_name is None:
            continue  # removed table: the slot holds a tag, not a ref
        table_name = slot_name
        table_ref = _read_ref(data, table_refs_off + 8, t_idx, tr_eb)
        if table_ref <= 0 or table_ref >= file_size:
            failures.append(_table_failed(table_name, Status("table_ref_invalid")))
            continue

        t_hdr = _parse_array_header(data, table_ref)
        if t_hdr is None or not t_hdr["has_refs"] or t_hdr["Element count (size)"] < 3:
            failures.append(
                _table_failed(table_name, Status("table_top_no_cluster_tree_slot"))
            )
            continue
        t_eb = _elem_bytes(t_hdr)

        cluster_root_ref = _read_ref(data, table_ref + 8, 2, t_eb)
        if cluster_root_ref <= 0 or cluster_root_ref >= file_size:
            failures.append(_table_failed(table_name, Status("cluster_tree_ref_invalid")))
            continue

        col_names = _extract_column_names(data, table_ref, t_eb, file_size)
        col_infos = _extract_column_info(data, table_ref, t_eb, file_size)
        if not col_infos:
            failures.append(_table_failed(table_name, Status("colkeys_empty")))
            continue
        col_infos_by_idx = sorted(col_infos, key=lambda info: info["user_col_idx"])
        col_type_names = []
        for info in col_infos_by_idx:
            base_type = _REALM_COL_TYPES.get(info["type_code"], f"type_{info['type_code']}")
            # Dictionary is a ColumnAttr bit on top of a base type_code (usually
            # Mixed), not its own type_code -- without this, a Dictionary<K,V>
            # column is unlabelled and looks identical to a plain Mixed column
            # in the Schema tab. Values are always Mixed (dictionary.cpp); the
            # key type comes from the spec's m_types array (see
            # _extract_column_info) and is shown when it was readable.
            if info["is_dictionary"]:
                key_type_code = info.get("dictionary_key_type")
                key_type_name = (
                    _REALM_COL_TYPES.get(key_type_code, f"type_{key_type_code}")
                    if key_type_code is not None else "?"
                )
                col_type_names.append(f"dictionary<{key_type_name}, mixed>")
            else:
                col_type_names.append(base_type)
        col_target_tables: list[str | None] = [None] * len(col_infos_by_idx)
        if table_key_map and any(info["type_code"] in (12, 13) for info in col_infos_by_idx):
            opposite_keys = _read_opposite_table_keys(data, table_ref, t_eb, file_size)
            if opposite_keys:
                for pos, info in enumerate(col_infos_by_idx):
                    if info["type_code"] not in (12, 13):  # Link, LinkList
                        continue
                    idx = info["col_index"]
                    if idx >= len(opposite_keys):
                        continue
                    tk = opposite_keys[idx]
                    if tk is None or tk == _TABLE_KEY_NULL:
                        continue
                    col_target_tables[pos] = table_key_map.get(int(tk))
        key_map: dict[int, dict[str, Any]] = {info["cluster_idx"]: info for info in col_infos}

        problems: list[Status] = []
        leaves = _walk_cluster_leaves(data, cluster_root_ref, file_size, problems)
        if not leaves:
            failures.append(
                _table_failed(table_name, Status("cluster_tree_root_malformed"))
            )
            continue

        columns: dict[int, list[Any]] = {info["user_col_idx"]: [] for info in col_infos}
        # Byte-provenance sibling of `columns`, same shape/alignment --
        # computed independently via _decode_column_value_ranges (see
        # PRIORITY TODO: value byte provenance) so a bug there can never
        # corrupt the actual decoded values above it. Each entry is one of:
        # a single (start, end) range, a list of ranges (a value split
        # across more than one physical array), or None.
        byte_ranges: dict[int, list[Any]] = {info["user_col_idx"]: [] for info in col_infos}
        obj_keys: list[Any] = []
        unsupported_columns: list[str] = []
        row_count_total = 0
        row_count_estimated = False

        for leaf_ref, key_offset in leaves:
            leaf_hdr = _parse_array_header(data, leaf_ref)
            if leaf_hdr is None or not leaf_hdr["has_refs"]:
                continue
            leaf_eb = _elem_bytes(leaf_hdr)
            num_cluster = leaf_hdr["Element count (size)"]

            leaf_row_count, leaf_local_keys = _read_cluster_key_info(
                data, leaf_ref, leaf_eb, file_size, problems,
            )
            if leaf_row_count is None:
                row_count_estimated = True
                leaf_row_count = _derive_row_count(
                    data, leaf_ref, num_cluster, leaf_eb, file_size
                ) or 0

            for c_idx in range(1, num_cluster):
                col_info = key_map.get(c_idx)
                if col_info is None:
                    continue  # BackLink or otherwise-unmapped cluster slot
                col_ref = _read_ref(data, leaf_ref + 8, c_idx, leaf_eb)
                values: list[Any] | None
                ranges: list[Any] | None
                if col_ref <= 0 or col_ref >= file_size:
                    values = None
                    ranges = None
                else:
                    values = _decode_column_values(
                        data, col_ref, file_size, col_info, problems=problems,
                    )
                    ranges = _decode_column_value_ranges(
                        data, col_ref, file_size, col_info, problems,
                    )
                if values is None:
                    # Not decodable in this leaf (unknown type code, leaf
                    # array unreadable, ref outside the file): a marker per
                    # row, never None, which would read like null.
                    user_idx = col_info["user_col_idx"]
                    col_name = (
                        col_names[user_idx] if user_idx < len(col_names)
                        else f"col_{user_idx}"
                    )
                    if col_name not in unsupported_columns:
                        unsupported_columns.append(col_name)
                    values = [f"<unsupported: {describe_column_type(col_info)}>"] * leaf_row_count
                    ranges = None
                elif len(values) < leaf_row_count:
                    values = values + [None] * (leaf_row_count - len(values))
                elif len(values) > leaf_row_count:
                    values = values[:leaf_row_count]
                columns[col_info["user_col_idx"]].extend(values)
                if ranges is None:
                    ranges = [None] * leaf_row_count
                elif len(ranges) < leaf_row_count:
                    ranges = ranges + [None] * (leaf_row_count - len(ranges))
                elif len(ranges) > leaf_row_count:
                    ranges = ranges[:leaf_row_count]
                byte_ranges[col_info["user_col_idx"]].extend(ranges)

            if leaf_local_keys is not None and key_offset is not None:
                obj_keys.extend(None if k is None else key_offset + k for k in leaf_local_keys)
            else:
                obj_keys.extend([None] * leaf_row_count)
            row_count_total += leaf_row_count

        tables.append(
            {
                "name": table_name,
                "row_count": row_count_total,
                "row_count_estimated": row_count_estimated,
                "columns": columns,
                "byte_ranges": byte_ranges,
                "column_names": col_names,
                "column_types": col_type_names,
                "column_target_tables": col_target_tables,
                "unsupported_columns": unsupported_columns,
                "obj_keys": obj_keys,
                "statuses": _dedupe_statuses(problems),
            }
        )

    classes = sum(1 for name in schema if name is not None)
    if num_tables == 0 and classes:
        # Class names resolved from Group.m_table_names, but the table-refs
        # array itself is empty -- a real mismatch, not "nothing to report".
        return [], [Status("table_refs_empty", {"classes": classes})]
    return tables, (failures or None)
