# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Tables of file formats before 10 (the Table/Spec layout before
ClusterTree): spec, column refs, per-column decoding and byte ranges."""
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
from .cluster import _dedupe_statuses, _table_failed
from .group import _name_text
from .leaf import (
    INVALID_STRING_OFFSETS,
    _array_big_blobs_ranges,
    _array_float_ranges,
    _array_int_null_ranges,
    _array_string_short_ranges,
    _blob_slice_valid,
    _decode_text,
    _decode_timestamp,
    _decode_timestamp_ns,
    _read_array_big_blobs,
    _read_array_float,
    _read_array_int_null,
    _read_array_string_short,
)
from .status import Status


# ---------------------------------------------------------------------------
# Pre-Cluster (file format < 10) row/table data — old Table/Spec layout
# ---------------------------------------------------------------------------
#
# The Cluster/ClusterTree and ColKey/Spec decoding in cluster.py, group.py
# and leaf.py is written against the storage layout introduced at file format 10
# (realm-core v6.0.0, ~2019). Files at format 9 and earlier (last written by
# realm-core <= v5.23.9 / realm-java 5.6.0-6.1.0) used a structurally
# different, older layout: each Table has its own Spec (types/names/attrs
# arrays, table.hpp slot 0/1 = spec ref/columns ref) and each column is an
# independent top-level B+-tree, rather than rows being grouped into
# Clusters. Confirmed against the real v5.23.9 source (table.hpp, spec.hpp,
# column_type.hpp, bptree.hpp, column_timestamp.hpp, column_mixed.hpp,
# column_string_enum.hpp, column_linkbase.hpp, column_linklist.hpp) — see
# issue #55. The low-level Array primitives (leaf formats for
# String/Binary/Bool/Float/Double/Int) are unchanged across both eras and
# reused as-is; only the row/column aggregation structure is new here.

# Old ColumnType (column_type.hpp @ v5.23.9) -- NOT the same numeric meanings
# as the modern _REALM_COL_TYPES above for several values (3/5/7/11 differ:
# e.g. 11 is Reserved4/unused here vs. decimal128 in the modern enum).
_PRE_CLUSTER_COL_TYPES: dict[int, str] = {
    0: "int",
    1: "bool",
    2: "string",
    3: "string_enum",
    4: "data",
    5: "table",   # subtable
    6: "mixed",
    7: "date",    # OldDateTime
    8: "date",    # Timestamp
    9: "float",
    10: "double",
    12: "link",
    13: "linklist",
    14: "backlink",
}

# Old ColumnAttr (column_type.hpp @ v5.23.9): a plain bitmask read directly
# from Spec's m_attr array -- unlike modern ColKey, it is not bit-packed
# into a key.
_PRE_CLUSTER_COL_ATTR_INDEXED = 0x01
_PRE_CLUSTER_COL_ATTR_NULLABLE = 0x10


def _extract_pre_cluster_spec(
    data: bytes, spec_ref: int, file_size: int,
) -> list[dict[str, Any]] | None:
    """Decode a pre-Cluster Spec array (spec.hpp @ v5.23.9): m_top slots
    0=m_types (ArrayInteger, one old ColumnType per column), 1=m_names
    (ArrayString), 2=m_attr (ArrayInteger, one ColumnAttr bitmask per
    column), 3=m_subspecs (optional). m_subspecs is resolved here too
    (spec.cpp get_subspec_ndx_after/get_subspec_entries_for_col_type,
    confirmed against real source, not guessed): a sparse array with 1
    entry for each Table/Link/LinkList column and 2 for each BackLink
    column (origin table + origin column index), indexed by a running
    count over prior columns of those types. For Link/LinkList, the entry
    is a tagged integer (`value >> 1`) giving the target table's index in
    the Group's tables array; for Table (subtable), it's a direct ref to
    the shared nested Spec every row's subtable uses.

    Returns one dict per column: {col_index, name, type_code, nullable,
    indexed, target_table_index, subtable_spec_ref}, or None on failure.
    """
    spec_hdr = _parse_array_header(data, spec_ref)
    if spec_hdr is None or not spec_hdr["has_refs"] or spec_hdr["Element count (size)"] < 3:
        return None
    spec_eb = _elem_bytes(spec_hdr)
    if spec_eb < 1:
        return None

    types_ref = _read_ref(data, spec_ref + 8, 0, spec_eb)
    names_ref = _read_ref(data, spec_ref + 8, 1, spec_eb)
    attr_ref = _read_ref(data, spec_ref + 8, 2, spec_eb)
    if types_ref <= 0 or types_ref >= file_size:
        return None

    types = _read_scalar_leaf(data, types_ref, file_size)
    if not types:
        return None
    names = (
        _read_pre_cluster_string_or_binary(data, names_ref, file_size, is_string=True, nullable=False)
        if 0 < names_ref < file_size else None
    )
    attrs = (
        _read_scalar_leaf(data, attr_ref, file_size)
        if 0 < attr_ref < file_size else None
    )

    # m_subspecs (slot 3, spec.cpp @ v5.23.9): one entry per Table/Link/
    # LinkList column (get_subspec_entries_for_col_type: 1 each), two per
    # BackLink (origin table index + origin column index), zero for
    # everything else -- "sparse", indexed by a running count over prior
    # columns, not by plain column index (Spec::get_subspec_ndx_after).
    subspecs_ref = (
        _read_ref(data, spec_ref + 8, 3, spec_eb) if spec_hdr["Element count (size)"] > 3 else 0
    )
    subspecs = (
        _read_scalar_leaf(data, subspecs_ref, file_size)
        if 0 < subspecs_ref < file_size else None
    )

    # m_enumkeys (slot 4): one ref per StringEnum column, indexed by a
    # running count over *only* prior StringEnum columns (spec.cpp
    # Spec::get_enumkeys_ndx) -- a separate counter from m_subspecs above.
    enumkeys_ref = (
        _read_ref(data, spec_ref + 8, 4, spec_eb) if spec_hdr["Element count (size)"] > 4 else 0
    )
    enumkeys_hdr = _parse_array_header(data, enumkeys_ref) if enumkeys_ref > 0 else None
    enumkeys_eb = _elem_bytes(enumkeys_hdr) if enumkeys_hdr else 0

    columns: list[dict[str, Any]] = []
    subspec_ndx = 0
    enumkeys_ndx = 0
    for i, type_val in enumerate(types):
        if type_val is None:
            continue
        type_code = int(type_val)
        attr_raw = attrs[i] if attrs and i < len(attrs) else None
        attr_val = int(attr_raw) if attr_raw is not None else 0
        col: dict[str, Any] = {
            "col_index": i,
            "name": _name_text(names[i]) if names and i < len(names) else f"column[{i}]",
            "type_code": type_code,
            "nullable": bool(attr_val & _PRE_CLUSTER_COL_ATTR_NULLABLE),
            "indexed": bool(attr_val & _PRE_CLUSTER_COL_ATTR_INDEXED),
            "target_table_index": None,
            "subtable_spec_ref": None,
            "enum_keys_ref": None,
        }
        if type_code in (5, 12, 13) and subspecs is not None and subspec_ndx < len(subspecs):
            raw = subspecs[subspec_ndx]
            if raw is not None:
                raw = int(raw)
                if type_code == 5:  # Table (subtable): direct ref to a nested Spec
                    col["subtable_spec_ref"] = raw
                elif raw & 1:  # Link/LinkList: tagged target-table index (>>1)
                    col["target_table_index"] = raw >> 1
        if type_code == 3 and enumkeys_hdr is not None and enumkeys_eb >= 1:
            col["enum_keys_ref"] = _read_ref(data, enumkeys_ref + 8, enumkeys_ndx, enumkeys_eb)
        if type_code == 5:
            subspec_ndx += 1
        elif type_code in (12, 13):
            subspec_ndx += 1
        elif type_code == 14:
            subspec_ndx += 2
        if type_code == 3:
            enumkeys_ndx += 1
        columns.append(col)
    return columns if columns else None


def _resolve_pre_cluster_column_refs(
    data: bytes, columns_ref: int, spec_columns: list[dict[str, Any]], file_size: int,
) -> dict[int, int]:
    """Map each column's spec index to its ref in the Table's m_columns
    array. m_columns holds one ref per column *plus* a search-index ref
    immediately after any indexed column's own ref (table.hpp: "A search
    index ref always occurs immediately after the ref of the column to
    which the search index belongs") -- so the mapping is not a plain
    1:1 index and has to walk Spec's `indexed` flags in step with it.
    """
    hdr = _parse_array_header(data, columns_ref)
    if hdr is None or not hdr["has_refs"]:
        return {}
    eb = _elem_bytes(hdr)
    if eb < 1:
        return {}

    refs: dict[int, int] = {}
    slot = 0
    for col in spec_columns:
        refs[col["col_index"]] = _read_ref(data, columns_ref + 8, slot, eb)
        slot += 1
        if col["indexed"]:
            slot += 1  # skip this column's search-index ref
    return refs


def _decode_pre_cluster_timestamp_column(
    data: bytes, col_ref: int, file_size: int,
    problems: list[Status] | None = None,
) -> list[str | None] | None:
    """Decode an old-format Timestamp column. Unlike the modern
    ArrayTimestamp cell (a small 2-slot [secs_ref, nanos_ref] array bounded
    by one Cluster leaf's row count), a pre-Cluster TimestampColumn is a
    *table-wide* column: its own top-level ref is still a 2-slot
    [m_seconds root, m_nanoseconds root] array (column_timestamp.hpp), but
    each of those two roots is independently a full B+-tree that can span
    many leaves for a large table -- so each side must be leaf-walked on
    its own rather than assumed to fit in a single leaf.
    """
    hdr = _parse_array_header(data, col_ref)
    if hdr is None or not hdr["has_refs"] or hdr["Element count (size)"] != 2:
        return None
    eb = _elem_bytes(hdr)
    if eb < 1:
        return None
    secs_root = _read_ref(data, col_ref + 8, 0, eb)
    nanos_root = _read_ref(data, col_ref + 8, 1, eb)

    secs: list[int | None] = []
    if secs_root > 0:
        for leaf_ref, _offset in (_walk_bplustree_leaves(data, secs_root, file_size, problems) or [(secs_root, 0)]):
            leaf_vals = _read_array_int_null(data, leaf_ref, file_size)
            if leaf_vals is None:
                return None
            secs.extend(leaf_vals)

    nanos: list[int] = []
    if nanos_root > 0:
        for leaf_ref, _offset in (_walk_bplustree_leaves(data, nanos_root, file_size, problems) or [(nanos_root, 0)]):
            leaf_vals = _read_scalar_leaf(data, leaf_ref, file_size)
            if leaf_vals is None:
                return None
            nanos.extend(v if v is not None else 0 for v in leaf_vals)

    result: list[str | None] = []
    for i, s in enumerate(secs):
        if s is None:
            result.append(None)
            continue
        ns = nanos[i] if i < len(nanos) else 0
        result.append(_decode_timestamp_ns(int(s), int(ns)))
    return result


def _read_pre_cluster_medium_string_or_binary(
    data: bytes, ref: int, file_size: int, *, is_string: bool,
    problems: list[Status] | None = None,
) -> list[Any] | None:
    """Decode the pre-Cluster "medium" String/Binary leaf form -- named
    ArrayStringLong for strings, ArrayBinary for binary (array_string_long.hpp
    / array_binary.hpp @ v5.23.9) -- confirmed via source to be genuinely
    different from the modern ArraySmallBlobs this parser's regular
    _read_array_string_or_binary otherwise dispatches to: 2 slots
    [offsets, blob] when the column is non-nullable, 3 slots [offsets, blob,
    nulls] when nullable (nullability is inferred from the array's own slot
    count -- array_string_long.hpp: `m_nullable = (Array::size() == 3)`),
    rather than modern's fixed 3-slot layout regardless of nullability.

    String vs Binary differ in two ways confirmed against source: strings
    store an implicit trailing NUL in the blob (subtracted from the decoded
    length: array_string_long.hpp get()'s `--end`), binary does not
    (array_binary.hpp get(): no such subtraction); and the null-flag sense
    is inverted between the two (`m_nulls.get(ndx) == 0` means NULL for
    strings, but `m_nulls.get(ndx) != 0` means NULL for binary) -- easy to
    get backwards, so kept as two explicit branches rather than one shared
    boolean flip.

    Realm Core reads begin = offsets[i-1], end = offsets[i] without a check
    (ArrayStringLong::get, `--end` for the NUL). A row whose end is before
    its begin, past the blob, or (String) equal to its begin, leaving no
    room for the NUL, is INVALID_STRING_OFFSETS, with
    ``string_offsets_invalid {offset, row}`` in *problems* (offset: the
    offsets array, row: the position in it).
    """
    hdr = _parse_array_header(data, ref)
    if hdr is None or not hdr["has_refs"] or hdr["context_flag"]:
        return None
    count = hdr["Element count (size)"]
    if count not in (2, 3):
        return None
    eb = _elem_bytes(hdr)
    if eb < 1:
        return None

    offsets_ref = _read_ref(data, ref + 8, 0, eb)
    blob_ref = _read_ref(data, ref + 8, 1, eb)
    nulls_ref = _read_ref(data, ref + 8, 2, eb) if count == 3 else 0

    offsets = _read_uint_array(data, offsets_ref, problems)
    nulls = _read_uint_array(data, nulls_ref, problems) if nulls_ref > 0 else None

    blob_hdr = _parse_array_header(data, blob_ref)
    blob = b""
    if blob_hdr is not None:
        blob_size = blob_hdr["Element count (size)"]
        blob = data[blob_ref + 8 : blob_ref + 8 + blob_size]

    results: list[Any] = []
    prev = 0
    for i, end in enumerate(offsets):
        if nulls is not None and i < len(nulls):
            is_null = (nulls[i] == 0) if is_string else (nulls[i] != 0)
        else:
            is_null = False
        if is_null:
            results.append(None)
            prev = end
            continue
        if not _blob_slice_valid(prev, end, len(blob), is_string=is_string):
            results.append(INVALID_STRING_OFFSETS)
            if problems is not None:
                problems.append(
                    Status("string_offsets_invalid", {"offset": offsets_ref, "row": i})
                )
            prev = end
            continue
        chunk_end = end - 1 if is_string else end  # strings: discount trailing NUL
        chunk = blob[prev:chunk_end]
        results.append(_decode_text(chunk) if is_string else bytes(chunk))
        prev = end
    return results


def _read_pre_cluster_string_or_binary(
    data: bytes, ref: int, file_size: int, *, is_string: bool, nullable: bool,
    problems: list[Status] | None = None,
) -> list[Any] | None:
    """Dispatch a pre-Cluster String/Binary column leaf to the right
    on-disk sub-form. has_refs=False is the inline Short form, confirmed
    identical to the modern one (already reused via _read_array_string_short
    for the issue #55 schema-name fix); has_refs=True + context_flag=True is
    ArrayBigBlobs, whose file (array_blobs_big.hpp) already exists unchanged
    in the v5.23.9 source tree -- reused as-is, though this specific
    boundary condition (context_flag distinguishing BigBlobs from the medium
    form in the *old* era) has not been directly confirmed against a real
    BigBlobs-form old column, unlike the medium form below which was
    verified against real data (issue #55, IFTTT sample). has_refs=True +
    context_flag=False is the medium form (_read_pre_cluster_medium_string_or_binary).
    """
    hdr = _parse_array_header(data, ref)
    if hdr is None:
        return None
    if not hdr["has_refs"]:
        return _read_array_string_short(data, ref, hdr, is_string=is_string, nullable=nullable)
    if hdr["context_flag"]:
        return _read_array_big_blobs(data, ref, hdr, file_size, is_string=is_string)
    return _read_pre_cluster_medium_string_or_binary(
        data, ref, file_size, is_string=is_string, problems=problems,
    )


def _walk_pre_cluster_int_column(
    data: bytes, col_ref: int, file_size: int,
    problems: list[Status] | None = None,
) -> list[int | None] | None:
    """Walk a plain old-format IntegerColumn's own top-level B+-tree and
    concatenate its leaves (no nullable-sentinel handling -- used for
    Mixed's m_types/m_data sub-columns, which are never themselves null)."""
    if col_ref <= 0 or col_ref >= file_size:
        return None
    leaves = _walk_bplustree_leaves(data, col_ref, file_size, problems)
    if not leaves:
        leaves = [(col_ref, 0)]
    values: list[int | None] = []
    for leaf_ref, _offset in leaves:
        leaf_vals = _read_scalar_leaf(data, leaf_ref, file_size)
        if leaf_vals is None:
            return None
        values.extend(leaf_vals)
    return values


_U64_MASK = (1 << 64) - 1
_BIT63 = 1 << 63


def _decode_pre_cluster_mixed_column(
    data: bytes, col_ref: int, file_size: int,
    problems: list[Status] | None = None,
) -> list[Any] | None:
    """Decode an old-format Mixed column. Top-array slot assignment
    confirmed against MixedColumn::create() (column_mixed.cpp @ v5.23.8 --
    the exact realm-core version realm-java 6.1.0, the last release the
    issue #55 reporter says wrote format 9, bundled): 0=m_types
    (IntegerColumn of MixedColType), 1=m_data (RefsColumn, tagged --
    get_value() = raw_uint64 >> 1), 2=m_binary_data (one shared
    BinaryColumn holding every row's String/Binary payload, addressed by
    row index), 3=m_timestamp_data (one shared TimestampColumn, same
    addressing).

    Per-type decode of get_value() (column_mixed_tpl.hpp @ v5.23.8):
    Int/IntNeg store the 63-bit magnitude with the sign bit stripped (freed
    up for the tag bit) and OR'd back in for the Neg variant; Double/
    DoubleNeg the same trick then type-punned; Float type-punned from the
    low 32 bits directly (no Neg variant needed -- a 32-bit float's own
    sign bit at bit31 never collides with the tag scheme); String/Binary/
    Timestamp store a row index into the shared sub-column rather than an
    in-place value.

    Table-typed Mixed cells (a subtable value nested inside a Mixed) and
    the reserved/unused mixcol_Mixed(6) tag are not handled -- get_value()
    for those does not use the same tag-shift scheme as everything else
    verified above, and this hasn't been independently confirmed, so they
    surface as a visible "<mixed: unsupported type_N>" marker per cell
    (same precedent as the modern _read_array_mixed's own marker for a
    data_type it doesn't recognise) rather than a guess.
    """
    hdr = _parse_array_header(data, col_ref)
    if hdr is None or not hdr["has_refs"] or hdr["Element count (size)"] < 3:
        return None
    eb = _elem_bytes(hdr)
    if eb < 1:
        return None

    types_ref = _read_ref(data, col_ref + 8, 0, eb)
    data_ref = _read_ref(data, col_ref + 8, 1, eb)
    binary_ref = _read_ref(data, col_ref + 8, 2, eb)
    timestamp_ref = _read_ref(data, col_ref + 8, 3, eb) if hdr["Element count (size)"] > 3 else 0

    types = _walk_pre_cluster_int_column(data, types_ref, file_size, problems=problems)
    raw_data = _walk_pre_cluster_int_column(data, data_ref, file_size, problems=problems)
    if types is None or raw_data is None:
        return None

    binary_rows = (
        _read_pre_cluster_string_or_binary(
            data, binary_ref, file_size, is_string=False, nullable=False, problems=problems,
        )
        if binary_ref > 0 else None
    )
    timestamp_rows = (
        _decode_pre_cluster_timestamp_column(data, timestamp_ref, file_size, problems=problems)
        if timestamp_ref > 0 else None
    )

    results: list[Any] = []
    for i, t in enumerate(types):
        raw_val = raw_data[i] if i < len(raw_data) else None
        if t is None or raw_val is None:
            results.append(None)
            continue
        mixtype = int(t)
        raw_u64 = int(raw_val) & _U64_MASK
        value = raw_u64 >> 1

        if mixtype == 0:  # Int
            results.append(value)
        elif mixtype == 12:  # IntNeg
            signed_u64 = (value | _BIT63) & _U64_MASK
            results.append(signed_u64 - (1 << 64))
        elif mixtype == 1:  # Bool
            results.append(value != 0)
        elif mixtype == 9:  # Float
            results.append(struct.unpack("<f", struct.pack("<I", value & 0xFFFFFFFF))[0])
        elif mixtype == 10:  # Double (positive)
            results.append(struct.unpack("<d", struct.pack("<Q", value))[0])
        elif mixtype == 11:  # DoubleNeg
            results.append(struct.unpack("<d", struct.pack("<Q", (value | _BIT63) & _U64_MASK))[0])
        elif mixtype == 7:  # OldDateTime
            results.append(_decode_timestamp(value))
        elif mixtype == 8:  # Timestamp -- value is a row index into m_timestamp_data
            if timestamp_rows is not None and value < len(timestamp_rows):
                results.append(timestamp_rows[value])
            else:
                # Distinct from a genuine null entry (which the reader itself
                # would report) -- this is the index resolution failing.
                results.append(f"<mixed: timestamp index {value} out of range>")
        elif mixtype in (2, 4):  # String/Binary -- value is a row index into m_binary_data
            if binary_rows is None or value >= len(binary_rows):
                results.append(f"<mixed: binary index {value} out of range>")
                continue
            chunk = binary_rows[value]
            if chunk is None:
                results.append(None)
            elif isinstance(chunk, str):  # INVALID_STRING_OFFSETS
                results.append(chunk)
            elif mixtype == 2:
                if chunk.endswith(b"\x00"):
                    chunk = chunk[:-1]
                results.append(_decode_text(chunk))
            else:
                results.append(bytes(chunk))
        else:
            results.append(f"<mixed: unsupported type_{mixtype}>")
    return results


def _decode_pre_cluster_string_enum_column(
    data: bytes, col_ref: int, enum_keys_ref: int | None, file_size: int,
    problems: list[Status] | None = None,
) -> list[str | None] | None:
    """Decode a pre-Cluster StringEnum column (column_string_enum.hpp @
    v5.23.9): a shared keys StringColumn (referenced from Spec's
    m_enumkeys, resolved by the caller) holding each unique string once,
    plus a per-row plain integer index into that keys array -- decoded
    the same way as a regular Int column since the index storage itself
    is an ordinary IntegerColumn, not a special leaf format.
    """
    if not enum_keys_ref:
        return None
    keys = _read_pre_cluster_string_or_binary(
        data, enum_keys_ref, file_size, is_string=True, nullable=False, problems=problems,
    )
    if keys is None:
        return None

    leaves = _walk_bplustree_leaves(data, col_ref, file_size, problems)
    if not leaves:
        leaves = [(col_ref, 0)]

    indices: list[int | None] = []
    for leaf_ref, _offset in leaves:
        leaf_hdr = _parse_array_header(data, leaf_ref)
        if leaf_hdr is not None and leaf_hdr["width"] == 0:
            indices.extend([0] * leaf_hdr["Element count (size)"])
            continue
        leaf_vals = _read_scalar_leaf(data, leaf_ref, file_size)
        if leaf_vals is None:
            return None
        indices.extend(leaf_vals)

    results: list[str | None] = []
    for ix in indices:
        if ix is None:
            results.append(None)
        elif 0 <= int(ix) < len(keys):
            results.append(keys[int(ix)])
        else:
            # Distinct from a genuine null row (ix is None, handled above) --
            # this is the index resolution itself failing.
            results.append(f"<string_enum: index {int(ix)} out of range>")
    return results


def _decode_pre_cluster_table_column(
    data: bytes, col_ref: int, file_size: int, subtable_spec_ref: int | None,
    problems: list[Status] | None = None,
) -> list[list[dict[str, Any]]] | None:
    """Decode a pre-Cluster Table-typed (subtable) column. Each row's own
    value in the column's top-level B+-tree is a plain ref: 0 = a
    degenerate/not-yet-materialized empty subtable (table.hpp: "a subtable
    ... always starts out in a degenerate form ... a null 'ref' is
    stored"), otherwise a ref to that row's own m_columns array -- subtable
    rows share one Spec (spec_ref resolved by the caller via
    _extract_pre_cluster_spec's subtable_spec_ref, spec.cpp
    Spec::get_subspec_by_ndx) rather than each row's subtable carrying its
    own independent spec.

    Each row's decoded value is a list of sub-row dicts ({column_name:
    value}), recursively expanded rather than shown as a placeholder --
    same "expand, don't stub out" precedent as _read_array_mixed's nested
    List/Set/Dictionary handling.
    """
    if not subtable_spec_ref:
        return None
    subtable_spec = _extract_pre_cluster_spec(data, subtable_spec_ref, file_size)
    if not subtable_spec:
        return None
    visible = [c for c in subtable_spec if c["type_code"] != 14]

    leaves = _walk_bplustree_leaves(data, col_ref, file_size, problems)
    if not leaves:
        leaves = [(col_ref, 0)]

    refs: list[int] = []
    for leaf_ref, _offset in leaves:
        leaf_hdr = _parse_array_header(data, leaf_ref)
        if leaf_hdr is None or not leaf_hdr["has_refs"]:
            return None
        count = leaf_hdr["Element count (size)"]
        if leaf_hdr["width"] == 0:
            refs.extend([0] * count)
            continue
        eb = _elem_bytes(leaf_hdr)
        if eb < 1:
            return None
        for i in range(count):
            refs.append(_read_ref(data, leaf_ref + 8, i, eb))

    values: list[list[dict[str, Any]]] = []
    for row_ref in refs:
        if row_ref <= 0 or row_ref >= file_size:
            values.append([])
            continue
        sub_col_refs = _resolve_pre_cluster_column_refs(data, row_ref, subtable_spec, file_size)
        sub_columns: dict[int, list[Any]] = {}
        sub_unsupported: list[int] = []
        sub_row_count: int | None = None
        for idx, col in enumerate(visible):
            cref = sub_col_refs.get(col["col_index"], 0)
            vals = _decode_pre_cluster_column_values(data, cref, file_size, col, problems=problems)
            if vals is None:
                sub_unsupported.append(idx)
            sub_columns[idx] = vals if vals is not None else []
            if vals is not None and sub_row_count is None:
                sub_row_count = len(vals)
        n = sub_row_count or 0
        # Same explicit marker as the top-level table decode -- a column
        # this dispatch can't handle yet must not look like an empty/null
        # value once nested inside a nested subtable's rows.
        for idx in sub_unsupported:
            type_name = _PRE_CLUSTER_COL_TYPES.get(
                visible[idx]["type_code"], f"type_{visible[idx]['type_code']}"
            )
            sub_columns[idx] = [f"<unsupported: {type_name}>"] * n
        values.append([
            {
                col["name"]: (sub_columns[idx][r] if r < len(sub_columns[idx]) else None)
                for idx, col in enumerate(visible)
            }
            for r in range(n)
        ])
    return values


def _decode_pre_cluster_linklist_column(
    data: bytes, col_ref: int, file_size: int,
    problems: list[Status] | None = None,
) -> list[list[int]] | None:
    """Decode an old-format LinkList column. Confirmed against source
    (column_linklist.hpp/link_view.hpp @ v5.23.9): the column's own
    top-level B+-tree holds one *ref* per row (0 = empty list, matching the
    modern LinkList shape), each pointing to that row's own flat Array of
    plain 0-based target row indices (LinkView::get() -- no null/+1 encoding
    at this level, unlike single Link columns, since a list element can't
    itself be null).
    """
    leaves = _walk_bplustree_leaves(data, col_ref, file_size, problems)
    if not leaves:
        leaves = [(col_ref, 0)]

    values: list[list[int]] = []
    for leaf_ref, _offset in leaves:
        leaf_hdr = _parse_array_header(data, leaf_ref)
        if leaf_hdr is None or not leaf_hdr["has_refs"]:
            return None
        count = leaf_hdr["Element count (size)"]
        if leaf_hdr["width"] == 0:
            # Realm's all-zero compact encoding: every ref in this leaf is
            # implicitly 0 (empty list), no payload bytes are stored at all.
            values.extend([] for _ in range(count))
            continue
        eb = _elem_bytes(leaf_hdr)
        if eb < 1:
            return None
        for i in range(count):
            row_ref = _read_ref(data, leaf_ref + 8, i, eb)
            if row_ref <= 0 or row_ref >= file_size:
                values.append([])
                continue
            targets = _read_scalar_leaf(data, row_ref, file_size)
            values.append([int(t) for t in targets if t is not None] if targets else [])
    return values


# ---------------------------------------------------------------------------
# Pre-Cluster byte-provenance decoders — same purpose and independence-from-
# the-value-decoders principle as the modern path's equivalents above (see
# that section's comment). Old-format columns are each their own top-level
# B+-tree (see module docstring / _extract_pre_cluster_table_data), so
# these walk leaves themselves rather than being handed one leaf_ref like
# the modern per-Cluster-leaf decoders are.
# ---------------------------------------------------------------------------

def _pre_cluster_scalar_column_ranges(
    data: bytes, col_ref: int, file_size: int,
    problems: list[Status] | None = None,
) -> list[tuple[int, int] | None] | None:
    """Mirrors _walk_pre_cluster_int_column: ranges for a plain top-level
    B+-tree integer column (used directly for Int/Bool/OldDateTime/Link,
    and for Mixed's m_types/m_data sub-columns)."""
    if col_ref <= 0 or col_ref >= file_size:
        return None
    leaves = _walk_bplustree_leaves(data, col_ref, file_size, problems)
    if not leaves:
        leaves = [(col_ref, 0)]
    ranges: list[tuple[int, int] | None] = []
    for leaf_ref, _offset in leaves:
        leaf_ranges = _scalar_leaf_ranges(data, leaf_ref, file_size)
        if leaf_ranges is None:
            return None
        ranges.extend(leaf_ranges)
    return ranges


def _pre_cluster_medium_string_or_binary_ranges(
    data: bytes, ref: int, file_size: int, *, is_string: bool,
    problems: list[Status] | None = None,
) -> list[tuple[int, int] | None] | None:
    """Mirrors _read_pre_cluster_medium_string_or_binary."""
    hdr = _parse_array_header(data, ref)
    if hdr is None or not hdr["has_refs"] or hdr["context_flag"]:
        return None
    count = hdr["Element count (size)"]
    if count not in (2, 3):
        return None
    eb = _elem_bytes(hdr)
    if eb < 1:
        return None

    offsets_ref = _read_ref(data, ref + 8, 0, eb)
    blob_ref = _read_ref(data, ref + 8, 1, eb)
    nulls_ref = _read_ref(data, ref + 8, 2, eb) if count == 3 else 0
    offsets = _read_uint_array(data, offsets_ref, problems)
    nulls = _read_uint_array(data, nulls_ref, problems) if nulls_ref > 0 else None
    blob_hdr = _parse_array_header(data, blob_ref)
    blob_len = (
        len(data[blob_ref + 8 : blob_ref + 8 + blob_hdr["Element count (size)"]])
        if blob_hdr is not None else 0
    )

    ranges: list[tuple[int, int] | None] = []
    prev = 0
    for i, end in enumerate(offsets):
        if nulls is not None and i < len(nulls):
            is_null = (nulls[i] == 0) if is_string else (nulls[i] != 0)
        else:
            is_null = False
        if not is_null and not _blob_slice_valid(prev, end, blob_len, is_string=is_string):
            ranges.append(None)
            if problems is not None:
                problems.append(
                    Status("string_offsets_invalid", {"offset": offsets_ref, "row": i})
                )
            prev = end
            continue
        if is_null or end == prev:
            ranges.append(None)
            prev = end
            continue
        chunk_end = end - 1 if is_string else end
        ranges.append((blob_ref + 8 + prev, blob_ref + 8 + chunk_end))
        prev = end
    return ranges


def _pre_cluster_string_or_binary_ranges(
    data: bytes, ref: int, file_size: int, *, is_string: bool,
    problems: list[Status] | None = None,
) -> list[tuple[int, int] | None] | None:
    """Mirrors _read_pre_cluster_string_or_binary's header-driven dispatch."""
    hdr = _parse_array_header(data, ref)
    if hdr is None:
        return None
    if not hdr["has_refs"]:
        return _array_string_short_ranges(ref, hdr)
    if hdr["context_flag"]:
        return _array_big_blobs_ranges(data, ref, hdr, file_size)
    return _pre_cluster_medium_string_or_binary_ranges(
        data, ref, file_size, is_string=is_string, problems=problems,
    )


def _pre_cluster_timestamp_column_ranges(
    data: bytes, col_ref: int, file_size: int,
    problems: list[Status] | None = None,
) -> list[list[tuple[int, int]] | None] | None:
    """Mirrors _decode_pre_cluster_timestamp_column: a table-wide 2-slot
    [m_seconds root, m_nanoseconds root] array, each side independently a
    full, possibly-multi-leaf B+-tree -- unlike the modern format's single-
    Cluster-leaf-bounded ArrayTimestamp cell."""
    hdr = _parse_array_header(data, col_ref)
    if hdr is None or not hdr["has_refs"] or hdr["Element count (size)"] != 2:
        return None
    eb = _elem_bytes(hdr)
    if eb < 1:
        return None
    secs_root = _read_ref(data, col_ref + 8, 0, eb)
    nanos_root = _read_ref(data, col_ref + 8, 1, eb)

    secs_ranges: list[tuple[int, int] | None] = []
    if secs_root > 0:
        for leaf_ref, _offset in (
            _walk_bplustree_leaves(data, secs_root, file_size, problems) or [(secs_root, 0)]
        ):
            leaf_ranges = _array_int_null_ranges(data, leaf_ref, file_size)
            if leaf_ranges is None:
                return None
            secs_ranges.extend(leaf_ranges)

    nanos_ranges: list[tuple[int, int] | None] = []
    if nanos_root > 0:
        for leaf_ref, _offset in (
            _walk_bplustree_leaves(data, nanos_root, file_size, problems) or [(nanos_root, 0)]
        ):
            leaf_ranges = _scalar_leaf_ranges(data, leaf_ref, file_size)
            if leaf_ranges is None:
                return None
            nanos_ranges.extend(leaf_ranges)

    result: list[list[tuple[int, int]] | None] = []
    for i, sr in enumerate(secs_ranges):
        if sr is None:
            result.append(None)
            continue
        row: list[tuple[int, int]] = [sr]
        if i < len(nanos_ranges) and nanos_ranges[i] is not None:
            row.append(nanos_ranges[i])  # type: ignore[arg-type]
        result.append(row)
    return result


def _pre_cluster_ref_column_ranges(
    data: bytes, col_ref: int, file_size: int,
    problems: list[Status] | None = None,
) -> list[tuple[int, int] | None] | None:
    """Coarse byte-provenance shared by old-format LinkList and Table
    (subtable) columns: both are a top-level B+-tree of per-row refs, each
    pointing at that row's own nested structure -- same "point at the
    target's own top array" treatment as _collection_column_ranges in the
    modern-path section above. A leaf whose width is 0 (Realm's all-zero
    compact encoding -- every ref in it is implicitly 0/empty, no payload
    bytes stored at all) contributes None for each of its rows.
    """
    leaves = _walk_bplustree_leaves(data, col_ref, file_size, problems)
    if not leaves:
        leaves = [(col_ref, 0)]
    ranges: list[tuple[int, int] | None] = []
    for leaf_ref, _offset in leaves:
        leaf_hdr = _parse_array_header(data, leaf_ref)
        if leaf_hdr is None or not leaf_hdr["has_refs"]:
            return None
        count = leaf_hdr["Element count (size)"]
        if leaf_hdr["width"] == 0:
            ranges.extend([None] * count)
            continue
        eb = _elem_bytes(leaf_hdr)
        if eb < 1:
            return None
        for i in range(count):
            row_ref = _read_ref(data, leaf_ref + 8, i, eb)
            ranges.append(
                _ref_target_extent(data, row_ref) if 0 < row_ref < file_size else None
            )
    return ranges


def _pre_cluster_string_enum_ranges(
    data: bytes, col_ref: int, file_size: int,
    problems: list[Status] | None = None,
) -> list[tuple[int, int] | None] | None:
    """Primary, unambiguous range only: the row's own index cell into the
    shared keys array. The string bytes that index resolves to are NOT
    this row's exclusive storage (other rows with the same enum value
    share them), so -- unlike Timestamp/Mixed's split values -- no second
    range is added here; that would misleadingly look like "this row's own
    bytes" when it is really shared, cross-row storage.
    """
    leaves = _walk_bplustree_leaves(data, col_ref, file_size, problems)
    if not leaves:
        leaves = [(col_ref, 0)]
    ranges: list[tuple[int, int] | None] = []
    for leaf_ref, _offset in leaves:
        leaf_hdr = _parse_array_header(data, leaf_ref)
        if leaf_hdr is not None and leaf_hdr["width"] == 0:
            ranges.extend([None] * leaf_hdr["Element count (size)"])
            continue
        leaf_ranges = _scalar_leaf_ranges(data, leaf_ref, file_size)
        if leaf_ranges is None:
            return None
        ranges.extend(leaf_ranges)
    return ranges


def _pre_cluster_mixed_column_ranges(
    data: bytes, col_ref: int, file_size: int,
    problems: list[Status] | None = None,
) -> list[list[tuple[int, int]] | None] | None:
    """Byte-provenance for an old-format Mixed column, mirroring
    _decode_pre_cluster_mixed_column's dispatch. Every row always gets its
    own m_data cell's range (one dedicated int64 slot per row regardless of
    type -- the pre-Cluster equivalent of modern Mixed's composite selector
    cell: inline for Int/IntNeg/Bool/Float/Double/DoubleNeg/OldDateTime,
    an index into a shared sub-column for String/Binary/Timestamp). For
    those indexed types, a second range covering the resolved shared
    payload is added when resolvable.
    """
    hdr = _parse_array_header(data, col_ref)
    if hdr is None or not hdr["has_refs"] or hdr["Element count (size)"] < 3:
        return None
    eb = _elem_bytes(hdr)
    if eb < 1:
        return None

    types_ref = _read_ref(data, col_ref + 8, 0, eb)
    data_ref = _read_ref(data, col_ref + 8, 1, eb)
    binary_ref = _read_ref(data, col_ref + 8, 2, eb)
    timestamp_ref = _read_ref(data, col_ref + 8, 3, eb) if hdr["Element count (size)"] > 3 else 0

    types = _walk_pre_cluster_int_column(data, types_ref, file_size, problems=problems)
    raw_data = _walk_pre_cluster_int_column(data, data_ref, file_size, problems=problems)
    data_ranges = _pre_cluster_scalar_column_ranges(data, data_ref, file_size, problems=problems)
    if types is None or raw_data is None or data_ranges is None:
        return None

    binary_ranges = (
        _pre_cluster_string_or_binary_ranges(
            data, binary_ref, file_size, is_string=False, problems=problems,
        )
        if binary_ref > 0 else None
    )
    timestamp_ranges = (
        _pre_cluster_timestamp_column_ranges(data, timestamp_ref, file_size, problems=problems)
        if timestamp_ref > 0 else None
    )

    results: list[list[tuple[int, int]] | None] = []
    for i, t in enumerate(types):
        dr = data_ranges[i] if i < len(data_ranges) else None
        raw_val = raw_data[i] if i < len(raw_data) else None
        if t is None or dr is None or raw_val is None:
            results.append(None)
            continue
        mixtype = int(t)
        row: list[tuple[int, int]] = [dr]
        raw_u64 = int(raw_val) & _U64_MASK
        value = raw_u64 >> 1

        if mixtype == 8 and timestamp_ranges is not None and value < len(timestamp_ranges):
            extra_ts = timestamp_ranges[value]
            if extra_ts:
                row.extend(extra_ts)
        elif mixtype in (2, 4) and binary_ranges is not None and value < len(binary_ranges):
            extra_bin = binary_ranges[value]
            if extra_bin is not None:
                row.append(extra_bin)
        results.append(row)
    return results


def _decode_pre_cluster_column_value_ranges(
    data: bytes,
    col_ref: int,
    file_size: int,
    col_info: dict[str, Any],
    problems: list[Status] | None = None,
) -> list[Any] | None:
    """Byte-provenance sibling of _decode_pre_cluster_column_values -- same
    dispatch, computed independently (see _decode_column_value_ranges, the
    modern-format equivalent, for the general design principle).
    """
    if col_ref <= 0 or col_ref >= file_size:
        return None
    type_code = col_info["type_code"]
    nullable = col_info["nullable"]

    if type_code == 8:  # Timestamp
        return _pre_cluster_timestamp_column_ranges(data, col_ref, file_size, problems=problems)
    if type_code in (13, 5):  # LinkList, Table (subtable)
        return _pre_cluster_ref_column_ranges(data, col_ref, file_size, problems=problems)
    if type_code == 3:  # StringEnum
        return _pre_cluster_string_enum_ranges(data, col_ref, file_size, problems=problems)
    if type_code == 6:  # Mixed
        return _pre_cluster_mixed_column_ranges(data, col_ref, file_size, problems=problems)

    leaves = _walk_bplustree_leaves(data, col_ref, file_size, problems)
    if not leaves:
        leaves = [(col_ref, 0)]

    ranges: list[Any] = []
    for leaf_ref, _offset in leaves:
        leaf_ranges: list[Any] | None
        if type_code in (0, 1, 7):  # int, bool, OldDateTime
            leaf_ranges = (
                _array_int_null_ranges(data, leaf_ref, file_size) if nullable
                else _scalar_leaf_ranges(data, leaf_ref, file_size)
            )
        elif type_code in (2, 4):  # string, binary
            leaf_ranges = _pre_cluster_string_or_binary_ranges(
                data, leaf_ref, file_size, is_string=(type_code == 2),
                problems=problems,
            )
        elif type_code in (9, 10):  # float, double
            leaf_ranges = _array_float_ranges(data, leaf_ref, file_size)
        elif type_code == 12:  # Link
            leaf_ranges = _scalar_leaf_ranges(data, leaf_ref, file_size)
        else:
            return None
        if leaf_ranges is None:
            return None
        ranges.extend(leaf_ranges)
    return ranges


def _decode_pre_cluster_column_values(
    data: bytes,
    col_ref: int,
    file_size: int,
    col_info: dict[str, Any],
    problems: list[Status] | None = None,
) -> list[Any] | None:
    """Decode one old-format column's full value list, dispatched purely
    from its Spec-declared old ColumnType (never guessed from shape). The
    per-type leaf primitives are the same ones already used for modern
    columns -- only the top-level walk (_walk_bplustree_leaves, confirmed
    against bptree.hpp @ v5.23.9 to share the modern BPlusTree<T>'s
    inner-node layout) and the dispatch table are new for this era.

    Every old ColumnType is dispatched here now; a genuinely undecodable
    per-cell value (e.g. a Mixed cell holding a nested subtable) still
    returns an explicit marker rather than silently wrong data -- see
    _decode_pre_cluster_mixed_column. BackLink columns are hidden entirely
    by the caller (_extract_pre_cluster_table_data), not dispatched here.
    """
    if col_ref <= 0 or col_ref >= file_size:
        return None
    type_code = col_info["type_code"]
    nullable = col_info["nullable"]

    if type_code == 8:  # Timestamp
        return _decode_pre_cluster_timestamp_column(data, col_ref, file_size, problems=problems)
    if type_code == 13:  # LinkList
        return _decode_pre_cluster_linklist_column(data, col_ref, file_size, problems=problems)
    if type_code == 5:  # Table (subtable)
        return _decode_pre_cluster_table_column(
            data, col_ref, file_size, col_info.get("subtable_spec_ref"), problems=problems,
        )
    if type_code == 3:  # StringEnum
        return _decode_pre_cluster_string_enum_column(
            data, col_ref, col_info.get("enum_keys_ref"), file_size, problems=problems,
        )
    if type_code == 6:  # Mixed
        return _decode_pre_cluster_mixed_column(data, col_ref, file_size, problems=problems)

    leaves = _walk_bplustree_leaves(data, col_ref, file_size, problems)
    if not leaves:
        leaves = [(col_ref, 0)]

    values: list[Any] = []
    for leaf_ref, _offset in leaves:
        leaf_vals: list[Any] | None
        if type_code in (0, 1, 7):  # int, bool, OldDateTime
            # table.cpp @ v5.23.9 stores all three as IntNullColumn when
            # nullable (slot 0 = null marker) and IntegerColumn otherwise.
            leaf_vals = (
                _read_array_int_null(data, leaf_ref, file_size) if nullable
                else _read_scalar_leaf(data, leaf_ref, file_size)
            )
            if type_code == 1 and leaf_vals is not None:
                leaf_vals = [None if v is None else bool(v) for v in leaf_vals]
            elif type_code == 7 and leaf_vals is not None:  # epoch seconds
                leaf_vals = [
                    None if v is None else _decode_timestamp(int(v)) for v in leaf_vals
                ]
        elif type_code in (2, 4):  # string, binary
            leaf_vals = _read_pre_cluster_string_or_binary(
                data, leaf_ref, file_size, is_string=(type_code == 2), nullable=nullable,
                problems=problems,
            )
        elif type_code in (9, 10):  # float, double
            leaf_vals = _read_array_float(data, leaf_ref, file_size)
        elif type_code == 12:  # Link -- LinkColumn::get_link (column_link.hpp):
            # raw 0 = null, raw N (N>0) = target row index N-1.
            leaf_vals = _read_scalar_leaf(data, leaf_ref, file_size)
            if leaf_vals is not None:
                leaf_vals = [
                    None if v is None or v == 0 else int(v) - 1 for v in leaf_vals
                ]
        else:
            return None  # not yet implemented -- see docstring
        if leaf_vals is None:
            return None
        values.extend(leaf_vals)
    return values


def _extract_pre_cluster_table_data(
    data: bytes, table_ref: int, table_name: str, file_size: int, schema: list[str | None],
) -> tuple[dict[str, Any] | None, Status | None]:
    """Decode one pre-Cluster Table (table.hpp @ v5.23.9: m_top slot 0 =
    spec ref, slot 1 = columns ref). Row count is taken from the first
    successfully-decoded column's value count (every column in a
    well-formed old Table has exactly one entry per row); a table with no
    decodable columns returns a 0-row result rather than None, so it is
    still listed rather than silently dropped.

    Returns (table, reason) -- reason is None on success, otherwise a
    Status naming the exact structural check that failed (never just
    "could not be decoded"), so the caller can
    surface *why*, not only *that* this table didn't decode
    (feedback_explicit_unsupported_marking).
    """
    t_hdr = _parse_array_header(data, table_ref)
    if t_hdr is None or not t_hdr["has_refs"] or t_hdr["Element count (size)"] < 2:
        return None, Status("table_top_no_spec_slots")
    t_eb = _elem_bytes(t_hdr)
    if t_eb < 1:
        return None, Status("table_top_zero_width")

    spec_ref = _read_ref(data, table_ref + 8, 0, t_eb)
    columns_ref = _read_ref(data, table_ref + 8, 1, t_eb)
    if spec_ref <= 0 or spec_ref >= file_size:
        return None, Status("spec_ref_invalid")

    spec_columns = _extract_pre_cluster_spec(data, spec_ref, file_size)
    if not spec_columns:
        return None, Status("spec_no_columns")
    col_refs = (
        _resolve_pre_cluster_column_refs(data, columns_ref, spec_columns, file_size)
        if 0 < columns_ref < file_size else {}
    )

    columns: dict[int, list[Any]] = {}
    problems: list[Status] = []
    # Byte-provenance sibling of `columns`, same shape/alignment -- computed
    # independently via _decode_pre_cluster_column_value_ranges so a bug
    # there can never corrupt the actual decoded values above it (see the
    # modern-path _extract_table_data's identical comment).
    byte_ranges: dict[int, list[Any]] = {}
    column_names: list[str] = []
    column_types: list[str] = []
    unsupported_columns: list[str] = []
    row_count = 0
    row_count_known = False

    # BackLink columns are auto-generated reverse-link bookkeeping, not user
    # data -- hidden from the visible column list here too (matching the
    # modern path's _HIDDEN_COL_TYPES), but still kept in spec_columns above
    # for _resolve_pre_cluster_column_refs's slot-position math, which needs
    # every Spec entry in order to stay aligned with the real m_columns array.
    visible_cols = [col for col in spec_columns if col["type_code"] != 14]

    for user_idx, col in enumerate(visible_cols):
        column_names.append(col["name"])
        column_types.append(_PRE_CLUSTER_COL_TYPES.get(col["type_code"], f"type_{col['type_code']}"))
        col_ref = col_refs.get(col["col_index"], 0)
        values = _decode_pre_cluster_column_values(
            data, col_ref, file_size, col, problems=problems,
        )
        if values is None:
            # Type not yet implemented, or genuinely undecodable -- flagged
            # explicitly below rather than shown as a silent empty column.
            unsupported_columns.append(col["name"])
        columns[user_idx] = values if values is not None else []

        ranges = _decode_pre_cluster_column_value_ranges(
            data, col_ref, file_size, col, problems=problems,
        )
        target_len = len(columns[user_idx])
        if ranges is None:
            ranges = [None] * target_len
        elif len(ranges) < target_len:
            ranges = ranges + [None] * (target_len - len(ranges))
        elif len(ranges) > target_len:
            ranges = ranges[:target_len]
        byte_ranges[user_idx] = ranges

        if values is not None and not row_count_known:
            row_count = len(values)
            row_count_known = True

    # Undecoded columns still get one marker per row once the row count is
    # known from a sibling column -- a visible "<unsupported...>" placeholder
    # (same pattern as _read_array_mixed's own marker for a data_type it
    # doesn't recognise), not None, so it can't be mistaken for real NULL data.
    if row_count_known:
        for user_idx, col in enumerate(visible_cols):
            if col["name"] in unsupported_columns:
                type_name = _PRE_CLUSTER_COL_TYPES.get(col["type_code"], f"type_{col['type_code']}")
                columns[user_idx] = [f"<unsupported: {type_name}>"] * row_count
                byte_ranges[user_idx] = [None] * row_count

    column_target_tables: list[str | None] = []
    for col in visible_cols:
        tt_idx = col.get("target_table_index")
        column_target_tables.append(
            schema[tt_idx] if tt_idx is not None and 0 <= tt_idx < len(schema) else None
        )

    return {
        "name": table_name,
        "row_count": row_count,
        "row_count_estimated": not row_count_known,
        "columns": columns,
        "byte_ranges": byte_ranges,
        "column_names": column_names,
        "column_types": column_types,
        "column_target_tables": column_target_tables,
        "unsupported_columns": unsupported_columns,
        "obj_keys": list(range(row_count)),
        "statuses": _dedupe_statuses(problems),
    }, None


def _extract_pre_cluster_tables_data(
    data: bytes, root_offset: int, schema: list[str | None], file_size: int,
) -> tuple[list[dict[str, Any]], list[Status] | None]:
    """Pre-Cluster equivalent of _extract_table_data: same Group -> tables
    array walk (root_offset -> child[1], stable across all file-format
    versions -- group.hpp s_table_refs_ndx=1 predates even the earliest
    documented format changes), but dispatches each table through
    _extract_pre_cluster_table_data instead of the Cluster-based path.

    Returns (tables, reason) -- reason is None only when every table in
    *schema* decoded; otherwise a list of Statuses, one "class_name:
    specific cause" per failed table, so the caller can show the parser's
    own concrete diagnosis instead of a generic "could not be decoded"
    (feedback_explicit_unsupported_marking) -- e.g. a Group top array with
    no table-refs slot at all (root_hdr["Element count (size)"] < 2) is a
    structurally different, more specific problem than one single table's
    Spec being unreadable, and both should say so distinctly.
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
        table, reason = _extract_pre_cluster_table_data(data, table_ref, table_name, file_size, schema)
        if table is not None:
            tables.append(table)
        else:
            failures.append(_table_failed(table_name, reason))

    classes = sum(1 for name in schema if name is not None)
    if num_tables == 0 and classes:
        # Class names resolved from Group.m_table_names, but the table-refs
        # array itself is empty -- a real mismatch, not "nothing to report".
        return [], [Status("table_refs_empty", {"classes": classes})]
    return tables, (failures or None)


def describe_pre_cluster_column_type(col: dict[str, Any]) -> str:
    """Human-readable type string for one extract_pre_cluster_spec() entry."""
    name = _PRE_CLUSTER_COL_TYPES.get(col["type_code"], f"type_{col['type_code']}")
    flags = [
        flag for cond, flag in (
            (col.get("nullable"), "nullable"),
            (col.get("indexed"), "indexed"),
        ) if cond
    ]
    return f"{name} ({', '.join(flags)})" if flags else name
