# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""The Group top array, the table names (schema), per-table column names
and declared column types, and the table-key map for Link targets."""
from __future__ import annotations

from typing import Any

from .array import _elem_bytes, _parse_array_header, _read_ref, _read_scalar_leaf
from .leaf import _read_array_string_or_binary


# Realm ColumnType codes stored in the low 6 bits of each ColKey (keys.hpp
# ColKey::get_type, column_type.hpp ColumnType::Type).
_REALM_COL_TYPES: dict[int, str] = {
    0: "int",
    1: "bool",
    2: "string",
    4: "data",
    6: "mixed",
    8: "date",
    9: "float",
    10: "double",
    11: "decimal128",
    12: "link",
    13: "linklist",
    14: "backlink",
    15: "objectId",
    16: "typedlink",
    17: "uuid",
}

# Column types that are hidden (no user-visible name) and must be skipped.
# BackLink columns exist only as the reverse side of a Link and are not
# part of Table's public column set (mirrors Spec::get_public_column_count).
_HIDDEN_COL_TYPES: frozenset[int] = frozenset({14})  # BackLink

# ColumnAttr bits packed into ColKey bits [22:30) (column_type.hpp).
_COL_ATTR_NULLABLE = 0x10
_COL_ATTR_LIST = 0x20
_COL_ATTR_DICTIONARY = 0x40
_COL_ATTR_SET = 0x80


def _extract_root_children(
    data: bytes, root_offset: int, file_size: int
) -> list[dict[str, Any]]:
    """Return the child entries of a root Reference Array.

    For each of the N references stored in the root array, returns a dict with
    the child's file offset and its decoded array header (if readable).
    """
    root_hdr = _parse_array_header(data, root_offset)
    if root_hdr is None or not root_hdr["has_refs"]:
        return []

    ref_elem_bytes = _elem_bytes(root_hdr)
    if ref_elem_bytes < 1:
        return []

    size = root_hdr["Element count (size)"]
    payload_start = root_offset + 8
    children: list[dict[str, Any]] = []
    for i in range(size):
        offset = _read_ref(data, payload_start, i, ref_elem_bytes)
        child: dict[str, Any] = {"index": i, "offset": offset}
        if 0 < offset < file_size:
            child["array_header"] = _parse_array_header(data, offset)
        else:
            child["array_header"] = None
        children.append(child)
    return children


def _read_table_slots(data: bytes, root_offset: int, file_size: int) -> list[int]:
    """The raw entries of the Group's table array (m_tables, group.hpp:
    child[1] of the Group top array): a table's ref, or a tagged value
    (low bit set) for a removed table. Empty when the array doesn't read."""
    root_hdr = _parse_array_header(data, root_offset)
    if root_hdr is None or not root_hdr["has_refs"] or root_hdr["Element count (size)"] < 2:
        return []
    root_eb = _elem_bytes(root_hdr)
    if root_eb < 1:
        return []
    tables_off = _read_ref(data, root_offset + 8, 1, root_eb)
    if tables_off <= 0 or tables_off >= file_size:
        return []
    t_hdr = _parse_array_header(data, tables_off)
    if t_hdr is None or not t_hdr["has_refs"]:
        return []
    t_eb = _elem_bytes(t_hdr)
    return [_read_ref(data, tables_off + 8, i, t_eb) for i in range(t_hdr["Element count (size)"])]


def _extract_removed_tables(
    data: bytes, root_offset: int, file_size: int,
) -> list[dict[str, int]]:
    """The slots of removed tables: ``{"slot", "tag"}`` per m_tables entry
    that holds a tagged value instead of a ref. Group::remove_table
    (group.cpp, Cluster layout) keeps the slot so TableKeys stay stable: it
    stores the tag for the slot's next table (the removed table's tag + 1)
    and sets the slot's name to null. Pre-Cluster Realm Core (v5.23.9)
    erases both entries instead, so no slot stays there."""
    return [
        {"slot": i, "tag": value >> 1}
        for i, value in enumerate(_read_table_slots(data, root_offset, file_size))
        if value > 0 and value & 1
    ]


def _extract_schema(data: bytes, root_offset: int, file_size: int) -> list[str | None]:
    """Extract class/table names from the Group's table-names array
    (m_table_names, group.hpp: child[0] of the Group top array).

    B+ tree path: root_offset → Group top Reference Array → child[0] →
    m_table_names array.

    One entry per table slot, in slot order, so position N pairs with
    table ref N: None for a removed table's slot (_extract_removed_tables),
    ``table[N]`` for a table whose name is empty or not in the file.

    m_table_names is `ArrayStringShort`-only in current realm-core (format
    10+), but pre-rewrite realm-core (format 9 and earlier) declares it as
    the full polymorphic `ArrayString`, which can also use the
    SmallBlobs/BigBlobs on-disk forms. Dispatching through
    _read_array_string_or_binary (the same decoder used for real
    String/Binary columns) handles all three forms instead of assuming the
    inline one — see issue #55.
    """
    root_hdr = _parse_array_header(data, root_offset)
    if root_hdr is None or not root_hdr["has_refs"]:
        return []

    ref_elem_bytes = _elem_bytes(root_hdr)
    if ref_elem_bytes < 1:
        return []

    payload_start = root_offset + 8
    schema_offset = _read_ref(data, payload_start, 0, ref_elem_bytes)
    if schema_offset <= 0 or schema_offset >= file_size:
        return []

    raw_names = _read_array_string_or_binary(
        data, schema_offset, file_size, is_string=True, nullable=False
    )
    if not raw_names:
        return []
    removed = {r["slot"] for r in _extract_removed_tables(data, root_offset, file_size)}
    names: list[str | None] = []
    for i in range(max(len(raw_names), max(removed, default=-1) + 1)):
        if i in removed:
            names.append(None)
            continue
        name = _name_text(raw_names[i]) if i < len(raw_names) else None
        names.append(name if isinstance(name, str) and name else f"table[{i}]")
    return names


def _name_text(name: Any) -> Any:
    """A table or column name as text: a name that isn't valid UTF-8 (the
    String reader gives its bytes) is decoded with U+FFFD for the invalid
    bytes, since a name has to be text."""
    if isinstance(name, (bytes, bytearray)):
        return bytes(name).decode("utf-8", errors="replace")
    return name


# ---------------------------------------------------------------------------
# Spec / column metadata
# ---------------------------------------------------------------------------

def _extract_column_names(
    data: bytes,
    table_ref: int,
    table_eb: int,
    file_size: int,
) -> list[str]:
    """Read public column names from the spec at child[0] of the table node.

    Path: table_ref → child[0] (spec) → child[1] (names array).
    The names array holds one entry per *public* column only (spec.hpp
    s_names_ndx=1; Spec::insert_column adds no name for a BackLink column).
    It is an ArrayStringShort (spec.hpp m_names; names are at most
    Table::max_column_name_length = 63 bytes), read with the same reader as
    the table names, so a name keeps its stored bytes as UTF-8 text (U+FFFD
    for bytes that aren't valid UTF-8, see _name_text). An empty name, or
    one the file ends inside, is ``col_N``.
    Returns an empty list on any failure.
    """
    spec_ref = _read_ref(data, table_ref + 8, 0, table_eb)
    if spec_ref <= 0 or spec_ref >= file_size:
        return []
    spec_hdr = _parse_array_header(data, spec_ref)
    if spec_hdr is None or not spec_hdr["has_refs"] or spec_hdr["Element count (size)"] < 2:
        return []
    spec_eb = _elem_bytes(spec_hdr)
    if spec_eb < 1:
        return []

    names_ref = _read_ref(data, spec_ref + 8, 1, spec_eb)
    if names_ref <= 0 or names_ref >= file_size:
        return []
    raw_names = _read_array_string_or_binary(
        data, names_ref, file_size, is_string=True, nullable=False
    )
    if not raw_names:
        return []
    names: list[str] = []
    for i, raw in enumerate(raw_names):
        name = _name_text(raw)
        names.append(name if isinstance(name, str) and name else f"col_{i}")
    return names


def _extract_column_info(
    data: bytes,
    table_ref: int,
    table_eb: int,
    file_size: int,
) -> list[dict[str, Any]] | None:
    """Build the per-user-column decode plan directly from the colkeys array
    (spec child[5]) — the single source of truth for column dispatch.

    Each 64-bit ColKey packs index[0:16) | type[16:22) | attrs[22:30) |
    tag[30:62) (keys.hpp ColKey::get_index/get_type/get_attrs). attrs bit
    0x10=nullable, 0x20=list, 0x40=dictionary, 0x80=set (column_type.hpp
    ColumnAttr). This replaces separately reading and cross-referencing the
    spec's type-code array — the type is already embedded in the colkey.

    For Dictionary columns, the *key* type isn't in the colkey at all —
    it's packed into the upper 16 bits of the matching entry in the spec's
    m_types array (spec child[0]), one entry per column in the same full
    index space as colkeys (including hidden BackLink columns), set by
    Spec::set_dictionary_key_type / read by Spec::get_dictionary_key_type
    (spec.hpp/.cpp): `(type & 0xFFFF) + (int64_t(key_type) << 16)`.
    DataType and ColumnType share the same integer values for the basic
    scalar types (data_type.hpp: "Value assignments must be kept in sync
    with column_type.h"), so the extracted key type can be dispatched with
    the same type_code machinery used for regular columns.

    Hidden BackLink columns (type 14) are skipped, matching the public
    column order used by _extract_column_names. Returns None on failure.
    """
    spec_ref = _read_ref(data, table_ref + 8, 0, table_eb)
    if spec_ref <= 0 or spec_ref >= file_size:
        return None
    spec_hdr = _parse_array_header(data, spec_ref)
    if spec_hdr is None or not spec_hdr["has_refs"] or spec_hdr["Element count (size)"] < 6:
        return None
    spec_eb = _elem_bytes(spec_hdr)
    if spec_eb < 1:
        return None

    colkeys_ref = _read_ref(data, spec_ref + 8, 5, spec_eb)
    if colkeys_ref <= 0 or colkeys_ref >= file_size:
        return None
    colkeys = _read_scalar_leaf(data, colkeys_ref, file_size)
    if not colkeys:
        return None

    types_ref = _read_ref(data, spec_ref + 8, 0, spec_eb)
    raw_types = _read_scalar_leaf(data, types_ref, file_size) if 0 < types_ref < file_size else None

    infos: list[dict[str, Any]] = []
    user_col_idx = 0
    for spec_idx, colkey in enumerate(colkeys):
        if colkey is None:
            continue
        colkey = int(colkey)
        type_code = (colkey >> 16) & 0x3F
        if type_code in _HIDDEN_COL_TYPES:
            continue
        attrs = (colkey >> 22) & 0xFF
        is_dictionary = bool(attrs & _COL_ATTR_DICTIONARY)
        dictionary_key_type = None
        if is_dictionary and raw_types and spec_idx < len(raw_types):
            raw_type_val = raw_types[spec_idx]
            if raw_type_val is not None:
                dictionary_key_type = (int(raw_type_val) >> 16) & 0xFFFF
        infos.append({
            "user_col_idx": user_col_idx,
            "col_index": colkey & 0xFFFF,
            "cluster_idx": (colkey & 0xFFFF) + 1,
            "type_code": type_code,
            "nullable": bool(attrs & _COL_ATTR_NULLABLE),
            "is_list": bool(attrs & _COL_ATTR_LIST),
            "is_dictionary": is_dictionary,
            "is_set": bool(attrs & _COL_ATTR_SET),
            "dictionary_key_type": dictionary_key_type,
        })
        user_col_idx += 1
    return infos if infos else None


# TableKey::null_value (keys.hpp) — "no opposite table" sentinel.
_TABLE_KEY_NULL = 0x7FFFFFFF


def _read_table_own_key(
    data: bytes, table_ref: int, table_eb: int, file_size: int,
) -> int | None:
    """Read a table's own TableKey (table.hpp top_position_for_key=3, a
    tagged RefOrTagged value — Table::get_key_direct)."""
    raw = _read_ref(data, table_ref + 8, 3, table_eb)
    if raw < 0 or not (raw & 1):
        return None
    return raw >> 1


def _build_table_key_map(
    data: bytes, root_offset: int, schema: list[str | None], file_size: int,
) -> dict[int, str]:
    """Map each table's own TableKey to its schema name, so Link/LinkList
    columns can resolve which table they point to (table.hpp
    top_position_for_key / top_position_for_opposite_table — see
    _read_opposite_table_keys). TableKeys are stable identifiers assigned
    at table-creation time, not necessarily the same as the physical
    index into the Group's table-refs array, so this mapping is required
    rather than assuming table_key == schema index.
    """
    root_hdr = _parse_array_header(data, root_offset)
    if root_hdr is None or not root_hdr["has_refs"]:
        return {}
    root_eb = _elem_bytes(root_hdr)
    if root_eb < 1:
        return {}
    table_refs_off = _read_ref(data, root_offset + 8, 1, root_eb)
    if table_refs_off <= 0 or table_refs_off >= file_size:
        return {}
    tr_hdr = _parse_array_header(data, table_refs_off)
    if tr_hdr is None or not tr_hdr["has_refs"]:
        return {}
    tr_eb = _elem_bytes(tr_hdr)
    num_tables = tr_hdr["Element count (size)"]

    mapping: dict[int, str] = {}
    for t_idx in range(num_tables):
        name = schema[t_idx] if t_idx < len(schema) else f"table[{t_idx}]"
        if name is None:
            continue  # removed table: the slot holds a tag, not a ref
        table_ref = _read_ref(data, table_refs_off + 8, t_idx, tr_eb)
        if table_ref <= 0 or table_ref >= file_size:
            continue
        t_hdr = _parse_array_header(data, table_ref)
        if t_hdr is None or not t_hdr["has_refs"] or t_hdr["Element count (size)"] < 4:
            continue
        t_eb = _elem_bytes(t_hdr)
        table_key = _read_table_own_key(data, table_ref, t_eb, file_size)
        if table_key is not None:
            mapping[table_key] = name
    return mapping


def _read_opposite_table_keys(
    data: bytes, table_ref: int, table_eb: int, file_size: int,
) -> list[int | bool | None] | None:
    """Read table.hpp's m_opposite_table array (top_position_for_opposite_table
    = 7): one raw TableKey per column, in the same full index space as the
    colkeys/types/attrs arrays (including hidden BackLink columns) — used
    to resolve a Link/LinkList column's target table
    (Table::get_opposite_table_key)."""
    ref = _read_ref(data, table_ref + 8, 7, table_eb)
    if ref <= 0 or ref >= file_size:
        return None
    hdr = _parse_array_header(data, ref)
    if hdr is None or hdr["has_refs"]:
        return None
    return _read_scalar_leaf(data, ref, file_size)


def describe_column_type(info: dict[str, Any]) -> str:
    """Human-readable type string for one extract_column_info() entry, e.g.
    "string (nullable)" or "int (list)" -- same vocabulary as the Schema tab."""
    name = _REALM_COL_TYPES.get(info["type_code"], f"type_{info['type_code']}")
    flags = [
        flag for cond, flag in (
            (info.get("nullable"), "nullable"),
            (info.get("is_list"), "list"),
            (info.get("is_dictionary"), "dictionary"),
            (info.get("is_set"), "set"),
        ) if cond
    ]
    return f"{name} ({', '.join(flags)})" if flags else name
