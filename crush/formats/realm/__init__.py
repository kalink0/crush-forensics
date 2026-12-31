# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Realm database parser — header + array structure decoding.

Column value decoding is dispatched deterministically from each column's
declared type/nullable/collection flags, read directly off its ColKey
(spec child[5], the colkeys array) — not inferred by trying multiple
candidate shapes and seeing which one "looks right". The on-disk formats
implemented here (Cluster/ClusterTree, ArrayIntNull, ArrayBool[Null],
ArrayString/ArrayBinary in all three sub-formats, ArrayTimestamp,
ArrayFixedBytes, ArrayDecimal128, ArrayKey, BasicArray<float/double>) are
taken from the Realm Core C++ source (github.com/realm/realm-core,
Apache-2.0): spec.hpp, keys.hpp, column_type.hpp, cluster.hpp/.cpp,
cluster_tree.cpp, array_integer.hpp, array_bool.hpp, array_string*.hpp,
array_blobs_*.hpp, array_timestamp.hpp/.cpp, array_fixed_bytes.hpp,
array_decimal128.hpp, array_key.hpp, array_basic*.hpp,
column_type_traits.hpp, bplustree.hpp/.cpp, collection_parent.hpp,
list.hpp, lnklst.hpp, array_typed_link.hpp, array_mixed.hpp/.cpp,
data_type.hpp, dictionary.hpp/.cpp. File-relative citations are in each
function's docstring.

List and Set columns (including LinkList — Realm's on-disk type code 13,
a pre-Collections marker that predates the modern ColumnType enum but
still appears in real colkeys) are decoded by walking each row's own
BPlusTree<T> (a differently-laid-out inner node than ClusterNodeInner —
see _walk_bplustree_leaves) and reusing the same per-type leaf decoders
as regular columns.

Mixed and TypedLink are decoded too (_read_array_mixed,
_read_array_typed_link), including as a List/Set element type. A Mixed
value that itself holds a nested List/Set/Dictionary is also expanded,
not shown as a placeholder (array_mixed.hpp's m_refs slot, DataType
type_List=19/type_Set=20/type_Dictionary=21 — see _read_array_mixed,
_read_collection_at_ref, _read_dictionary_at_ref), recursing back into
this same dispatch with a depth cap (_MIXED_MAX_NEST_DEPTH) against a
corrupt/malicious reference chain. Only a data_type this dispatch
genuinely doesn't recognise (e.g. Geospatial, which turns out to have no
case in array_mixed.cpp's store() at all) falls through to a clearly
labelled "<mixed: unsupported type_N>" marker — never silently.

Dictionary<K,Mixed> columns (_read_dictionary_column) are decoded too: a
per-row 2-slot "dictionary top" array whose slot 0/1 are BPlusTree roots
for keys and values respectively, paired by identical index position
(dictionary.cpp); the key's declared type is read from the spec's
m_types array rather than the colkey (spec.hpp/.cpp
get_dictionary_key_type — see _extract_column_info) for a top-level
Dictionary column, or hardcoded to String for a Dictionary nested inside
a Mixed value (dictionary.cpp's ref-only constructor initializes
`m_key_type(type_String)` unconditionally — there is no Spec column to
consult in that case).

None of the above has a confirming real-world sample in this project's
test data (only hand-built synthetic fixtures matching the on-disk
format spec) — everything is dispatched from the declared type either
way, never guessed from shape, but "spec-derived" and "cross-checked
against a real Realm-produced file" are different claims. Where a
detail could not be pinned down by the C++ source itself, the exact gap
is documented at the point it was needed (e.g. _decode_bid's caveat
about its own BID-decode arithmetic, not about Realm's file layout).
"""
from __future__ import annotations

from typing import Any

from .array import _elem_bytes, _parse_array_header, _read_ref, _walk_bplustree_leaves
from .cluster import _read_cluster_key_info, _walk_cluster_leaves
from .crypto import KEY_SIZE_BYTES, RealmKeyError, decrypt_realm, parse_hex_key
from .freelist import _extract_free_list
from .group import (
    _extract_column_info,
    _extract_column_names,
    _extract_root_children,
    _extract_schema,
    describe_column_type,
)
from .header import (
    _HEADER_SIZE,
    _MIN_CLUSTER_FORMAT_VERSION,
    _MNEMONIC,
    _parse_realm_header,
    _resolve_streaming_form,
)
from .pre_cluster import (
    _extract_pre_cluster_spec,
    _resolve_pre_cluster_column_refs,
    describe_pre_cluster_column_type,
)
from .reader import RealmResult, read_realm
from .status import Status

__all__ = [
    "KEY_SIZE_BYTES",
    "REALM_HEADER_SIZE",
    "REALM_MIN_CLUSTER_FORMAT_VERSION",
    "REALM_MNEMONIC",
    "RealmKeyError",
    "RealmResult",
    "Status",
    "array_elem_bytes",
    "decrypt_realm",
    "describe_column_type",
    "describe_pre_cluster_column_type",
    "extract_column_info",
    "extract_column_names",
    "extract_free_list",
    "extract_pre_cluster_spec",
    "extract_root_children",
    "extract_schema",
    "parse_array_header",
    "parse_hex_key",
    "parse_realm_header",
    "read_array_ref",
    "read_cluster_key_info",
    "read_realm",
    "resolve_pre_cluster_column_refs",
    "resolve_streaming_form",
    "walk_bplustree_leaves",
    "walk_cluster_leaves",
]


# ---------------------------------------------------------------------------
# Public structural-introspection API for crush/core/realm_structure.py's
# File Structure tab. Thin, additive wrappers around this module's private
# array/ref-graph primitives -- never used for row/value decoding, only for
# walking the raw on-disk array graph -- so that module has a small,
# explicit surface instead of reaching into underscored internals, matching
# sqlite_structure.py's own public imports from sqlite_wal.py.
# ---------------------------------------------------------------------------

REALM_HEADER_SIZE = _HEADER_SIZE
REALM_MIN_CLUSTER_FORMAT_VERSION = _MIN_CLUSTER_FORMAT_VERSION
# The header's mnemonic, at bytes 16..20.
REALM_MNEMONIC = _MNEMONIC


def parse_realm_header(data: bytes) -> dict[str, Any] | None:
    return _parse_realm_header(data)


def resolve_streaming_form(data: bytes, top_ref0: int, active_idx: int) -> dict[str, Any] | None:
    return _resolve_streaming_form(data, top_ref0, active_idx)


def parse_array_header(data: bytes, offset: int = 0) -> dict[str, Any] | None:
    return _parse_array_header(data, offset)


def array_elem_bytes(arr_hdr: dict[str, Any]) -> int:
    return _elem_bytes(arr_hdr)


def read_array_ref(data: bytes, payload_start: int, index: int, elem_bytes: int) -> int:
    return _read_ref(data, payload_start, index, elem_bytes)


def extract_free_list(
    data: bytes, root_offset: int, file_size: int
) -> tuple[list[dict[str, Any]], list[Status]]:
    return _extract_free_list(data, root_offset, file_size)


def extract_root_children(data: bytes, root_offset: int, file_size: int) -> list[dict[str, Any]]:
    return _extract_root_children(data, root_offset, file_size)


def extract_schema(data: bytes, root_offset: int, file_size: int) -> list[str | None]:
    return _extract_schema(data, root_offset, file_size)


def extract_column_names(data: bytes, table_ref: int, table_eb: int, file_size: int) -> list[str]:
    return _extract_column_names(data, table_ref, table_eb, file_size)


def extract_column_info(
    data: bytes, table_ref: int, table_eb: int, file_size: int
) -> list[dict[str, Any]] | None:
    return _extract_column_info(data, table_ref, table_eb, file_size)


def walk_cluster_leaves(
    data: bytes, root_ref: int, file_size: int, problems: list[Status] | None = None,
) -> list[tuple[int, int | None]]:
    return _walk_cluster_leaves(data, root_ref, file_size, problems)


def walk_bplustree_leaves(
    data: bytes, root_ref: int, file_size: int, problems: list[Status] | None = None,
) -> list[tuple[int, int | None]]:
    return _walk_bplustree_leaves(data, root_ref, file_size, problems)


def extract_pre_cluster_spec(
    data: bytes, spec_ref: int, file_size: int
) -> list[dict[str, Any]] | None:
    return _extract_pre_cluster_spec(data, spec_ref, file_size)


def resolve_pre_cluster_column_refs(
    data: bytes, columns_ref: int, spec_columns: list[dict[str, Any]], file_size: int
) -> dict[int, int]:
    return _resolve_pre_cluster_column_refs(data, columns_ref, spec_columns, file_size)


def read_cluster_key_info(
    data: bytes, cluster_ref: int, cluster_eb: int, file_size: int
) -> tuple[int | None, list[int | None] | None]:
    return _read_cluster_key_info(data, cluster_ref, cluster_eb, file_size)
