# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""SQLite decoder: records, b-tree pages, the page -> table map, record
layouts from the declared schema, WAL frames and the WAL-index, earlier
database states and byte ranges of a row -- see README.md. Stdlib only."""
from __future__ import annotations

from .btree import build_page_table_map, walk_btree
from .layout import (
    PAGE_EMPTY,
    PAGE_INDEX_NOT_TABLE,
    PAGE_NO_RECORDS,
    DecodedRow,
    ListedCell,
    TableRecordLayout,
    decode_table_page,
    list_page_cells,
    placement_issue,
    read_table_layouts,
    record_field_names,
    record_to_columns,
    rows_not_mapped_issue,
    without_rowid_tables,
)
from .locate import (
    CellRanges,
    column_ranges_from_layout,
    locate_cell,
    locate_offset,
    page_accessors,
    row_ranges_from_layout,
)
from .page import (
    PAGE_TYPE_INDEX_INTERIOR,
    PAGE_TYPE_INDEX_LEAF,
    PAGE_TYPE_TABLE_INTERIOR,
    PAGE_TYPE_TABLE_LEAF,
    RowByteLayout,
    get_btree_page_type,
    get_page_type,
    parse_index_page,
    parse_table_leaf_page,
)
from .states import DbState, WalStates, page_tables_of_state, wal_frame_tables
from .status import Status
from .wal import (
    WalCheckpoint,
    build_wal_page_index,
    build_wal_page_overlay,
    classify_wal_frames,
    read_wal_index,
    wal_log_end,
)

__all__ = [
    "PAGE_EMPTY",
    "PAGE_INDEX_NOT_TABLE",
    "PAGE_NO_RECORDS",
    "PAGE_TYPE_INDEX_INTERIOR",
    "PAGE_TYPE_INDEX_LEAF",
    "PAGE_TYPE_TABLE_INTERIOR",
    "PAGE_TYPE_TABLE_LEAF",
    "CellRanges",
    "DbState",
    "DecodedRow",
    "ListedCell",
    "RowByteLayout",
    "Status",
    "TableRecordLayout",
    "WalCheckpoint",
    "WalStates",
    "build_page_table_map",
    "build_wal_page_index",
    "build_wal_page_overlay",
    "classify_wal_frames",
    "column_ranges_from_layout",
    "decode_table_page",
    "get_btree_page_type",
    "get_page_type",
    "list_page_cells",
    "locate_cell",
    "locate_offset",
    "page_accessors",
    "page_tables_of_state",
    "parse_index_page",
    "parse_table_leaf_page",
    "placement_issue",
    "read_table_layouts",
    "read_wal_index",
    "record_field_names",
    "record_to_columns",
    "row_ranges_from_layout",
    "rows_not_mapped_issue",
    "wal_frame_tables",
    "wal_log_end",
    "walk_btree",
    "without_rowid_tables",
]
