# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Crush's facade over the SQLite decoder package (crush/formats/sqlite,
see its README.md): records, pages, b-trees, record layouts, WAL frames and
the WAL-index, earlier database states, a row's byte ranges.

Crush modules import these names from here; the state copies, the rollback
journal, the freelist, freeblocks and unallocated space from their own
facades (sqlite_states, sqlite_journal, sqlite_freelist, sqlite_freeblocks,
sqlite_unallocated), which map through to_issues() here. What the package reports as a Status
becomes Crush's ParseIssue (to_issues(): code "wal.x" becomes
"sqlite_wal.x", params and detail stay), in every result that carries one:
return values, the dataclasses below, frame dicts, statuses inside params
and the *problems* lists callers pass in. SqliteCellLocator, Show Hex's
locator for a SQLite file, turns the package's plain ranges into
CellLocation.
"""
from __future__ import annotations

import dataclasses
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Literal, cast, overload

from crush.core.cell_locator import CellLocation
from crush.core.issues import ParseIssue
from crush.formats import sqlite as _sq
from crush.formats.sqlite import (
    PAGE_EMPTY,
    PAGE_INDEX_NOT_TABLE,
    PAGE_NO_RECORDS,
    PAGE_TYPE_INDEX_INTERIOR,
    PAGE_TYPE_INDEX_LEAF,
    PAGE_TYPE_TABLE_INTERIOR,
    PAGE_TYPE_TABLE_LEAF,
    DbState,
    RowByteLayout,
    WalStates,
    build_wal_page_index,
    build_wal_page_overlay,
    column_ranges_from_layout,
    get_btree_page_type,
    page_accessors,
    row_ranges_from_layout,
)
from crush.formats.sqlite.journal import JournalSegment

__all__ = [
    "PAGE_EMPTY",
    "PAGE_INDEX_NOT_TABLE",
    "PAGE_NO_RECORDS",
    "PAGE_TYPE_INDEX_INTERIOR",
    "PAGE_TYPE_INDEX_LEAF",
    "PAGE_TYPE_TABLE_INTERIOR",
    "PAGE_TYPE_TABLE_LEAF",
    "CarveTarget",
    "DbState",
    "DecodedRow",
    "JournalParseResult",
    "ListedCell",
    "RowByteLayout",
    "SqliteCellLocator",
    "StateEntry",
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
    "to_issues",
    "wal_frame_tables",
    "wal_log_end",
]


# ---------------------------------------------------------------------------
# Crush forms of the package's dataclasses that carry statuses: the same
# fields, a ParseIssue where the package has a Status.
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class TableRecordLayout:
    """crush.formats.sqlite.TableRecordLayout with *issue* as a ParseIssue:
    how one table's rows are stored, from its declared schema."""
    name: str
    columns: tuple[str, ...]
    declared_types: tuple[str, ...]
    without_rowid: bool
    record_columns: tuple[int, ...] | None
    pk_columns: tuple[int, ...] = ()
    issue: ParseIssue | None = None


@dataclass
class ListedCell:
    """crush.formats.sqlite.ListedCell with *issue* as a ParseIssue: one
    cell of a page, for listings (WAL Frames)."""
    rowid: int | None
    values: list[Any]
    names: tuple[str, ...] | None
    layout: RowByteLayout
    issue: ParseIssue | None = None


@dataclass
class DecodedRow:
    """crush.formats.sqlite.DecodedRow with *issue* as a ParseIssue: one
    row of a table, decoded from a b-tree page."""
    rowid: int | None
    values: list[Any]
    column_fields: list[int | None]
    record_values: list[Any]
    layout: RowByteLayout
    issue: ParseIssue | None = None


@dataclass(frozen=True)
class WalCheckpoint:
    """crush.formats.sqlite.WalCheckpoint with *reason* as a ParseIssue:
    what a -shm file's WAL-index header says about the WAL read with it.
    backfilled, status() and header_values() are the package's."""
    usable: bool
    reason: ParseIssue | None = None
    mx_frame: int | None = None
    n_backfill: int | None = None
    n_backfill_attempted: int | None = None
    big_endian: bool | None = None

    def _package(self) -> _sq.WalCheckpoint:
        # The package passes *reason* on as it is (into checkpoint_unknown).
        return _sq.WalCheckpoint(
            self.usable, cast(Any, self.reason), self.mx_frame, self.n_backfill,
            self.n_backfill_attempted, self.big_endian,
        )

    @property
    def backfilled(self) -> int:
        """The frames known to be in the database file (0 when not known)."""
        return self._package().backfilled

    def status(self) -> ParseIssue:
        """One sentence for the analyst."""
        return cast(ParseIssue, to_issues(self._package().status()))

    def header_values(self) -> ParseIssue | None:
        """The decoded header values, None if the header couldn't be decoded."""
        return cast("ParseIssue | None", to_issues(self._package().header_values()))


@dataclass(frozen=True)
class StateEntry:
    """crush.formats.sqlite.StateEntry with *unavailable* as a ParseIssue:
    one database state the WAL gives. label(), title() and file_tag() are
    the package's."""
    kind: str
    end_frame: int
    tx: int | None = None
    unavailable: ParseIssue | None = None
    page_count: int = 0
    lost: frozenset[int] = frozenset()
    absent: frozenset[int] = frozenset()

    def _package(self) -> _sq.StateEntry:
        # The package doesn't read *unavailable*; it is passed on as it is.
        return _sq.StateEntry(
            self.kind, self.end_frame, self.tx, cast(Any, self.unavailable),
            self.page_count, self.lost, self.absent,
        )

    def label(self) -> ParseIssue:
        """The state's name in the list of states."""
        return cast(ParseIssue, to_issues(self._package().label()))

    def title(self) -> ParseIssue:
        """The state's name where a result of it is shown or exported."""
        return cast(ParseIssue, to_issues(self._package().title()))

    def file_tag(self) -> str:
        """The state in a file name."""
        return self._package().file_tag()


@dataclass
class JournalParseResult:
    """crush.formats.sqlite.JournalParseResult with *error* as a
    ParseIssue: a rollback journal's segments."""
    segments: list[JournalSegment] = dataclasses.field(default_factory=list)
    trailing_data: bytes | None = None
    trailing_offset: int = 0
    page_size: int = 0
    mergeable: bool = False
    error: ParseIssue | None = None


@dataclass(frozen=True)
class CarveTarget:
    """crush.formats.sqlite.CarveTarget with *table* as Crush's
    TableRecordLayout and *issue* as a ParseIssue: a schema object a carved
    freelist cell may have come from. btree is the package's."""
    name: str
    kind: Literal["table", "without_rowid", "index"]
    fields: tuple[str, ...]
    affinities: tuple[str, ...]
    table: TableRecordLayout | None = None
    issue: ParseIssue | None = None

    @property
    def btree(self) -> str:
        return "table" if self.kind == "table" else "index"


# ---------------------------------------------------------------------------
# Status -> ParseIssue
# ---------------------------------------------------------------------------

# Package code group -> Crush code group.
_CODE_GROUPS = {
    "wal": "sqlite_wal",
    "btree": "sqlite_btree",
    "page": "sqlite_page",
    "state": "sqlite_state",
    "journal": "sqlite_journal",
    "scan": "sqlite_scan",
    "freeblock": "freeblock",
    "unallocated": "unallocated",
    "freelist": "freelist",
}

_CRUSH_FORM: dict[type, type] = {
    _sq.TableRecordLayout: TableRecordLayout,
    _sq.ListedCell: ListedCell,
    _sq.DecodedRow: DecodedRow,
    _sq.WalCheckpoint: WalCheckpoint,
    _sq.StateEntry: StateEntry,
    _sq.JournalParseResult: JournalParseResult,
    _sq.CarveTarget: CarveTarget,
}


def _issue(st: _sq.Status) -> ParseIssue:
    group, _, rest = st.code.partition(".")
    params = {k: to_issues(v) for k, v in st.params.items()}
    return ParseIssue(f"{_CODE_GROUPS[group]}.{rest}", params, detail=st.detail)


def to_issues(obj: Any) -> Any:
    """Crush's ParseIssue for every package Status in *obj*: one Status;
    the Statuses inside lists and dicts (replaced in place), tuples (a new
    tuple, the same one when nothing changes) and statuses' params; a
    package dataclass that carries statuses becomes its Crush form above
    with its fields mapped. Anything else, a ParseIssue included, stays as
    it is."""
    if isinstance(obj, _sq.Status):
        return _issue(obj)
    if isinstance(obj, list):
        for i, v in enumerate(obj):
            new = to_issues(v)
            if new is not v:
                obj[i] = new
        return obj
    if isinstance(obj, dict):
        for k, v in obj.items():
            new = to_issues(v)
            if new is not v:
                obj[k] = new
        return obj
    if isinstance(obj, tuple):
        mapped = tuple(to_issues(v) for v in obj)
        return obj if all(a is b for a, b in zip(mapped, obj)) else mapped
    form = _CRUSH_FORM.get(type(obj))
    if form is not None:
        return form(**{f.name: to_issues(getattr(obj, f.name)) for f in dataclasses.fields(obj)})
    return obj


def _local(problems: list[ParseIssue] | None) -> list[_sq.Status] | None:
    """The list the package appends to in place of the caller's *problems*."""
    return [] if problems is not None else None


def _deliver(problems: list[ParseIssue] | None, local: list[_sq.Status] | None) -> None:
    if problems is not None and local:
        problems.extend(to_issues(local))


def _pkg_layout(table: TableRecordLayout) -> _sq.TableRecordLayout:
    # The package reads the layout's fields and passes *issue* on as it is.
    return cast(_sq.TableRecordLayout, table)


# ---------------------------------------------------------------------------
# Pages
# ---------------------------------------------------------------------------

@overload
def parse_table_leaf_page(
    page: bytes,
    *,
    page_size: int = 0,
    overflow_reader: Callable[[int], bytes | None] | None = None,
    btree_offset: int = 0,
    want_ranges: Literal[False] = False,
    problems: list[ParseIssue] | None = None,
    page_num: int | str | None = None,
) -> list[tuple[int, list[Any]]] | None: ...
@overload
def parse_table_leaf_page(
    page: bytes,
    *,
    page_size: int = 0,
    overflow_reader: Callable[[int], bytes | None] | None = None,
    btree_offset: int = 0,
    want_ranges: Literal[True],
    problems: list[ParseIssue] | None = None,
    page_num: int | str | None = None,
) -> list[tuple[int, list[Any], RowByteLayout]] | None: ...
def parse_table_leaf_page(
    page: bytes,
    *,
    page_size: int = 0,
    overflow_reader: Callable[[int], bytes | None] | None = None,
    btree_offset: int = 0,
    want_ranges: bool = False,
    problems: list[ParseIssue] | None = None,
    page_num: int | str | None = None,
) -> list[tuple[int, list[Any]]] | list[tuple[int, list[Any], RowByteLayout]] | None:
    """crush.formats.sqlite.parse_table_leaf_page()."""
    local = _local(problems)
    try:
        if want_ranges:
            return _sq.parse_table_leaf_page(
                page, page_size=page_size, overflow_reader=overflow_reader,
                btree_offset=btree_offset, want_ranges=True, problems=local, page_num=page_num,
            )
        return _sq.parse_table_leaf_page(
            page, page_size=page_size, overflow_reader=overflow_reader,
            btree_offset=btree_offset, want_ranges=False, problems=local, page_num=page_num,
        )
    finally:
        _deliver(problems, local)


def parse_index_page(
    page: bytes,
    *,
    page_size: int = 0,
    overflow_reader: Callable[[int], bytes | None] | None = None,
    btree_offset: int = 0,
    problems: list[ParseIssue] | None = None,
    page_num: int | str | None = None,
) -> list[tuple[list[Any], RowByteLayout]] | None:
    """crush.formats.sqlite.parse_index_page()."""
    local = _local(problems)
    try:
        return _sq.parse_index_page(
            page, page_size=page_size, overflow_reader=overflow_reader,
            btree_offset=btree_offset, problems=local, page_num=page_num,
        )
    finally:
        _deliver(problems, local)


# ---------------------------------------------------------------------------
# WAL and WAL-index
# ---------------------------------------------------------------------------

def classify_wal_frames(
    data: bytes, problems: list[ParseIssue] | None = None
) -> tuple[int, list[dict[str, Any]]] | None:
    """crush.formats.sqlite.classify_wal_frames(); each frame's "reason"
    is a ParseIssue."""
    local = _local(problems)
    try:
        return cast("tuple[int, list[dict[str, Any]]] | None", to_issues(_sq.classify_wal_frames(data, local)))
    finally:
        _deliver(problems, local)


def wal_log_end(data: bytes) -> ParseIssue | None:
    """crush.formats.sqlite.wal_log_end()."""
    return cast("ParseIssue | None", to_issues(_sq.wal_log_end(data)))


def read_wal_index(shm: bytes | None, wal: bytes) -> WalCheckpoint:
    """crush.formats.sqlite.read_wal_index()."""
    return cast(WalCheckpoint, to_issues(_sq.read_wal_index(shm, wal)))


# ---------------------------------------------------------------------------
# Page -> table map, record layouts, rows of a page
# ---------------------------------------------------------------------------

def build_page_table_map(
    conn: sqlite3.Connection,
    wal_data: bytes | None = None,
    page_size: int = 0,
    problems: list[ParseIssue] | None = None,
) -> dict[int, str]:
    """crush.formats.sqlite.build_page_table_map()."""
    local = _local(problems)
    try:
        return _sq.build_page_table_map(conn, wal_data, page_size, local)
    finally:
        _deliver(problems, local)


def read_table_layouts(
    conn: sqlite3.Connection, problems: list[ParseIssue] | None = None
) -> dict[str, TableRecordLayout]:
    """crush.formats.sqlite.read_table_layouts()."""
    local = _local(problems)
    try:
        return cast("dict[str, TableRecordLayout]", to_issues(_sq.read_table_layouts(conn, local)))
    finally:
        _deliver(problems, local)


def record_to_columns(
    table: TableRecordLayout, values: list[Any]
) -> tuple[list[Any], list[int | None]] | None:
    """crush.formats.sqlite.record_to_columns()."""
    return _sq.record_to_columns(_pkg_layout(table), values)


def record_field_names(table: TableRecordLayout) -> list[str]:
    """crush.formats.sqlite.record_field_names()."""
    return _sq.record_field_names(_pkg_layout(table))


def list_page_cells(
    page: bytes,
    table: TableRecordLayout | None,
    *,
    page_size: int = 0,
    overflow_reader: Callable[[int], bytes | None] | None = None,
    btree_offset: int = 0,
    problems: list[ParseIssue] | None = None,
    page_num: int | str | None = None,
) -> tuple[list[ListedCell], str]:
    """crush.formats.sqlite.list_page_cells()."""
    local = _local(problems)
    try:
        return cast("tuple[list[ListedCell], str]", to_issues(_sq.list_page_cells(
            page, None if table is None else _pkg_layout(table), page_size=page_size,
            overflow_reader=overflow_reader, btree_offset=btree_offset, problems=local,
            page_num=page_num,
        )))
    finally:
        _deliver(problems, local)


def decode_table_page(
    page: bytes,
    table: TableRecordLayout,
    *,
    page_size: int = 0,
    overflow_reader: Callable[[int], bytes | None] | None = None,
    btree_offset: int = 0,
    problems: list[ParseIssue] | None = None,
    page_num: int | str | None = None,
) -> list[DecodedRow] | None:
    """crush.formats.sqlite.decode_table_page()."""
    local = _local(problems)
    try:
        return cast("list[DecodedRow] | None", to_issues(_sq.decode_table_page(
            page, _pkg_layout(table), page_size=page_size, overflow_reader=overflow_reader,
            btree_offset=btree_offset, problems=local, page_num=page_num,
        )))
    finally:
        _deliver(problems, local)


def placement_issue(table: TableRecordLayout, values: list[Any]) -> ParseIssue:
    """crush.formats.sqlite.placement_issue()."""
    return cast(ParseIssue, to_issues(_sq.placement_issue(_pkg_layout(table), values)))


def rows_not_mapped_issue(
    table: TableRecordLayout, page_num: int | str | None, records: list[list[Any]]
) -> ParseIssue:
    """crush.formats.sqlite.rows_not_mapped_issue()."""
    return cast(ParseIssue, to_issues(_sq.rows_not_mapped_issue(_pkg_layout(table), page_num, records)))


# ---------------------------------------------------------------------------
# Earlier database states
# ---------------------------------------------------------------------------

def page_tables_of_state(
    db_path: Path, page_size: int, overlay: dict[int, bytes],
    problems: list[ParseIssue] | None = None,
) -> dict[int, str]:
    """crush.formats.sqlite.page_tables_of_state()."""
    local = _local(problems)
    try:
        return _sq.page_tables_of_state(db_path, page_size, overlay, local)
    finally:
        _deliver(problems, local)


def wal_frame_tables(
    db_path: Path,
    wal_data: bytes,
    frames: list[dict[str, Any]],
    page_size: int,
    current_map: dict[int, str],
    problems: list[ParseIssue] | None = None,
    checkpoint: WalCheckpoint | None = None,
    from_current: set[int] | None = None,
) -> dict[int, str]:
    """crush.formats.sqlite.wal_frame_tables()."""
    local = _local(problems)
    try:
        return _sq.wal_frame_tables(
            db_path, wal_data, frames, page_size, current_map, local,
            None if checkpoint is None else checkpoint._package(), from_current,
        )
    finally:
        _deliver(problems, local)


# ---------------------------------------------------------------------------
# Live row/cell -> exact on-disk byte range ("Locate in Hex")
# ---------------------------------------------------------------------------

def locate_cell(
    db_path: Path,
    table_name: str,
    rowid: Any,
    column_index: int | None,
    page_size: int,
    page_table_map: dict[int, str],
    wal_data: bytes | None,
    table: TableRecordLayout | None = None,
) -> CellLocation | None:
    """crush.formats.sqlite.locate_cell() as a CellLocation (file_kind
    "base" or "wal"); None where the row can't be resolved."""
    found = _sq.locate_cell(
        db_path, table_name, rowid, column_index, page_size, page_table_map, wal_data,
        None if table is None else _pkg_layout(table),
    )
    if found is None:
        return None
    return CellLocation(
        file_kind=found.file_kind, row_ranges=found.row_ranges, column_ranges=found.column_ranges,
    )


def locate_offset(
    db_path: Path,
    table_name: str,
    offset: int,
    file_kind: str,
    page_size: int,
    page_table_map: dict[int, str],
    wal_data: bytes | None,
    table: TableRecordLayout | None = None,
) -> tuple[Any, int | None] | None:
    """crush.formats.sqlite.locate_offset()."""
    return _sq.locate_offset(
        db_path, table_name, offset, file_kind, page_size, page_table_map, wal_data,
        None if table is None else _pkg_layout(table),
    )


@dataclass
class SqliteCellLocator:
    """CellLocator (crush/core/cell_locator.py) implementation for a real
    SQLite file, backing TableViewer's embedded Hex pane.

    Wraps locate_cell()/locate_offset() with the page_size/page_table_map/
    wal_data they need. Those are supplied as callables rather than plain
    values so this can be constructed once, eagerly, in TableViewer.__init__
    without forcing an early sqlite3 connection or B-tree walk -- the
    callables are TableViewer's own already-lazy, already-cached
    _get_page_size()/_ensure_page_table_map()/_get_wal_data(), so nothing
    about their timing or caching changes versus calling locate_cell()/
    locate_offset() directly the way the hex-pane methods used to.
    """
    db_path: Path
    page_size_provider: Callable[[], int]
    page_table_map_provider: Callable[[], dict[int, str]]
    wal_data_provider: Callable[[], bytes | None]
    # Record layouts (read_table_layouts()): a WITHOUT ROWID table's rows
    # are keyed by their PRIMARY KEY tuple instead of a rowid.
    table_layouts_provider: Callable[[], dict[str, TableRecordLayout]] | None = None

    def _layout(self, table_name: str) -> TableRecordLayout | None:
        if self.table_layouts_provider is None:
            return None
        return self.table_layouts_provider().get(table_name)

    def default_file_kind(self) -> str:
        return "base"

    def read_file(self, file_kind: str) -> bytes | None:
        path = Path(str(self.db_path) + "-wal") if file_kind == "wal" else self.db_path
        try:
            return path.read_bytes()
        except OSError:
            return None

    def label_for(self, file_kind: str) -> str:
        return "-wal file" if file_kind == "wal" else "db file"

    def locate_cell(
        self, table_name: str, row_key: Any, col_idx: int | None
    ) -> CellLocation | None:
        page_size = self.page_size_provider()
        if page_size == 0:
            return None
        layout = self._layout(table_name)
        key = row_key if layout is not None and layout.without_rowid else int(row_key)
        return locate_cell(
            self.db_path, table_name, key, col_idx, page_size,
            self.page_table_map_provider(), self.wal_data_provider(), layout,
        )

    def locate_offset(
        self, table_name: str, file_kind: str, offset: int
    ) -> tuple[Any, int | None] | None:
        page_size = self.page_size_provider()
        if page_size == 0:
            return None
        return locate_offset(
            self.db_path, table_name, offset, file_kind, page_size,
            self.page_table_map_provider(), self.wal_data_provider(),
            self._layout(table_name),
        )
