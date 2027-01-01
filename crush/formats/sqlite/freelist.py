# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""SQLite freelist walker and leftover-cell carving.

SQLite does not zero a page's contents when it is moved onto the freelist --
a freed page can still carry its old B-tree structure and cells until the
space is reused by a later allocation. This module walks the freelist trunk
chain recorded in the database header (file format 1.5) to enumerate every
freed page, then reuses ``parse_table_leaf_page`` (rowid tables) and
``parse_index_page`` (WITHOUT ROWID tables and indexes, leaf and interior)
to carve any leftover cells still present.

This only recovers data when ``secure_delete`` was OFF at write time (the
official SQLite default, and what iOS/Android apps bundling their own SQLite
typically ship with) -- a handful of Linux distro packages default it ON,
which zeroes freed pages immediately and leaves nothing to carve.

A freed page is, by definition, no longer referenced by any table's B-tree,
so which table a carved row originally belonged to cannot be recovered from
the page itself. carve_targets()/candidate_tiers() give a heuristic hint by
field count and storage class; every match is returned, never one guess.
"""
from __future__ import annotations

import sqlite3
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from .layout import TableRecordLayout, quote_ident, read_table_layouts, record_to_columns
from .page import parse_index_page, parse_table_leaf_page
from .status import Status

_HEADER_FIRST_TRUNK_OFFSET = 32
_HEADER_FREELIST_COUNT_OFFSET = 36


def read_raw_page(
    db_path: Path, page_num: int, page_size: int, wal_pages: dict[int, bytes] | None = None
) -> bytes | None:
    """Return raw bytes for 1-indexed *page_num*, or None if unreadable.

    *wal_pages* (see build_wal_page_overlay()) is checked first -- a page
    still on the freelist per the base file's header can, on a live
    WAL-mode database, already have a newer committed version sitting only
    in the not-yet-checkpointed -wal file; without this, callers would read
    stale base-file bytes for a page number the header itself says to trust.
    """
    if wal_pages and page_num in wal_pages:
        return wal_pages[page_num]
    if page_num < 1 or page_size <= 0:
        return None
    offset = (page_num - 1) * page_size
    try:
        with open(db_path, "rb") as fh:
            fh.seek(offset)
            data = fh.read(page_size)
    except OSError:
        return None
    return data if len(data) == page_size else None


def _read_page_via_handle(
    fh: Any, page_num: int, page_size: int, wal_pages: dict[int, bytes] | None = None
) -> bytes | None:
    """Like read_raw_page(), but reuses an already-open file handle instead
    of opening the file fresh -- avoids one open()/close() per page when
    walking many pages in a loop."""
    if wal_pages and page_num in wal_pages:
        return wal_pages[page_num]
    if page_num < 1 or page_size <= 0:
        return None
    try:
        fh.seek((page_num - 1) * page_size)
        data = fh.read(page_size)
    except OSError:
        return None
    return data if len(data) == page_size else None


def walk_freelist_pages(
    db_path: Path,
    page_size: int,
    wal_pages: dict[int, bytes] | None = None,
    problems: list[Status] | None = None,
) -> list[dict[str, Any]]:
    """Walk the freelist trunk chain, returning one entry per freed page.

    Each entry is ``{"page": int, "kind": "trunk" | "leaf"}``. The walk is
    bounded by the freelist page count declared in the database header, so a
    corrupt or cyclic chain is stopped defensively rather than looping.

    *wal_pages* (see build_wal_page_overlay()) lets the header and every
    trunk/leaf page be read through a live -wal file's not-yet-checkpointed
    content where present, instead of only the base file's frozen bytes --
    a header whose freelist fields were last updated by a still-in-WAL
    transaction would otherwise look empty even though the connection-level
    PRAGMA freelist_count already reports pages.

    Pass *problems* to learn why the result is empty or the walk stopped
    early -- an unreadable file or header looks exactly like "no freelist"
    otherwise.
    """
    def note(status: Status) -> None:
        if problems is not None:
            problems.append(status)

    try:
        fh = open(db_path, "rb")
    except OSError as exc:
        note(Status("scan.file_unreadable", detail=str(exc)))
        return []

    try:
        header = _read_page_via_handle(fh, 1, page_size, wal_pages)
        if header is None or len(header) < _HEADER_FREELIST_COUNT_OFFSET + 4:
            note(Status("freelist.header_unreadable"))
            return []

        first_trunk = struct.unpack_from(">I", header, _HEADER_FIRST_TRUNK_OFFSET)[0]
        declared_count = struct.unpack_from(">I", header, _HEADER_FREELIST_COUNT_OFFSET)[0]
        if first_trunk == 0 or declared_count == 0:
            note(Status("freelist.none"))
            return []

        entries: list[dict[str, Any]] = []
        visited: set[int] = set()
        trunk_num = first_trunk
        budget = declared_count + 1  # +1: trunk pages aren't counted separately in some builds

        while trunk_num:
            if trunk_num in visited:
                note(Status("freelist.cycle", {"page": trunk_num}))
                break
            if budget <= 0:
                note(Status("freelist.over_count", {"declared": declared_count}))
                break
            visited.add(trunk_num)
            budget -= 1
            trunk = _read_page_via_handle(fh, trunk_num, page_size, wal_pages)
            if trunk is None or len(trunk) < 8:
                note(Status("freelist.trunk_unreadable", {"page": trunk_num}))
                break
            entries.append({"page": trunk_num, "kind": "trunk"})

            next_trunk = struct.unpack_from(">I", trunk, 0)[0]
            leaf_count = struct.unpack_from(">I", trunk, 4)[0]
            max_leaves = (page_size - 8) // 4
            if leaf_count > max_leaves:
                note(Status("freelist.leaf_count_clamped", {
                    "page": trunk_num, "declared": leaf_count, "fits": max_leaves,
                }))
                leaf_count = max_leaves

            for i in range(leaf_count):
                if budget <= 0:
                    note(Status("freelist.over_count", {"declared": declared_count}))
                    next_trunk = 0
                    break
                leaf_off = 8 + i * 4
                if leaf_off + 4 > len(trunk):
                    break
                leaf_num = struct.unpack_from(">I", trunk, leaf_off)[0]
                if leaf_num == 0:
                    continue
                if leaf_num in visited:
                    note(Status("freelist.cycle", {"page": leaf_num}))
                    continue
                visited.add(leaf_num)
                budget -= 1
                entries.append({"page": leaf_num, "kind": "leaf"})

            trunk_num = next_trunk

        return entries
    finally:
        fh.close()


def carve_freelist_rows(
    db_path: Path,
    page_size: int,
    entries: list[dict[str, Any]] | None = None,
    wal_pages: dict[int, bytes] | None = None,
    problems: list[Status] | None = None,
) -> list[dict[str, Any]]:
    """Carve leftover cells out of freed pages.

    For each freed page whose raw bytes still form a table-leaf page (type
    0x0D) or an index b-tree page (leaf 0x0A or interior 0x02), returns
    ``{"page": int, "kind": str, "btree": "table" | "index", "rows":
    [(rowid, values), ...]}`` -- rowid None and values in record order for
    index b-tree cells, which hold a WITHOUT ROWID table's rows or an
    ordinary index's entries (the page doesn't say which). Pages that are
    zeroed, reused for something else, or hold no such page are omitted
    and counted in freelist.summary. The b-tree header is read at byte 0:
    page 1 is never on the freelist.

    Values whose payload spills onto overflow pages are reconstructed by
    following the overflow chain -- but *only* through freelist *leaf*
    entries. A chain that steps onto any other page is treated as broken
    at that point (rest marked with the '<OVERFLOW>' sentinel), for two
    reasons: a page outside the freelist has, by definition, been reused
    for something else since the row was deleted, so splicing its current
    content in would misattribute live data as part of a deleted record;
    and freelist *trunk* pages are unconditionally overwritten with the
    freelist's own bookkeeping (next-trunk pointer + leaf array) the moment
    they become a trunk, so even though they're still "on the freelist,"
    their content is guaranteed to no longer be the original overflow
    bytes. Only leaf-kind freelist pages are never touched by SQLite once
    freed -- only what can be verified is reconstructed.

    Pass *problems* to get a freelist.summary of what every walked page
    turned out to hold, plus any cells that couldn't be decoded.
    """
    if entries is None:
        entries = walk_freelist_pages(db_path, page_size, wal_pages, problems)

    freelist_page_set = {e["page"] for e in entries if e["kind"] == "leaf"}

    try:
        fh = open(db_path, "rb")
    except OSError as exc:
        if problems is not None and entries:
            problems.append(Status("scan.file_unreadable", detail=str(exc)))
        return []

    def _overflow_reader(page_num: int) -> bytes | None:
        if page_num not in freelist_page_set:
            return None
        return _read_page_via_handle(fh, page_num, page_size, wal_pages)

    try:
        carved: list[dict[str, Any]] = []
        counts = {"empty": 0, "not_leaf": 0, "unreadable": 0}
        for entry in entries:
            page = _read_page_via_handle(fh, entry["page"], page_size, wal_pages)
            if page is None:
                counts["unreadable"] += 1
                continue
            btree = "table"
            rows: list[tuple[int | None, list[Any]]] | None = parse_table_leaf_page(  # type: ignore[assignment]
                page, page_size=page_size, overflow_reader=_overflow_reader,
                problems=problems, page_num=entry["page"],
            )
            if rows is None:
                index_cells = parse_index_page(
                    page, page_size=page_size, overflow_reader=_overflow_reader,
                    problems=problems, page_num=entry["page"],
                )
                if index_cells is not None:
                    btree = "index"
                    rows = [(None, values) for values, _layout in index_cells]
            if rows is None:
                counts["not_leaf"] += 1
                continue
            if not rows:
                counts["empty"] += 1
                continue
            carved.append({"page": entry["page"], "kind": entry["kind"], "btree": btree, "rows": rows})

        if problems is not None and entries:
            problems.append(Status("freelist.summary", {
                "pages": len(entries),
                "trunks": sum(1 for e in entries if e["kind"] == "trunk"),
                "leaves": sum(1 for e in entries if e["kind"] == "leaf"),
                "carved": len(carved), **counts,
            }))
        return carved
    finally:
        fh.close()


_AFFINITY_TEXT = "TEXT"
_AFFINITY_NUMERIC = "NUMERIC"
_AFFINITY_INTEGER = "INTEGER"
_AFFINITY_REAL = "REAL"
_AFFINITY_BLOB = "BLOB"


def column_affinity(declared_type: str | None) -> str:
    """Map a declared column type to its SQLite type affinity.

    Follows the rules in https://www.sqlite.org/datatype3.html
    ("Determination Of Column Affinity"), applied in the order the spec
    lists them.
    """
    t = (declared_type or "").upper()
    if "INT" in t:
        return _AFFINITY_INTEGER
    if "CHAR" in t or "CLOB" in t or "TEXT" in t:
        return _AFFINITY_TEXT
    if "BLOB" in t or not t:
        return _AFFINITY_BLOB
    if "REAL" in t or "FLOA" in t or "DOUB" in t:
        return _AFFINITY_REAL
    return _AFFINITY_NUMERIC


def value_matches_affinity(value: Any, affinity: str) -> bool:
    """Whether a decoded value's storage class is possible for *affinity*.

    Type affinity only governs what an INSERT coerces a value *into* -- once
    stored, SQLite does not re-check it -- so most affinities give no usable
    signal here: NUMERIC/INTEGER/REAL affinity columns keep unparseable text
    as TEXT and store BLOB literals unconverted, so any storage class is
    possible for them. TEXT affinity is the one case the spec makes a hard
    guarantee for: "If numerical data is inserted into a column with TEXT
    affinity it is converted into text form before being stored" -- so a
    TEXT-affinity column can only ever hold NULL, TEXT or BLOB, never a raw
    INTEGER/REAL storage class. NULL always matches, since nullability
    constraints aren't visible from a freed page's row header.
    """
    if value is None or affinity != _AFFINITY_TEXT:
        return True
    return isinstance(value, (str, bytes))


@dataclass(frozen=True)
class CarveTarget:
    """A schema object a carved cell may have come from.

    *kind*: "table" (rowid table, table-leaf cells), "without_rowid" or
    "index" (both index b-tree cells). *fields*/*affinities* are in record
    order: a WITHOUT ROWID table's PRIMARY KEY columns first (see
    TableRecordLayout); an index's key columns then the row key it stores
    (PRAGMA index_xinfo -- SQLite file format, sections 2.5 and 2.5.1: the
    rowid, or the PRIMARY KEY columns not already in the index). *table* is
    the table's record layout (tables only), used to place a cell's values
    into its declared columns.
    """
    name: str
    kind: Literal["table", "without_rowid", "index"]
    fields: tuple[str, ...]
    affinities: tuple[str, ...]
    table: TableRecordLayout | None = None
    # Set when the table's record layout isn't defined (see
    # read_table_layouts()): it can't be matched by field count at all.
    issue: Status | None = None

    @property
    def btree(self) -> str:
        return "table" if self.kind == "table" else "index"


def carve_targets(conn: sqlite3.Connection) -> dict[str, CarveTarget]:
    """Every table and ordinary index a carved freelist cell could match,
    read through *conn*, a connection the caller opened on the database.

    A table whose record order isn't defined (see read_table_layouts():
    generated columns, an unsettled WITHOUT ROWID layout) is listed with
    its issue and no fields: its field count says nothing about a record's
    fields, so candidate_tiers() never matches it -- see unmatched_targets().
    Index fields that are an expression are named "<expression>", the
    stored rowid "rowid"; both match any storage class.
    """
    targets: dict[str, CarveTarget] = {}
    layouts = read_table_layouts(conn)
    for name, layout in layouts.items():
        kind: Literal["table", "without_rowid"] = "without_rowid" if layout.without_rowid else "table"
        if layout.record_columns is None:
            targets[name] = CarveTarget(name, kind, (), (), layout, layout.issue)
            continue
        targets[name] = CarveTarget(
            name,
            kind,
            tuple(layout.columns[c] for c in layout.record_columns),
            tuple(column_affinity(layout.declared_types[c]) for c in layout.record_columns),
            layout,
        )
    try:
        indexes = conn.execute(
            "SELECT name, tbl_name FROM sqlite_master WHERE type='index'"
        ).fetchall()
    except Exception:
        return targets
    for index_name, table_name in indexes:
        owner = layouts.get(str(table_name))
        try:
            info = conn.execute(f"PRAGMA main.index_xinfo({quote_ident(str(index_name))})").fetchall()
        except Exception:
            continue
        if not info:
            continue
        fields: list[str] = []
        affinities: list[str] = []
        for row in info:
            cid = int(row[1])
            if cid == -1:
                fields.append("rowid")
                affinities.append(_AFFINITY_INTEGER)
            elif cid == -2 or owner is None or cid >= len(owner.columns):
                fields.append("<expression>")
                affinities.append(_AFFINITY_BLOB)
            else:
                fields.append(owner.columns[cid])
                affinities.append(column_affinity(owner.declared_types[cid]))
        targets[str(index_name)] = CarveTarget(
            str(index_name), "index", tuple(fields), tuple(affinities),
        )
    return targets


def candidate_tiers(
    values: list[Any], btree: str, targets: dict[str, CarveTarget]
) -> tuple[list[str], list[str]]:
    """Heuristic origin of one carved cell: (field count and storage
    classes match, field count only) target names, both sorted. A
    table-leaf cell can only come from a rowid table, an index b-tree cell
    only from a WITHOUT ROWID table or an index."""
    full: list[str] = []
    count_only: list[str] = []
    for name, target in targets.items():
        if target.issue is not None or target.btree != btree or len(target.fields) != len(values):
            continue
        if all(value_matches_affinity(v, aff) for v, aff in zip(values, target.affinities)):
            full.append(name)
        else:
            count_only.append(name)
    return sorted(full), sorted(count_only)


def unmatched_targets(targets: dict[str, CarveTarget]) -> Status | None:
    """One freelist.tables_not_matched status naming the tables
    candidate_tiers() can never match (record layout not defined), or None."""
    names = sorted(name for name, target in targets.items() if target.issue is not None)
    if not names:
        return None
    return Status("freelist.tables_not_matched", {"tables": ", ".join(names)})


def target_columns(target: CarveTarget) -> tuple[str, ...]:
    """Column headers for showing cells as *target*: a table's declared
    columns, an index's fields."""
    return target.table.columns if target.table is not None else target.fields


def cell_as_target(target: CarveTarget, values: list[Any]) -> list[Any]:
    """A carved cell's values in target_columns() order: placed into the
    table's declared columns (record_to_columns()), as stored for an index
    or when they don't fit."""
    if target.table is not None:
        placed = record_to_columns(target.table, values)
        if placed is not None:
            return placed[0]
    return list(values)
