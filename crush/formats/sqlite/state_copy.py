# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""The database states a WAL gives, as whole databases to query: which
states there are, which of them can be rebuilt exactly, a database copy of
one state, and which tables and queries of a state read only pages the
files still hold.

A state is the database after one committed WAL transaction, the database
file before the WAL, or the log with its uncommitted frames (WalStates). Its
copy holds every page 1..n of the state. A page whose version in that state
no file holds any more (a checkpoint overwrote it: WalStates' lost pages)
or that isn't in the files at all is written as zeros; a table that needs
such a page, and a query that reads such a table, is refused instead of
read (StateCopy), so the zeros are never read as the state's content."""
from __future__ import annotations

import sqlite3
import struct
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .page import (
    PAGE_TYPE_INDEX_INTERIOR,
    PAGE_TYPE_TABLE_INTERIOR,
    PAGE_TYPE_TABLE_LEAF,
    _btree_header,
    _cell_offsets,
    _cell_overflow_head,
    _u32,
    parse_table_leaf_page,
)
from .states import WalStates, _tx_ranges
from .status import Status
from .wal import WalCheckpoint

_INTERIOR = (PAGE_TYPE_TABLE_INTERIOR, PAGE_TYPE_INDEX_INTERIOR)

# The schema table under each of its names (SQLite file format 2.6).
_SCHEMA_TABLES = frozenset({"sqlite_master", "sqlite_schema", "sqlite_temp_master", "sqlite_temp_schema"})

# PRAGMAs that read the schema or page 1's header only, never other pages:
# allowed in a state with pages missing from its copy. Every other PRAGMA
# (integrity_check, quick_check, foreign_key_check, ...) may read any page.
PAGE_SAFE_PRAGMAS = frozenset({
    "table_info", "table_xinfo", "table_list", "index_list", "index_info", "index_xinfo",
    "foreign_key_list", "user_version", "application_id", "schema_version", "page_size",
    "page_count", "freelist_count", "encoding",
})

# Table-valued functions that read their arguments only, no page.
_PAGE_SAFE_FUNCTIONS = frozenset({"json_each", "json_tree"})


@dataclass(frozen=True)
class StateEntry:
    """One database state: *kind* "uncommitted", "current", "tx" (after
    committed transaction *tx*, ending at its commit frame *end_frame*) or
    "base" (the database file before the WAL, end_frame 0). *unavailable*:
    why the state can't be rebuilt (None: it can). *page_count*: pages in
    the state. *lost*: its pages a checkpoint overwrote; *absent*: its pages
    in no file -- both zeros in its copy."""
    kind: str
    end_frame: int
    tx: int | None = None
    unavailable: Status | None = None
    page_count: int = 0
    lost: frozenset[int] = frozenset()
    absent: frozenset[int] = frozenset()

    def label(self) -> Status:
        """The state's name in the list of states."""
        if self.kind == "tx":
            return Status("state.label_tx", {"tx": self.tx})
        return Status(f"state.label_{self.kind}")

    def title(self) -> Status:
        """The state's name where a result of it is shown or exported."""
        if self.kind == "tx":
            return Status("state.title_tx", {"tx": self.tx, "frame": self.end_frame})
        return self.label()

    def file_tag(self) -> str:
        """The state in a file name."""
        if self.kind == "tx":
            return f"wal-tx{self.tx}"
        return {"base": "wal-base", "uncommitted": "wal-uncommitted"}.get(self.kind, "")


def _n_backfill(checkpoint: WalCheckpoint | None) -> int | None:
    """Frames a checkpoint copied into the database file, None if not known."""
    return checkpoint.backfilled if checkpoint is not None and checkpoint.usable else None


def list_states(
    db_path: Path, wal: bytes, frames: list[dict[str, Any]], page_size: int,
    checkpoint: WalCheckpoint | None, encrypted: bool,
) -> list[StateEntry]:
    """Every database state the WAL gives, newest first: the uncommitted
    tail (if the log ends with frames after its last commit), the current
    state, every earlier committed transaction, the database file before
    the WAL. Empty when there is no state but the current one.

    *frames*: classify_wal_frames(); *checkpoint*: the -shm's WAL-index
    header. Without a usable one it can't be known whether a checkpoint
    overwrote pages of an earlier state, so those states are unavailable.
    *encrypted* (SQLCipher): the pages can't be read here, so only states
    no checkpoint overwrote part of are available, and only where the WAL
    records their size."""
    log = [f for f in frames if f["tx"] is not None]
    commits = [f for f in log if f["is_commit"]]
    tail = bool(log) and not log[-1]["is_commit"]
    if not page_size or (not commits and not tail):
        return []
    n_backfill = _n_backfill(checkpoint)
    try:
        file_pages = db_path.stat().st_size // page_size
    except OSError:
        file_pages = 0
    states = WalStates(db_path, wal, frames, page_size, n_backfill or 0)
    try:
        def entry(kind: str, end: int, tx: int | None, commit_size: int | None) -> StateEntry:
            return _entry(states, kind, end, tx, commit_size, n_backfill, encrypted, file_pages, page_size)

        out: list[StateEntry] = []
        if tail:
            out.append(entry("uncommitted", log[-1]["frame"], log[-1]["tx"], None))
        if commits:
            out.append(StateEntry("current", commits[-1]["frame"], commits[-1]["tx"]))
            for f in reversed(commits[:-1]):
                out.append(entry("tx", f["frame"], f["tx"], f["db_size"]))
            out.append(entry("base", 0, None, None))
        else:
            out.append(StateEntry("current", 0))
    finally:
        states.close()
    return out


def _entry(
    states: WalStates, kind: str, end: int, tx: int | None, commit_size: int | None,
    n_backfill: int | None, encrypted: bool, file_pages: int, page_size: int,
) -> StateEntry:
    def refused(code: str) -> StateEntry:
        return StateEntry(kind, end, tx, unavailable=Status(code))

    # The uncommitted tail ends after the last commit frame, beyond every
    # frame a checkpoint copies (nBackfill <= mxFrame): nothing of it is lost.
    if kind != "uncommitted" and n_backfill is None:
        return refused("state.unavailable_no_shm")
    state = states.state(end)
    if encrypted:
        if state.lost:
            return refused("state.unavailable_checkpoint_encrypted")
        # Page 1's header is encrypted; the size is the commit frame's, or
        # the file's for the file before the WAL (nothing lost: nothing of
        # it was overwritten). The uncommitted tail records none.
        size = commit_size if kind == "tx" else file_pages if kind == "base" else None
        if not size:
            return refused("state.unavailable_size_encrypted")
        if any(state.read(p) is None for p in range(file_pages + 1, size + 1)):
            return refused("state.unavailable_absent")
        return StateEntry(kind, end, tx, page_count=size)
    page1 = state.read(1)
    if page1 is None or len(page1) < 100:
        return refused("state.unavailable_checkpoint" if 1 in state.lost else "state.unavailable_absent")
    # The header's database size counts only while the change counter
    # (offset 24) matches version-valid-for (offset 92) -- file format 1.3.7.
    header_size = struct.unpack_from(">I", page1, 28)[0]
    if not header_size or page1[24:28] != page1[92:96]:
        header_size = 0
    if kind == "tx":
        if header_size and header_size != commit_size:
            return refused("state.unavailable_size_mismatch")
        size = commit_size or 0
    elif kind == "base":
        size = header_size or (file_pages if n_backfill == 0 else 0)
    else:
        size = header_size
    if not size:
        return refused("state.unavailable_size")
    lost = frozenset(p for p in state.lost if p <= size)
    absent = frozenset(p for p in range(file_pages + 1, size + 1) if p not in lost and state.read(p) is None)
    bad = lost | absent
    if bad:
        usable = page_size - page1[20]
        met = _schema_pages_met(state.read, usable, bad)
        if met:
            return refused("state.unavailable_checkpoint" if met & lost else "state.unavailable_absent")
    return StateEntry(kind, end, tx, page_count=size, lost=lost, absent=absent)


def _tree_pages(
    read: Callable[[int], bytes | None], root: int, usable: int, bad: frozenset[int],
) -> tuple[set[int], set[int]]:
    """Every page of the b-tree rooted at *root* -- interior, leaf and the
    overflow pages of its cells (file format 1.6) -- and the pages of
    *bad* (or unreadable) the walk met. A page of *bad* is never read: the
    pages below it (children, the rest of an overflow chain) can't be known."""
    pages: set[int] = set()
    met: set[int] = set()

    def take(num: int) -> bytes | None:
        pages.add(num)
        page = None if num in bad else read(num)
        if page is None:
            met.add(num)
        return page

    pending = [root]
    while pending:
        num = pending.pop()
        if num < 1 or num in pages:
            continue
        page = take(num)
        if page is None:
            continue
        offset = 100 if num == 1 else 0
        header = _btree_header(page, offset)
        if header is None:
            continue
        page_type, header_size, count = header
        for cell in _cell_offsets(page, offset, header_size, count, usable):
            if page_type in _INTERIOR and cell + 4 <= usable:
                pending.append(_u32(page, cell))
            head = _cell_overflow_head(page, cell, page_type, usable)
            if head is None:
                continue
            next_page, remaining = head
            while remaining > 0 and next_page >= 1 and next_page not in pages:
                overflow = take(next_page)
                if overflow is None or len(overflow) < 4:
                    break
                remaining -= usable - 4
                next_page = _u32(overflow, 0)
        if page_type in _INTERIOR:
            pending.append(_u32(page, offset + 8))
    return pages, met


@dataclass(frozen=True)
class _SchemaObject:
    type: str
    name: str
    tbl_name: str
    rootpage: int
    sql: str


def _schema_rows(read: Callable[[int], bytes | None], usable: int, pages: set[int]) -> list[_SchemaObject]:
    """sqlite_master's rows from its leaf pages among *pages* (its b-tree)."""
    out: list[_SchemaObject] = []
    for num in sorted(pages):
        page = read(num)
        offset = 100 if num == 1 else 0
        if page is None or len(page) <= offset or page[offset] != PAGE_TYPE_TABLE_LEAF:
            continue
        for _rowid, values in parse_table_leaf_page(
            page, page_size=usable, overflow_reader=read, btree_offset=offset,
        ) or []:
            if len(values) < 5:
                continue
            kind, name, tbl_name, rootpage, sql = values[:5]
            out.append(_SchemaObject(
                str(kind), str(name), str(tbl_name),
                rootpage if isinstance(rootpage, int) else 0, sql if isinstance(sql, str) else "",
            ))
    return out


def _schema_pages_met(read: Callable[[int], bytes | None], usable: int, bad: frozenset[int]) -> set[int]:
    """The pages of *bad* among the ones SQLite reads to load the schema
    whatever the query: sqlite_master's b-tree, and the sqlite_stat tables
    (the query planner's statistics, read with the schema)."""
    pages, met = _tree_pages(read, 1, usable, bad)
    if met:
        return met
    for obj in _schema_rows(read, usable, pages):
        if obj.type == "table" and obj.name.lower().startswith("sqlite_stat") and obj.rootpage > 0:
            met |= _tree_pages(read, obj.rootpage, usable, bad)[1]
    return met


def write_state_copy(
    db_path: Path, wal: bytes, frames: list[dict[str, Any]], page_size: int,
    checkpoint: WalCheckpoint | None, entry: StateEntry, path: Path,
) -> None:
    """Write *entry*'s state (from list_states() with the same inputs) as a
    database file at *path* -- the caller's path, nothing else is written:
    its pages 1..page_count. Its lost and absent pages are written as zeros.
    That is safe only because StateCopy refuses every table and query that
    would read one of them: the zeros are never read as the state's
    content."""
    states = WalStates(db_path, wal, frames, page_size, _n_backfill(checkpoint) or 0)
    bad = entry.lost | entry.absent
    zeros = bytes(page_size)
    try:
        state = states.state(entry.end_frame)
        with open(path, "wb") as out:
            for num in range(1, entry.page_count + 1):
                page = None if num in bad else state.read(num)
                out.write(page if page is not None and len(page) == page_size else zeros)
    finally:
        states.close()


@dataclass
class StateCopy:
    """An earlier state's database copy (write_state_copy()) and what of it
    can be read: a table whose b-tree or an index's b-tree on it (interior,
    leaf, overflow pages) holds a page missing from the copy is not
    available, nor is a query reading one. The copy is read ``rb``; the
    query checks work on a connection the caller opened to it."""
    entry: StateEntry
    path: Path
    page_size: int
    _schema: dict[str, _SchemaObject] | None = None
    _usable: int = 0
    _refused: dict[str, list[Status]] = field(default_factory=dict)

    @property
    def complete(self) -> bool:
        """Whether the copy holds every page of the state."""
        return not (self.entry.lost or self.entry.absent)

    def _read(self, num: int) -> bytes | None:
        if not 1 <= num <= self.entry.page_count:
            return None
        with open(self.path, "rb") as f:
            f.seek((num - 1) * self.page_size)
            page = f.read(self.page_size)
        return page if len(page) == self.page_size else None

    def _objects(self) -> dict[str, _SchemaObject]:
        if self._schema is None:
            page1 = self._read(1) or b""
            self._usable = self.page_size - (page1[20] if len(page1) > 20 else 0)
            pages, _met = _tree_pages(self._read, 1, self._usable, frozenset())
            self._schema = {o.name.lower(): o for o in _schema_rows(self._read, self._usable, pages)}
        return self._schema

    def table_refusals(self, table: str) -> list[Status]:
        """Why *table* (a table of the state's schema) can't be read in
        this state; empty when it can. Its own b-tree and every index's on
        it count: the query planner may read an index although a query
        names only the table."""
        if self.complete:
            return []
        key = table.lower()
        if key in self._refused:
            return self._refused[key]
        objects = self._objects()
        obj = objects.get(key)
        out: list[Status] = []
        if obj is not None and obj.type == "table":
            if obj.rootpage <= 0:
                out.append(Status("state.table_virtual", {"table": obj.name}))
            else:
                roots = [obj.rootpage] + [
                    o.rootpage for o in objects.values()
                    if o.type == "index" and o.tbl_name.lower() == key and o.rootpage > 0
                ]
                bad = self.entry.lost | self.entry.absent
                met: set[int] = set()
                for root in roots:
                    met |= _tree_pages(self._read, root, self._usable, bad)[1]
                lost = sorted(met & self.entry.lost)
                absent = sorted(met - self.entry.lost)
                if lost:
                    out.append(Status("state.table_lost", {"table": obj.name, "pages": _tx_ranges(lost)}))
                if absent:
                    out.append(Status("state.table_absent", {"table": obj.name, "pages": _tx_ranges(absent)}))
        self._refused[key] = out
        return out

    def _read_refusals(self, name: str) -> list[Status]:
        key = name.lower()
        if key in _SCHEMA_TABLES:
            return []
        obj = self._objects().get(key)
        if obj is not None:
            return self.table_refusals(obj.name) if obj.type == "table" else []
        if key in _PAGE_SAFE_FUNCTIONS or (key.startswith("pragma_") and key[7:] in PAGE_SAFE_PRAGMAS):
            return []
        # An eponymous virtual table (dbstat, sqlite_dbpage, ...): it may
        # read any page.
        return [Status("state.table_virtual", {"table": name})]

    def query_refusals(self, conn: Any, sql: str) -> list[Status]:
        """Why *sql* can't be run on *conn* (a connection to this copy):
        the tables it reads (directly, through views, subqueries) that
        aren't available, PRAGMAs and virtual tables that may read any
        page. Found while SQLite prepares the statement (EXPLAIN: nothing is
        read but the schema). A statement that fails to prepare still gets
        what was found before the failure. Empty when it can run -- or when
        it fails to prepare before anything was found, which running it
        then reports."""
        if self.complete:
            return []
        reads: dict[str, None] = {}
        pragmas: dict[str, None] = {}

        def collect(action: int, arg1: str | None, _arg2: str | None, _db: str | None, _inner: str | None) -> int:
            if action == sqlite3.SQLITE_READ and arg1:
                reads[arg1] = None
            elif action == sqlite3.SQLITE_PRAGMA and arg1:
                pragmas[arg1.lower()] = None
            return sqlite3.SQLITE_OK

        conn.set_authorizer(collect)
        try:
            conn.execute("EXPLAIN " + sql)
        except Exception:  # noqa: BLE001 -- what was collected up to the failure still counts
            # Nothing collected: running it reports why it doesn't prepare.
            if not reads and not pragmas:
                return []
        finally:
            self.install_guard(conn)
        found = [status for name in reads for status in self._read_refusals(name)]
        found += [Status("state.pragma_refused", {"pragma": p})
                  for p in pragmas if p not in PAGE_SAFE_PRAGMAS]
        out: list[Status] = []
        for status in found:
            if status not in out:
                out.append(status)
        return out

    def install_guard(self, conn: Any) -> None:
        """Make *conn* (a connection to this copy) refuse every read
        query_refusals() refuses: a statement reading a page missing from
        the copy is never prepared, whoever runs it."""
        if self.complete:
            conn.set_authorizer(None)
            return

        def guard(action: int, arg1: str | None, _arg2: str | None, _db: str | None, _inner: str | None) -> int:
            if action == sqlite3.SQLITE_READ and arg1 and self._read_refusals(arg1):
                return sqlite3.SQLITE_DENY
            if action == sqlite3.SQLITE_PRAGMA and arg1 and arg1.lower() not in PAGE_SAFE_PRAGMAS:
                return sqlite3.SQLITE_DENY
            return sqlite3.SQLITE_OK

        conn.set_authorizer(guard)
