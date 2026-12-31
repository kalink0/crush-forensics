# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Earlier database states: the database file before the WAL, the state
after each committed WAL transaction, the state with the uncommitted
frames at the end of the log, and a state an overlay of pages gives (e.g.
what a rollback journal restores) -- and the page -> table map of each,
read from the files without sqlite3."""
from __future__ import annotations

import bisect
import sqlite3
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Literal

from .btree import _read_page, walk_btree
from .page import PAGE_TYPE_INDEX_INTERIOR, PAGE_TYPE_TABLE_INTERIOR, PAGE_TYPE_TABLE_LEAF, parse_table_leaf_page
from .status import Status
from .wal import _WAL_FRAME_HEADER_SIZE, WalCheckpoint


def _is_interior(page_num: int, page: bytes, index_too: bool) -> bool:
    offset = 100 if page_num == 1 else 0
    if len(page) <= offset:
        return False
    return page[offset] == PAGE_TYPE_TABLE_INTERIOR or (index_too and page[offset] == PAGE_TYPE_INDEX_INTERIOR)


SchemaCache = dict[tuple[tuple[str, str], ...], tuple[set[str], str | None]]


def _without_rowid_of_schema(
    schema: tuple[tuple[str, str], ...], cache: SchemaCache,
) -> tuple[set[str], str | None]:
    """The WITHOUT ROWID tables among *schema* (table name, CREATE TABLE
    text, as one database state's sqlite_master stores them), decided by
    SQLite's own parse of that text: the rows are loaded as the schema of an
    empty in-memory database -- placeholder tables whose sqlite_master rows
    are rewritten to the stored name and text -- and PRAGMA table_list
    ("wr") read, as without_rowid_tables() does for the open database.
    Loading a schema, unlike running CREATE TABLE, accepts what an opened
    file accepts (reserved sqlite_ names, collations and functions this
    process doesn't define). Returns (tables, None), or (empty set, SQLite's
    message) when the schema can't be loaded."""
    if schema in cache:
        return cache[schema]
    result: set[str] = set()
    error: str | None = None
    conn = sqlite3.connect(":memory:")
    try:
        for i in range(len(schema)):
            conn.execute(f"CREATE TABLE crush_placeholder_{i}(x)")
        rowids = [r[0] for r in conn.execute("SELECT rowid FROM sqlite_master ORDER BY rowid")]
        conn.execute("PRAGMA writable_schema=ON")
        for rowid, (name, sql) in zip(rowids, schema):
            conn.execute("UPDATE sqlite_master SET name=?, tbl_name=?, sql=? WHERE rowid=?", (name, name, sql, rowid))
        version = conn.execute("PRAGMA schema_version").fetchone()[0]
        conn.execute(f"PRAGMA schema_version={int(version) + 1}")
        conn.execute("PRAGMA writable_schema=OFF")
        rows = conn.execute("PRAGMA main.table_list").fetchall()
        result = {str(r[1]) for r in rows if r[2] == "table" and r[4]}
    except sqlite3.Error as exc:
        error = str(exc)
    finally:
        conn.close()
    cache[schema] = (result, error)
    return result, error


@dataclass(frozen=True)
class _State:
    """One earlier database state: "base" (the database file without the
    WAL's frames), "tx" (after committed WAL transaction *tx*),
    "uncommitted" (with the uncommitted WAL frames of transaction *tx*) or
    "journal" (as the rollback journal restores it). *lost*: for the base
    state, the pages a checkpoint overwrote in the database file (as
    ranges, "" if none)."""
    kind: Literal["base", "tx", "uncommitted", "journal"]
    tx: int = 0
    lost: str = ""


def _tx_ranges(txs: list[int]) -> str:
    """Sorted transaction numbers as ranges: [3, 4, 5, 60] -> "3–5, 60"."""
    def piece(a: int, b: int) -> str:
        return str(a) if a == b else f"{a}–{b}"

    parts: list[str] = []
    start = prev = txs[0]
    for n in txs[1:]:
        if n != prev + 1:
            parts.append(piece(start, prev))
            start = n
        prev = n
    parts.append(piece(start, prev))
    return ", ".join(parts)


def _state_labels(states: list[_State]) -> list[Status]:
    """Every state of *states*, compactly: the base file, the committed WAL
    transactions as ranges, the uncommitted tail, the journal's state."""
    kinds = {s.kind for s in states}
    out: list[Status] = []
    for base in sorted({s for s in states if s.kind == "base"}, key=lambda s: s.lost):
        out.append(
            Status("btree.state_wal_base_checkpointed", {"pages": base.lost}) if base.lost
            else Status("btree.state_wal_base")
        )
    txs = sorted({s.tx for s in states if s.kind == "tx"})
    if len(txs) == 1:
        out.append(Status("btree.state_wal_tx", {"tx": txs[0]}))
    elif txs:
        out.append(Status("btree.state_wal_txs", {"txs": _tx_ranges(txs)}))
    for tx in sorted({s.tx for s in states if s.kind == "uncommitted"}):
        out.append(Status("btree.state_wal_uncommitted", {"tx": tx}))
    if "journal" in kinds:
        out.append(Status("btree.state_journal"))
    return out


class _StateFindings:
    """Statuses found in earlier database states (WAL transactions, the
    state a rollback journal restores), each under a code of its own. One
    finding repeated in several states (e.g. every transaction rebuild
    meets the same page) is one status naming every state it holds in."""

    def __init__(self) -> None:
        self._found: dict[tuple[Any, ...], list[Any]] = {}

    def add(self, code: str, params: dict[str, Any], state: _State, detail: str = "") -> None:
        key = (code, tuple(sorted((k, repr(v)) for k, v in params.items())), detail)
        entry = self._found.get(key)
        if entry is None:
            self._found[key] = [code, dict(params), {state}, detail]
        else:
            entry[2].add(state)

    def emit(self, problems: list[Status] | None) -> None:
        if problems is None:
            return
        for code, params, states, detail in self._found.values():
            problems.append(Status(code, {**params, "states": _state_labels(list(states))}, detail=detail))


def _wal_state(tx: int | None, committed: bool) -> _State:
    """A database state the WAL gives: the database file without the
    WAL's frames (tx None), after committed transaction *tx*, or with the
    uncommitted frames of transaction *tx*."""
    if tx is None:
        return _State("base")
    return _State("tx" if committed else "uncommitted", tx)


def _snapshot_tables(
    read: Callable[[int], bytes | None], page_size: int,
    page_type: Callable[[int], int | None] | None = None,
    schema_cache: SchemaCache | None = None,
    found: list[tuple[str, dict[str, Any], str]] | None = None,
) -> tuple[dict[int, str], set[int], bool]:
    """The page -> table map of one database state, read through *read*
    alone (no sqlite3 on the file): sqlite_master's b-tree from page 1 gives
    every table's root page and CREATE TABLE text, each table's b-tree is
    walked from its root (walk_btree) -- a table b-tree for a rowid table,
    an index b-tree for a WITHOUT ROWID table (see
    _without_rowid_of_schema(); ordinary indexes stay out of the map, as in
    build_page_table_map()). Returns (map, structure pages, has WITHOUT
    ROWID tables): the structure pages are every page whose change can
    change the map -- sqlite_master's own pages, every interior page of a
    table's b-tree and every page whose type doesn't fit its b-tree.
    *page_type* (the b-tree page type byte alone) spares reading every leaf
    page in full; only interior pages are read. What doesn't hold in that
    state goes to *found* as (code, params, detail):
    btree.without_rowid_unknown_state, page_type_unexpected_state -- a
    finding stays as long as no structure page changes."""
    structure: set[int] = set()
    roots: list[tuple[str, int, str | None]] = []
    pending = [1]
    seen: set[int] = set()
    while pending:
        num = pending.pop()
        if num in seen:
            continue
        seen.add(num)
        structure.add(num)
        page = read(num)
        offset = 100 if num == 1 else 0
        if page is None or len(page) < offset + 8:
            continue
        kind = page[offset]
        if kind == PAGE_TYPE_TABLE_LEAF:
            for _rowid, values in parse_table_leaf_page(
                page, page_size=page_size, btree_offset=offset, overflow_reader=read,
            ) or []:
                if len(values) >= 4 and values[0] == "table" and isinstance(values[3], int) and values[3] > 0:
                    sql = values[4] if len(values) >= 5 and isinstance(values[4], str) else None
                    roots.append((str(values[1]), values[3], sql))
        elif kind == PAGE_TYPE_TABLE_INTERIOR and len(page) >= offset + 12:
            pending.extend(_child_pages(page, offset))
    schema = tuple((name, sql) for name, _root, sql in roots if sql is not None)
    without_rowid, error = _without_rowid_of_schema(schema, {} if schema_cache is None else schema_cache)
    if error is not None and found is not None:
        found.append(("btree.without_rowid_unknown_state", {}, error))
    walked: list[Status] = []
    mapping: dict[int, str] = {}
    for name, root, _sql in roots:
        kind_name: Literal["table", "index"] = "index" if name in without_rowid else "table"
        for num in walk_btree(root, read, kind_name, walked, owner=name, page_type=page_type,
                              interior_pages=structure):
            mapping.setdefault(num, name)
    for issue in walked:
        if isinstance(issue.params.get("page"), int):
            structure.add(issue.params["page"])
        if found is not None:
            # walk_btree reports in the terms of the current file; here it is
            # a fact of this earlier state
            code = "btree.page_type_unexpected_state" if issue.code == "btree.page_type_unexpected" \
                else issue.code
            found.append((code, dict(issue.params), ""))
    return mapping, structure, bool(without_rowid)


def _child_pages(page: bytes, offset: int) -> list[int]:
    """The child page numbers of a table-interior page (cells + rightmost)."""
    cell_count = struct.unpack_from(">H", page, offset + 3)[0]
    out = [struct.unpack_from(">I", page, offset + 8)[0]]
    for i in range(cell_count):
        ptr = offset + 12 + i * 2
        if ptr + 2 > len(page):
            break
        cell = struct.unpack_from(">H", page, ptr)[0]
        if cell + 4 <= len(page):
            out.append(struct.unpack_from(">I", page, cell)[0])
    return [c for c in out if c]


def page_tables_of_state(
    db_path: Path, page_size: int, overlay: dict[int, bytes],
    problems: list[Status] | None = None,
) -> dict[int, str]:
    """The page -> table map of the database state the base file gives
    with *overlay* (page number -> bytes) laid over it -- e.g. the state a
    rollback journal restores. Read without sqlite3 on the file (see
    _snapshot_tables); *problems* receives why attribution may be missing."""
    if not page_size:
        return {}
    try:
        db_file: Any = open(db_path, "rb")
        page_count = db_path.stat().st_size // page_size
    except OSError:
        db_file, page_count = None, 0

    def read(num: int) -> bytes | None:
        return _read_page(num, overlay, page_size, db_file, page_count)

    findings = _StateFindings()
    found: list[tuple[str, dict[str, Any], str]] = []
    try:
        return _snapshot_tables(read, page_size, found=found)[0]
    finally:
        if db_file is not None:
            db_file.close()
        for code, params, detail in found:
            findings.add(code, params, _State("journal"), detail)
        findings.emit(problems)


@dataclass(frozen=True)
class DbState:
    """One database state the WAL gives (see WalStates.state()): *read* a
    page's bytes and *page_type* its b-tree page type byte as they are in
    that state, None for a page not in the files or in *lost*. *lost*: the
    pages whose content in this state no file holds any more -- a checkpoint
    copied a later frame of the page into the database file, and the WAL
    only holds that later version."""
    end_frame: int
    read: Callable[[int], bytes | None]
    page_type: Callable[[int], int | None]
    lost: frozenset[int]


class WalStates:
    """The pages of every database state a WAL gives: the database file
    before the WAL, the state after each committed transaction, and the
    state with the uncommitted frames at the end of the log.

    For the state ending at log frame E, page p is:
      1. the last log frame <= E that writes p, if any;
      2. otherwise lost, if a log frame in (E, n_backfill] writes p: a
         checkpoint copied that later frame into the database file, over the
         version state E had, and the WAL doesn't hold the earlier one;
      3. otherwise the database file's page.
    With n_backfill 0 (nothing checkpointed, or not known) this is the
    database file plus the log frames up to E.

    *frames* is classify_wal_frames()'s list: frame numbers count from the
    start of the WAL file, 1-based, as nBackfill in the -shm does (see
    WalCheckpoint), so n_backfill compares with them directly. Only frames of
    the log SQLite reads (tx not None) are used. Close the database file
    with close()."""

    def __init__(
        self, db_path: Path, wal_data: bytes, frames: list[dict[str, Any]], page_size: int,
        n_backfill: int = 0,
    ) -> None:
        self._wal = wal_data
        self._page_size = page_size
        self.n_backfill = n_backfill
        self._writes: dict[int, list[int]] = {}
        self._data_offset: dict[int, int] = {}
        for f in frames:
            if f["tx"] is not None:
                self._writes.setdefault(f["page"], []).append(f["frame"])
                self._data_offset[f["frame"]] = f["offset"] + _WAL_FRAME_HEADER_SIZE
        try:
            self._db_file: Any = open(db_path, "rb")
            self._page_count = db_path.stat().st_size // page_size if page_size else 0
        except OSError:
            self._db_file, self._page_count = None, 0

    def close(self) -> None:
        if self._db_file is not None:
            self._db_file.close()
            self._db_file = None

    def _file_bytes(self, num: int, offset: int, size: int) -> bytes | None:
        if self._db_file is None or not (1 <= num <= self._page_count):
            return None
        self._db_file.seek((num - 1) * self._page_size + offset)
        data = self._db_file.read(size)
        return data if len(data) == size else None

    def state(self, end_frame: int) -> DbState:
        """The state after log frame *end_frame* (0: the database file
        before the WAL; a commit frame: after its transaction)."""
        latest: dict[int, int] = {}
        lost: set[int] = set()
        for page, writes in self._writes.items():
            idx = bisect.bisect_right(writes, end_frame)
            if idx:
                latest[page] = writes[idx - 1]
            elif writes[0] <= self.n_backfill:
                lost.add(page)
        page_size = self._page_size

        def read(num: int) -> bytes | None:
            frame = latest.get(num)
            if frame is not None:
                start = self._data_offset[frame]
                return self._wal[start:start + page_size]
            if num in lost:
                return None
            return self._file_bytes(num, 0, page_size)

        def page_type(num: int) -> int | None:
            offset = 100 if num == 1 else 0
            frame = latest.get(num)
            if frame is not None:
                start = self._data_offset[frame] + offset
                return self._wal[start] if start < len(self._wal) else None
            if num in lost:
                return None
            byte = self._file_bytes(num, offset, 1)
            return byte[0] if byte else None

        return DbState(end_frame, read, page_type, frozenset(lost))


def wal_frame_tables(
    db_path: Path,
    wal_data: bytes,
    frames: list[dict[str, Any]],
    page_size: int,
    current_map: dict[int, str],
    problems: list[Status] | None = None,
    checkpoint: WalCheckpoint | None = None,
    from_current: set[int] | None = None,
) -> dict[int, str]:
    """The table each WAL frame's page belonged to when the frame was
    written: {frame number: table name}, for frames of a page of a table's
    b-tree (table b-tree of a rowid table, index b-tree of a WITHOUT ROWID
    table). *problems* receives why attribution may be missing.

    A committed frame belongs to the database state its transaction
    committed, an uncommitted frame to the state of the whole log SQLite
    reads; each state's pages come from WalStates, with *checkpoint*'s
    nBackfill (the -shm's WAL-index header; not usable or None: as if
    nothing was checkpointed, and *problems* says the earlier states are not
    verified). The table is the one whose b-tree reaches the page in that
    state -- a page freed or reused later keeps the table it had. Frames
    outside the log (Invalid, WAL slack: no state they belong to can be
    rebuilt from the files) and Active frames (the current state) get
    *current_map*. The map is rebuilt only for a transaction that writes a
    structure page (see _snapshot_tables); any other write leaves every
    table's pages as they were.

    A state whose walk meets a page a checkpoint overwrote (WalStates' lost
    pages) has an incomplete map: a frame whose page is reached through
    known pages keeps its exact table; a frame whose page isn't reached gets
    the table its page has in *current_map*, and its number goes to
    *from_current*. That is a marked fallback, not a reconstruction: the
    page's table in its own state can't be read from the files, the current
    table is the only candidate there is, and the mark travels with the
    frame so it is never shown as the earlier state's table. A page with no
    table in *current_map* stays unattributed; the state's finding names the
    lost pages."""
    out: dict[int, str] = {}
    if not frames or not page_size:
        return out
    if checkpoint is None or not checkpoint.usable:
        if problems is not None and any(f["status"] in ("Superseded", "Uncommitted") for f in frames):
            reason = checkpoint.reason if checkpoint is not None else Status("wal.shm_not_read")
            problems.append(Status("wal.states_unverified", {"reason": reason}))
    n_backfill = checkpoint.backfilled if checkpoint is not None else 0
    states = WalStates(db_path, wal_data, frames, page_size, n_backfill)
    current = [states.state(0)]
    # Lost pages the walk of the state last rebuilt met.
    met_lost: set[int] = set()

    def read(num: int) -> bytes | None:
        if num in current[0].lost:
            met_lost.add(num)
            return None
        return current[0].read(num)

    def page_type(num: int) -> int | None:
        if num in current[0].lost:
            met_lost.add(num)
            return None
        return current[0].page_type(num)

    schema_cache: SchemaCache = {}
    findings = _StateFindings()
    # What doesn't hold in the state last rebuilt; it holds in every later
    # state until a structure page changes (then the map is rebuilt).
    state_found: list[tuple[str, dict[str, Any], str]] = []

    def rebuild() -> tuple[dict[int, str], set[int], bool]:
        state_found.clear()
        met_lost.clear()
        snapshot, structure, index_too = _snapshot_tables(read, page_size, page_type, schema_cache, state_found)
        # A lost page met may be a structure page: when a frame writes it,
        # the map is rebuilt. Lost pages only become known by being written.
        structure |= met_lost
        if met_lost:
            state_found.append(("btree.pages_lost_checkpoint_state",
                                {"pages": _tx_ranges(sorted(met_lost))}, ""))
        return snapshot, structure, index_too

    def record(state: _State) -> None:
        for code, params, detail in state_found:
            findings.add(code, params, state, detail)

    try:
        # A page that becomes an interior page (a root leaf split) can
        # change the map although it was no structure page: a table-interior
        # page always, an index-interior page when the state has WITHOUT
        # ROWID tables (ordinary indexes are not in the map).
        snapshot, structure, index_too = rebuild()
        incomplete = bool(met_lost)
        base_lost = current[0].lost
        record(_State("base", lost=_tx_ranges(sorted(base_lost)) if base_lost else ""))
        log = [f for f in frames if f["tx"] is not None]
        pending: list[dict[str, Any]] = []
        for f in log:
            pending.append(f)
            if not (f["is_commit"] or f is log[-1]):
                continue
            current[0] = states.state(f["frame"])
            if any(p["page"] in structure or _is_interior(p["page"], current[0].read(p["page"]) or b"", index_too)
                   for p in pending):
                snapshot, structure, index_too = rebuild()
                incomplete = bool(met_lost)
            record(_wal_state(f["tx"], f["is_commit"]))
            for p in pending:
                if p["status"] not in ("Superseded", "Uncommitted"):
                    continue
                if p["page"] in snapshot:
                    out[p["frame"]] = snapshot[p["page"]]
                elif incomplete and p["page"] in current_map:
                    out[p["frame"]] = current_map[p["page"]]
                    if from_current is not None:
                        from_current.add(p["frame"])
            pending = []
    finally:
        states.close()
        findings.emit(problems)
    for f in frames:
        if f["frame"] not in out and f["status"] not in ("Superseded", "Uncommitted"):
            table = current_map.get(f["page"])
            if table is not None:
                out[f["frame"]] = table
    return out
