# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Crush's side of the IndexedDB decoders (crush/formats/indexeddb).

Wires the self-contained decoders into Crush: the decompressors Crush has
(vendored ccl_simplesnappy, backports.zstd / compression.zstd), the blob
folder as the evidence source holds it (never the examiner's disk for a
path inside an archive or image), and status codes turned into ParseIssues
("indexeddb." + code; texts in crush/core/issues.py).
"""
from __future__ import annotations

import io
import logging
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

from crush.core.issues import ParseIssue
from crush.core.sql_ident import quote_ident
from crush.core.sqlite_freeblocks import scan_database_freeblocks
from crush.core.sqlite_freelist import carve_freelist_rows, carve_targets, walk_freelist_pages
from crush.core.sqlite_wal import (
    TableRecordLayout,
    WalCheckpoint,
    build_page_table_map,
    build_wal_page_index,
    build_wal_page_overlay,
    classify_wal_frames,
    decode_table_page,
    page_accessors,
    read_table_layouts,
    wal_frame_tables,
)
from crush.core.vfs import VFS, DirectoryVFS, FileVFS, VFSNode, find_node
from crush.formats.indexeddb import detect
from crush.formats.indexeddb.chromium_leveldb import LevelDBRecord, build_source
from crush.formats.indexeddb.chromium_sqlite import (
    ROWID_ALIAS,
    TABLE_FROM_CURRENT,
    CarvedRow,
    SQLiteRow,
    carved_candidates,
)
from crush.formats.indexeddb.chromium_sqlite import build_source as build_chromium_sqlite
from crush.formats.indexeddb.chromium_sqlite import freeblock as chromium_freeblock
from crush.formats.indexeddb.firefox_sqlite import ROWID_ALIAS as FIREFOX_ROWID_ALIAS
from crush.formats.indexeddb.firefox_sqlite import build_source as build_firefox_sqlite
from crush.formats.indexeddb.firefox_sqlite import carved_candidates as firefox_carved_candidates
from crush.formats.indexeddb.firefox_sqlite import freeblock as firefox_freeblock
from crush.formats.indexeddb.model import Freeblock, IndexedDBSource
from crush.formats.indexeddb.status import Status
from crush.formats.indexeddb.webkit_sqlite import BYTE_COLUMNS as WEBKIT_BYTE_COLUMNS
from crush.formats.indexeddb.webkit_sqlite import ROWID_ALIAS as WEBKIT_ROWID_ALIAS
from crush.formats.indexeddb.webkit_sqlite import build_source as build_webkit_sqlite
from crush.formats.indexeddb.webkit_sqlite import carved_candidates as webkit_carved_candidates
from crush.formats.indexeddb.webkit_sqlite import freeblock as webkit_freeblock
from crush.third_party.ccl_simplesnappy import ccl_simplesnappy

_logger = logging.getLogger(__name__)

CHROMIUM_COMPARATOR = "idb_cmp1"

# The backends' display names (Properties panel, view titles).
BACKEND_LABELS = {
    "chromium_leveldb": "Chromium, LevelDB",
    "chromium_sqlite": "Chromium, SQLite",
    "firefox": "Firefox",
    "webkit": "WebKit",
}

def format_short_name(source: IndexedDBSource) -> str:
    """The formats.db short name of a decoded source's backend (the parsers'
    ParseResult.format_short_name), e.g. "IndexedDB (Chromium, LevelDB)"."""
    return f"IndexedDB ({BACKEND_LABELS[source.backend]})"


# Status params that are a code word, shown as a sentence of their own.
_REASON_PARAMS = {"reason"}


def snappy_decompress(data: bytes) -> bytes:
    """Raw (unframed) Snappy, as Chromium's IndexedDB writes it."""
    return ccl_simplesnappy.decompress(io.BytesIO(data))


def to_issue(status: Status) -> ParseIssue:
    """A decoder status as Crush's ParseIssue."""
    params: dict[str, Any] = {}
    detail: str = ""
    for key, value in status.params.items():
        if key == "detail":
            detail = str(value)
        elif key in _REASON_PARAMS and isinstance(value, str):
            params[key] = ParseIssue(f"indexeddb.reason.{value}")
        elif key == "issue" and isinstance(value, dict):
            # a Crush issue the bridge carried through (see _carried())
            params[key] = ParseIssue(str(value.get("code")), dict(value.get("params") or {}),
                                     detail=str(value.get("detail") or ""))
        else:
            params[key] = value
    if status.code == "decode.nesting_too_deep":
        return ParseIssue("common.nesting_limit")
    return ParseIssue(f"indexeddb.{status.code}", params, detail=detail)


def issues(statuses: list[Status]) -> list[ParseIssue]:
    return [to_issue(s) for s in statuses]


def _carried(code: str, issue: ParseIssue) -> Status:
    """A Crush issue (e.g. from the SQLite core) carried in a decoder status
    *code* as plain JSON; to_issue() turns it back into a ParseIssue."""
    detail = issue.detail if isinstance(issue.detail, str) else str(issue.detail)
    return Status(code, {"issue": {"code": issue.code, "params": dict(issue.params), "detail": detail}})


class VfsBlobStore:
    """A blob folder in the evidence source (a VFS directory node); with
    *recursive* False only the files directly in it."""

    def __init__(self, vfs: VFS, folder: VFSNode, recursive: bool = True) -> None:
        self._vfs = vfs
        self._nodes: dict[str, VFSNode] = {}
        self.last_error: str | None = None  # why the last read() returned None
        pending = [(folder, "")]
        while pending:
            node, prefix = pending.pop()
            for child in node.children:
                rel = f"{prefix}{child.name}"
                if child.is_dir:
                    if recursive:
                        pending.append((child, rel + "/"))
                else:
                    self._nodes[rel] = child

    def files(self) -> list[tuple[str, int]]:
        return sorted((rel, int(n.size or 0)) for rel, n in self._nodes.items())

    def read(self, relpath: str) -> bytes | None:
        """The file's bytes, or None; then last_error says why."""
        self.last_error = None
        node = self._nodes.get(relpath)
        if node is None:
            self.last_error = "not in the blob folder"
            return None
        try:
            return self._vfs.read(node)
        except Exception as exc:  # noqa: BLE001 -- the caller reports it as unreadable
            _logger.debug("Could not read blob file %s: %s", relpath, exc)
            self.last_error = str(exc) or type(exc).__name__
            return None


class AbsentBlobStore:
    """The blob folder's parent is in the source and the folder isn't: every
    file is known to be absent (not_found), unlike a source that doesn't
    reach that far (no store at all: not_available)."""

    def files(self) -> list[tuple[str, int]]:
        return []

    last_error: str | None = "the blob folder isn't in the source"

    def read(self, relpath: str) -> bytes | None:  # noqa: ARG002
        return None


def _host_folder(node: VFSNode, vfs: VFS) -> Path | None:
    """The opened item's own path on the examiner's disk -- only when the
    source is that item itself: a single file (FileVFS) or a folder opened on
    its own (the root of a DirectoryVFS). For every other node, node.path is
    a path inside the source, and the same path on this machine is not
    evidence (same rule as the SQLite parser's -wal and Core Data lookups)."""
    if isinstance(vfs, FileVFS):
        return Path(node.path)
    if isinstance(vfs, DirectoryVFS) and node is vfs.root():
        return Path(node.path)
    return None


def _sibling_folder(
    node: VFSNode, vfs: VFS, folder_name: str,
) -> tuple[VfsBlobStore | AbsentBlobStore | None, str, str]:
    """The folder *folder_name* next to *node*: in the source first; for an
    item opened on its own, next to it on disk. Returns (store, status code,
    path looked for)."""
    node_path = node.path.replace("\\", "/").rstrip("/")
    parent_path = (node_path.rsplit("/", 1)[0] or "/") if "/" in node_path else ""
    target = f"{parent_path.rstrip('/')}/{folder_name}"
    host = _host_folder(node, vfs)
    if host is None:
        folder = find_node(vfs, target)
        if folder is not None and folder.is_dir:
            return VfsBlobStore(vfs, folder), "blob_folder_found", target
        parent = find_node(vfs, parent_path) if parent_path else None
        if parent is not None and parent.is_dir:
            return AbsentBlobStore(), "blob_folder_not_found", target
        return None, "blob_folder_not_available", target
    disk = host.parent / folder_name
    if disk.is_dir():
        dvfs = DirectoryVFS(disk)
        return VfsBlobStore(dvfs, dvfs.root()), "blob_folder_found_on_disk", str(disk)
    return AbsentBlobStore(), "blob_folder_not_on_disk", str(disk)


def chromium_blob_folder(node: VFSNode, vfs: VFS) -> tuple[VfsBlobStore | AbsentBlobStore | None, str, str]:
    """Chromium's blob folder for the LevelDB folder *node*: the folder next
    to it whose name ends in ".blob" instead of ".leveldb"
    (content/browser/indexed_db/file_path_util.cc, kBlobExtension) -- in the
    source, or next to the folder on disk when it was opened on its own.
    Returns (store, status code, path looked for)."""
    name = node.name
    if not name.endswith(".leveldb"):
        return None, "blob_folder_name_unknown", ""
    return _sibling_folder(node, vfs, name[: -len(".leveldb")] + ".blob")


def firefox_files_folder(node: VFSNode, vfs: VFS) -> tuple[VfsBlobStore | AbsentBlobStore | None, str, str]:
    """Firefox's files folder for an IndexedDB database file: "<name>.files"
    next to "<name>.sqlite" (dom/indexedDB/ActorsParent.cpp,
    kFileManagerDirectoryNameSuffix / kSQLiteSuffix) -- in the source, or
    next to the file on disk when it was opened on its own. A file whose
    name doesn't end in ".sqlite" gets files_folder_name_unknown; no folder
    is looked for under another name."""
    name = node.name
    if not name.endswith(".sqlite"):
        return None, "files_folder_name_unknown", ""
    return _sibling_folder(node, vfs, name[: -len(".sqlite")] + ".files")


def webkit_database_folder(node: VFSNode, vfs: VFS) -> tuple[VfsBlobStore | None, str, str]:
    """WebKit's blob files: "<n>.blob" in the database's own folder, next to
    the database file (SQLiteIDBBackingStore.cpp addRecord: the database
    directory + BlobFiles.fileName) -- the folder in the source, or on disk
    for a file opened on its own. Only the files directly in it. Returns
    (store, status code, path looked in)."""
    node_path = node.path.replace("\\", "/").rstrip("/")
    parent_path = (node_path.rsplit("/", 1)[0] or "/") if "/" in node_path else ""
    host = _host_folder(node, vfs)
    if host is None:
        parent = find_node(vfs, parent_path) if parent_path else None
        if parent is not None and parent.is_dir:
            return VfsBlobStore(vfs, parent, recursive=False), "blob_folder_found", parent_path
        return None, "blob_folder_not_available", parent_path
    disk = host.parent
    if disk.is_dir():
        dvfs = DirectoryVFS(disk)
        return VfsBlobStore(dvfs, dvfs.root(), recursive=False), "blob_folder_found_on_disk", str(disk)
    return None, "blob_folder_not_on_disk", str(disk)


def webkit_origin_file(node: VFSNode, vfs: VFS) -> dict[str, Any]:
    """WebKit's origin file for the database file *node*: "origin" in the
    origin folder, two folders above the database's own folder
    (<origin>/IndexedDB/<database>/IndexedDB.sqlite3;
    NetworkStorageManager.cpp originFilePath, OriginStorageManager.cpp) -- in
    the source, or on disk for a file opened on its own. Only that path; no
    origin is read from folder names. Returns {"status": "found" |
    "not_found" | "not_available" | "unreadable", "path", "data" (found),
    "detail" (unreadable)}."""
    host = _host_folder(node, vfs)
    if host is not None:
        disk = host.parent.parent.parent / "origin"
        if disk.is_file():
            try:
                return {"status": "found", "path": str(disk), "data": disk.read_bytes()}
            except OSError as exc:
                return {"status": "unreadable", "path": str(disk), "detail": str(exc) or type(exc).__name__}
        return {"status": "not_found" if disk.parent.is_dir() else "not_available", "path": str(disk)}
    parts = node.path.replace("\\", "/").rstrip("/").split("/")
    if len(parts) < 4:
        return {"status": "not_available", "path": ""}
    origin_folder = "/".join(parts[:-3]) or "/"
    path = f"{origin_folder.rstrip('/')}/origin"
    found = find_node(vfs, path)
    if found is not None and not found.is_dir:
        try:
            return {"status": "found", "path": path, "data": vfs.read(found)}
        except Exception as exc:  # noqa: BLE001 -- reported as unreadable
            return {"status": "unreadable", "path": path, "detail": str(exc) or type(exc).__name__}
    folder = find_node(vfs, origin_folder)
    return {"status": "not_found" if folder is not None and folder.is_dir else "not_available", "path": path}


_CREATE_VIRTUAL = re.compile(r"\s*CREATE\s+VIRTUAL\s", re.IGNORECASE)


def _table_columns(conn: Any) -> dict[str, list[str]]:
    """Every ordinary table's columns. Virtual tables (rootpage 0, CREATE
    VIRTUAL TABLE) are left out: no IndexedDB backend has one, and reading
    one needs its module, which this process may not have. A table whose
    columns can't be read is left out on its own; the others still count."""
    tables: dict[str, list[str]] = {}
    for name, rootpage, sql in conn.execute(
            "SELECT name, rootpage, sql FROM sqlite_master WHERE type='table'").fetchall():
        if not rootpage or _CREATE_VIRTUAL.match(str(sql or "")):
            continue
        try:
            rows = conn.execute(f"PRAGMA table_info({quote_ident(str(name))})").fetchall()
        except Exception as exc:  # noqa: BLE001 -- one table never stops detection
            _logger.debug("Columns of table %s not readable: %s", name, exc)
            continue
        tables[str(name)] = [str(r[1]) for r in rows]
    return tables


def detect_sqlite(conn: Any) -> tuple[ParseIssue | None, detect.Detection | None]:
    """The IndexedDB status of an SQLite database by its schema (never its
    file name), and the detection when a backend's layout and schema version
    match: (None, None) when it has nothing of an IndexedDB backend."""
    detection = detect.detect_sqlite(_table_columns(conn))
    if not detection.detected:
        partial = detection.status()
        if partial is None:
            return None, None
        return to_issue(Status(partial.code, {
            **partial.params, "backend": BACKEND_LABELS[str(partial.params["backend"])]})), None
    backend = str(detection.backend)
    label = BACKEND_LABELS[backend]
    try:
        row = conn.execute(detect.VERSION_QUERIES[backend]).fetchone()
        version: Any = row[0] if row else None
    except Exception as exc:  # noqa: BLE001 -- reported, the view stays
        return ParseIssue("indexeddb.detect.version_unreadable", {"backend": label, "value": str(exc)}), None
    vstatus = detect.version_status(backend, version)
    if vstatus is not None:
        return to_issue(Status(vstatus.code, {**vstatus.params, "backend": label})), None
    return None, detection


def zstd_decompress(data: bytes) -> bytes:
    """A standalone zstd frame (Python 3.14 compression.zstd, else the
    backports.zstd package Crush depends on)."""
    try:
        from compression import zstd  # type: ignore[import-not-found]
    except ImportError:
        from backports import zstd
    return bytes(zstd.decompress(data))


def _legacy_folder_name(name: str) -> str:
    """Chromium's legacy blob folder for an SQLite IndexedDB file:
    FilePath::InsertBeforeExtensionASCII("_") (instance/sqlite/
    database_connection.cc GetLegacyBlobDirectory) -- "_" before the
    file name's extension, at its end when it has none (the browser's own
    file names have none)."""
    stem, dot, ext = name.rpartition(".")
    return f"{stem}_.{ext}" if dot and stem else f"{name}_"


def chromium_sqlite_legacy_folder(
    node: VFSNode, vfs: VFS,
) -> tuple[VfsBlobStore | AbsentBlobStore | None, str, str]:
    """The legacy blob folder of an SQLite IndexedDB file, looked for in the
    source (and, for a single file opened on its own, next to it on disk --
    the places the SQLite parser looks for the -wal and Core Data for its
    support folder). Returns (store, status code, path looked for)."""
    return _sibling_folder(node, vfs, _legacy_folder_name(node.name))


_WAL_STATE = {"Superseded": "wal_superseded", "Uncommitted": "wal_uncommitted",
              "Invalid": "wal_invalid", "WAL slack": "wal_slack"}


def _primary_key(layout: TableRecordLayout | None, values: dict[str, Any]) -> tuple[Any, ...] | None:
    """A WITHOUT ROWID table's row identity: its PRIMARY KEY values."""
    if layout is None or not layout.without_rowid or not layout.pk_columns:
        return None
    return tuple(values.get(layout.columns[c]) for c in layout.pk_columns)


def _sqlite_rows(
    conn: Any, tables: dict[str, list[str]], layout_tables: set[str], layouts: dict[str, TableRecordLayout],
) -> list[SQLiteRow]:
    """Every row of the IndexedDB tables in the state the grid shows."""
    out: list[SQLiteRow] = []
    for table in sorted(layout_tables):
        cols = tables[table]
        alias = ROWID_ALIAS.get(table)
        layout = layouts.get(table)
        if layout is not None and layout.without_rowid:
            query = f"SELECT NULL, * FROM {quote_ident(table)}"  # noqa: S608
        elif table == "meta":
            # meta values as their stored bytes too: //sql's MetaTable writes
            # the database name (schema 2) as the UTF-16 code units' bytes.
            query = 'SELECT rowid, *, CAST("value" AS BLOB) FROM meta'
        else:
            query = f"SELECT rowid, * FROM {quote_ident(table)}"  # noqa: S608
        for raw in conn.execute(query).fetchall():
            row = list(raw)
            values = dict(zip(cols, row[1:1 + len(cols)]))
            if table == "meta":
                values["raw"] = row[1 + len(cols)]
            rowid = row[0]
            if alias is not None and values.get(alias) is None:
                values[alias] = rowid
            out.append(SQLiteRow(table, values, rowid, primary_key=_primary_key(layout, values)))
    return out


def _wal_history(
    conn: Any, db_path: str, layout_tables: set[str], layouts: dict[str, TableRecordLayout],
    rowid_alias: dict[str, str] = ROWID_ALIAS, checkpoint: WalCheckpoint | None = None,
) -> tuple[list[SQLiteRow], dict[str, Any], list[ParseIssue]]:
    """The rows of every non-active WAL frame of an IndexedDB table, rowid
    or WITHOUT ROWID (the frames the SQLite viewer's WAL history shows),
    with the WAL status as state. *checkpoint*: the -shm's WAL-index header
    as the parser read it (see wal_frame_tables()); a row whose frame's
    table comes from the current state lists the frame under
    TABLE_FROM_CURRENT. Returns (rows, facts, problems: why attribution or
    decoding may be incomplete)."""
    wal_path = Path(db_path + "-wal")
    if not wal_path.is_file():
        return [], {}, []
    wal = wal_path.read_bytes()
    classified = classify_wal_frames(wal)
    if classified is None:
        return [], {}, []
    page_size, frames = classified
    problems: list[ParseIssue] = []
    from_current: set[int] = set()
    frame_tables = wal_frame_tables(Path(db_path), wal, frames, page_size,
                                    build_page_table_map(conn, wal, page_size, problems), problems,
                                    checkpoint, from_current)
    _locator, read_page = page_accessors(Path(db_path), page_size, build_wal_page_index(wal, page_size))
    rows: list[SQLiteRow] = []
    other_layout = 0
    for f in frames:
        state = _WAL_STATE.get(f["status"])
        table = frame_tables.get(f["frame"])
        if state is None or table not in layout_tables:
            continue
        layout = layouts.get(str(table))
        if layout is None:
            continue
        start = f["offset"] + 24
        parsed = decode_table_page(
            wal[start:start + page_size], layout, page_size=page_size,
            btree_offset=100 if f["page"] == 1 else 0, overflow_reader=read_page,
        )
        alias = rowid_alias.get(layout.name)
        for decoded in parsed or []:
            if decoded.issue is not None:
                # doesn't fit the table's columns (counted, see facts)
                other_layout += 1
                continue
            mapped = dict(zip(layout.columns, decoded.values))
            if alias is not None and mapped.get(alias) is None:
                mapped[alias] = decoded.rowid
            source: dict[str, Any] = {"wal_frames": [f["frame"]], "wal_status": f["status"]}
            if f["frame"] in from_current:
                source[TABLE_FROM_CURRENT] = [f["frame"]]
            rows.append(SQLiteRow(layout.name, mapped, decoded.rowid, state, source, _primary_key(layout, mapped)))
    facts: dict[str, Any] = {"wal_frames": len(frames)}
    if other_layout:
        facts["walRowsOtherLayout"] = other_layout
    return rows, facts, problems


def _recovery(
    conn: Any, db_path: str, tables: dict[str, list[str]], layout_tables: set[str],
    make_freeblock: Callable[..., Freeblock] = chromium_freeblock,
) -> tuple[list[CarvedRow], list[Freeblock], dict[str, Any]]:
    """Freelist rows and freeblocks (the SQLite viewer's Freelist Recovery
    and Freeblocks scanners), the freeblocks of IndexedDB tables only."""
    wal_path = Path(db_path + "-wal")
    wal = wal_path.read_bytes() if wal_path.is_file() else None
    page_size_row = conn.execute("PRAGMA page_size").fetchone()
    page_size = int(page_size_row[0]) if page_size_row else 0
    if not page_size:
        return [], [], {}
    overlay = build_wal_page_overlay(wal, page_size)
    problems: list[ParseIssue] = []
    entries = walk_freelist_pages(Path(db_path), page_size, overlay, problems)
    carved_pages = carve_freelist_rows(Path(db_path), page_size, entries, overlay, problems)
    carved: list[CarvedRow] = []
    for page in carved_pages:
        for rowid, values in page["rows"]:
            carved.append(CarvedRow(len(carved) + 1, rowid, list(values),
                                    {"page": page["page"], "freelist_page": page["kind"], "btree": page["btree"]},
                                    page["btree"]))
    facts: dict[str, Any] = {}
    summary = next((p for p in problems if p.code == "freelist.summary"), None)
    facts["freelist"] = dict(summary.params) if summary is not None else {"pages": len(entries), "carved": 0}
    page_map = build_page_table_map(conn, wal, page_size)
    freeblocks: list[Freeblock] = []
    outside = 0
    for fb in scan_database_freeblocks(Path(db_path), page_size, overlay, []):
        table = page_map.get(fb["page"])
        if table not in layout_tables:
            outside += 1
            continue
        freeblocks.append(make_freeblock(str(table), fb["page"], fb["offset"], fb["size"], fb["data"],
                                         {"in": "wal" if fb["page"] in overlay else "database"}))
    if outside:
        facts["freeblocksOutsideIndexedDBTables"] = outside
    return carved, freeblocks, facts


def _carve_layouts(
    conn: Any, layout_tables: set[str], layouts: dict[str, TableRecordLayout],
) -> tuple[dict[str, list[str]], dict[str, tuple[str, list[str]]]]:
    """What a carved index b-tree cell of the IndexedDB tables can be:
    (each WITHOUT ROWID table's columns in record order, each ordinary
    index on an IndexedDB table -> (table, its entry's fields in record
    order)), from the declared schema (the SQLite viewer's freelist
    candidates, carve_targets())."""
    record_columns = {
        name: [layout.columns[c] for c in layout.record_columns]
        for name, layout in layouts.items()
        if name in layout_tables and layout.without_rowid and layout.record_columns is not None
    }
    owners = {str(n): str(t) for n, t in conn.execute("SELECT name, tbl_name FROM sqlite_master WHERE type='index'")}
    index_fields = {
        name: (owners[name], list(target.fields))
        for name, target in carve_targets(conn).items()
        if target.kind == "index" and owners.get(name) in layout_tables
    }
    return record_columns, index_fields


def from_sqlite(
    conn: Any, db_path: str, detection: detect.Detection, node: VFSNode, vfs: VFS,
    checkpoint: WalCheckpoint | None = None,
) -> tuple[IndexedDBSource, ParseIssue, VfsBlobStore | AbsentBlobStore | None]:
    """The IndexedDB model of an SQLite IndexedDB file (Chromium, Firefox, WebKit):
    *conn* reads the state the grid shows; *db_path* is the working copy
    (with its -wal) the WAL, freelist and freeblock scanners read;
    *checkpoint* the -shm's WAL-index header as the parser read it."""
    if detection.backend == "firefox":
        return _from_firefox(conn, db_path, detection, node, vfs, checkpoint)
    if detection.backend == "webkit":
        return _from_webkit(conn, db_path, detection, node, vfs, checkpoint)
    tables = _table_columns(conn)
    layout = dict(next(t for label, t in detect.LAYOUTS["chromium_sqlite"] if label == detection.layout))
    layout_tables = {t for t in tables if t.lower() in {n.lower() for n in layout}}
    schema_problems: list[ParseIssue] = []
    layouts = read_table_layouts(conn, schema_problems)
    rows = _sqlite_rows(conn, tables, layout_tables, layouts)
    history, wal_facts, wal_problems = _wal_history(conn, db_path, layout_tables, layouts,
                                                    checkpoint=checkpoint)
    wal_statuses = [_carried("sqlite.history_incomplete", p) for p in [*schema_problems, *wal_problems]]
    store, folder_status, folder_path = chromium_sqlite_legacy_folder(node, vfs)
    source = build_chromium_sqlite(
        [*rows, *history], str(detection.layout), store, {"status": folder_status, "path": folder_path},
        zstd=zstd_decompress, snappy=snappy_decompress,
    )
    source.facts.update(wal_facts)
    source.statuses.extend(wal_statuses)
    carved, freeblocks, recovery_facts = _recovery(conn, db_path, tables, layout_tables)
    source.facts.update(recovery_facts)
    record_columns, index_fields = _carve_layouts(conn, layout_tables, layouts)
    source.carved = carved_candidates(carved, {t: tables[t] for t in layout_tables},
                                      zstd=zstd_decompress, snappy=snappy_decompress,
                                      record_columns=record_columns, index_fields=index_fields)
    source.freeblocks = freeblocks
    status = ParseIssue("indexeddb.detected", {
        "backend": BACKEND_LABELS["chromium_sqlite"],
        "databases": len(source.databases),
        "records": sum(1 for r in source.records if r.state == "current"),
    })
    return source, status, store


def framed_snappy_decompress(data: bytes) -> bytes:
    """Mozilla's framed Snappy (a Firefox IndexedDB value stored in a file)."""
    out = io.BytesIO()
    ccl_simplesnappy.decompress_framed(io.BytesIO(data), out, mozilla_mode=True)
    return out.getvalue()


def _from_firefox(
    conn: Any, db_path: str, detection: detect.Detection, node: VFSNode, vfs: VFS,
    checkpoint: WalCheckpoint | None = None,
) -> tuple[IndexedDBSource, ParseIssue, VfsBlobStore | AbsentBlobStore | None]:
    """A Firefox IndexedDB file: the state the grid shows, its -wal history,
    freelist and freeblocks (the working copy's raw pages), and its
    "<name>.files" folder looked up in the source."""
    tables = _table_columns(conn)
    layout = dict(next(t for label, t in detect.LAYOUTS["firefox"] if label == detection.layout))
    layout_tables = {t for t in tables if t.lower() in {n.lower() for n in layout}}
    schema_problems: list[ParseIssue] = []
    layouts = read_table_layouts(conn, schema_problems)
    rows: list[SQLiteRow] = []
    for table in sorted(layout_tables):
        cols = tables[table]
        table_layout = layouts.get(table)
        rowid_table = table_layout is not None and not table_layout.without_rowid
        query = f"SELECT {'rowid, ' if rowid_table else 'NULL, '}* FROM {quote_ident(table)}"  # noqa: S608
        for raw in conn.execute(query).fetchall():
            values = dict(zip(cols, raw[1:]))
            rows.append(SQLiteRow(table, values, raw[0], primary_key=_primary_key(table_layout, values)))
    history, wal_facts, wal_problems = _wal_history(conn, db_path, layout_tables, layouts, FIREFOX_ROWID_ALIAS,
                                                    checkpoint)
    version_row = conn.execute("PRAGMA user_version").fetchone()
    version = int(version_row[0]) if version_row else 0
    store, folder_status, folder_path = firefox_files_folder(node, vfs)
    source = build_firefox_sqlite(
        [*rows, *history], f"{detection.layout} (user_version {version >> 4}.{version & 0xF})", store,
        {"status": folder_status, "path": folder_path}, snappy=snappy_decompress,
        framed_snappy=framed_snappy_decompress,
    )
    source.facts.update(wal_facts)
    source.statuses.extend(_carried("sqlite.history_incomplete", p) for p in [*schema_problems, *wal_problems])
    carved, freeblocks, recovery_facts = _recovery(conn, db_path, tables, layout_tables, firefox_freeblock)
    source.facts.update(recovery_facts)
    record_columns, index_fields = _carve_layouts(conn, layout_tables, layouts)
    source.carved = firefox_carved_candidates(carved, {t: tables[t] for t in layout_tables}, record_columns,
                                              index_fields, snappy=snappy_decompress)
    source.freeblocks = freeblocks
    status = ParseIssue("indexeddb.detected", {
        "backend": BACKEND_LABELS["firefox"],
        "databases": len(source.databases),
        "records": sum(1 for r in source.records if r.state == "current"),
    })
    return source, status, store


def _webkit_rows(conn: Any, tables: dict[str, list[str]], layout_tables: set[str],
                 layouts: dict[str, TableRecordLayout]) -> list[SQLiteRow]:
    """Every row of WebKit's IndexedDB tables in the state the grid shows.
    Columns WebKit binds as text but fills with bytes (Records.key,
    IndexRecords.key/value) are read as their stored bytes; IDBDatabaseInfo
    values also as stored bytes (values["raw"]) with their storage class
    (values["storage"]: DatabaseName's form depends on it)."""
    out: list[SQLiteRow] = []
    for table in sorted(layout_tables):
        cols = tables[table]
        table_layout = layouts.get(table)
        rowid_table = table_layout is not None and not table_layout.without_rowid
        byte_cols = set(WEBKIT_BYTE_COLUMNS.get(table, ()))
        select = [f"CAST({quote_ident(c)} AS BLOB)" if c in byte_cols else quote_ident(c) for c in cols]
        if table == "IDBDatabaseInfo":
            select += ['CAST("value" AS BLOB)', 'typeof("value")']
        query = f"SELECT {'rowid' if rowid_table else 'NULL'}, {', '.join(select)} FROM {quote_ident(table)}"  # noqa: S608
        alias = WEBKIT_ROWID_ALIAS.get(table)
        for raw in conn.execute(query).fetchall():
            values = dict(zip(cols, raw[1:1 + len(cols)]))
            if table == "IDBDatabaseInfo":
                values["raw"] = raw[1 + len(cols)]
                values["storage"] = raw[2 + len(cols)]
            if alias is not None and alias in values and values.get(alias) is None:
                values[alias] = raw[0]
            out.append(SQLiteRow(table, values, raw[0], primary_key=_primary_key(table_layout, values)))
    return out


_PAGE_READER_PLACEHOLDERS = ("<OVERFLOW>", "<TRUNCATED>")


def _stored_bytes(value: Any) -> Any:
    """A TEXT value as the page reader returns it (str; bytes when it isn't
    valid UTF-8) as its stored bytes -- what CAST(... AS BLOB) gives for the
    current rows. The reader's placeholders for unrecoverable values stay."""
    if isinstance(value, str) and value not in _PAGE_READER_PLACEHOLDERS:
        return value.encode("utf-8")
    return value


def _webkit_history_row(row: SQLiteRow) -> SQLiteRow:
    """A WAL row in the form _webkit_rows() gives the current ones: the
    byte columns as their stored bytes, IDBDatabaseInfo with its value's
    stored bytes and storage class (the reader returns TEXT as str, or as
    bytes when it isn't valid UTF-8 -- read as a BLOB then -- and a BLOB as
    bytes). Equal rows then compare equal (copies of the current row)."""
    for column in WEBKIT_BYTE_COLUMNS.get(row.table, ()):
        if column in row.values:
            row.values[column] = _stored_bytes(row.values[column])
    if row.table == "IDBDatabaseInfo":
        value = row.values.get("value")
        row.values["raw"] = _stored_bytes(value)
        row.values["storage"] = ("text" if isinstance(value, str) and value not in _PAGE_READER_PLACEHOLDERS
                                 else "blob" if isinstance(value, (bytes, bytearray)) else None)
    return row


def _from_webkit(
    conn: Any, db_path: str, detection: detect.Detection, node: VFSNode, vfs: VFS,
    checkpoint: WalCheckpoint | None = None,
) -> tuple[IndexedDBSource, ParseIssue, VfsBlobStore | AbsentBlobStore | None]:
    """A WebKit IndexedDB.sqlite3: the state the grid shows, its -wal
    history, freelist and freeblocks (the working copy's raw pages), the
    blob files in the database's own folder and the origin file, looked up
    in the source."""
    tables = _table_columns(conn)
    layout = dict(next(t for label, t in detect.LAYOUTS["webkit"] if label == detection.layout))
    layout_tables = {t for t in tables if t.lower() in {n.lower() for n in layout}}
    schema_problems: list[ParseIssue] = []
    layouts = read_table_layouts(conn, schema_problems)
    rows = _webkit_rows(conn, tables, layout_tables, layouts)
    history, wal_facts, wal_problems = _wal_history(conn, db_path, layout_tables, layouts, WEBKIT_ROWID_ALIAS,
                                                    checkpoint)
    store, folder_status, folder_path = webkit_database_folder(node, vfs)
    own = {node.name, f"{node.name}-wal", f"{node.name}-shm", f"{node.name}-journal"}
    source = build_webkit_sqlite([*rows, *(_webkit_history_row(r) for r in history)], str(detection.layout), store,
                                 {"status": folder_status, "path": folder_path}, own_files=own,
                                 origin=webkit_origin_file(node, vfs))
    source.facts.update(wal_facts)
    source.statuses.extend(_carried("sqlite.history_incomplete", p) for p in [*schema_problems, *wal_problems])
    carved, freeblocks, recovery_facts = _recovery(conn, db_path, tables, layout_tables, webkit_freeblock)
    source.facts.update(recovery_facts)
    _record_columns, index_fields = _carve_layouts(conn, layout_tables, layouts)
    source.carved = webkit_carved_candidates(carved, {t: tables[t] for t in layout_tables}, index_fields)
    source.freeblocks = freeblocks
    status = ParseIssue("indexeddb.detected", {
        "backend": BACKEND_LABELS["webkit"],
        "databases": len(source.databases),
        "records": sum(1 for r in source.records if r.state == "current"),
    })
    return source, status, store


def from_leveldb(
    records: list[dict[str, Any]], node: VFSNode, vfs: VFS
) -> tuple[IndexedDBSource, ParseIssue, VfsBlobStore | AbsentBlobStore | None]:
    """The IndexedDB model of a Chromium LevelDB (comparator idb_cmp1) from
    the LevelDB parser's records, with its blob folder looked up in the source.
    The blob store (None without a blob folder) lets the views open the files."""
    store, folder_status, folder_path = chromium_blob_folder(node, vfs)
    inputs = []
    for r in records:
        location = r.get("location") or {}
        in_file = location.get("in_file") or {}
        batch = None
        if in_file.get("batch_header"):
            batch = (r.get("file"), in_file["batch_header"][0][0])
        inputs.append(LevelDBRecord(
            r.get("user_key_bytes") or b"",
            None if r.get("state") == "Deleted" else (r.get("value_bytes") or b""),
            r.get("seq"),
            {"file": r.get("file"), "offset": r.get("offset"), "leveldb_state": r.get("state")},
            batch,
        ))
    source = build_source(inputs, store, snappy_decompress)
    source.facts["blob_folder"] = {"status": folder_status, "path": folder_path}
    status = ParseIssue("indexeddb.detected", {
        "backend": BACKEND_LABELS["chromium_leveldb"],
        "databases": sum(1 for d in source.databases if d.state == "current"),
        # versions, not LevelDB records: copies of one version count once
        "records": len({(r.raw_key, r.source.get("seq")) for r in source.records if r.state == "current"}),
    })
    return source, status, store
