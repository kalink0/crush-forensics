# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Reading an SQLite IndexedDB file (Chromium SQLite, Firefox, WebKit):
the current state of its tables into the model.

read_sqlite() is the entry point; the lower-level functions are what it is
made of, for a caller that adds row versions of its own (Crush adds the WAL
history) before the source is built.

Current state
    What SQLite reads: the database file with the committed frames of its
    -wal applied. A path is never opened in place: the file and its -wal
    are copied into a temporary folder and the copy is opened read-only, so
    nothing (no -shm, no checkpoint) is written next to the file. A
    -journal is not applied (status sqlite.journal_not_applied).

Row identity
    A rowid table's rows by their row id; a WITHOUT ROWID table's by its
    PRIMARY KEY values. Which tables are WITHOUT ROWID comes from SQLite's
    own parse of the schema (PRAGMA table_list, column "wr", SQLite 3.37 and
    later), the PRIMARY KEY order from PRAGMA table_xinfo (column "pk") --
    never from the CREATE TABLE text. Without PRAGMA table_list, status
    sqlite.without_rowid_unknown says so.

Companion folders (the browsers' own naming rules; detection is by content)
    Chromium SQLite: the legacy blob folder, "_" before the file name's
        extension or at its end (instance/sqlite/database_connection.cc
        GetLegacyBlobDirectory, FilePath::InsertBeforeExtensionASCII).
    Firefox: "<name>.files" next to "<name>.sqlite"
        (dom/indexedDB/ActorsParent.cpp, kFileManagerDirectoryNameSuffix,
        kSQLiteSuffix).
    WebKit: the "<n>.blob" files in the database's own folder
        (SQLiteIDBBackingStore.cpp addRecord), and the origin file "origin"
        two folders above it (NetworkStorageManager.cpp originFilePath,
        OriginStorageManager.cpp).
"""
from __future__ import annotations

import re
import shutil
import sqlite3
import tempfile
from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path, PurePath
from typing import Any

from crush.formats.indexeddb import detect
from crush.formats.indexeddb.chromium_sqlite import ROWID_ALIAS as CHROMIUM_ROWID_ALIAS
from crush.formats.indexeddb.chromium_sqlite import FileStore, SQLiteRow
from crush.formats.indexeddb.chromium_sqlite import build_source as build_chromium
from crush.formats.indexeddb.firefox_sqlite import build_source as build_firefox
from crush.formats.indexeddb.model import IndexedDBSource
from crush.formats.indexeddb.status import Status
from crush.formats.indexeddb.webkit_sqlite import BYTE_COLUMNS as WEBKIT_BYTE_COLUMNS
from crush.formats.indexeddb.webkit_sqlite import ROWID_ALIAS as WEBKIT_ROWID_ALIAS
from crush.formats.indexeddb.webkit_sqlite import build_source as build_webkit

Decompressor = Callable[[bytes], bytes]

WEBKIT_ORIGIN_FILE = "origin"


# -- companion folder names ------------------------------------------------------------


def legacy_blob_folder_name(name: str) -> str:
    """Chromium's legacy blob folder for the SQLite IndexedDB file *name*:
    "_" before the extension, at the end when there is none (the browser's
    own file names have none)."""
    stem, dot, ext = name.rpartition(".")
    return f"{stem}_.{ext}" if dot and stem else f"{name}_"


def files_folder_name(name: str) -> str | None:
    """Firefox's files folder for the database file *name*: "<name>.files"
    for "<name>.sqlite"; None for a file not named that way (no folder is
    looked for under another name)."""
    if not name.endswith(".sqlite"):
        return None
    return name[: -len(".sqlite")] + ".files"


def webkit_origin_file(db_path: PurePath) -> PurePath:
    """WebKit's origin file for the database file *db_path*
    (<origin>/IndexedDB/<database>/IndexedDB.sqlite3 -> <origin>/origin)."""
    return db_path.parent.parent.parent / WEBKIT_ORIGIN_FILE


def own_file_names(name: str) -> set[str]:
    """The database file *name* and its companions in WebKit's database
    folder (never listed as blob files)."""
    return {name, f"{name}-wal", f"{name}-shm", f"{name}-journal"}


class DirectoryStore:
    """A folder on disk as a FileStore: files() every file in it (with
    *recursive* False only those directly in it) as (relative path with "/",
    size); read() a file's bytes, or None with last_error saying why."""

    def __init__(self, path: str | Path, recursive: bool = True) -> None:
        self.path = Path(path)
        self.last_error: str | None = None
        self._files: dict[str, Path] = {}
        pending = [self.path]
        while pending:
            folder = pending.pop()
            for child in folder.iterdir():
                if child.is_dir():
                    if recursive:
                        pending.append(child)
                elif child.is_file():
                    self._files[child.relative_to(self.path).as_posix()] = child

    def files(self) -> list[tuple[str, int]]:
        return sorted((rel, p.stat().st_size) for rel, p in self._files.items())

    def read(self, relpath: str) -> bytes | None:
        self.last_error = None
        path = self._files.get(relpath)
        if path is None:
            self.last_error = "not in the folder"
            return None
        try:
            return path.read_bytes()
        except OSError as exc:
            self.last_error = str(exc) or type(exc).__name__
            return None


class AbsentStore:
    """A folder known not to exist (its parent does): every file in it is
    not_found, unlike no store at all (not_available)."""

    last_error: str | None = "the folder doesn't exist"

    def files(self) -> list[tuple[str, int]]:
        return []

    def read(self, relpath: str) -> bytes | None:  # noqa: ARG002
        return None


# -- reading the tables ----------------------------------------------------------------


_CREATE_VIRTUAL = re.compile(r"\s*CREATE\s+VIRTUAL\s", re.IGNORECASE)


def _quote(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def _rows(conn: Any, sql: str) -> list[Any]:
    """*sql*'s rows as plain sequences, whatever row factory *conn* has."""
    cur = conn.cursor()
    try:
        cur.row_factory = None
    except AttributeError:  # a driver whose cursors have no row factory
        pass
    return list(cur.execute(sql).fetchall())


def _lenient_text(raw: bytes) -> str | bytes:
    """TEXT as str; a value that isn't valid UTF-8 as its exact bytes (the
    driver's default would fail the whole query on it)."""
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw


def table_columns(conn: Any) -> dict[str, list[str]]:
    """Every ordinary table's columns (PRAGMA table_info). Virtual tables
    (rootpage 0, CREATE VIRTUAL TABLE) are left out: no IndexedDB backend
    has one, and reading one needs its module. A table whose columns can't
    be read is left out on its own."""
    tables: dict[str, list[str]] = {}
    for name, rootpage, sql in _rows(conn, "SELECT name, rootpage, sql FROM sqlite_master WHERE type='table'"):
        if not rootpage or _CREATE_VIRTUAL.match(str(sql or "")):
            continue
        try:
            info = _rows(conn, f"PRAGMA table_info({_quote(str(name))})")
        except Exception:  # noqa: BLE001 -- one table never stops detection
            continue
        tables[str(name)] = [str(r[1]) for r in info]
    return tables


@dataclass(frozen=True)
class TableKey:
    """How a table's rows are identified: *without_rowid* (SQLite's own
    declaration) and the PRIMARY KEY columns in PRIMARY KEY order."""

    without_rowid: bool
    primary_key: tuple[str, ...] = ()


def table_keys(conn: Any) -> tuple[dict[str, TableKey], list[Status]]:
    """TableKey of every table whose columns PRAGMA table_xinfo reads.
    Without PRAGMA table_list (SQLite before 3.37) every table counts as a
    rowid table and one sqlite.without_rowid_unknown status says so."""
    statuses: list[Status] = []
    try:
        without_rowid = {str(r[1]) for r in _rows(conn, "PRAGMA main.table_list") if r[2] == "table" and r[4]}
    except Exception as exc:  # noqa: BLE001 -- reported
        statuses.append(Status("sqlite.without_rowid_unknown", {"detail": str(exc)}))
        without_rowid = set()
    keys: dict[str, TableKey] = {}
    for (name,) in _rows(conn, "SELECT name FROM sqlite_master WHERE type='table'"):
        try:
            xinfo = _rows(conn, f"PRAGMA main.table_xinfo({_quote(str(name))})")
        except Exception:  # noqa: BLE001 -- the table gets no key
            continue
        pk = tuple(col for _pos, _cid, col in sorted((int(r[5]), int(r[0]), str(r[1])) for r in xinfo if r[5]))
        keys[str(name)] = TableKey(str(name) in without_rowid, pk)
    return keys, statuses


def _primary_key(key: TableKey | None, values: dict[str, Any]) -> tuple[Any, ...] | None:
    if key is None or not key.without_rowid or not key.primary_key:
        return None
    return tuple(values.get(c) for c in key.primary_key)


def detect_database(conn: Any) -> tuple[detect.Detection | None, Status | None]:
    """The backend by the schema and its stored schema version:
    (detection, None) when a known layout and version match, else (None,
    status): detect.none (no table of any backend), detect.partial,
    detect.version_unsupported, detect.version_unreadable. A read error of
    the schema itself is raised (read_sqlite() reports it)."""
    detection = detect.detect_sqlite(table_columns(conn))
    if not detection.detected:
        return None, detection.status() or Status("detect.none")
    backend = str(detection.backend)
    try:
        found = _rows(conn, detect.VERSION_QUERIES[backend])
        version: Any = found[0][0] if found else None
    except Exception as exc:  # noqa: BLE001 -- reported
        return None, Status("detect.version_unreadable", {"backend": backend, "value": str(exc)})
    vstatus = detect.version_status(backend, version)
    if vstatus is not None:
        return None, vstatus
    return detection, None


@dataclass
class CurrentRows:
    """The current rows of a detected database's IndexedDB tables.

    *tables*: every ordinary table's columns; *layout_tables*: the tables of
    the detected layout (names as the database has them); *layout*: the
    layout label the source records (Firefox with its user_version);
    *statuses*: about reading the rows (sqlite.without_rowid_unknown)."""

    detection: detect.Detection
    tables: dict[str, list[str]]
    layout_tables: set[str]
    layout: str
    rows: list[SQLiteRow] = field(default_factory=list)
    statuses: list[Status] = field(default_factory=list)

    @property
    def backend(self) -> str:
        return str(self.detection.backend)


def read_rows(conn: Any, detection: detect.Detection) -> CurrentRows:
    """Every current row of the detected layout's tables, as stored.

    Chromium: meta values also as their stored bytes (values["raw"]; //sql's
    MetaTable writes the schema-2 database name as UTF-16 code units).
    WebKit: the columns it binds as text but fills with bytes
    (webkit_sqlite.BYTE_COLUMNS) as their stored bytes; IDBDatabaseInfo
    values also as stored bytes (values["raw"]) with their storage class
    (values["storage"]). A rowid table's INTEGER PRIMARY KEY column gets
    the row id. Read errors are raised."""
    backend = str(detection.backend)
    tables = table_columns(conn)
    layout = dict(next(t for label, t in detect.LAYOUTS[backend] if label == detection.layout))
    wanted = {n.lower() for n in layout}
    layout_tables = {t for t in tables if t.lower() in wanted}
    keys, statuses = table_keys(conn)
    label = str(detection.layout)
    if backend == "chromium_sqlite":
        rows = _chromium_rows(conn, tables, layout_tables, keys)
    elif backend == "firefox":
        rows = _firefox_rows(conn, tables, layout_tables, keys)
        found = _rows(conn, "PRAGMA user_version")
        version = int(found[0][0]) if found else 0
        label = f"{detection.layout} (user_version {version >> 4}.{version & 0xF})"
    else:
        rows = _webkit_rows(conn, tables, layout_tables, keys)
    return CurrentRows(detection, tables, layout_tables, label, rows, statuses)


def _chromium_rows(conn: Any, tables: dict[str, list[str]], layout_tables: set[str],
                   keys: dict[str, TableKey]) -> list[SQLiteRow]:
    out: list[SQLiteRow] = []
    for table in sorted(layout_tables):
        cols = tables[table]
        alias = CHROMIUM_ROWID_ALIAS.get(table)
        key = keys.get(table)
        if key is not None and key.without_rowid:
            query = f"SELECT NULL, * FROM {_quote(table)}"  # noqa: S608
        elif table == "meta":
            query = 'SELECT rowid, *, CAST("value" AS BLOB) FROM meta'
        else:
            query = f"SELECT rowid, * FROM {_quote(table)}"  # noqa: S608
        for raw in _rows(conn, query):
            row = list(raw)
            values = dict(zip(cols, row[1:1 + len(cols)]))
            if table == "meta":
                values["raw"] = row[1 + len(cols)]
            rowid = row[0]
            if alias is not None and values.get(alias) is None:
                values[alias] = rowid
            out.append(SQLiteRow(table, values, rowid, primary_key=_primary_key(key, values)))
    return out


def _firefox_rows(conn: Any, tables: dict[str, list[str]], layout_tables: set[str],
                  keys: dict[str, TableKey]) -> list[SQLiteRow]:
    out: list[SQLiteRow] = []
    for table in sorted(layout_tables):
        cols = tables[table]
        key = keys.get(table)
        rowid_table = key is not None and not key.without_rowid
        query = f"SELECT {'rowid, ' if rowid_table else 'NULL, '}* FROM {_quote(table)}"  # noqa: S608
        for raw in _rows(conn, query):
            values = dict(zip(cols, raw[1:]))
            out.append(SQLiteRow(table, values, raw[0], primary_key=_primary_key(key, values)))
    return out


def _webkit_rows(conn: Any, tables: dict[str, list[str]], layout_tables: set[str],
                 keys: dict[str, TableKey]) -> list[SQLiteRow]:
    out: list[SQLiteRow] = []
    for table in sorted(layout_tables):
        cols = tables[table]
        key = keys.get(table)
        rowid_table = key is not None and not key.without_rowid
        byte_cols = set(WEBKIT_BYTE_COLUMNS.get(table, ()))
        select = [f"CAST({_quote(c)} AS BLOB)" if c in byte_cols else _quote(c) for c in cols]
        if table == "IDBDatabaseInfo":
            select += ['CAST("value" AS BLOB)', 'typeof("value")']
        query = f"SELECT {'rowid' if rowid_table else 'NULL'}, {', '.join(select)} FROM {_quote(table)}"  # noqa: S608
        alias = WEBKIT_ROWID_ALIAS.get(table)
        for raw in _rows(conn, query):
            values = dict(zip(cols, raw[1:1 + len(cols)]))
            if table == "IDBDatabaseInfo":
                values["raw"] = raw[1 + len(cols)]
                values["storage"] = raw[2 + len(cols)]
            if alias is not None and alias in values and values.get(alias) is None:
                values[alias] = raw[0]
            out.append(SQLiteRow(table, values, raw[0], primary_key=_primary_key(key, values)))
    return out


def build_from_rows(
    current: CurrentRows, more_rows: Iterable[SQLiteRow] = (), *,
    files: FileStore | None = None, files_status: dict[str, Any] | None = None,
    origin: dict[str, Any] | None = None, own_files: Iterable[str] = (),
    snappy: Decompressor | None = None, framed_snappy: Decompressor | None = None,
    zstd: Decompressor | None = None,
) -> IndexedDBSource:
    """The source from the current rows plus *more_rows* (older row
    versions the caller read, e.g. from the WAL), by backend. *files*: the
    blob or files folder, *files_status* what is known about it ({status,
    path}); WebKit: *origin* (the origin file, {status, path, data,
    detail}) and *own_files* (the database's own file names in its
    folder)."""
    rows = [*current.rows, *more_rows]
    if current.backend == "chromium_sqlite":
        return build_chromium(rows, current.layout, files, files_status, zstd=zstd, snappy=snappy)
    if current.backend == "firefox":
        return build_firefox(rows, current.layout, files, files_status, snappy=snappy, framed_snappy=framed_snappy)
    return build_webkit(rows, current.layout, files, files_status, own_files=own_files, origin=origin)


# -- read_sqlite -----------------------------------------------------------------------


@dataclass
class SQLiteRead:
    """What read_sqlite() found.

    *source*: the model, or None when the file isn't a supported IndexedDB
    database (then *status* says why). *status*: "detected" {backend,
    databases, records (current)}, or detect.none, detect.partial,
    detect.version_unsupported, detect.version_unreadable,
    sqlite.unreadable. *opened*: "copy" (a path: the file was read from a
    temporary copy) or "connection". *wal_size*: the -wal copied with the
    file (bytes), None when there was none or a connection was passed.
    *statuses*: about how the file was read (sqlite.journal_not_applied).
    *files*: the blob or files folder the source refers to (the one passed,
    or the one found next to the file), to read an external object's file
    (ExternalObject.path); None without one."""

    source: IndexedDBSource | None
    status: Status
    detection: detect.Detection | None = None
    opened: str = "copy"
    wal_size: int | None = None
    statuses: list[Status] = field(default_factory=list)
    files: FileStore | None = None


def _zstd_stdlib() -> Decompressor | None:
    """compression.zstd (Python 3.14 and later), else None."""
    try:
        from compression import zstd  # type: ignore[import-not-found]
    except ImportError:
        return None

    def decompress(data: bytes) -> bytes:
        return bytes(zstd.decompress(data))

    return decompress


def _folder(path: Path, backend: str) -> tuple[FileStore | None, dict[str, Any]]:
    """The blob or files folder next to the file at *path* on disk."""
    if backend == "webkit":
        folder = path.parent
        if folder.is_dir():
            return DirectoryStore(folder, recursive=False), {"status": "blob_folder_found_on_disk",
                                                             "path": str(folder)}
        return None, {"status": "blob_folder_not_on_disk", "path": str(folder)}
    if backend == "firefox":
        name = files_folder_name(path.name)
        if name is None:
            return None, {"status": "files_folder_name_unknown", "path": ""}
    else:
        name = legacy_blob_folder_name(path.name)
    folder = path.parent / name
    if folder.is_dir():
        return DirectoryStore(folder), {"status": "blob_folder_found_on_disk", "path": str(folder)}
    return AbsentStore(), {"status": "blob_folder_not_on_disk", "path": str(folder)}


def _origin_on_disk(path: Path) -> dict[str, Any]:
    origin = Path(webkit_origin_file(path))
    if origin.is_file():
        try:
            return {"status": "found", "path": str(origin), "data": origin.read_bytes()}
        except OSError as exc:
            return {"status": "unreadable", "path": str(origin), "detail": str(exc) or type(exc).__name__}
    return {"status": "not_found" if origin.parent.is_dir() else "not_available", "path": str(origin)}


def _main_file_name(conn: Any) -> str:
    try:
        for row in _rows(conn, "PRAGMA database_list"):
            if row[1] == "main" and row[2]:
                return Path(str(row[2])).name
    except Exception:  # noqa: BLE001 -- no own file names then
        pass
    return ""


@contextmanager
def _lenient(conn: Any) -> Iterator[None]:
    previous = conn.text_factory
    conn.text_factory = _lenient_text
    try:
        yield
    finally:
        conn.text_factory = previous


@contextmanager
def _copy_opened(path: Path, temp_dir: str | Path | None) -> Iterator[tuple[sqlite3.Connection, int | None]]:
    """*path* (and its -wal) copied into a new temporary folder, the copy
    opened read-only. Yields (connection, size of the -wal copied or None)."""
    with tempfile.TemporaryDirectory(prefix="indexeddb-", dir=temp_dir) as tmp:
        copy = Path(tmp) / (path.name or "database")
        shutil.copyfile(path, copy)
        wal = Path(str(path) + "-wal")
        wal_size: int | None = None
        if wal.is_file():
            shutil.copyfile(wal, str(copy) + "-wal")
            wal_size = wal.stat().st_size
        conn = sqlite3.connect(f"{copy.absolute().as_uri()}?mode=ro", uri=True)
        try:
            yield conn, wal_size
        finally:
            conn.close()


def read_sqlite(
    db: str | Path | sqlite3.Connection, *,
    files: FileStore | None = None, origin: bytes | None = None,
    snappy: Decompressor | None = None, framed_snappy: Decompressor | None = None,
    zstd: Decompressor | None = None, temp_dir: str | Path | None = None,
) -> SQLiteRead:
    """The current state of an SQLite IndexedDB file (Chromium, Firefox,
    WebKit, recognised by the schema) as an IndexedDBSource.

    *db*: a path (copied with its -wal into a temporary folder -- in
    *temp_dir* if given -- and the copy read: the state SQLite reads, with
    the committed WAL applied; nothing is written next to the file) or an
    open connection (read as it is; its text factory is set for the read
    and restored).
    *files*: the blob or files folder (a FileStore, e.g. DirectoryStore).
    Without it, a path's folder is looked for next to the file on disk; a
    connection's folder is not_available.
    *origin*: the bytes of WebKit's origin file. Without it, a path's
    origin file is looked for on disk; a connection's is not_available.
    *snappy*, *framed_snappy*, *zstd*: decompressors (bytes -> bytes).
    Without *zstd* the standard library's compression.zstd is used where
    the running Python has it. A value that needs a missing one stays
    undecoded with compression.unavailable.

    Never raises for the file's content: a file that can't be read as
    SQLite gives source None and sqlite.unreadable {detail}."""
    if zstd is None:
        zstd = _zstd_stdlib()
    if isinstance(db, (str, Path)):
        path = Path(db)
        statuses: list[Status] = []
        journal = Path(str(path) + "-journal")
        if journal.is_file() and journal.stat().st_size:
            statuses.append(Status("sqlite.journal_not_applied", {"size": journal.stat().st_size}))
        try:
            with _copy_opened(path, temp_dir) as (conn, wal_size):
                conn.text_factory = _lenient_text
                result = _read(conn, path.name, files, origin, path, snappy, framed_snappy, zstd)
        except (OSError, sqlite3.Error) as exc:
            return SQLiteRead(None, Status("sqlite.unreadable", {"detail": str(exc) or type(exc).__name__}),
                              statuses=statuses)
        result.wal_size = wal_size
        result.statuses = statuses
        return result
    try:
        with _lenient(db):
            result = _read(db, _main_file_name(db), files, origin, None, snappy, framed_snappy, zstd)
    except Exception as exc:  # noqa: BLE001 -- any driver's error (sqlite3, SQLCipher, ...)
        return SQLiteRead(None, Status("sqlite.unreadable", {"detail": f"{type(exc).__name__}: {exc}"}),
                          opened="connection")
    result.opened = "connection"
    return result


def _read(conn: Any, name: str, files: FileStore | None, origin: bytes | None, path: Path | None,
          snappy: Decompressor | None, framed_snappy: Decompressor | None,
          zstd: Decompressor | None) -> SQLiteRead:
    detection, status = detect_database(conn)
    if detection is None:
        return SQLiteRead(None, status or Status("detect.none"))
    current = read_rows(conn, detection)
    backend = current.backend
    if files is not None:
        files_status: dict[str, Any] = {"status": "blob_folder_given", "path": str(getattr(files, "path", ""))}
    elif path is not None:
        files, files_status = _folder(path, backend)
    else:
        files_status = {"status": "blob_folder_not_available", "path": ""}
    origin_file: dict[str, Any] | None = None
    if backend == "webkit":
        if origin is not None:
            origin_file = {"status": "found", "path": "", "data": bytes(origin)}
        elif path is not None:
            origin_file = _origin_on_disk(path)
        else:
            origin_file = {"status": "not_available", "path": ""}
    source = build_from_rows(current, files=files, files_status=files_status, origin=origin_file,
                             own_files=own_file_names(name) if name else (), snappy=snappy,
                             framed_snappy=framed_snappy, zstd=zstd)
    source.statuses.extend(current.statuses)
    return SQLiteRead(source, Status("detected", {
        "backend": backend,
        "databases": len(source.databases),
        "records": sum(1 for r in source.records if r.state == "current"),
    }), detection, files=files)
