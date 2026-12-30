# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""IndexedDB inside Crush: detection in the LevelDB and SQLite parsers, the
blob folder lookup, and the four IndexedDB views. Behaviour only -- no
layout assertions. The decoders themselves: test_indexeddb_formats.py."""
from __future__ import annotations

import hashlib
import os
import shutil
import tarfile
from pathlib import Path
from typing import Any

import pytest
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QTabWidget

from crush.core.vfs import DirectoryVFS, VFSNode
from crush.parsers.indexeddb_bridge import BACKEND_LABELS
from crush.parsers.leveldb_parser import LeveldbParser
from crush.parsers.sqlite_parser import SQLiteParser
from crush.viewers import indexeddb_views as views
from crush.viewers.generated_text import COPY_TEXT_ROLE
from crush.viewers.leveldb_viewer import LevelDbViewer

FIX = Path(__file__).parent / "fixtures" / "indexeddb"
IDB_DIR = "Default/IndexedDB"
LEVELDB_NAME = "http_127.0.0.1_8765.indexeddb.leveldb"
BLOB_NAME = "http_127.0.0.1_8765.indexeddb.blob"


def _extract(name: str, dest: Path) -> Path:
    with tarfile.open(FIX / name) as tar:
        tar.extractall(dest, filter="data")
    return dest


def _child(vfs: DirectoryVFS, path: str) -> VFSNode:
    node = vfs.root()
    for part in path.split("/"):
        node = next(c for c in node.children if c.name == part)
    return node


def _parse_leveldb(root: Path, folder: str) -> Any:
    vfs = DirectoryVFS(root)
    return LeveldbParser().parse(_child(vfs, folder), vfs)


@pytest.fixture(scope="module")
def leveldb_root(tmp_path_factory: pytest.TempPathFactory) -> Path:
    return _extract("chromium156_leveldb.tar.gz", tmp_path_factory.mktemp("idb_leveldb")) / IDB_DIR


@pytest.fixture(scope="module")
def leveldb_result(leveldb_root: Path) -> Any:
    return _parse_leveldb(leveldb_root, LEVELDB_NAME)


@pytest.fixture(scope="module")
def plain_leveldb(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """A LevelDB that isn't IndexedDB, from the same Chromium profile."""
    root = _extract("chromium156_local_storage.tar.gz", tmp_path_factory.mktemp("plain_leveldb"))
    return root / "Default" / "Local Storage" / "leveldb"


# -- LevelDB parser ---------------------------------------------------------------------


def test_leveldb_parser_reports_indexeddb(leveldb_result: Any) -> None:
    status = leveldb_result.metadata["IndexedDB"]
    assert status.code == "indexeddb.detected"
    assert status.params == {"backend": BACKEND_LABELS["chromium_leveldb"], "databases": 3, "records": 348}
    source = leveldb_result.data["__indexeddb"]
    assert source.backend == "chromium_leveldb"
    assert leveldb_result.data["__indexeddb_blob_store"] is not None
    # The LevelDB view is unchanged: every LevelDB record stays listed.
    assert len(leveldb_result.data["records"]) == 5550


def test_detected_by_comparator_not_by_folder_name(leveldb_root: Path, tmp_path: Path) -> None:
    """A renamed copy is still IndexedDB; with the name gone the blob folder
    can't be named, and that is said instead of looking elsewhere."""
    shutil.copytree(leveldb_root / LEVELDB_NAME, tmp_path / "exported_folder")
    shutil.copytree(leveldb_root / BLOB_NAME, tmp_path / "exported_folder.blob")
    result = _parse_leveldb(tmp_path, "exported_folder")
    assert result.metadata["IndexedDB"].code == "indexeddb.detected"
    source = result.data["__indexeddb"]
    assert source.facts["blob_folder"]["status"] == "blob_folder_name_unknown"
    blobs = [e for e in source.external_objects if e.blob_number is not None]
    assert blobs and {e.file_status for e in blobs} == {"not_available"}


def test_folder_name_alone_is_not_indexeddb(plain_leveldb: Path, tmp_path: Path) -> None:
    """Chromium's Local Storage LevelDB (comparator leveldb.BytewiseComparator)
    in a folder named like an IndexedDB one stays a plain LevelDB."""
    shutil.copytree(plain_leveldb, tmp_path / LEVELDB_NAME)
    result = _parse_leveldb(tmp_path, LEVELDB_NAME)
    assert result.data["records"]
    assert "IndexedDB" not in result.metadata
    assert "__indexeddb" not in result.data


def test_missing_blob_folder_is_said_per_value(leveldb_root: Path, tmp_path: Path) -> None:
    shutil.copytree(leveldb_root / LEVELDB_NAME, tmp_path / LEVELDB_NAME)
    source = _parse_leveldb(tmp_path, LEVELDB_NAME).data["__indexeddb"]
    assert source.facts["blob_folder"]["status"] == "blob_folder_not_found"
    blobs = [e for e in source.external_objects if e.blob_number is not None and e.state == "current"]
    assert {e.file_status for e in blobs} == {"not_found"}
    wrapped = next(r for r in source.records
                   if r.store == "large" and r.state == "current" and r.key.value == "incompressible_buffer")
    assert wrapped.value.root is None
    assert [(s.code, s.params.get("reason")) for s in wrapped.value.statuses] == [
        ("external.unavailable", "not_found")]


def test_leveldb_folder_opened_on_its_own_finds_the_blob_folder_on_disk(leveldb_root: Path) -> None:
    """The LevelDB folder as the whole source: its blob folder isn't part of
    it, so it is looked for next to it on disk, and the status says so."""
    vfs = DirectoryVFS(leveldb_root / LEVELDB_NAME)
    result = LeveldbParser().parse(vfs.root(), vfs)
    source = result.data["__indexeddb"]
    folder = source.facts["blob_folder"]
    assert folder == {"status": "blob_folder_found_on_disk", "path": str(leveldb_root / BLOB_NAME)}
    blobs = [e for e in source.external_objects if e.blob_number is not None and e.state == "current"]
    assert blobs and {e.file_status for e in blobs} == {"found"}
    assert result.data["__indexeddb_blob_store"].read(blobs[0].path) == (
        leveldb_root / BLOB_NAME / blobs[0].path).read_bytes()


def test_leveldb_folder_inside_an_archive_never_looks_on_disk() -> None:
    """Inside an archive the blob folder is looked for in the archive only;
    a path inside the source names nothing on the examiner's disk."""
    from crush.core.vfs import TarVFS, find_node
    from crush.parsers.indexeddb_bridge import _host_folder

    vfs = TarVFS(str(FIX / "chromium156_leveldb.tar.gz"))
    node = find_node(vfs, f"/{IDB_DIR}/{LEVELDB_NAME}")
    assert node is not None and _host_folder(node, vfs) is None
    folder = LeveldbParser().parse(node, vfs).data["__indexeddb"].facts["blob_folder"]
    assert folder == {"status": "blob_folder_found", "path": f"/{IDB_DIR}/{BLOB_NAME}"}


def test_format_names_the_indexeddb_backend(leveldb_result: Any, types_result: Any, plain_leveldb: Path) -> None:
    """A decoded IndexedDB store reports its backend as the specific format
    (LevelDB / SQLite stays the base format); one that isn't decoded doesn't."""
    from crush.core.format_db import FormatDatabase

    assert leveldb_result.format_short_name == "IndexedDB (Chromium, LevelDB)"
    assert types_result.format_short_name == "IndexedDB (Chromium, SQLite)"
    for name in (leveldb_result.format_short_name, types_result.format_short_name):
        assert FormatDatabase.get().by_short_name(name) is not None
    assert _parse_leveldb(plain_leveldb.parent, plain_leveldb.name).format_short_name is None


@pytest.mark.parametrize(("kind", "fmt", "base"), [
    ("leveldb", "IndexedDB (Chromium, LevelDB)", "LevelDB Database"),
    ("sqlite", "IndexedDB (Chromium, SQLite)", "SQLite Database"),
])
def test_properties_format_row_names_the_backend(qapp, leveldb_root: Path, sqlite_root: Path,  # noqa: ANN001
                                                 kind: str, fmt: str, base: str) -> None:
    import crush.parsers  # noqa: F401
    import crush.ui.main_window as main_window
    from crush.core.registry import ParserRegistry

    if kind == "leveldb":
        vfs = DirectoryVFS(leveldb_root)
        node = _child(vfs, LEVELDB_NAME)
    else:
        vfs = DirectoryVFS(sqlite_root)
        node = _child(vfs, SQLITE_FILES["crush_types"])
    parser = ParserRegistry.best(node, vfs)
    win = main_window.MainWindow()
    try:
        meta = win._enrich_with_format_info(parser, node, vfs, parser.parse(node, vfs)).metadata
    finally:
        win.close()
        win.deleteLater()
    assert meta["Format"] == fmt
    assert meta["Base format"] == base


def test_partial_schema_keeps_the_base_format() -> None:
    """A partial schema match is never a detection, so no IndexedDB source
    is built and the SQLite format stays."""
    from crush.formats.indexeddb import detect

    partial = detect.detect_sqlite({"records": ["row_id"], "index_references": ["key"]})
    assert not partial.detected and partial.status() is not None


@pytest.mark.forensic(
    category="Source Immutability",
    subject="IndexedDB",
    desc="Reading an IndexedDB LevelDB and its blob folder must leave every file's bytes and mtime unchanged",
)
def test_indexeddb_read_leaves_source_unchanged(leveldb_root: Path, tmp_path: Path) -> None:
    for name in (LEVELDB_NAME, BLOB_NAME):
        shutil.copytree(leveldb_root / name, tmp_path / name)
    before = _snapshot(tmp_path)
    result = _parse_leveldb(tmp_path, LEVELDB_NAME)
    for e in result.data["__indexeddb"].external_objects:
        if e.file_status == "found":
            result.data["__indexeddb_blob_store"].read(e.path)
    assert _snapshot(tmp_path) == before


@pytest.mark.forensic(
    category="No Side Effects",
    subject="IndexedDB",
    desc="Reading an IndexedDB LevelDB must create no file in, next to or below its folder and blob folder",
)
def test_indexeddb_read_creates_no_files(leveldb_root: Path, tmp_path: Path) -> None:
    for name in (LEVELDB_NAME, BLOB_NAME):
        shutil.copytree(leveldb_root / name, tmp_path / name)
    before = sorted(str(p.relative_to(tmp_path)) for p in tmp_path.rglob("*"))
    result = _parse_leveldb(tmp_path, LEVELDB_NAME)
    store = result.data["__indexeddb_blob_store"]
    for e in result.data["__indexeddb"].external_objects:
        if e.file_status == "found":
            store.read(e.path)
    assert sorted(str(p.relative_to(tmp_path)) for p in tmp_path.rglob("*")) == before


@pytest.mark.forensic(
    category="Read-only Media",
    subject="IndexedDB",
    desc="An IndexedDB LevelDB and blob folder on read-only files and folders must decode the same",
)
def test_indexeddb_on_readonly_media(leveldb_root: Path, leveldb_result: Any, tmp_path: Path) -> None:
    for name in (LEVELDB_NAME, BLOB_NAME):
        shutil.copytree(leveldb_root / name, tmp_path / name)
    paths = sorted(tmp_path.rglob("*"), key=lambda p: len(p.parts), reverse=True)
    for p in paths:
        p.chmod(0o555 if p.is_dir() else 0o444)
    try:
        source = _parse_leveldb(tmp_path, LEVELDB_NAME).data["__indexeddb"]
        expected = leveldb_result.data["__indexeddb"]
        assert len(source.records) == len(expected.records)
        assert {e.file_status for e in source.external_objects} == {e.file_status for e in expected.external_objects}
    finally:
        for p in sorted(tmp_path.rglob("*"), key=lambda p: len(p.parts)):
            p.chmod(0o755 if p.is_dir() else 0o644)


@pytest.mark.forensic(
    category="Completeness",
    subject="IndexedDB",
    desc="Every object-store record version in the LevelDB, superseded ones and deletion markers included, "
         "must be listed as an IndexedDB record",
)
def test_indexeddb_lists_every_record_version(leveldb_result: Any) -> None:
    from crush.formats.indexeddb.chromium_leveldb import parse_key

    in_leveldb = {
        (r["user_key_bytes"], r["seq"]) for r in leveldb_result.data["records"]
        if parse_key(r["user_key_bytes"]).kind == "object_store_data"
    }
    listed = {(r.raw_key, r.source.get("seq")) for r in leveldb_result.data["__indexeddb"].records}
    assert in_leveldb and in_leveldb == listed


def _snapshot(root: Path) -> dict[str, tuple[str, int]]:
    return {
        str(p.relative_to(root)): (hashlib.sha256(p.read_bytes()).hexdigest(), os.stat(p).st_mtime_ns)
        for p in sorted(root.rglob("*")) if p.is_file()
    }


def test_every_decoder_status_has_a_message() -> None:
    """Every status code the decoders can produce (and every reason word)
    renders as a Crush message, never as a bare code."""
    import ast
    import re

    from crush.core.issues import MESSAGES
    from crush.parsers import indexeddb_bridge

    shape = re.compile(r"(decode|compression|external|value|detect|leveldb|sqlite)\.[a-z_]+")
    package = Path(indexeddb_bridge.__file__).resolve().parents[1] / "formats" / "indexeddb"
    codes: set[str] = set()
    for path in package.glob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Constant) and isinstance(node.value, str) and shape.fullmatch(node.value):
                codes.add(node.value)
    assert "decode.truncated" in codes and "external.not_paired" in codes
    mapped = {"decode.nesting_too_deep"}  # -> common.nesting_limit (indexeddb_bridge.to_issue)
    # Only read_sqlite() gives these; Crush reads the file itself (from_sqlite):
    # detect.none is no IndexedDB status at all, and read_table_layouts()
    # reports a WITHOUT ROWID declaration that can't be read.
    read_sqlite_only = {"detect.none", "sqlite.unreadable", "sqlite.without_rowid_unknown",
                        "sqlite.journal_not_applied"}
    assert read_sqlite_only <= codes
    assert sorted(c for c in codes - mapped - read_sqlite_only if f"indexeddb.{c}" not in MESSAGES) == []
    reasons = {"transfer_only", "no_host", "unreadable", "found", "not_found", "not_available", "no_blob_file",
               "no_bytes"}
    assert sorted(r for r in reasons - {"found"} if f"indexeddb.reason.{r}" not in MESSAGES) == []


# -- SQLite parser ---------------------------------------------------------------------------

SQLITE_DIR = "Default/IndexedDB/http_127.0.0.1_8765"
SQLITE_FILES = {  # database name -> file name (Chromium names the file by a hash)
    "crush_freed": "4IQLL7YCAJBCKZXJDT2Z7PN7HCYLL5T2ZHE4FYBHIC6CH6VNWZAA",
    "crush_bulk": "GP2ALHXXX2HSP7LZWQBPJZAPBPVHY4BRLW7FQZ76OA34Y2TWTSPA",
    "crush_states": "MZBCQ2ZHJLNYSHHS7NEIBULRC4QUATYFEON34F6DYXL74QEQUASA",
    "crush_types": "OBQMPSAJMH3PPMRNBH7LMZMZGWBORA3H4RPBE7S4JH22XPCZGVNA",
}


@pytest.fixture(scope="module")
def sqlite_root(tmp_path_factory: pytest.TempPathFactory) -> Path:
    return _extract("chromium156_sqlite.tar.gz", tmp_path_factory.mktemp("idb_sqlite")) / SQLITE_DIR


def _parse_sqlite(root: Path, name: str) -> Any:
    vfs = DirectoryVFS(root)
    return SQLiteParser().parse(_child(vfs, name), vfs)


@pytest.fixture(scope="module")
def types_result(sqlite_root: Path) -> Any:
    return _parse_sqlite(sqlite_root, SQLITE_FILES["crush_types"])


@pytest.fixture(scope="module")
def freed_result(sqlite_root: Path) -> Any:
    return _parse_sqlite(sqlite_root, SQLITE_FILES["crush_freed"])


@pytest.mark.parametrize(("db", "records"), [
    ("crush_types", 182), ("crush_states", 6), ("crush_bulk", 160), ("crush_freed", 200)])
def test_chromium_sqlite_decoded(sqlite_root: Path, db: str, records: int) -> None:
    result = _parse_sqlite(sqlite_root, SQLITE_FILES[db])
    status = result.metadata["IndexedDB"]
    assert status.code == "indexeddb.detected"
    assert status.params == {"backend": BACKEND_LABELS["chromium_sqlite"], "databases": 1, "records": records}
    source = result.data["__indexeddb"]
    assert source.backend == "chromium_sqlite" and source.databases[0].name == db
    # The SQLite view itself is unchanged: its tables stay as they are.
    assert "records" in result.data and "object_stores" in result.data


def test_chromium_sqlite_detected_by_schema_not_by_name(sqlite_root: Path, tmp_path: Path) -> None:
    """A renamed copy (with an extension, as an export might have) is still
    IndexedDB; its legacy blob folder is looked for under the new name."""
    name = SQLITE_FILES["crush_states"]
    shutil.copy(sqlite_root / name, tmp_path / "exported.sqlite")
    shutil.copy(sqlite_root / f"{name}-wal", tmp_path / "exported.sqlite-wal")
    result = _parse_sqlite(tmp_path, "exported.sqlite")
    assert result.metadata["IndexedDB"].code == "indexeddb.detected"
    folder = result.data["__indexeddb"].facts["blob_folder"]
    assert folder["status"] == "blob_folder_not_found" and folder["path"].endswith("/exported_.sqlite")


@pytest.mark.forensic(
    category="Source Immutability",
    subject="IndexedDB",
    desc="Reading an SQLite IndexedDB with its WAL must leave every file's bytes and mtime unchanged",
)
def test_sqlite_indexeddb_read_leaves_source_unchanged(sqlite_root: Path, tmp_path: Path) -> None:
    shutil.copytree(sqlite_root, tmp_path / "idb")
    before = _snapshot(tmp_path)
    for name in SQLITE_FILES.values():
        _parse_sqlite(tmp_path / "idb", name)
    assert _snapshot(tmp_path) == before


@pytest.mark.forensic(
    category="No Side Effects",
    subject="IndexedDB",
    desc="Reading an SQLite IndexedDB (WAL, freelist, legacy blob folder lookup) must create no file next to it",
)
def test_sqlite_indexeddb_read_creates_no_files(sqlite_root: Path, tmp_path: Path) -> None:
    shutil.copytree(sqlite_root, tmp_path / "idb")
    before = sorted(str(p.relative_to(tmp_path)) for p in tmp_path.rglob("*"))
    for name in SQLITE_FILES.values():
        _parse_sqlite(tmp_path / "idb", name)
    assert sorted(str(p.relative_to(tmp_path)) for p in tmp_path.rglob("*")) == before


def test_webkit_detected_and_decoded(tmp_path: Path) -> None:
    """Every WebKit IndexedDB.sqlite3 is detected by its schema and decoded;
    the format row names the backend."""
    root = _extract("webkitgtk254.tar.gz", tmp_path)
    vfs = DirectoryVFS(root)
    main_files = [p for p in root.rglob("*") if p.is_file() and _is_sqlite(p)]
    results = [SQLiteParser().parse(_child(vfs, p.relative_to(root).as_posix()), vfs) for p in main_files]
    statuses = [r.metadata["IndexedDB"] for r in results if "IndexedDB" in r.metadata]
    assert len(statuses) == 4
    assert {s.code for s in statuses} == {"indexeddb.detected"}
    assert {s.params["backend"] for s in statuses} == {BACKEND_LABELS["webkit"]}
    assert {r.format_short_name for r in results} == {"IndexedDB (WebKit)"}


@pytest.mark.forensic(
    category="No Side Effects",
    subject="IndexedDB",
    desc="Reading a WebKit IndexedDB (WAL, freelist, blob files, origin file) must create no file and change no "
         "byte in its origin folder",
)
def test_webkit_read_leaves_folder_unchanged(tmp_path: Path) -> None:
    root = _extract("webkitgtk254.tar.gz", tmp_path)
    before = _snapshot(root)
    vfs = DirectoryVFS(root)
    for p in [p for p in root.rglob("*") if p.is_file() and _is_sqlite(p)]:
        result = SQLiteParser().parse(_child(vfs, p.relative_to(root).as_posix()), vfs)
        for e in result.data["__indexeddb"].external_objects:
            if e.file_status == "found":
                assert result.data["__indexeddb_blob_store"].read(e.path) is not None
    assert _snapshot(root) == before


def _is_sqlite(path: Path) -> bool:
    with path.open("rb") as fh:
        return fh.read(16) == b"SQLite format 3\x00"


def test_virtual_table_of_an_unknown_module_doesnt_break_detection() -> None:
    """An ordinary database with a virtual table whose module isn't loaded:
    the virtual table is skipped, detection runs on the other tables -- no
    "IndexedDB read failed", and the ordinary table is still read."""
    fixtures = Path(__file__).parent / "fixtures"
    vfs = DirectoryVFS(fixtures)
    result = SQLiteParser().parse(_child(vfs, "sqlite_virtual_table_unknown_module.sqlite"), vfs)
    assert "IndexedDB" not in result.metadata
    assert "__indexeddb" not in result.data
    assert len(result.data["notes"]["rows"]) == 2


def test_plain_sqlite_has_no_indexeddb_status() -> None:
    fixtures = Path(__file__).parent / "fixtures"
    vfs = DirectoryVFS(fixtures)
    result = SQLiteParser().parse(_child(vfs, "minimal.sqlite"), vfs)
    assert "IndexedDB" not in result.metadata


# -- views ---------------------------------------------------------------------------------


def _viewer(result: Any, widgets: Any) -> LevelDbViewer:
    return widgets(LevelDbViewer(result.data))


def test_indexeddb_tabs_follow_the_records_tab(qapp, widgets, leveldb_result: Any) -> None:  # noqa: ANN001
    tabs = _viewer(leveldb_result, widgets).findChild(QTabWidget)
    titles = [tabs.tabText(i) for i in range(tabs.count())]
    start = titles.index("IndexedDB Databases (generated)")
    assert titles[start - 1].startswith("Records")
    assert titles[start:start + 4] == [
        "IndexedDB Databases (generated)", "IndexedDB Records (generated)",
        "IndexedDB Index Entries (generated)", "IndexedDB External Blobs (generated)",
    ]


def test_plain_leveldb_has_no_indexeddb_tabs(qapp, widgets, plain_leveldb: Path) -> None:  # noqa: ANN001
    tabs = _viewer(_parse_leveldb(plain_leveldb.parent, plain_leveldb.name), widgets).findChild(QTabWidget)
    assert not [i for i in range(tabs.count()) if tabs.tabText(i).startswith("IndexedDB")]


def test_records_view_lists_every_version_and_filters_by_state(qapp, widgets, leveldb_result: Any) -> None:  # noqa: ANN001
    source = leveldb_result.data["__indexeddb"]
    view = widgets(views.RecordsView(source))
    assert view.proxy.rowCount() == len(source.records) == 433
    counts = {}
    for code in view.STATES:
        view._filter_state(code)
        counts[code] = view.proxy.rowCount()
    assert counts == {"current": 420, "superseded": 8, "deletion_marker": 5}
    view._filter_state(None)
    view.search.setText("after clear")
    assert view.proxy.rowCount() == 1
    # Search reaches past the cell's short reading: the ImageBitmap cell
    # reads "ImageBitmap", its pixels are only in the whole value.
    view.search.setText("9d9d9dc8")
    assert view.proxy.rowCount() == 1


def test_record_detail_shows_raw_and_derived_bytes_apart(qapp, widgets, leveldb_result: Any) -> None:  # noqa: ANN001
    source = leveldb_result.data["__indexeddb"]
    view = widgets(views.RecordsView(source))
    row = next(i for i, r in enumerate(source.records)
               if r.store == "large" and r.state == "current" and r.key.value == "compressible_string")
    rec = source.records[row]
    view.detail.show_record(rec)
    assert view.detail.raw._data == rec.raw_value
    assert view.detail.decompressed._data == rec.value.decompressed != rec.raw_value
    assert view.detail.tree.topLevelItem(0).text(1) == "string"


def test_record_cells_copy_the_whole_value(qapp, widgets, leveldb_result: Any) -> None:  # noqa: ANN001
    source = leveldb_result.data["__indexeddb"]
    view = widgets(views.RecordsView(source))
    row = next(i for i, r in enumerate(source.records)
               if r.store == "large" and r.state == "current" and r.key.value == "compressible_string")
    value_cell = view.model.item(row, view.HEADERS.index("Value"))
    assert value_cell.text().endswith("…")
    assert len(value_cell.data(COPY_TEXT_ROLE)) > 300_000
    raw_cell = view.model.item(row, view.HEADERS.index("Raw value (hex)"))
    assert raw_cell.data(COPY_TEXT_ROLE).replace(" ", "") == source.records[row].raw_value.hex()


def test_value_tree_shows_cycles_as_references(qapp, widgets, leveldb_result: Any) -> None:  # noqa: ANN001
    source = leveldb_result.data["__indexeddb"]
    rec = next(r for r in source.records
               if r.store == "values" and r.state == "current" and r.key.value == "object_cycle")
    tree = widgets(views.ValueTree())
    tree.show_value(rec.value.root)
    top = tree.topLevelItem(0)
    me = next(top.child(i) for i in range(top.childCount()) if top.child(i).text(0) == "me")
    assert me.text(1) == "ref" and me.text(2).startswith("→ #0")


def test_lone_surrogate_is_escaped_for_display_only(qapp) -> None:  # noqa: ANN001
    assert views.safe("a\ud800b") == "a\\ud800b"
    assert views.safe("ü") == "ü"


def test_index_entries_view_marks_stale_entries(qapp, widgets, leveldb_result: Any) -> None:  # noqa: ANN001
    source = leveldb_result.data["__indexeddb"]
    view = widgets(views.IndexEntriesView(source))
    assert view.model.rowCount() == len(source.index_entries)
    col = view.HEADERS.index("Record")
    texts = {view.model.item(r, col).text() for r in range(view.model.rowCount())}
    assert "stale (the record has another version)" in texts


def test_external_blobs_view_opens_the_file(qapp, widgets, leveldb_result: Any, leveldb_root: Path) -> None:  # noqa: ANN001
    viewer = _viewer(leveldb_result, widgets)
    opened = []
    viewer.open_bytes_with_format_requested.connect(lambda d, p, f, m: opened.append((d, p)))
    view = viewer.findChild(views.ExternalBlobsView)
    source = leveldb_result.data["__indexeddb"]
    row = next(i for i, e in enumerate(source.external_objects) if e.record_key.value == "file")
    view._open(view.proxy.mapFromSource(view.model.index(row, 0)))
    assert len(opened) == 1
    data, path = opened[0]
    assert data == (leveldb_root / BLOB_NAME / "3" / "00" / "4").read_bytes()
    assert path.endswith(f"{BLOB_NAME}/3/00/4")
    status_col = view.HEADERS.index("File")
    texts = {view.model.item(r, status_col).text() for r in range(view.model.rowCount())}
    assert "no blob file (a token for the browser's file system handle store)" in texts


def test_unreadable_blob_file_is_reported(qapp, widgets, leveldb_result: Any, monkeypatch) -> None:  # noqa: ANN001
    """A file listed as found that can't be read gets a message with the
    path and the reason, never just nothing."""
    store = leveldb_result.data["__indexeddb_blob_store"]

    def failing_read(path: str) -> None:
        store.last_error = "I/O error"

    monkeypatch.setattr(store, "read", failing_read)
    shown: list[str] = []
    monkeypatch.setattr(views.PlainMessageBox, "warning", lambda parent, title, text, *a, **k: shown.append(text))
    view = widgets(views.ExternalBlobsView(leveldb_result.data["__indexeddb"], store))
    source = leveldb_result.data["__indexeddb"]
    row = next(i for i, e in enumerate(source.external_objects) if e.record_key.value == "file")
    view._open(view.proxy.mapFromSource(view.model.index(row, 0)))
    assert len(shown) == 1 and "3/00/4" in shown[0] and "I/O error" in shown[0]


def test_databases_view_shows_deleted_and_renamed(qapp, widgets, leveldb_result: Any) -> None:  # noqa: ANN001
    view = widgets(views.DatabasesView(leveldb_result.data["__indexeddb"]))
    rows = {}
    for r in range(view.model.rowCount()):
        db = view.model.item(r, 0)
        rows[db.text()] = view.model.item(r, 2).text()
        for s in range(db.rowCount()):
            rows[f"{db.text()}/{db.child(s, 0).text()}"] = (db.child(s, 2).text(), db.child(s, 11).text())
    assert rows["crush_deleted"] == "deleted"
    assert rows["crush_states/doomed"] == ("deleted", "")
    assert rows["crush_states/renamed_after"] == ("current", "renamed_before")


# -- SQLite viewer hosting -------------------------------------------------------------------

IDB_TITLES = [
    "IndexedDB Databases (generated)", "IndexedDB Records (generated)", "IndexedDB Index Entries (generated)",
    "IndexedDB External Blobs (generated)", "IndexedDB Freelist Candidates (generated)",
    "IndexedDB Freeblocks (generated)",
]


def _table_viewer(result: Any, widgets: Any) -> Any:
    from crush.viewers.table_viewer import TableViewer

    return widgets(TableViewer(result.data))


def _select(viewer: Any, key: str) -> None:
    combo = viewer._table_combo
    combo.setCurrentIndex(next(i for i in range(combo.count()) if combo.itemData(i) == key))


def test_sqlite_viewer_hosts_the_indexeddb_views(qapp, widgets, sqlite_root: Path) -> None:  # noqa: ANN001
    # Each viewer gets its own parse: a viewer removes its working copy when it closes.
    viewer = _table_viewer(_parse_sqlite(sqlite_root, SQLITE_FILES["crush_types"]), widgets)
    combo = viewer._table_combo
    keys = [combo.itemData(i) for i in range(combo.count())]
    assert [k for k in keys if str(k).startswith("IndexedDB")] == IDB_TITLES
    _select(viewer, "IndexedDB Records (generated)")
    view = viewer.findChild(views.RecordsView)
    assert view is not None and view.isVisibleTo(viewer) and not viewer._grid_splitter.isVisibleTo(viewer)
    assert view.proxy.rowCount() == 182
    _select(viewer, "records")  # a table of the file: the grid again
    assert viewer._grid_splitter.isVisibleTo(viewer) and not view.isVisibleTo(viewer)
    assert viewer._source_model.rowCount() == 182


def test_firefox_database_opens_with_the_indexeddb_views(qapp, widgets, tmp_path: Path) -> None:  # noqa: ANN001
    """A Firefox IndexedDB file is decoded (no interim status): the views
    are offered, the record detail shows index_data_values as stored."""
    root = _extract("firefox153esr.tar.gz", tmp_path) / "storage/default/http+++127.0.0.1+8765/idb"
    vfs = DirectoryVFS(root)
    name = next(p.name for p in root.iterdir() if p.name.endswith(".sqlite")
                and "csreupsyht" in p.name)  # crush_types
    result = SQLiteParser().parse(_child(vfs, name), vfs)
    assert result.metadata["IndexedDB"].code == "indexeddb.detected"
    assert result.format_short_name == "IndexedDB (Firefox)"
    viewer = _table_viewer(result, widgets)
    _select(viewer, "IndexedDB Records (generated)")
    view = viewer.findChild(views.RecordsView)
    assert view is not None and view.proxy.rowCount() == 181
    row = next(i for i, r in enumerate(view.records) if r.store == "index_keys")
    view.detail.show_record(view.records[row])
    assert "index_data_values (" in view.detail.facts.toPlainText()


def test_firefox_files_folder_needs_the_sqlite_suffix(tmp_path: Path) -> None:
    """The files folder is "<name>.files" next to "<name>.sqlite"; a file
    without the suffix gets a status and no folder is looked for under
    another name."""
    from crush.parsers.indexeddb_bridge import firefox_files_folder

    root = _extract("firefox153esr.tar.gz", tmp_path) / "storage/default/http+++127.0.0.1+8765/idb"
    vfs = DirectoryVFS(root)
    node = next(c for c in vfs.root().children if c.name.endswith("csreupsyht_.sqlite"))
    store, status, path = firefox_files_folder(node, vfs)
    assert status == "blob_folder_found" and path.endswith("csreupsyht_.files") and store is not None
    renamed = _child(vfs, node.name)
    renamed.name = "50264798csreupsyht_"  # as an export without extension would name it
    assert firefox_files_folder(renamed, vfs) == (None, "files_folder_name_unknown", "")


def test_plain_sqlite_viewer_has_no_indexeddb_views(qapp, widgets) -> None:  # noqa: ANN001
    fixtures = Path(__file__).parent / "fixtures"
    vfs = DirectoryVFS(fixtures)
    viewer = _table_viewer(SQLiteParser().parse(_child(vfs, "minimal.sqlite"), vfs), widgets)
    combo = viewer._table_combo
    assert not [i for i in range(combo.count()) if str(combo.itemData(i)).startswith("IndexedDB")]


def test_sqlite_records_view_filters_wal_history(qapp, widgets, freed_result: Any) -> None:  # noqa: ANN001
    view = widgets(views.RecordsView(freed_result.data["__indexeddb"]))
    assert view.STATES == ("current", "wal_superseded")
    view._filter_state("wal_superseded")
    assert view.proxy.rowCount() == 400
    col = view.HEADERS.index("Source")
    assert "WAL frames" in view.proxy.index(0, col).data()


def test_sqlite_external_blob_in_database_opens(qapp, widgets, sqlite_root: Path) -> None:  # noqa: ANN001
    result = _parse_sqlite(sqlite_root, SQLITE_FILES["crush_types"])
    viewer = _table_viewer(result, widgets)
    opened = []
    viewer.open_bytes_with_format_requested.connect(lambda d, p, f, m: opened.append((d, m)))
    _select(viewer, "IndexedDB External Blobs (generated)")
    view = viewer.findChild(views.ExternalBlobsView)
    source = result.data["__indexeddb"]
    row = next(i for i, e in enumerate(source.external_objects)
               if e.state == "current" and e.file_status == "in_database" and e.file_name == "notes.txt")
    view._open(view.proxy.mapFromSource(view.model.index(row, 0)))
    assert len(opened) == 1
    assert opened[0][0] == source.external_objects[row].content and len(opened[0][0]) == 12


_NO_BLOBS = "This database references no blobs or files"
_BACKEND_FOLDERS = {  # fixture -> folder holding its database files
    "chromium156_sqlite.tar.gz": SQLITE_DIR,
    "firefox153esr.tar.gz": "storage/default/http+++127.0.0.1+8765/idb",
    "webkitgtk254.tar.gz": "storage",
}


def _databases_by_name(fixture: str, tmp_path: Path) -> dict[str, Any]:
    """Every IndexedDB SQLite file of *fixture* through the SQLite parser,
    by its database name."""
    root = _extract(fixture, tmp_path) / _BACKEND_FOLDERS[fixture]
    vfs = DirectoryVFS(root)
    out = {}
    for p in sorted(p for p in root.rglob("*") if p.is_file() and _is_sqlite(p)):
        result = SQLiteParser().parse(_child(vfs, p.relative_to(root).as_posix()), vfs)
        source = result.data.get("__indexeddb")
        if source is not None:
            out[source.databases[0].name] = source
    return out


@pytest.mark.parametrize("fixture", sorted(_BACKEND_FOLDERS))
def test_external_blobs_view_says_when_nothing_is_referenced(qapp, widgets, fixture: str,  # noqa: ANN001
                                                             tmp_path: Path) -> None:
    """crush_states stores no Blob or File: the view says so in words, next
    to the blob folder note, instead of only showing an empty list;
    crush_types (with blobs) doesn't say it."""
    sources = _databases_by_name(fixture, tmp_path)
    states = sources["crush_states"]
    assert states.external_objects == []
    view = widgets(views.ExternalBlobsView(states))
    note = " ".join(label.text() for label in view.findChildren(views.QLabel))
    assert view.model.rowCount() == len(states.other_blob_files)
    assert _NO_BLOBS in note
    types = widgets(views.ExternalBlobsView(sources["crush_types"]))
    assert _NO_BLOBS not in " ".join(label.text() for label in types.findChildren(views.QLabel))


def test_external_blobs_view_says_it_for_several_databases(qapp, widgets) -> None:  # noqa: ANN001
    """A LevelDB source holds several databases: the sentence names them all."""
    from crush.formats.indexeddb.model import Database, IndexedDBSource

    source = IndexedDBSource("chromium_leveldb")
    source.databases = [Database(1, "a"), Database(2, "b")]
    view = widgets(views.ExternalBlobsView(source))
    note = " ".join(label.text() for label in view.findChildren(views.QLabel))
    assert "These databases reference no blobs or files" in note


def test_sqlite_freelist_and_freeblocks_views_say_what_is_there(qapp, widgets, freed_result: Any) -> None:  # noqa: ANN001
    source = freed_result.data["__indexeddb"]
    candidates = widgets(views.FreelistCandidatesView(source))
    assert candidates.model.rowCount() == 0
    note = " ".join(label.text() for label in candidates.findChildren(views.QLabel))
    assert "25 pages" in note and "25 no longer hold a table page" in note
    blocks = widgets(views.FreeblocksView(source))
    assert blocks.model.rowCount() == len(source.freeblocks) == 1
    assert blocks.model.item(0, 0).text() == "records"
    assert blocks.model.item(0, blocks.HEADERS.index("Content")).text().startswith("(all zero")


# -- SQLite viewer WAL history: a frame's table as of its own transaction --------------------


def test_wal_history_attributes_frames_of_freed_pages(qapp, widgets, sqlite_root: Path) -> None:  # noqa: ANN001
    """Frames of pages that are on the freelist now belong to the table they
    had when written: their rows are in the records table's WAL history and
    the WAL Frames view names the table."""
    from crush.formats.indexeddb.chromium_keys import decode_sortable_key

    freed_result = _parse_sqlite(sqlite_root, SQLITE_FILES["crush_freed"])
    viewer = _table_viewer(freed_result, widgets)
    frames = viewer._get_wal_frames()
    wal = viewer._get_wal_data()
    # table-leaf pages (0x0D) no table reaches now; index pages belong to no table
    freed_frames = [f for f in frames if f["status"] == "Superseded" and f["page"] not in viewer._page_table_map
                    and wal[f["offset"] + 24] == 0x0D]
    assert freed_frames
    assert {viewer._wal_frame_tables.get(f["frame"]) for f in freed_frames} == {"records"}
    columns = freed_result.data["records"]["columns"]
    rows = [r["row_data"] for r in viewer._wal_history_rows("records", columns)]
    keys = {decode_sortable_key(v[columns.index("key")])[0].value for v in rows}
    assert {float(n) for n in range(100, 500)} <= keys
    _select(viewer, "WAL Frames (generated)")
    model = viewer._source_model
    table_col = next(c for c in range(model.columnCount()) if model.headerData(c, Qt.Orientation.Horizontal) == "Table")
    frame_rows = {model.item(r, 0).text(): model.item(r, table_col).text() for r in range(model.rowCount())}
    assert {frame_rows[str(f["frame"])] for f in freed_frames} == {"records"}
