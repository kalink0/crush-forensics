# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Filesystem panel — left dock, shows the VFS tree."""
from __future__ import annotations

import concurrent.futures
from collections import deque
import logging
import os
import queue
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Generic, TypeVar, overload

from PySide6.QtCore import QModelIndex, QSettings, QStringListModel, Qt, Signal, QSortFilterProxyModel, QTimer
from PySide6.QtGui import QAction, QGuiApplication, QStandardItem, QStandardItemModel
from PySide6.QtWidgets import (
    QAbstractItemView,
    QCompleter,
    QLabel,
    QLineEdit,
    QMenu,
    QStackedWidget,
    QTreeView,
    QVBoxLayout,
    QWidget,
)


from crush.core import ios_containers
from crush.core.external_tools import ExternalTool
from crush.core.issues import ParseIssue
from crush.core.hashing import (
    DISPLAY_NAMES,
    QUERY_NOT_HEX,
    QUERY_TOO_LONG,
    HashQuery,
    parse_hash_query,
    query_can_match,
    query_matches,
)
from crush.core.session import Session
from crush.core.vfs import VFS, VFSNode
from crush.core.magic import detect_fast_label
from crush.core.work_priority import background_io
from crush.ui.column_fit import ColumnFitter
from crush.ui.exact_copy import COPY_TEXT_ROLE, install_cell_copy
from crush.ui.hash_dialog import add_hash_menu
from crush.ui.log_scope import window_log_scope
from crush.ui.wheel_scroll import install_horizontal_wheel_scroll
from crush.ui.i18n import translate
from crush.ui.plain_text import plain_tooltip

def _tree_position(index: QModelIndex) -> list[int]:
    """Where *index* stands in its tree, top to bottom: the rows from the
    top level down to it."""
    rows: list[int] = []
    while index.isValid():
        rows.append(index.row())
        index = index.parent()
    return rows[::-1]


def _submenu(menu: QMenu, title: str) -> QMenu:
    """A submenu parented to *menu*, so it lives as long as *menu* does
    (one from menu.addMenu(title) goes once the caller's reference does)."""
    sub = QMenu(title, menu)
    menu.addMenu(sub)
    return sub


_IMAGE_TYPE_LABELS: frozenset[str] = frozenset({
    "image", "heic", "heif", "avif", "jxl", "atx", "ktx",
    "jpg", "jpeg", "png", "gif", "bmp", "webp", "tiff", "tif",
})
_MEDIA_TYPE_LABELS: frozenset[str] = frozenset({
    "media", "mp4", "mov", "avi", "mkv", "mp3", "m4a", "aac", "wav", "flac",
    "ogg", "opus",
})


def _type_matches(type_filter: str, type_label: str) -> bool:
    label_lower = type_label.lower()
    if type_filter == "image":
        return label_lower in _IMAGE_TYPE_LABELS
    if type_filter == "media":
        return label_lower in _MEDIA_TYPE_LABELS
    return type_filter in label_lower


_HASH_NEGATED = "negated"  # -hash: -- not supported (see _hash_search_info)


@dataclass
class _HashSearch:
    """A hash: search and what it could be matched against: *checked*
    files passed the other filter terms, *hashed* of them have a computed
    value the query is compared with (see hashing.query_can_match)."""

    query: HashQuery
    problem: str = ""
    checked: int = 0
    hashed: int = 0


def _hash_search_info(tokens: dict[str, str]) -> _HashSearch | None:
    if "-hash" in tokens:
        # A file without a computed hash would read as "doesn't match".
        return _HashSearch(parse_hash_query(tokens["-hash"]), _HASH_NEGATED)
    if "hash" not in tokens:
        return None
    query = parse_hash_query(tokens["hash"])
    return _HashSearch(query, query.problem)


def _hash_search_text(info: _HashSearch) -> str:
    """The note shown with every hash: search: what it was matched against
    or why nothing could match."""
    if info.problem == _HASH_NEGATED:
        return translate(
            "FilesystemPanel",
            "-hash: is not supported: a file without a computed hash would read as not "
            "matching. Nothing is listed.",
        )
    if info.problem == QUERY_NOT_HEX:
        return translate(
            "FilesystemPanel", "hash: takes hexadecimal digits (0-9, a-f). Nothing is listed."
        )
    if info.problem == QUERY_TOO_LONG:
        return translate(
            "FilesystemPanel",
            "hash: takes at most 64 hexadecimal digits (a SHA-256). Nothing is listed.",
        )
    if info.query.algorithm is not None:
        return translate(
            "FilesystemPanel",
            "Matched against computed {algorithm} hashes: {hashed} of {checked} files have "
            "one — files without one can't match.",
        ).format(
            algorithm=DISPLAY_NAMES[info.query.algorithm],
            hashed=f"{info.hashed:,}", checked=f"{info.checked:,}",
        )
    return translate(
        "FilesystemPanel",
        "Matched against computed hashes (prefix, any algorithm): {hashed} of {checked} "
        "files hashed — files without a hash can't match.",
    ).format(hashed=f"{info.hashed:,}", checked=f"{info.checked:,}")


# Shown in the Type column until the background type scan has read the head
# of an entry that can't be read without waiting on its source.
_TYPE_PENDING = "…"

_ROLE_NODE = Qt.ItemDataRole.UserRole + 1
_ROLE_VFS  = Qt.ItemDataRole.UserRole + 2
_ROLE_LOADED = Qt.ItemDataRole.UserRole + 3
_ROLE_PLACEHOLDER = Qt.ItemDataRole.UserRole + 4
_ROLE_PATH = Qt.ItemDataRole.UserRole + 5
_ROLE_SORT = Qt.ItemDataRole.UserRole + 6

_SIZE_UNITS: list[str] = ["B", "KB", "MB", "GB", "TB", "PB"]
_logger = logging.getLogger(__name__)


def _format_size(size: int) -> str:
    value = float(size)
    unit_index = 0
    while value >= 1024 and unit_index < len(_SIZE_UNITS) - 1:
        value /= 1024
        unit_index += 1
    if unit_index == 0:
        return f"{int(value)} {_SIZE_UNITS[unit_index]}"
    return f"{value:.1f} {_SIZE_UNITS[unit_index]}"


_T = TypeVar("_T")


class _OnDemandWorker(Generic[_T]):
    """Runs *handle* for each item put, one at a time, on a thread started
    when an item arrives and ended after *idle* seconds without one.

    put() and the thread's end decide under one lock whether a thread runs,
    so an item put while the thread is ending is never left in the queue.
    """

    def __init__(
        self, handle: Callable[[_T], None], window_id: str | None, idle: float = 5.0,
    ) -> None:
        self._handle = handle
        self._window_id = window_id
        self._idle = idle
        self._queue: queue.SimpleQueue[_T] = queue.SimpleQueue()
        self._lock = threading.Lock()
        self._running = False

    def put(self, item: _T) -> None:
        self._queue.put(item)
        with self._lock:
            if self._running:
                return
            self._running = True
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self) -> None:
        with window_log_scope(self._window_id):
            while True:
                try:
                    item = self._queue.get(timeout=self._idle)
                except queue.Empty:
                    with self._lock:
                        if self._queue.empty():
                            self._running = False
                            return
                    continue
                try:
                    self._handle(item)
                except Exception as exc:  # noqa: BLE001 -- the next item still runs
                    _logger.debug("Background read failed: %s", exc)


class _FilterLineEdit(QLineEdit):
    """QLineEdit that shows the completer dropdown on click/focus."""

    def mousePressEvent(self, event):  # noqa: N802
        super().mousePressEvent(event)
        if self.completer():
            self.completer().complete()


def _activity_label(name: str) -> str:
    """Display text for a background activity. The English name stays the
    key in FilesystemPanel._activities; only the status text is translated."""
    labels = {
        "Loading folders": translate("FilesystemPanel", "Loading folders"),
        "Type detection": translate("FilesystemPanel", "Type detection"),
        "Indexing types": translate("FilesystemPanel", "Indexing types"),
    }
    return labels.get(name, name)


def _identifier_of(result: str | ParseIssue | None) -> str | None:
    """The container identifier a plist read gave (a ParseIssue: none)."""
    return result if isinstance(result, str) else None


class FilesystemPanel(QWidget):
    """Left-dock panel that displays the VFS as a tree."""

    node_activated = Signal(object, object)  # (VFSNode, VFS)
    node_selected = Signal(object, object)  # (VFSNode, VFS)
    open_requested = Signal(object, object, str)  # (VFSNode, VFS, mode)
    open_external_requested = Signal(object, object, str)  # (VFSNode, VFS, mode)
    export_requested = Signal(object, object)  # (VFSNode, VFS)
    # list[(VFSNode, VFS, source name, folders)] for "Export to ZIP…":
    # folders = (name, mtime) of each folder between the source's root and
    # the entry (its source path; see main_window.ZipSourceItem)
    export_zip_selection_requested = Signal(object)
    export_multi_requested = Signal(object, str)  # (list[(VFSNode, VFS, str)], filter_text)
    export_logarchive_requested = Signal(object, object)  # (VFSNode, VFS)
    format_info_requested = Signal(object, object)  # (VFSNode, VFS)
    close_source_requested = Signal(object)  # (VFS)
    open_in_new_window_requested = Signal(object, object)  # (VFSNode, VFS)
    open_disk_image_in_new_window_requested = Signal(object, object)  # (VFSNode, VFS)
    send_to_peach_batch_requested = Signal(object)  # list[(VFSNode, VFS)]
    # (ExternalTool, list[(VFSNode, VFS)] in the tree's order, a callable
    # giving each entry's ZIP-export-style source item (node, vfs, source,
    # folders) in the same order -- only called when the tool rebuilds the
    # path from the evidence, as it walks a search result's source)
    send_to_external_tool_requested = Signal(object, object, object)
    configure_external_tools_requested = Signal()
    # (list[(VFSNode, VFS)], algorithms) -- folders are hashed all the way down
    hash_requested = Signal(object, object)
    load_finished = Signal()
    background_status = Signal(str)
    # The type indexing: "running", "stopped" (by the analyst, not finished)
    # or "idle" (finished, or nothing to index), for the stop/resume button.
    type_indexing_state = Signal(str)
    _search_results_ready = Signal(object)  # internal: (list of result dicts, _HashSearch | None)
    _prescan_activity = Signal(str, bool)   # internal: (activity_name, is_start)
    _prescan_count = Signal(int, int)       # internal: (files indexed, files to index)
    _container_name_ready = Signal(object, object, int)  # internal: (key, identifier, gen)

    def __init__(
        self, session: Session, parent: QWidget | None = None, window_id: str | None = None
    ) -> None:
        super().__init__(parent)
        self._session = session
        self._window_id = window_id
        # The analyst's external tools for "Send to", and whether stored
        # ones couldn't be read; set by the main window.
        self.external_tools: Callable[[], tuple[list[ExternalTool], bool]] = (
            lambda: ([], False)
        )
        # Tags every self._logger call below with this panel's owning window,
        # regardless of which thread makes the call (GUI thread or the type
        # pre-scan background thread), so its messages don't show up in
        # another open window's log pane too.
        self._logger = logging.LoggerAdapter(_logger, {"window_id": window_id})
        self._vfs_list: list[VFS] = []
        self._model = QStandardItemModel()
        self._model.setHorizontalHeaderLabels(
            [
                translate("FilesystemPanel", "Name"),
                translate("FilesystemPanel", "Size"),
                translate("FilesystemPanel", "Files"),
                translate("FilesystemPanel", "Total Size"),
                translate("FilesystemPanel", "Type"),
            ]
        )
        self._proxy = _VfsFilterProxy(self)
        self._proxy.setSourceModel(self._model)
        self._search_model = QStandardItemModel()
        self._search_model.setHorizontalHeaderLabels(
            [
                translate("FilesystemPanel", "Name"),
                translate("FilesystemPanel", "Path"),
                translate("FilesystemPanel", "Size"),
                translate("FilesystemPanel", "Type"),
            ]
        )
        self._search_model.setSortRole(_ROLE_SORT)
        self._navigate_after_filter: tuple[VFSNode, VFS] | None = None
        self._search_gen: int = 0
        self._prescan_gen: int = 0
        self._search_results_ready.connect(self._on_search_results_ready)
        self._prescan_activity.connect(self._on_prescan_activity)
        self._prescan_counts: tuple[int, int] | None = None
        self._prescan_count.connect(self._on_prescan_count)
        self._type_cache: dict[tuple[int, str], str] = {}
        self._prescan_workers: int = min(8, os.cpu_count() or 4)
        self._filter_timer = QTimer(self)
        self._filter_timer.setSingleShot(True)
        self._filter_timer.setInterval(150)
        self._filter_timer.timeout.connect(self._apply_filter_now)
        self._pending_filter = ""
        self._build_timer = QTimer(self)
        self._build_timer.setInterval(0)
        self._build_timer.timeout.connect(self._process_build_queue)
        # (parent_item, node, vfs, start_index) — start_index lets one folder's
        # children be split across multiple ticks; a folder isn't limited to
        # one queue entry, so a single directory with many thousands of
        # entries (a real device's photo/cache folder, easily possible on a
        # raw image or E01) can't block the UI thread by itself.
        self._build_queue: deque[tuple[QStandardItem, VFSNode, VFS, int]] = deque()
        self._build_batch = 200  # max queue entries drained per tick when each is small
        self._build_rows_per_tick = 2000  # row budget per tick, shared across entries
        self._type_queue: deque[tuple[QStandardItem, VFSNode, VFS]] = deque()
        self._type_timer = QTimer(self)
        self._type_timer.setInterval(0)
        self._type_timer.timeout.connect(self._process_type_queue)
        # Rows whose type label waits for the background type scan.
        self._type_pending: list[tuple[QStandardItem, VFSNode, VFS]] = []
        self._type_pending_timer = QTimer(self)
        self._type_pending_timer.setInterval(1000)
        self._type_pending_timer.timeout.connect(self._retry_pending_types)
        self._activities: set[str] = set()
        # The analyst stopped the type indexing: (files indexed, files to
        # index), or (0, 0) when stopped before the files were counted.
        self._prescan_stopped: tuple[int, int] | None = None
        self._indexing_state = "idle"
        # With the indexing stopped, the pending labels of rows shown are
        # read one by one on a thread of their own (_read_pending_type).
        self._ondemand_worker: _OnDemandWorker[tuple[VFSNode, VFS, int]] = _OnDemandWorker(
            self._read_pending_type, window_id
        )
        self._ondemand_keys: set[tuple[int, str]] = set()
        # iOS container folders (named by a GUID) can be shown by the
        # identifier in their metadata plist instead. The plists are read on
        # a thread of their own; a folder shows its GUID until then.
        # _container_names keeps each plist read (a ParseIssue: read, no
        # identifier), written from the UI thread and from search threads
        # under the lock.
        self._show_container_names = True
        self._container_gen = 0
        self._container_lock = threading.Lock()
        self._container_names: dict[tuple[int, str], str | ParseIssue] = {}
        self._container_items: dict[tuple[int, str], list[QStandardItem]] = {}
        self._container_requested: set[tuple[int, str]] = set()
        self._container_worker: _OnDemandWorker[
            tuple[VFSNode, VFS, tuple[int, str], int]
        ] = _OnDemandWorker(self._read_container_name, window_id)
        self._container_name_ready.connect(self._on_container_name_ready)
        self.background_status.emit("")
        self._build_ui()

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)

        self._filter = _FilterLineEdit()
        self._filter.setPlaceholderText(
            translate("FilesystemPanel", "Filter… (name:x  type:x  hash:x)")
        )
        self._filter.setClearButtonEnabled(True)
        self._filter.textChanged.connect(self._on_filter_text_changed)
        self._filter.returnPressed.connect(self._on_filter_return)
        self._filter_history_settings = QSettings("Crush DFIR", "Crush")
        self._filter_history_model = QStringListModel(
            self._filter_history_settings.value("filter_history", [], type=list)
        )
        _completer = QCompleter(self._filter_history_model, self._filter)
        _completer.setCaseSensitivity(Qt.CaseSensitivity.CaseInsensitive)
        _completer.setFilterMode(Qt.MatchFlag.MatchContains)
        _completer.setCompletionMode(QCompleter.CompletionMode.PopupCompletion)
        _completer.activated.connect(self._on_filter_return)
        self._filter.setCompleter(_completer)
        layout.addWidget(self._filter)

        self._stack = QStackedWidget()

        # Page 0: normal tree view
        self._tree = QTreeView()
        self._tree.setModel(self._proxy)
        self._tree.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        self._tree.setAnimated(True)
        self._tree.setUniformRowHeights(True)
        self._tree.setAlternatingRowColors(True)
        self._tree.setSortingEnabled(False)
        install_horizontal_wheel_scroll(self._tree)
        # Middle elision keeps a long name's start and its extension in view.
        self._tree.setTextElideMode(Qt.TextElideMode.ElideMiddle)
        self._tree_fit = ColumnFitter(self._tree, {0: 160})
        self._tree.setColumnWidth(1, 65)
        self._tree.setColumnWidth(2, 60)
        self._tree.setColumnWidth(3, 90)
        self._tree.doubleClicked.connect(self._on_double_click)
        self._tree.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self._tree.customContextMenuRequested.connect(self._on_context_menu)
        install_cell_copy(self._tree)
        self._tree.selectionModel().selectionChanged.connect(self._on_selection_changed)
        self._tree.expanded.connect(self._on_expanded)
        self._stack.addWidget(self._tree)

        # Page 1: flat search results view, below a note on what a hash:
        # search could be matched against (shown only for one).
        search_page = QWidget()
        search_layout = QVBoxLayout(search_page)
        search_layout.setContentsMargins(0, 0, 0, 0)
        search_layout.setSpacing(0)
        self._search_note = QLabel()
        self._search_note.setTextFormat(Qt.TextFormat.PlainText)
        self._search_note.setWordWrap(True)
        self._search_note.setContentsMargins(4, 3, 4, 3)
        self._search_note.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self._search_note.setVisible(False)
        search_layout.addWidget(self._search_note)
        self._search_view = QTreeView()
        self._search_view.setModel(self._search_model)
        self._search_view.setRootIsDecorated(False)
        self._search_view.setUniformRowHeights(True)
        self._search_view.setAlternatingRowColors(True)
        self._search_view.setSortingEnabled(True)
        install_horizontal_wheel_scroll(self._search_view)
        self._search_view.setTextElideMode(Qt.TextElideMode.ElideMiddle)
        self._search_fit = ColumnFitter(self._search_view, {0: 160, 1: 200})
        self._search_view.setColumnWidth(2, 65)
        self._search_view.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        self._search_view.doubleClicked.connect(self._on_search_double_click)
        self._search_view.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self._search_view.customContextMenuRequested.connect(self._on_search_context_menu)
        install_cell_copy(self._search_view)
        self._search_view.selectionModel().selectionChanged.connect(self._on_search_selection_changed)
        search_layout.addWidget(self._search_view)
        self._stack.addWidget(search_page)

        layout.addWidget(self._stack)

    def load_vfs(self, vfs: VFS) -> None:
        """Replace the tree with a new VFS source."""
        self._logger.debug("FilesystemPanel.load_vfs: start")
        self._vfs_list = [vfs]
        self._vfs = vfs
        self._build_timer.stop()
        self._build_queue.clear()
        self._type_timer.stop()
        self._type_queue.clear()
        self._type_cache.clear()
        self._type_pending.clear()
        self._activities.clear()
        self._prescan_stopped = None
        self._ondemand_keys.clear()
        self._prescan_gen += 1
        self._reset_container_names()
        self._emit_background_status()

        # Recreate model to avoid slow row-by-row clears on large trees.
        self._model = QStandardItemModel()
        self._model.setHorizontalHeaderLabels(
            [
                translate("FilesystemPanel", "Name"),
                translate("FilesystemPanel", "Size"),
                translate("FilesystemPanel", "Files"),
                translate("FilesystemPanel", "Total Size"),
                translate("FilesystemPanel", "Type"),
            ]
        )
        self._proxy.setSourceModel(self._model)

        root_node = vfs.root()
        row = self._node_to_row_shallow(root_node, vfs)
        self._model.appendRow(row)
        self._tree.expand(self._proxy.mapFromSource(self._model.indexFromItem(row[0])))
        if root_node.children:
            self._add_placeholder(row[0])

        # Search results are of the sources replaced: gone with them, as
        # when a source is closed (close_vfs).
        self._search_gen += 1
        self._search_model.setRowCount(0)
        self._filter.clear()
        self._tree_fit.reset()
        self._search_fit.reset()

        self._start_prescan([vfs], self._prescan_gen)
        self.load_finished.emit()
        self._logger.debug("FilesystemPanel.load_vfs: emitted load_finished")

    def append_vfs(self, vfs: VFS) -> None:
        """Append a new VFS source to the existing tree."""
        self._logger.debug("FilesystemPanel.append_vfs: start")
        self._vfs_list.append(vfs)
        self._vfs = vfs
        root_node = vfs.root()
        row = self._node_to_row_shallow(root_node, vfs)
        self._model.appendRow(row)
        self._proxy.invalidateFilter()
        self._tree.expand(self._proxy.mapFromSource(self._model.indexFromItem(row[0])))
        if root_node.children:
            self._add_placeholder(row[0])
        self._prescan_gen += 1
        # A new scan cancels the running one, which may not have finished an
        # earlier source yet: scan them all (labels already found are cached).
        # A stopped one runs again too: the new source is indexed like any.
        self._prescan_stopped = None
        self._ondemand_keys.clear()
        self._start_prescan(list(self._vfs_list), self._prescan_gen)
        self.load_finished.emit()
        self._logger.debug("FilesystemPanel.append_vfs: emitted load_finished")

    def close_vfs(self, vfs: VFS) -> None:
        """Remove a VFS source from the tree."""
        if vfs not in self._vfs_list:
            return
        self._logger.debug("FilesystemPanel.close_vfs: start")
        self._vfs_list = [item for item in self._vfs_list if item is not vfs]
        self._vfs = self._vfs_list[-1] if self._vfs_list else None
        self._rebuild_sources()
        self._logger.debug("FilesystemPanel.close_vfs: done")

    def replace_vfs(self, old: VFS, new: VFS) -> None:
        """Show *new* in *old*'s place (the same source read again, e.g. with
        an encrypted volume opened), keeping the order of the sources."""
        if old not in self._vfs_list:
            return
        self._vfs_list = [new if item is old else item for item in self._vfs_list]
        if self._vfs is old:
            self._vfs = new
        self._rebuild_sources()

    def _rebuild_sources(self) -> None:
        """The tree anew from the sources in _vfs_list."""
        self._build_timer.stop()
        self._build_queue.clear()
        self._type_timer.stop()
        self._type_queue.clear()
        self._type_cache.clear()
        self._type_pending.clear()
        self._activities.clear()
        self._prescan_stopped = None
        self._ondemand_keys.clear()
        self._prescan_gen += 1
        self._reset_container_names()
        self._emit_background_status()

        self._model = QStandardItemModel()
        self._model.setHorizontalHeaderLabels(
            [
                translate("FilesystemPanel", "Name"),
                translate("FilesystemPanel", "Size"),
                translate("FilesystemPanel", "Files"),
                translate("FilesystemPanel", "Total Size"),
                translate("FilesystemPanel", "Type"),
            ]
        )
        self._proxy.setSourceModel(self._model)

        for source in self._vfs_list:
            root_node = source.root()
            row = self._node_to_row_shallow(root_node, source)
            self._model.appendRow(row)
            self._tree.expand(self._proxy.mapFromSource(self._model.indexFromItem(row[0])))
            if root_node.children:
                self._add_placeholder(row[0])

        self._search_gen += 1
        self._search_model.setRowCount(0)
        self._filter.clear()
        self._tree_fit.reset()
        self._search_fit.reset()

        if self._vfs_list:
            self._start_prescan(list(self._vfs_list), self._prescan_gen)

    # ------------------------------------------------------------------
    # Internals
    # ------------------------------------------------------------------

    def _node_to_row_shallow(self, node: VFSNode, vfs: VFS) -> list[QStandardItem]:
        name_item = QStandardItem(node.name)
        name_item.setData(node, _ROLE_NODE)
        name_item.setData(vfs, _ROLE_VFS)
        name_item.setData(False, _ROLE_LOADED)
        name_item.setEditable(False)
        name_item.setToolTip(plain_tooltip(node.name))

        size_item = QStandardItem(_format_size(node.size) if not node.is_dir else "")
        size_item.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        size_item.setEditable(False)
        if not node.is_dir:
            # Copying a size gives it exactly, in bytes, not rounded as shown.
            size_item.setData(str(node.size), COPY_TEXT_ROLE)

        files_item = QStandardItem(
            f"{vfs.file_count(node):,}" if node.is_dir else ""
        )
        files_item.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        files_item.setEditable(False)

        total = vfs.total_size(node) if node.is_dir else node.size
        total_item = QStandardItem(_format_size(total))
        total_item.setData(str(total), COPY_TEXT_ROLE)
        total_item.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        total_item.setEditable(False)

        type_item = QStandardItem("DIR" if node.is_dir else "")
        type_item.setEditable(False)

        if node.is_dir and node.children:
            self._add_placeholder(name_item)
            if ios_containers.is_container(node):
                self._register_container(name_item, node, vfs)
        if not node.is_dir:
            self._type_queue.append((type_item, node, vfs))
            if not self._type_timer.isActive():
                self._activity_start("Type detection")
                self._type_timer.start()

        return [name_item, size_item, files_item, total_item, type_item]

    def _on_double_click(self, index: QModelIndex) -> None:
        proxy_index = index.siblingAtColumn(0)
        source_index = self._proxy.mapToSource(proxy_index)
        item = self._model.itemFromIndex(source_index)
        if item is None:
            return
        node: VFSNode | None = item.data(_ROLE_NODE)
        vfs: VFS | None = item.data(_ROLE_VFS)
        if node and vfs and not node.is_dir:
            self.node_activated.emit(node, vfs)

    def _on_selection_changed(self, *_: object) -> None:
        selection = self._tree.selectionModel().selectedIndexes()
        if not selection:
            return
        index = next((i for i in selection if i.column() == 0), selection[0])
        proxy_index = index.siblingAtColumn(0)
        source_index = self._proxy.mapToSource(proxy_index)
        item = self._model.itemFromIndex(source_index)
        if item is None:
            return
        node: VFSNode | None = item.data(_ROLE_NODE)
        vfs: VFS | None = item.data(_ROLE_VFS)
        if node and vfs:
            self.node_selected.emit(node, vfs)

    def _on_expanded(self, index: QModelIndex) -> None:
        proxy_index = index.siblingAtColumn(0)
        source_index = self._proxy.mapToSource(proxy_index)
        item = self._model.itemFromIndex(source_index)
        if item is None:
            return
        node: VFSNode | None = item.data(_ROLE_NODE)
        vfs: VFS | None = item.data(_ROLE_VFS)
        if node and vfs:
            self._ensure_children_loaded(item, node, vfs)

    @staticmethod
    def _tree_chain(item: QStandardItem) -> list[VFSNode]:
        """The nodes from the source's root down to *item*'s, as the tree
        shows them."""
        chain: list[VFSNode] = []
        current: QStandardItem | None = item
        while current is not None:
            step = current.data(_ROLE_NODE)
            if step is not None:
                chain.append(step)
            current = current.parent()
        chain.reverse()
        return chain

    @staticmethod
    def _zip_item_from_chain(
        node: VFSNode, vfs: VFS, chain: list[VFSNode]
    ) -> tuple[VFSNode, VFS, str, list[tuple[str, float | None]]]:
        if not chain or chain[-1] is not node:
            chain = [*chain, node]
        source = chain[0].name or "export"
        folders = [(step.name, step.modified) for step in chain[1:-1]]
        return (node, vfs, source, folders)

    def _zip_item_from_search(
        self, node: VFSNode, vfs: VFS
    ) -> tuple[VFSNode, VFS, str, list[tuple[str, float | None]]]:
        """A search result's entry, its source path taken from the source's
        own nodes (the same as the tree's, folders' times included) rather
        than from the result's path text. An entry not found below its
        source's root goes at the top of it."""
        chain = self._build_node_path(node, vfs)
        if not chain:
            logging.getLogger(__name__).warning(
                "ZIP export: %s not found below its source's root; exported without "
                "its source path", node.path,
            )
            chain = [vfs.root(), node]
        return self._zip_item_from_chain(node, vfs, chain)

    def _zip_items_from_search(
        self, entries: list[tuple[VFSNode, VFS]], keep_inner: bool = False,
    ) -> list[tuple[VFSNode, VFS, str, list[tuple[str, float | None]]]]:
        """ZIP export items for search results, each with its source path
        from the source's own nodes (as _zip_item_from_search), found in one
        walk of each source rather than one per result. An entry inside a
        folder that is among them is left out (the folder brings it along),
        unless *keep_inner*: then there is one item per entry, in order."""
        chains: dict[int, list[VFSNode]] = {}
        for vfs in {id(v): v for _n, v in entries}.values():
            wanted = {id(n) for n, v in entries if v is vfs}
            stack: list[tuple[VFSNode, list[VFSNode]]] = [(vfs.root(), [])]
            while stack and len(chains) < len(entries):
                node, above = stack.pop()
                chain = [*above, node]
                if id(node) in wanted:
                    chains[id(node)] = chain
                if node.is_dir:
                    stack.extend((child, chain) for child in node.children)
        items: list[tuple[VFSNode, VFS, str, list[tuple[str, float | None]]]] = []
        selected = {id(n) for n, _v in entries}
        for node, vfs in entries:
            chain = chains.get(id(node))
            if chain is None:
                logging.getLogger(__name__).warning(
                    "%s not found below its source's root; taken without its source path",
                    node.path,
                )
                chain = [vfs.root(), node]
            elif not keep_inner and any(id(step) in selected for step in chain[:-1]):
                continue
            items.append(self._zip_item_from_chain(node, vfs, chain))
        return items

    def _collect_tree_selected_items(
        self,
    ) -> list[tuple[VFSNode, VFS, str, list[tuple[str, float | None]]]]:
        """A ZIP export item (node, vfs, source name, folders) for each
        selected file or folder in the main tree. An entry inside a selected
        folder is left out: the folder brings it along."""
        found: list[tuple[VFSNode, VFS, list[VFSNode]]] = []
        for index in self._tree.selectionModel().selectedIndexes():
            if index.column() != 0:
                continue
            item = self._model.itemFromIndex(self._proxy.mapToSource(index))
            if item is None:
                continue
            node: VFSNode | None = item.data(_ROLE_NODE)
            vfs: VFS | None = item.data(_ROLE_VFS)
            if not node or not vfs:
                continue
            found.append((node, vfs, self._tree_chain(item)))
        selected = {id(node) for node, _vfs, _chain in found}
        return [
            self._zip_item_from_chain(node, vfs, chain) for node, vfs, chain in found
            if not any(id(step) in selected for step in chain[:-1])
        ]

    def _collect_tree_selected_entries(
        self, include_dirs: bool = False,
    ) -> list[tuple[VFSNode, VFS]]:
        """Return (node, vfs) for each selected row in the main tree, in the
        tree's order (not the order they were clicked); folders only with
        *include_dirs*."""
        entries: list[tuple[VFSNode, VFS]] = []
        for index in sorted(self._tree.selectionModel().selectedIndexes(), key=_tree_position):
            if index.column() != 0:
                continue
            source_index = self._proxy.mapToSource(index)
            item = self._model.itemFromIndex(source_index)
            if item is None:
                continue
            node: VFSNode | None = item.data(_ROLE_NODE)
            vfs: VFS | None = item.data(_ROLE_VFS)
            if not node or not vfs or (node.is_dir and not include_dirs):
                continue
            entries.append((node, vfs))
        return entries

    def _collect_tree_selected_source_items(
        self,
    ) -> list[tuple[VFSNode, VFS, str, list[tuple[str, float | None]]]]:
        """For each entry _collect_tree_selected_entries(include_dirs=True)
        gives, in the same order, its ZIP-export-style item with its path
        from the source's root as the tree shows it."""
        items: list[tuple[VFSNode, VFS, str, list[tuple[str, float | None]]]] = []
        for index in sorted(self._tree.selectionModel().selectedIndexes(), key=_tree_position):
            if index.column() != 0:
                continue
            item = self._model.itemFromIndex(self._proxy.mapToSource(index))
            if item is None:
                continue
            node: VFSNode | None = item.data(_ROLE_NODE)
            vfs: VFS | None = item.data(_ROLE_VFS)
            if not node or not vfs:
                continue
            items.append(self._zip_item_from_chain(node, vfs, self._tree_chain(item)))
        return items

    def _on_context_menu(self, pos: object) -> None:
        index = self._tree.indexAt(pos)
        if not index.isValid():
            return
        proxy_index = index.siblingAtColumn(0)
        source_index = self._proxy.mapToSource(proxy_index)
        item = self._model.itemFromIndex(source_index)
        if item is None:
            return
        node: VFSNode | None = item.data(_ROLE_NODE)
        vfs: VFS | None = item.data(_ROLE_VFS)
        if not node or not vfs:
            return

        global_pos = self._tree.viewport().mapToGlobal(pos)
        batch = self._tree_batch_menu(
            self._collect_tree_selected_entries(),
            self._collect_tree_selected_entries(include_dirs=True),
            self._tree.selectionModel().isSelected(proxy_index),
        )
        if batch is not None:
            menu, actions = batch
            chosen = menu.exec(global_pos)
            if chosen in actions:
                actions[chosen]()
            return

        self._show_context_menu(
            node, vfs, global_pos,
            zip_item_for=lambda: self._zip_item_from_chain(node, vfs, self._tree_chain(item)),
        )

    def _tree_batch_menu(
        self,
        files: list[tuple[VFSNode, VFS]],
        entries: list[tuple[VFSNode, VFS]],
        clicked_selected: bool,
    ) -> tuple[QMenu, dict[QAction, Callable[[], None]]] | None:
        """The batch menu for a right-click inside a selection of 2+ entries
        (files and folders), or None for the single-entry menu. Send to →
        Peach takes files only and is offered for 2+ of them; an external
        tool takes every selected entry; Compute Hash takes every selected
        entry, folders all the way down."""
        if len(entries) < 2 or not clicked_selected:
            return None
        menu = QMenu(self)
        actions: dict[QAction, Callable[[], None]] = {}
        peach: list[tuple[str, Callable[[], None]]] = []
        if len(files) > 1:
            peach.append((
                translate("FilesystemPanel", "Peach ({selected_entries_count} files)").format(
                    selected_entries_count=len(files)
                ),
                lambda: self.send_to_peach_batch_requested.emit(files),
            ))
        actions.update(self._add_send_to_menu(
            menu, entries, peach, self._collect_tree_selected_source_items
        ))
        menu.addSeparator()
        self._add_batch_hash_menu(menu, actions, entries)
        export_zip_action = menu.addAction(
            translate(
                "FilesystemPanel", "Export {selected_items_count} selected entries to ZIP…"
            ).format(selected_items_count=len(entries))
        )
        actions[export_zip_action] = lambda: self.export_zip_selection_requested.emit(
            self._collect_tree_selected_items()
        )
        return menu, actions

    def _add_send_to_menu(
        self,
        menu: QMenu,
        entries: list[tuple[VFSNode, VFS]],
        peach: list[tuple[str, Callable[[], None]]],
        source_items: Callable[[], list[Any]],
    ) -> dict[QAction, Callable[[], None]]:
        """Add "Send to ▸" for *entries*: the *peach* entries (label, action),
        the external tools that take this selection, and "Configure External
        Tools…". When no tool takes the selection, or stored tools couldn't
        be read, a disabled line says so -- the submenu is never silently
        short of the analyst's tools."""
        send_menu = _submenu(menu, translate("FilesystemPanel", "Send to"))
        actions: dict[QAction, Callable[[], None]] = {}
        for label, run in peach:
            actions[send_menu.addAction(label)] = run
        if peach:
            send_menu.addSeparator()
        tools, unreadable = self.external_tools()
        has_files = any(not node.is_dir for node, _ in entries)
        has_folders = any(node.is_dir for node, _ in entries)
        matching = [t for t in tools if t.accepts(has_files=has_files, has_folders=has_folders)]
        for tool in matching:
            # The name as typed: "&" would otherwise mark a mnemonic.
            name = tool.name.replace("&", "&&")
            if tool.one_start_per_entry and len(entries) > 1:
                label = translate("FilesystemPanel", "{tool_name} ({count} starts)").format(
                    tool_name=name, count=len(entries)
                )
            else:
                label = name
            actions[send_menu.addAction(label)] = (
                lambda t=tool: self.send_to_external_tool_requested.emit(
                    t, list(entries), source_items
                )
            )
        if tools and not matching:
            send_menu.addAction(
                translate("FilesystemPanel", "No external tool takes this selection")
            ).setEnabled(False)
        if unreadable:
            send_menu.addAction(
                translate("FilesystemPanel", "Some stored external tools can't be read")
            ).setEnabled(False)
        if tools or unreadable:
            send_menu.addSeparator()
        configure = send_menu.addAction(translate("FilesystemPanel", "Configure External Tools…"))
        actions[configure] = self.configure_external_tools_requested.emit
        return actions

    def _add_batch_hash_menu(
        self,
        menu: QMenu,
        actions: dict[QAction, Callable[[], None]],
        entries: list[tuple[VFSNode, VFS]],
    ) -> None:
        hash_actions = add_hash_menu(
            menu,
            translate("FilesystemPanel", "Compute Hash of {count} selected entries").format(
                count=len(entries)
            ),
        )
        for action, algorithms in hash_actions.items():
            actions[action] = lambda algs=algorithms: self.hash_requested.emit(entries, algs)

    def _search_batch_menu(
        self,
        files: list[tuple[VFSNode, VFS, str]],
        entries: list[tuple[VFSNode, VFS]],
        all_files: Callable[[], list[tuple[VFSNode, VFS, str]]],
    ) -> tuple[QMenu, dict[QAction, Callable[[], None]]] | None:
        """The search results' batch menu for 2+ selected entries, or None.
        Export takes files only and is offered for 2+ of them, as before;
        Compute Hash takes every selected entry. Export to ZIP takes every
        selected entry, as in the tree's batch menu; "all results" takes the
        matching files only, as the folder export's does -- a folder among
        the results would bring files the search didn't match."""
        if len(entries) < 2:
            return None
        menu = QMenu(self)
        actions: dict[QAction, Callable[[], None]] = {}
        every = all_files()
        if len(files) > 1:
            export_sel = menu.addAction(
                translate(
                    "FilesystemPanel", "Export {selected_entries_count} selected files…"
                ).format(selected_entries_count=len(files))
            )
            actions[export_sel] = lambda: self.export_multi_requested.emit(
                files, self._filter.text().strip()
            )
            if len(every) > len(files):
                menu.addSeparator()
                export_all = menu.addAction(
                    translate("FilesystemPanel", "Export all {all_entries_count} results…").format(
                        all_entries_count=len(every)
                    )
                )
                actions[export_all] = lambda: self.export_multi_requested.emit(
                    every, self._filter.text().strip()
                )
            menu.addSeparator()
        actions.update(self._add_send_to_menu(
            menu, entries, [],
            lambda: self._busy(lambda: self._zip_items_from_search(entries, keep_inner=True)),
        ))
        menu.addSeparator()
        self._add_batch_hash_menu(menu, actions, entries)
        zip_selected = menu.addAction(
            translate(
                "FilesystemPanel", "Export {selected_items_count} selected entries to ZIP…"
            ).format(selected_items_count=len(entries))
        )
        # Resolving source paths walks each source on this (the UI) thread:
        # a busy cursor while it does.
        actions[zip_selected] = lambda: self.export_zip_selection_requested.emit(
            self._busy(lambda: self._zip_items_from_search(entries))
        )
        if len(every) > len(files):
            every_file = [(n, v) for n, v, _path in every]
            zip_all = menu.addAction(
                translate(
                    "FilesystemPanel", "Export all {all_entries_count} results to ZIP…"
                ).format(all_entries_count=len(every_file))
            )
            actions[zip_all] = lambda: self.export_zip_selection_requested.emit(
                self._busy(lambda: self._zip_items_from_search(every_file))
            )
        return menu, actions

    @staticmethod
    def _busy(work: Callable[[], Any]) -> Any:
        """*work*'s result, with the busy cursor shown while it runs."""
        QGuiApplication.setOverrideCursor(Qt.CursorShape.WaitCursor)
        try:
            return work()
        finally:
            QGuiApplication.restoreOverrideCursor()

    def _collect_result_entries(
        self, rows: object, include_dirs: bool = False,
    ) -> list[tuple[VFSNode, VFS, str]]:
        """Return (node, vfs, virtual_path) for each row in rows; folders
        only with *include_dirs*."""
        entries: list[tuple[VFSNode, VFS, str]] = []
        for row in rows:
            name_item = self._search_model.item(row, 0)
            path_item = self._search_model.item(row, 1)
            if name_item is None:
                continue
            node: VFSNode | None = name_item.data(_ROLE_NODE)
            vfs: VFS | None = name_item.data(_ROLE_VFS)
            if not node or not vfs or (node.is_dir and not include_dirs):
                continue
            virtual_path = path_item.text() if path_item else node.name
            entries.append((node, vfs, virtual_path))
        return entries

    def _on_search_context_menu(self, pos: object) -> None:
        index = self._search_view.indexAt(pos)
        global_pos = self._search_view.viewport().mapToGlobal(pos)

        selected_rows = sorted({idx.row() for idx in self._search_view.selectedIndexes()})
        batch = self._search_batch_menu(
            self._collect_result_entries(selected_rows),
            [(n, v) for n, v, _ in self._collect_result_entries(selected_rows, include_dirs=True)],
            lambda: self._collect_result_entries(range(self._search_model.rowCount())),
        )
        if batch is not None:
            menu, actions = batch
            chosen = menu.exec(global_pos)
            if chosen in actions:
                actions[chosen]()
            return

        if not index.isValid():
            return
        item = self._search_model.itemFromIndex(index.siblingAtColumn(0))
        if item is None:
            return
        node: VFSNode | None = item.data(_ROLE_NODE)
        vfs: VFS | None = item.data(_ROLE_VFS)
        if not node or not vfs:
            return
        # Resolving the result's source path walks its source: only once
        # "Export to ZIP…" is chosen, not on every right-click.
        self._show_context_menu(
            node, vfs, global_pos, from_search=True,
            zip_item_for=lambda: self._busy(lambda: self._zip_item_from_search(node, vfs)),
        )

    def _show_context_menu(
        self,
        node: VFSNode,
        vfs: VFS,
        global_pos: object,
        from_search: bool = False,
        zip_item_for: Callable[
            [], tuple[VFSNode, VFS, str, list[tuple[str, float | None]]]
        ] | None = None,
    ) -> None:
        menu = QMenu(self)
        open_action = menu.addAction(translate("FilesystemPanel", "Open"))
        open_in_new_window_action = None
        open_disk_image_action = None
        if not node.is_dir:
            open_in_new_window_action = menu.addAction(
                translate("FilesystemPanel", "Open in New Window")
            )
            open_disk_image_action = menu.addAction(
                translate("FilesystemPanel", "Open Disk Image in New Window")
            )
        open_as_menu = menu.addMenu(translate("FilesystemPanel", "Open as"))
        open_hex_action = open_as_menu.addAction(translate("FilesystemPanel", "Hex"))
        open_text_action = open_as_menu.addAction(translate("FilesystemPanel", "Text"))
        open_proto_action = open_as_menu.addAction(translate("FilesystemPanel", "Protobuf"))
        open_flatbuffers_action = open_as_menu.addAction(translate("FilesystemPanel", "FlatBuffers"))
        open_mmkv_action = open_as_menu.addAction(translate("FilesystemPanel", "MMKV"))
        open_realm_encrypted_action = None
        open_sqlcipher_action = None
        open_pdf_encrypted_action = None
        open_mmkv_encrypted_action = None
        if not node.is_dir:
            open_as_menu.addSeparator()
            open_realm_encrypted_action = open_as_menu.addAction(
                translate("FilesystemPanel", "Realm DB (Encrypted)…")
            )
            open_sqlcipher_action = open_as_menu.addAction(
                translate("FilesystemPanel", "SQLite DB (Encrypted)…")
            )
            open_pdf_encrypted_action = open_as_menu.addAction(
                translate("FilesystemPanel", "PDF (Encrypted)…")
            )
            open_mmkv_encrypted_action = open_as_menu.addAction(
                translate("FilesystemPanel", "MMKV (Encrypted)…")
            )
        open_logs_folder_action = None
        open_multi_log_action   = None
        add_multi_log_action    = None
        open_ios_diag_action    = None
        add_ios_diag_action     = None
        export_logarchive_action = None
        _is_logarchive = node.name.lower().endswith(".logarchive")
        _is_ios_diag = False
        if node.is_dir:
            from crush.parsers.unified_log_parser import is_ios_diagnostics_node
            _is_ios_diag = is_ios_diagnostics_node(node)
        run_analyzer_action = None
        peach: list[tuple[str, Callable[[], None]]] = []
        if _is_ios_diag:
            open_ios_diag_action = menu.addAction(
                translate("FilesystemPanel", "Open as Unified Log Archive")
            )
            add_ios_diag_action = menu.addAction(
                translate("FilesystemPanel", "Add to Multi-Log Studio as Unified Log Archive")
            )
            menu.addSeparator()
            export_logarchive_action = menu.addAction(
                translate("FilesystemPanel", "Export as .logarchive…")
            )
        elif node.is_dir and not _is_logarchive:
            open_logs_folder_action = menu.addAction(
                translate("FilesystemPanel", "Open Logs in Multi-Log Studio")
            )
            run_analyzer_action = menu.addAction(translate("FilesystemPanel", "Run Analyzer…"))
            peach = [
                (
                    translate("FilesystemPanel", "Peach (Logs)…"),
                    lambda: self.open_requested.emit(node, vfs, "send_to_peach_folder"),
                ),
                (
                    translate("FilesystemPanel", "Peach (Biome Streams)…"),
                    lambda: self.open_requested.emit(node, vfs, "send_to_peach_biome"),
                ),
            ]
        else:
            multi_log_menu = _submenu(menu, translate("FilesystemPanel", "Multi-Log Studio"))
            open_multi_log_action = multi_log_menu.addAction(
                translate("FilesystemPanel", "Open in Multi-Log Studio")
            )
            add_multi_log_action = multi_log_menu.addAction(
                translate("FilesystemPanel", "Add to Multi-Log Studio")
            )
        if _is_logarchive or _is_ios_diag or not node.is_dir:
            peach = [(
                translate("FilesystemPanel", "Peach"),
                lambda: self.open_requested.emit(node, vfs, "send_to_peach"),
            )]
        menu.addSeparator()
        open_external_default = None
        open_external_choose = None
        if not node.is_dir:
            open_with_menu = _submenu(menu, translate("FilesystemPanel", "Open With"))
            open_external_default = open_with_menu.addAction(
                translate("FilesystemPanel", "Default App")
            )
            open_external_choose = open_with_menu.addAction(
                translate("FilesystemPanel", "Choose App…")
            )
        send_actions = self._add_send_to_menu(
            menu, [(node, vfs)], peach,
            lambda: [
                zip_item_for() if zip_item_for is not None
                else self._zip_item_from_chain(node, vfs, [node])
            ],
        )
        reveal_action = None
        if from_search:
            menu.addSeparator()
            reveal_action = menu.addAction(translate("FilesystemPanel", "Open Containing Folder"))
        menu.addSeparator()
        copy_menu = menu.addMenu(translate("FilesystemPanel", "Copy"))
        copy_path_action = copy_menu.addAction(translate("FilesystemPanel", "Copy Path"))
        copy_name_action = copy_menu.addAction(translate("FilesystemPanel", "Copy File Name"))
        menu.addSeparator()
        format_info_action = menu.addAction(translate("FilesystemPanel", "Show Format Info"))
        hash_actions = add_hash_menu(menu)
        menu.addSeparator()
        export_action = menu.addAction(translate("FilesystemPanel", "Export…"))
        export_zip_action = menu.addAction(translate("FilesystemPanel", "Export to ZIP…"))
        unlock_volume_action = None
        if vfs.is_locked_volume(node):
            menu.addSeparator()
            unlock_volume_action = menu.addAction(
                translate("FilesystemPanel", "Unlock Volume…")
            )
        verify_acquisition_action = None
        close_source_action = None
        if node is vfs.root():
            menu.addSeparator()
            if vfs.acquisition():
                verify_acquisition_action = menu.addAction(
                    translate("FilesystemPanel", "Verify Acquisition Hash…")
                )
            close_source_action = menu.addAction(translate("FilesystemPanel", "Close Source"))
        action = menu.exec(global_pos)
        if action is None:
            return
        if action == open_in_new_window_action:
            self.open_in_new_window_requested.emit(node, vfs)
        elif action == open_disk_image_action:
            self.open_disk_image_in_new_window_requested.emit(node, vfs)
        elif action == open_action:
            self.open_requested.emit(node, vfs, "default")
        elif action == open_hex_action:
            self.open_requested.emit(node, vfs, "hex")
        elif action == open_text_action:
            self.open_requested.emit(node, vfs, "text")
        elif action == open_logs_folder_action:
            self.open_requested.emit(node, vfs, "multi_log_folder")
        elif action in send_actions:
            send_actions[action]()
        elif action == open_ios_diag_action:
            self.open_requested.emit(node, vfs, "multi_log")
        elif action == add_ios_diag_action:
            self.open_requested.emit(node, vfs, "multi_log_add")
        elif action == open_multi_log_action:
            self.open_requested.emit(node, vfs, "multi_log")
        elif action == add_multi_log_action:
            self.open_requested.emit(node, vfs, "multi_log_add")
        elif action == run_analyzer_action:
            self.open_requested.emit(node, vfs, "run_analyzer")
        elif action == open_proto_action:
            self.open_requested.emit(node, vfs, "protobuf")
        elif action == open_flatbuffers_action:
            self.open_requested.emit(node, vfs, "flatbuffers")
        elif action == open_mmkv_action:
            self.open_requested.emit(node, vfs, "mmkv")
        elif action == open_mmkv_encrypted_action:
            self.open_requested.emit(node, vfs, "mmkv_encrypted")
        elif action == open_realm_encrypted_action:
            self.open_requested.emit(node, vfs, "realm_encrypted")
        elif action == open_sqlcipher_action:
            self.open_requested.emit(node, vfs, "sqlcipher")
        elif action == open_pdf_encrypted_action:
            self.open_requested.emit(node, vfs, "pdf_encrypted")
        elif action == open_external_default:
            self.open_external_requested.emit(node, vfs, "default")
        elif action == open_external_choose:
            self.open_external_requested.emit(node, vfs, "choose")
        elif action == reveal_action:
            self._open_containing_folder(node, vfs)
        elif action == copy_path_action:
            QGuiApplication.clipboard().setText(node.path)
        elif action == copy_name_action:
            QGuiApplication.clipboard().setText(node.name)
        elif action == format_info_action:
            self.format_info_requested.emit(node, vfs)
        elif action in hash_actions:
            self.hash_requested.emit([(node, vfs)], hash_actions[action])
        elif action == export_action:
            self.export_requested.emit(node, vfs)
        elif action == export_zip_action:
            self.export_zip_selection_requested.emit([
                zip_item_for() if zip_item_for is not None
                else self._zip_item_from_chain(node, vfs, [node])
            ])
        elif action == export_logarchive_action:
            self.export_logarchive_requested.emit(node, vfs)
        elif action == verify_acquisition_action:
            self.open_requested.emit(node, vfs, "verify_acquisition")
        elif action == unlock_volume_action:
            self.open_requested.emit(node, vfs, "unlock_volume")
        elif action == close_source_action:
            self.close_source_requested.emit(vfs)

    def _open_containing_folder(self, node: VFSNode, vfs: VFS) -> None:
        if node.is_dir:
            target = node
        else:
            path_nodes = self._build_node_path(node, vfs)
            if len(path_nodes) >= 2:
                target = path_nodes[-2]
            else:
                target = path_nodes[0] if path_nodes else node
        self._navigate_after_filter = (target, vfs)
        self._filter.clear()

    def _save_filter_to_history(self, text: str = "") -> None:
        value = (text or self._filter.text()).strip()
        if not value:
            return
        history: list[str] = self._filter_history_settings.value("filter_history", [], type=list)
        if value in history:
            history.remove(value)
        history.insert(0, value)
        history = history[:30]
        self._filter_history_settings.setValue("filter_history", history)
        self._filter_history_model.setStringList(history)

    def _on_filter_text_changed(self, text: str) -> None:
        if not text:
            self._pending_filter = ""
            self._filter_timer.start()

    def _on_filter_return(self) -> None:
        self._pending_filter = self._filter.text()
        self._filter_timer.start()
        self._save_filter_to_history()

    def _apply_filter(self, text: str) -> None:
        self._pending_filter = text
        self._filter_timer.start()

    def _apply_filter_now(self) -> None:
        text = self._pending_filter.strip()
        if not text:
            self._stack.setCurrentIndex(0)
            self._proxy.setFilterFixedString("")
            if self._navigate_after_filter:
                node, vfs = self._navigate_after_filter
                self._navigate_after_filter = None
                self._navigate_to_node(node, vfs)
        else:
            self._populate_search_results(text)
            self._stack.setCurrentIndex(1)

    def _parse_filter_text(self, text: str) -> dict[str, str]:
        """Parse filter tokens into a dict.  A leading '-' marks negation.
        'type:sqlite -type:segb name:foo' → {'type': 'sqlite', '-type': 'segb', 'name': 'foo'}.
        Plain text without tokens is treated as a name filter."""
        import re
        tokens: dict[str, str] = {}
        for neg, key, value in re.findall(r'(-?)(\w+):(\S+)', text):
            token_key = f"-{key.lower()}" if neg else key.lower()
            tokens[token_key] = value.lower()
        remainder = re.sub(r'-?\w+:\S+', '', text).strip()
        if remainder and 'name' not in tokens:
            tokens['name'] = remainder.lower()
        return tokens

    def _populate_search_results(self, text: str) -> None:
        self._type_queue.clear()
        self._search_model.setRowCount(0)
        tokens = self._parse_filter_text(text)
        if not tokens:
            return
        self._search_gen += 1
        gen = self._search_gen
        vfs_list = list(self._vfs_list)
        threading.Thread(
            target=self._search_worker,
            args=(vfs_list, tokens, gen, self._show_container_names),
            daemon=True,
        ).start()

    def _search_worker(
        self, vfs_list: list[VFS], tokens: dict[str, str], gen: int,
        container_names: bool = False,
    ) -> None:
        results: list[dict] = []
        hash_info = _hash_search_info(tokens)
        if hash_info is not None and hash_info.problem:
            # Nothing can match: say why instead of showing an empty list.
            if self._search_gen == gen:
                self._search_results_ready.emit((results, hash_info))
            return
        for vfs in vfs_list:
            self._collect_matches(vfs.root(), vfs, tokens, "", results, gen, container_names, hash_info)
            if self._search_gen != gen:
                return
        if self._search_gen == gen:
            self._search_results_ready.emit((results, hash_info))

    def _collect_matches(
        self, node: VFSNode, vfs: VFS, tokens: dict[str, str],
        parent_path: str, results: list[dict], gen: int,
        container_names: bool = False,
        hash_info: _HashSearch | None = None,
    ) -> None:
        if self._search_gen != gen:
            return
        path = f"{parent_path}/{node.name}" if parent_path else node.name
        self._match_node(node, vfs, tokens, path, results, hash_info, container_names)
        for child in node.children:
            self._collect_matches(
                child, vfs, tokens, path, results, gen, container_names, hash_info
            )

    def _match_node(
        self, node: VFSNode, vfs: VFS, tokens: dict[str, str], path: str,
        results: list[dict], hash_info: _HashSearch | None,
        container_names: bool = False,
    ) -> None:

        name_filter = tokens.get('name')
        name_exclude = tokens.get('-name')
        type_filter = tokens.get('type')
        type_exclude = tokens.get('-type')

        # A container folder shown by its identifier is found by either name.
        identifier = (
            self._container_identifier_blocking(node, vfs)
            if container_names and node.is_dir else None
        )
        names = [node.name.lower()]
        if identifier:
            names.append(identifier.lower())
        name_match = (
            (name_filter is None or any(name_filter in n for n in names))
            and (name_exclude is None or not any(name_exclude in n for n in names))
        )

        if type_filter is not None or type_exclude is not None:
            if node.is_dir:
                type_label: str | None = "DIR"
                dir_words = ("dir", "folder", "directory")
                pos_ok = type_filter is None or any(type_filter in w for w in dir_words)
                neg_ok = type_exclude is None or not any(type_exclude in w for w in dir_words)
                type_match = pos_ok and neg_ok
            else:
                type_label = self._detect_type_label(node, vfs)
                pos_ok = type_filter is None or _type_matches(type_filter, type_label)
                neg_ok = type_exclude is None or not _type_matches(type_exclude, type_label)
                type_match = pos_ok and neg_ok
        else:
            type_label = None
            type_match = True

        if not (name_match and type_match):
            return
        if hash_info is not None:
            # Files only, and only against hashes already computed in this
            # window: a file without one is counted, never a non-match.
            if node.is_dir:
                return
            hash_info.checked += 1
            computed = self._session.hashes.get(vfs, node)
            if not query_can_match(hash_info.query, computed):
                return
            hash_info.hashed += 1
            if not query_matches(hash_info.query, computed):
                return
        results.append({
            'node': node, 'vfs': vfs,
            'path': path, 'type_label': type_label,
            'identifier': identifier,
        })

    def _show_search_note(self, hash_info: _HashSearch | None) -> None:
        text = _hash_search_text(hash_info) if hash_info is not None else ""
        self._search_note.setText(text)
        self._search_note.setVisible(bool(text))

    def _on_search_results_ready(self, payload: object) -> None:
        results, hash_info = payload  # type: ignore[misc]
        self._show_search_note(hash_info)
        self._type_queue.clear()
        self._search_model.setRowCount(0)
        self._search_fit.clear_content()
        for r in results:
            node: VFSNode = r['node']
            vfs: VFS = r['vfs']
            type_label: str | None = r['type_label']

            identifier: str | None = r.get('identifier')
            name_item = QStandardItem(node.name)
            name_item.setData(node, _ROLE_NODE)
            name_item.setData(vfs, _ROLE_VFS)
            name_item.setData((identifier or node.name).lower(), _ROLE_SORT)
            name_item.setEditable(False)
            name_item.setToolTip(plain_tooltip(node.name))
            if identifier:
                self._apply_container_label(name_item, node, identifier)

            path_item = QStandardItem(r['path'])
            path_item.setData(r['path'].lower(), _ROLE_SORT)
            path_item.setEditable(False)
            path_item.setToolTip(plain_tooltip(r['path']))

            size_item = QStandardItem(_format_size(node.size) if not node.is_dir else "")
            size_item.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            size_item.setData(node.size if not node.is_dir else 0, _ROLE_SORT)
            if not node.is_dir:
                size_item.setData(str(node.size), COPY_TEXT_ROLE)
            size_item.setEditable(False)

            resolved = type_label if type_label is not None else ("DIR" if node.is_dir else "-")
            type_item = QStandardItem(resolved)
            type_item.setData(resolved.lower(), _ROLE_SORT)
            type_item.setEditable(False)

            self._search_model.appendRow([name_item, path_item, size_item, type_item])

            if not node.is_dir and type_label is None:
                self._type_queue.append((type_item, node, vfs))
                if not self._type_timer.isActive():
                    self._activity_start("Type detection")
                    self._type_timer.start()

    def _on_search_double_click(self, index: QModelIndex) -> None:
        item = self._search_model.itemFromIndex(index.siblingAtColumn(0))
        if item is None:
            return
        node: VFSNode | None = item.data(_ROLE_NODE)
        vfs: VFS | None = item.data(_ROLE_VFS)
        if not node or not vfs:
            return
        if node.is_dir:
            self._navigate_after_filter = (node, vfs)
            self._filter.clear()
        else:
            self.node_activated.emit(node, vfs)

    def _on_search_selection_changed(self, *_: object) -> None:
        selection = self._search_view.selectionModel().selectedIndexes()
        if not selection:
            return
        index = next((i for i in selection if i.column() == 0), selection[0])
        item = self._search_model.itemFromIndex(index.siblingAtColumn(0))
        if item is None:
            return
        node: VFSNode | None = item.data(_ROLE_NODE)
        vfs: VFS | None = item.data(_ROLE_VFS)
        if node and vfs:
            self.node_selected.emit(node, vfs)

    def _navigate_to_node(self, node: VFSNode, vfs: VFS) -> None:
        """Expand the tree to the given node and select it."""
        path_nodes = self._build_node_path(node, vfs)
        if not path_nodes:
            return
        # Find the root model item for this vfs
        current_item: QStandardItem | None = None
        for row in range(self._model.rowCount()):
            item = self._model.item(row, 0)
            if item and item.data(_ROLE_VFS) is vfs and item.data(_ROLE_NODE) is path_nodes[0]:
                current_item = item
                break
        if current_item is None:
            return
        # Walk down through path, force-loading each level
        for path_node in path_nodes[1:]:
            self._load_children_sync(current_item, current_item.data(_ROLE_NODE), vfs)
            found: QStandardItem | None = None
            for r in range(current_item.rowCount()):
                child = current_item.child(r, 0)
                if child and child.data(_ROLE_NODE) is path_node:
                    found = child
                    break
            if found is None:
                break
            current_item = found
        # Expand and select
        idx = self._proxy.mapFromSource(self._model.indexFromItem(current_item))
        self._tree.scrollTo(idx)
        self._tree.setCurrentIndex(idx)
        self._tree.expand(idx)

    def _build_node_path(self, target: VFSNode, vfs: VFS) -> list[VFSNode]:
        """Return nodes from root to target (inclusive), or [] if not found."""
        def walk(current: VFSNode, path: list[VFSNode]) -> bool:
            path.append(current)
            if current is target:
                return True
            for child in current.children:
                if walk(child, path):
                    return True
            path.pop()
            return False
        result: list[VFSNode] = []
        walk(vfs.root(), result)
        return result

    def _load_children_sync(self, parent_item: QStandardItem, node: VFSNode, vfs: VFS) -> None:
        """Synchronously load children of parent_item if not yet loaded."""
        if parent_item.data(_ROLE_LOADED):
            return
        parent_item.setData(True, _ROLE_LOADED)
        if parent_item.rowCount() == 1:
            first = parent_item.child(0, 0)
            if first is not None and first.data(_ROLE_PLACEHOLDER):
                parent_item.removeRows(0, parent_item.rowCount())
        for child in node.children:
            row = self._node_to_row_shallow(child, vfs)
            parent_item.appendRow(row)

    def _process_build_queue(self) -> None:
        if not self._build_queue:
            self._build_timer.stop()
            self._activity_end("Loading folders")
            return

        processed = 0
        budget = self._build_rows_per_tick
        while self._build_queue and processed < self._build_batch and budget > 0:
            parent_item, node, vfs, start = self._build_queue.popleft()
            children = node.children
            end = min(len(children), start + budget)
            for child in children[start:end]:
                row = self._node_to_row_shallow(child, vfs)
                parent_item.appendRow(row)
                if child.is_dir and child.children:
                    self._add_placeholder(row[0])
            budget -= end - start
            if end < len(children):
                # Row budget ran out partway through this folder — resume it
                # first next tick rather than moving on to other queued
                # folders, and stop this tick (further entries would just be
                # deferred again with an empty budget).
                self._build_queue.appendleft((parent_item, node, vfs, end))
                break
            processed += 1

        if not self._build_queue:
            self._build_timer.stop()
            self._activity_end("Loading folders")

    def _process_type_queue(self) -> None:
        if not self._type_queue:
            self._type_timer.stop()
            self._activity_end("Type detection")
            return
        processed = 0
        while self._type_queue and processed < 300:
            type_item, node, vfs = self._type_queue.popleft()
            label = self._detect_type_label(node, vfs, wait=False)
            if label is None:
                # Its head isn't at hand without waiting on the source; the
                # background type scan reads it, and the pending timer fills
                # the label in then.
                label = _TYPE_PENDING
                self._type_pending.append((type_item, node, vfs))
                if not self._type_pending_timer.isActive():
                    self._type_pending_timer.start()
            try:
                type_item.setText(label)
            except RuntimeError:
                pass  # item was deleted (e.g. search results refreshed mid-detection)
            processed += 1
        if not self._type_queue:
            self._type_timer.stop()
            self._activity_end("Type detection")

    def _retry_pending_types(self) -> None:
        """Give every pending type label another go (cheap: cache lookups),
        until none is left."""
        pending, self._type_pending = self._type_pending, []
        if not pending:
            self._type_pending_timer.stop()
            return
        if self._prescan_stopped is not None:
            # No scan reads their heads any more: read these, the rows shown.
            for _item, node, vfs in pending:
                key = (id(vfs), node.path)
                if key not in self._ondemand_keys:
                    self._ondemand_keys.add(key)
                    self._ondemand_worker.put((node, vfs, self._prescan_gen))
        self._type_queue.extend(pending)
        if not self._type_timer.isActive():
            self._activity_start("Type detection")
            self._type_timer.start()

    @overload
    def _detect_type_label(self, node: VFSNode, vfs: VFS) -> str: ...
    @overload
    def _detect_type_label(self, node: VFSNode, vfs: VFS, *, wait: bool) -> str | None: ...

    def _detect_type_label(self, node: VFSNode, vfs: VFS, *, wait: bool = True) -> str | None:
        """The type label for *node*. With wait=False (the UI thread) only
        what is at hand without waiting on the source is used, and None
        means "not known yet"."""
        if node.is_dir:
            return "DIR"
        cache_key = (id(vfs), node.path)
        if cache_key in self._type_cache:
            return self._type_cache[cache_key]
        label = ""
        try:
            if wait:
                peek = vfs.peek(node, 2048)
            else:
                cached = vfs.peek_if_cached(node, 2048)
                if cached is None:
                    return None
                peek = cached
            label = detect_fast_label(peek, node.path)
            if not label:
                try:
                    from crush.core.format_db import FormatDatabase
                    fmt = FormatDatabase.get().identify(peek, node.name)
                    if fmt:
                        label = fmt.short_name or fmt.name
                except Exception:
                    pass
        except Exception:
            label = ""
        if not label:
            label = "-"
        self._type_cache[cache_key] = label
        return label

    def _read_pending_type(self, request: tuple[VFSNode, VFS, int]) -> None:
        """Read the type label of a row queued while the indexing is
        stopped (_retry_pending_types picks it up from the cache). Runs on
        the on-demand worker's thread."""
        node, vfs, gen = request
        if gen != self._prescan_gen:
            return  # sources changed or indexing resumed meanwhile
        try:
            with background_io():
                self._detect_type_label(node, vfs)
        except Exception as exc:  # noqa: BLE001 -- the label stays pending
            self._logger.debug("Type read failed for %s: %s", node.path, exc)

    def has_running_activity(self) -> bool:
        """Something runs in the background (the status text may also only
        say that the type indexing was stopped)."""
        return bool(self._activities)

    def stop_type_indexing(self) -> None:
        """Stop the background type indexing (the analyst's choice). Labels
        read so far stay; rows shown get theirs read one by one."""
        if "Indexing types" not in self._activities:
            return
        done, total = self._prescan_counts or (0, 0)
        self._prescan_gen += 1  # ends the running scan (_prescan_worker)
        self._prescan_stopped = (done, total)
        self._prescan_counts = None
        self._ondemand_keys.clear()
        self._logger.info(
            "Type indexing stopped by the analyst: %d of %d files indexed", done, total
        )
        self._activity_end("Indexing types")
        if self._type_pending and not self._type_pending_timer.isActive():
            self._type_pending_timer.start()

    def resume_type_indexing(self) -> None:
        """Index the types again after stop_type_indexing (labels found
        are cached, so it goes quickly over them)."""
        if self._prescan_stopped is None or not self._vfs_list:
            return
        self._prescan_stopped = None
        self._ondemand_keys.clear()
        self._prescan_gen += 1
        self._logger.info("Type indexing resumed by the analyst")
        self._start_prescan(list(self._vfs_list), self._prescan_gen)
        self._emit_background_status()

    def _start_prescan(self, vfs_list: list[VFS], gen: int) -> None:
        window_id = self._window_id

        def _run() -> None:
            with window_log_scope(window_id):
                self._prescan_worker(vfs_list, gen)

        threading.Thread(target=_run, daemon=True).start()

    def _on_prescan_activity(self, name: str, is_start: bool) -> None:
        if is_start:
            self._activity_start(name)
        else:
            self._prescan_counts = None
            self._activity_end(name)

    def _on_prescan_count(self, done: int, total: int) -> None:
        """Files whose type is indexed so far, of all to index: shown
        beside "Indexing types" in the status bar."""
        self._prescan_counts = (done, total)
        if "Indexing types" in self._activities:
            self._emit_background_status()

    def _prescan_worker(self, vfs_list: list[VFS], gen: int) -> None:
        """Walk all VFS nodes in background to warm the type cache.

        File nodes are collected first, then dispatched to a ThreadPoolExecutor
        whose size is controlled by self._prescan_workers.  VFS implementations
        are thread-safe (DirectoryVFS opens independent handles; ZipVFS uses
        thread-local ZipFile handles; TarVFS serialises via a per-instance lock).
        """
        from crush.core.vfs import DirectoryVFS, FileVFS, SevenZipVFS
        # Archive VFS types (ZIP, tar, 7z) serialize on a lock anyway — extra
        # threads only add overhead.  Use parallel workers only when every
        # source is a plain directory or single-file VFS.
        if all(isinstance(vfs, (DirectoryVFS, FileVFS)) for vfs in vfs_list):
            n_workers = self._prescan_workers
        else:
            n_workers = 1
        self._logger.info("Type pre-scan started (workers=%d)", n_workers)
        self._prescan_activity.emit("Indexing types", True)
        t0 = time.monotonic()

        # Collect all file nodes up-front so we can split them evenly.
        # For ZIP sources use storage order so reads are sequential (no random seeks).
        # For 7z, read every entry in one archive pass first -- whole up to
        # SevenZipVFS.prefetch_all's size bound, else only each entry's head
        # (prefetch_heads) -- so the per-file peek() below hits a cache
        # instead of re-decompressing shared solid blocks.
        all_nodes: list[tuple[VFSNode, VFS]] = []
        for vfs in vfs_list:
            # A ZIP, or a source holding ZIP folders (a UFD's dumps).
            storage_order = getattr(vfs, "storage_ordered_files", None)
            if storage_order is not None:
                all_nodes.extend((node, vfs) for node in storage_order())
                continue
            if isinstance(vfs, SevenZipVFS):
                # Too large to hold whole: one pass keeping only each
                # entry's head, instead of one extraction per peek.
                try:
                    if not vfs.prefetch_all():
                        vfs.prefetch_heads(cancelled=lambda: self._prescan_gen != gen)
                except Exception as exc:  # noqa: BLE001 -- per-entry peeks still run
                    self._logger.warning("7z type pre-read failed: %s", exc)
                if self._prescan_gen != gen:
                    self._logger.info("Type pre-scan cancelled")
                    return
            stack: deque[VFSNode] = deque([vfs.root()])
            while stack:
                if self._prescan_gen != gen:
                    self._logger.info("Type pre-scan cancelled")
                    return
                node = stack.popleft()
                if not node.is_dir:
                    all_nodes.append((node, vfs))
                stack.extend(node.children)

        total = len(all_nodes)
        self._logger.info("Type pre-scan: %d files to index", total)
        self._prescan_count.emit(0, total)

        chunk_size = max(1, (total + n_workers - 1) // n_workers)
        chunks = [all_nodes[i : i + chunk_size] for i in range(0, total, chunk_size)]
        # Files indexed by all workers together, passed on at most every
        # 0.25 s (and once at the end) for the status bar.
        count_lock = threading.Lock()
        counted = [0, 0.0]  # files done, time of the last emit

        def _count_one() -> None:
            with count_lock:
                counted[0] += 1
                now = time.monotonic()
                if counted[0] < total and now - counted[1] < 0.25:
                    return
                counted[1] = now
                done = int(counted[0])
            if self._prescan_gen == gen:
                self._prescan_count.emit(done, total)

        def _process_chunk(chunk: list[tuple[VFSNode, VFS]]) -> int:
            processed = 0
            for node, vfs in chunk:
                if self._prescan_gen != gen:
                    return processed
                with background_io():
                    self._detect_type_label(node, vfs)
                processed += 1
                _count_one()
            return processed

        try:
            with concurrent.futures.ThreadPoolExecutor(max_workers=n_workers) as executor:
                futures = [executor.submit(_process_chunk, chunk) for chunk in chunks]
                for future in concurrent.futures.as_completed(futures):
                    if self._prescan_gen != gen:
                        for f in futures:
                            f.cancel()
                        self._logger.info("Type pre-scan cancelled")
                        return
                    try:
                        future.result()
                    except Exception as exc:
                        self._logger.debug("Pre-scan chunk error: %s", exc)
        finally:
            if self._prescan_gen == gen:
                elapsed = time.monotonic() - t0
                self._logger.info(
                    "Type pre-scan complete: %d files indexed in %.1f s", total, elapsed
                )
                self._prescan_activity.emit("Indexing types", False)

    def _ensure_children_loaded(self, parent_item: QStandardItem, node: VFSNode, vfs: VFS) -> None:
        if parent_item.data(_ROLE_LOADED):
            return
        parent_item.setData(True, _ROLE_LOADED)
        if parent_item.rowCount() == 1:
            first = parent_item.child(0, 0)
            if first is not None and first.data(_ROLE_PLACEHOLDER):
                parent_item.removeRows(0, parent_item.rowCount())
        if node.children:
            self._build_queue.append((parent_item, node, vfs, 0))
            if not self._build_timer.isActive():
                self._activity_start("Loading folders")
                self._build_timer.start()

    def _activity_start(self, name: str) -> None:
        if name not in self._activities:
            self._activities.add(name)
            if hasattr(self, "_emit_background_status"):
                self._emit_background_status()
            self._logger.debug("FilesystemPanel activity start: %s", name)

    def _activity_end(self, name: str) -> None:
        if name in self._activities:
            self._activities.discard(name)
            if hasattr(self, "_emit_background_status"):
                self._emit_background_status()
            self._logger.debug("FilesystemPanel activity end: %s", name)

    def _emit_background_status(self) -> None:
        state = (
            "running" if "Indexing types" in self._activities
            else "stopped" if self._prescan_stopped is not None
            else "idle"
        )
        if state != self._indexing_state:
            self._indexing_state = state
            self.type_indexing_state.emit(state)
        stopped = ""
        if self._prescan_stopped is not None:
            done, total = self._prescan_stopped
            stopped = (
                translate(
                    "FilesystemPanel", "Type indexing stopped: {done:,} of {total:,} files"
                ).format(done=done, total=total)
                if total else translate("FilesystemPanel", "Type indexing stopped")
            )
        if not self._activities:
            self.background_status.emit(stopped)
            return
        labels = [stopped] if stopped else []
        for name in sorted(self._activities, key=_activity_label):
            label = _activity_label(name)
            if name == "Indexing types" and self._prescan_counts is not None:
                done, total = self._prescan_counts
                label = translate("FilesystemPanel", "{label} {done:,} / {total:,}").format(
                    label=label, done=done, total=total
                )
            labels.append(label)
        items = ", ".join(labels)
        self.background_status.emit(
            translate("FilesystemPanel", "Background: {items}").format(items=items)
        )

    # ------------------------------------------------------------------
    # iOS container folders shown by their identifier
    # ------------------------------------------------------------------

    def set_show_container_names(self, enabled: bool) -> None:
        """Show iOS container folders by the identifier in
        their metadata plist (True) or by their GUID folder name (False)."""
        if enabled == self._show_container_names:
            return
        self._show_container_names = enabled
        for key, items in self._container_items.items():
            for item in items:
                node: VFSNode | None = item.data(_ROLE_NODE)
                vfs: VFS | None = item.data(_ROLE_VFS)
                if node is None or vfs is None:
                    continue
                self._apply_container_label(
                    item, node, _identifier_of(self._container_names.get(key))
                )
                if enabled:
                    self._request_container_name(node, vfs, key)
        # Search results show (and match) names as the setting says: anew.
        if self._stack.currentIndex() == 1 and self._pending_filter.strip():
            self._populate_search_results(self._pending_filter.strip())

    def _reset_container_names(self) -> None:
        """Forget the container folders of the tree replaced (a name still
        being read for one of them is dropped on arrival)."""
        with self._container_lock:
            self._container_gen += 1
            self._container_names.clear()
        self._container_items.clear()
        self._container_requested.clear()

    def _register_container(self, item: QStandardItem, node: VFSNode, vfs: VFS) -> None:
        key = (id(vfs), node.path)
        self._container_items.setdefault(key, []).append(item)
        if not self._show_container_names:
            return
        if key in self._container_names:
            self._apply_container_label(item, node, _identifier_of(self._container_names[key]))
        else:
            self._request_container_name(node, vfs, key)

    def _apply_container_label(
        self, item: QStandardItem, node: VFSNode, identifier: str | None
    ) -> None:
        """The identifier as *item*'s text (italic: not the folder's real
        name, which the tooltip keeps) while shown, else the folder name."""
        shown = identifier if self._show_container_names and identifier else None
        try:
            item.setText(shown or node.name)
            # Copying the cell gives the folder's real name (as Copy File
            # Name does), not the identifier shown in its place.
            item.setData(node.name if shown else None, COPY_TEXT_ROLE)
            item.setToolTip(plain_tooltip(
                translate("FilesystemPanel", "{identifier}\nFolder: {name}").format(
                    identifier=shown, name=node.name
                )
                if shown else node.name
            ))
            font = item.font()
            font.setItalic(bool(shown))
            item.setFont(font)
        except RuntimeError:
            pass  # item was deleted (e.g. search results refreshed)

    def _request_container_name(
        self, node: VFSNode, vfs: VFS, key: tuple[int, str]
    ) -> None:
        if key in self._container_names or key in self._container_requested:
            return
        self._container_requested.add(key)
        self._container_worker.put((node, vfs, key, self._container_gen))

    def _read_container_name(
        self, request: tuple[VFSNode, VFS, tuple[int, str], int]
    ) -> None:
        """Read the metadata plist of a container folder queued, unless a
        search read it already. Runs on the container worker's thread: a
        disk image may keep a read waiting."""
        node, vfs, key, gen = request
        with self._container_lock:
            if gen != self._container_gen:
                return  # the tree was replaced meanwhile
            cached = self._container_names.get(key)
        if cached is None:
            with background_io():
                result = ios_containers.read_identifier(node, vfs)
            if result is None:
                return  # no container (any more): nothing to show
            cached = result
        self._container_name_ready.emit(key, cached, gen)

    def _on_container_name_ready(
        self, key: tuple[int, str], result: str | ParseIssue, gen: int
    ) -> None:
        with self._container_lock:
            if gen != self._container_gen:
                return
            self._container_names[key] = result
        identifier = _identifier_of(result)
        if identifier is None:
            return
        for item in self._container_items.get(key, []):
            node: VFSNode | None = item.data(_ROLE_NODE)
            if node is not None:
                self._apply_container_label(item, node, identifier)

    def _container_identifier_blocking(self, node: VFSNode, vfs: VFS) -> str | None:
        """The identifier of container folder *node* (None for any other
        folder or when its plist gives none), read from the source when not
        read yet and kept for the next search: background only."""
        key = (id(vfs), node.path)
        with self._container_lock:
            gen = self._container_gen
            if key in self._container_names:
                return _identifier_of(self._container_names[key])
        if not ios_containers.is_container(node):
            return None
        result = ios_containers.read_identifier(node, vfs)
        if result is None:
            return None
        with self._container_lock:
            if gen == self._container_gen:  # else the tree was replaced meanwhile
                self._container_names.setdefault(key, result)
        return _identifier_of(result)

    def _add_placeholder(self, parent_item: QStandardItem) -> None:
        if parent_item.rowCount() > 0:
            return
        placeholder = QStandardItem("")
        placeholder.setData(True, _ROLE_PLACEHOLDER)
        placeholder.setEditable(False)
        parent_item.appendRow(
            [placeholder, QStandardItem(""), QStandardItem(""), QStandardItem(""), QStandardItem("")]
        )

    def _label_from_registry(self, node: VFSNode, vfs: VFS) -> str:
        try:
            import crush.parsers  # noqa: F401
            from crush.core.registry import ParserRegistry
            parser = ParserRegistry.best(node, vfs)
            if parser is None:
                return ""
            return parser.DISPLAY_NAME
        except Exception:
            return ""


class _VfsFilterProxy(QSortFilterProxyModel):
    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setFilterCaseSensitivity(Qt.CaseSensitivity.CaseInsensitive)
        self.setFilterKeyColumn(0)
        self.setRecursiveFilteringEnabled(True)
