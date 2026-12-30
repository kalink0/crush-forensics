# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""The IndexedDB views, shared by every backend's host viewer.

The parser puts an IndexedDBSource (crush/formats/indexeddb/model.py) in
data["__indexeddb"]; these widgets show it the same way for Chromium (LevelDB
and SQLite), Firefox and WebKit:

    IndexedDB Databases (generated)      databases -> object stores -> indexes
    IndexedDB Records (generated)        every record version, every state
    IndexedDB Index Entries (generated)  every index entry and its record
    IndexedDB External Blobs (generated) every external-object reference and
                                         every other file in the blob folder
    SQLite backends only:
    IndexedDB Freelist Candidates (generated)  every reading of every row
                                         carved from a freelist page (heuristic)
    IndexedDB Freeblocks (generated)     freed space in pages of IndexedDB
                                         tables, raw

No row limit anywhere. A value's tree, its RAW bytes and -- when it was
compressed -- its decompressed bytes (separately labelled) are shown below
the records. Statuses are rendered from their codes; nothing that couldn't
be decoded is left empty without saying why.
"""
from __future__ import annotations

import csv
import json
import re
import struct
from collections.abc import Callable
from typing import Any

from PySide6.QtCore import QT_TRANSLATE_NOOP, QModelIndex, QSortFilterProxyModel, Qt
from PySide6.QtGui import QColor, QStandardItem, QStandardItemModel
from PySide6.QtWidgets import (
    QFileDialog,
    QLabel,
    QLineEdit,
    QMenu,
    QPushButton,
    QSplitter,
    QTabWidget,
    QTableView,
    QToolBar,
    QTreeView,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from crush.core.issues import render_value
from crush.formats.indexeddb.dates import js_ms_to_iso, windows_us_to_iso
from crush.formats.indexeddb.jsvalue import ELEMENT_SIZE, TYPED_ARRAY_KINDS, JSValue, js_number
from crush.formats.indexeddb.model import (
    CarvedCandidate,
    ExternalObject,
    Freeblock,
    IDBKey,
    IndexedDBSource,
    IndexEntry,
    Record,
)
from crush.formats.indexeddb.status import Status
from crush.parsers.indexeddb_bridge import BACKEND_LABELS, to_issue
from crush.ui.exact_copy import COPY_TEXT_ROLE, ExactPlainTextEdit, cell_copy_text, install_cell_copy
from crush.ui.i18n import translate
from crush.ui.plain_text import PlainMessageBox
from crush.ui.wheel_scroll import install_horizontal_wheel_scroll
from crush.viewers.generated_text import EXPORT_TEXT_ROLE, Gen, gen_text, gens, mark_generated, set_headers
from crush.viewers.hex_viewer import HexViewer
from crush.viewers.open_bytes import request_open_bytes
from crush.viewers.table_viewer import BlobInspector

DATABASES_TITLE = QT_TRANSLATE_NOOP("GeneratedView", "IndexedDB Databases (generated)")
RECORDS_TITLE = QT_TRANSLATE_NOOP("GeneratedView", "IndexedDB Records (generated)")
INDEX_ENTRIES_TITLE = QT_TRANSLATE_NOOP("GeneratedView", "IndexedDB Index Entries (generated)")
EXTERNAL_TITLE = QT_TRANSLATE_NOOP("GeneratedView", "IndexedDB External Blobs (generated)")
FREELIST_TITLE = QT_TRANSLATE_NOOP("GeneratedView", "IndexedDB Freelist Candidates (generated)")
FREEBLOCKS_TITLE = QT_TRANSLATE_NOOP("GeneratedView", "IndexedDB Freeblocks (generated)")

# States as shown (the model's codes -> Crush's words).
STATE_TEXT = {
    "current": QT_TRANSLATE_NOOP("GeneratedView", "current"),
    "superseded": QT_TRANSLATE_NOOP("GeneratedView", "superseded"),
    "deletion_marker": QT_TRANSLATE_NOOP("GeneratedView", "deletion marker"),
    "deleted": QT_TRANSLATE_NOOP("GeneratedView", "deleted"),
    "wal_superseded": QT_TRANSLATE_NOOP("GeneratedView", "WAL history (superseded frame)"),
    "wal_uncommitted": QT_TRANSLATE_NOOP("GeneratedView", "WAL history (uncommitted frame)"),
    "wal_invalid": QT_TRANSLATE_NOOP("GeneratedView", "WAL history (invalid frame)"),
    "wal_slack": QT_TRANSLATE_NOOP("GeneratedView", "WAL history (WAL slack)"),
    "active": QT_TRANSLATE_NOOP("GeneratedView", "active reference (no record)"),
}
# Display order of the state filter buttons; a view shows the ones it has.
STATE_ORDER = ("current", "superseded", "deletion_marker", "wal_superseded", "wal_uncommitted",
               "wal_invalid", "wal_slack", "active")
ROLE_TEXT = {
    "records": QT_TRANSLATE_NOOP("GeneratedView", "records"),
    "index": QT_TRANSLATE_NOOP("GeneratedView", "index entries"),
    "metadata": QT_TRANSLATE_NOOP("GeneratedView", "metadata"),
    "blobs": QT_TRANSLATE_NOOP("GeneratedView", "external objects"),
}
RECORD_STATE_TEXT = {
    "present": QT_TRANSLATE_NOOP("GeneratedView", "present (same version)"),
    "stale": QT_TRANSLATE_NOOP("GeneratedView", "stale (the record has another version)"),
    "absent": QT_TRANSLATE_NOOP("GeneratedView", "absent from the current state"),
}
FILE_STATUS_TEXT = {
    "found": QT_TRANSLATE_NOOP("GeneratedView", "found"),
    "not_found": QT_TRANSLATE_NOOP("GeneratedView", "not found"),
    "not_available": QT_TRANSLATE_NOOP("GeneratedView", "not available in this source"),
    "no_blob_file": QT_TRANSLATE_NOOP(
        "GeneratedView", "no blob file (a token for the browser's file system handle store)"),
    "none": QT_TRANSLATE_NOOP("GeneratedView", "no reference in the current state"),
    "superseded_entry": QT_TRANSLATE_NOOP("GeneratedView", "referenced only by an older entry"),
    "in_database": QT_TRANSLATE_NOOP("GeneratedView", "in the database"),
    "no_bytes": QT_TRANSLATE_NOOP("GeneratedView", "held without its bytes"),
}
FOLDER_STATUS_TEXT = {
    "blob_folder_found": QT_TRANSLATE_NOOP("GeneratedView", "Blob folder {path}: found in the source."),
    "blob_folder_found_on_disk": QT_TRANSLATE_NOOP(
        "GeneratedView",
        "Blob folder {path}: found next to the opened item on disk; it is not part of the opened source."),
    "blob_folder_not_on_disk": QT_TRANSLATE_NOOP(
        "GeneratedView", "Blob folder {path}: not next to the opened item on disk."),
    "blob_folder_not_found": QT_TRANSLATE_NOOP(
        "GeneratedView", "Blob folder {path}: not in the source (its parent folder is listed)."),
    "blob_folder_not_available": QT_TRANSLATE_NOOP(
        "GeneratedView",
        "Blob folder {path}: not available in this source; that says nothing about whether the files exist."),
    "blob_folder_name_unknown": QT_TRANSLATE_NOOP(
        "GeneratedView",
        "The blob folder's name follows from the LevelDB folder's name, which doesn't end in .leveldb here; "
        "no blob folder was looked for."),
    "files_folder_name_unknown": QT_TRANSLATE_NOOP(
        "GeneratedView",
        "The files folder's name follows from the database file's name, which doesn't end in .sqlite here; "
        "no files folder was looked for, under this or any other name."),
}
_STATE_COLORS = {
    "superseded": QColor("#8a6d00"),
    "deletion_marker": QColor("#cc3333"),
    "deleted": QColor("#cc3333"),
    # the SQLite viewer's WAL status colours
    "wal_superseded": QColor("#cc8800"),
    "wal_uncommitted": QColor("#4488ff"),
    "wal_invalid": QColor("#cc4444"),
    "wal_slack": QColor("#808080"),
}
_HEX_PREVIEW = 16
_SUMMARY_CHARS = 200
_LONE_SURROGATE = re.compile("[\ud800-\udfff]")


def safe(text: str) -> str:
    """*text* for Qt: a lone UTF-16 surrogate (valid in JS strings, not in
    UTF-8) shown as its escape \\uXXXX."""
    if not text or text.isascii():
        return text
    return _LONE_SURROGATE.sub(lambda m: f"\\u{ord(m.group()):04x}", text)


def status_text(statuses: list[Status]) -> str:
    return "; ".join(render_value(to_issue(s), localized=True) for s in statuses)


def _state(code: str) -> str:
    return gen_text(STATE_TEXT.get(code, code))


def _hex_preview(raw: bytes | None) -> str:
    if not raw:
        return ""
    text = raw[:_HEX_PREVIEW].hex(" ")
    if len(raw) > _HEX_PREVIEW:
        text += f"  ({len(raw):,} B)"
    return text


def key_text(key: IDBKey | None) -> str:
    return safe(key.text()) if key is not None else ""


def key_type(key: IDBKey | None) -> str:
    return key.kind if key is not None else ""


def value_json(root: JSValue | None) -> str:
    """The value as JSON (the JS value tree), for copy and export."""
    if root is None:
        return ""
    return safe(json.dumps(root.to_json(decoder_facts=False), ensure_ascii=False))


# -- value summaries ------------------------------------------------------------


def _scalar(node: JSValue) -> str | None:
    k = node.kind
    if k in ("undefined", "null"):
        return k
    if k in ("boolean", "Boolean"):
        text = "true" if node.value else "false"
        return text if k == "boolean" else f"Boolean({text})"
    if k in ("number", "Number"):
        text = js_number(float(node.value))
        return text if k == "number" else f"Number({text})"
    if k in ("bigint", "BigInt"):
        return f"{node.value}n" if k == "bigint" else f"BigInt({node.value}n)"
    if k in ("string", "String"):
        text = json.dumps(str(node.value), ensure_ascii=False)
        return safe(text) if k == "string" else f"String({safe(text)})"
    if k == "Date":
        iso, _ = js_ms_to_iso(float(node.value))
        return f"Date({iso})" if iso else "Date(Invalid Date)"
    if k == "RegExp":
        return safe(f"/{node.attrs.get('source', '')}/{node.attrs.get('flags', '')}")
    if k == "ref":
        target = node.target
        return f"→ #{target.id} {target.kind}" if target is not None else "→ ?"
    if k == "undecoded":
        return translate("IndexedDbViews", "<not decoded>")
    return None


def summary(node: JSValue | None, budget: int = _SUMMARY_CHARS) -> str:
    """A one-line reading of a value (cut at *budget* characters with "…";
    the detail pane and copy have all of it)."""
    if node is None:
        return ""
    out: list[str] = []
    _summarise(node, out, 2)
    text = "".join(out)
    return text if len(text) <= budget else text[:budget] + "…"


def _summarise(node: JSValue, out: list[str], depth: int) -> None:
    scalar = _scalar(node)
    if scalar is not None:
        out.append(scalar)
        return
    k = node.kind
    if k == "Array":
        length = node.attrs.get("length", 0)
        out.append(f"Array({length}) [")
        if depth <= 0:
            out.append("…]")
            return
        last = -1
        for n, (i, v) in enumerate(node.items or []):
            if n:
                out.append(", ")
            if i > last + 1:
                out.append(f"<{i - last - 1} empty>, ")
            _summarise(v, out, depth - 1)
            last = i
        if length > last + 1:
            out.append(f"{', ' if last >= 0 else ''}<{length - last - 1} empty>")
        out.append("]")
    elif k == "Object":
        out.append("{")
        if depth <= 0:
            out.append("…}")
            return
        for n, (key, v) in enumerate(node.props or []):
            out.append((", " if n else "") + safe(key) + ": ")
            _summarise(v, out, depth - 1)
        out.append("}")
    elif k == "Map":
        out.append(f"Map({len(node.entries or [])}) {{")
        if depth > 0:
            for n, (a, b) in enumerate(node.entries or []):
                out.append(", " if n else "")
                _summarise(a, out, depth - 1)
                out.append(" => ")
                _summarise(b, out, depth - 1)
        else:
            out.append("…")
        out.append("}")
    elif k == "Set":
        out.append(f"Set({len(node.elements or [])}) {{")
        if depth > 0:
            for n, v in enumerate(node.elements or []):
                out.append(", " if n else "")
                _summarise(v, out, depth - 1)
        else:
            out.append("…")
        out.append("}")
    elif k == "ArrayBuffer":
        out.append(f"ArrayBuffer({len(node.value or b''):,})")
    elif k in TYPED_ARRAY_KINDS or k == "DataView":
        length = node.attrs.get("length", node.attrs.get("byteLength", 0))
        out.append(f"{k}({length:,})")
    elif k == "Error":
        out.append(safe(f"{node.attrs.get('name', 'Error')}: {node.attrs.get('message', '')}"))
    elif k in ("Blob", "File"):
        bits = [f"{key}: {node.attrs[key]}" for key in ("name", "type", "size") if node.attrs.get(key) is not None]
        out.append(safe(f"{k} {{{', '.join(bits)}}}"))
    elif k == "FileList":
        out.append(f"FileList({len(node.elements or [])})")
    else:
        out.append(k)


# -- value tree -------------------------------------------------------------------

_LAZY = "lazy"
_BYTES_ROLE = Qt.ItemDataRole.UserRole + 41
_TARGET_ROLE = Qt.ItemDataRole.UserRole + 42


def _typed_elements(node: JSValue) -> list[str]:
    buf = node.buffer.resolved().value if node.buffer is not None else b""
    start = node.attrs.get("byteOffset", 0)
    data = (buf or b"")[start:start + node.attrs.get("byteLength", 0)]
    fmt = {
        "Int8Array": "b", "Uint8Array": "B", "Uint8ClampedArray": "B", "Int16Array": "h",
        "Uint16Array": "H", "Int32Array": "i", "Uint32Array": "I", "Float16Array": "e",
        "Float32Array": "f", "Float64Array": "d", "BigInt64Array": "q", "BigUint64Array": "Q",
    }[node.kind]
    size = ELEMENT_SIZE[node.kind]
    out = []
    for i in range(0, len(data) - len(data) % size, size):
        (v,) = struct.unpack_from("<" + fmt, data, i)
        out.append(f"{v}n" if node.kind.startswith("Big") else js_number(float(v)))
    return out


class ValueTree(QTreeWidget):
    """A JS value tree: name, type, value, wire tag, offset. A reference
    shows where it points (double-click goes there); bytes open in the BLOB
    Inspector on double-click."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setColumnCount(5)
        self.setHeaderLabels([
            translate("IndexedDbViews", "Name"), translate("IndexedDbViews", "Type"),
            translate("IndexedDbViews", "Value"), translate("IndexedDbViews", "Wire tag"),
            translate("IndexedDbViews", "Offset"),
        ])
        self._by_id: dict[int, QTreeWidgetItem] = {}
        self.provenance: dict[str, str] = {}
        self.itemExpanded.connect(self._expand)
        self.itemDoubleClicked.connect(self._double_clicked)

    def show_value(self, root: JSValue | None, statuses: list[Status] | None = None) -> None:
        self.clear()
        self._by_id.clear()
        if root is None:
            item = QTreeWidgetItem([translate("IndexedDbViews", "(no value)"), "", status_text(statuses or [])])
            self.addTopLevelItem(item)
            return
        top = self._item(None, translate("IndexedDbViews", "value"), root)
        self.addTopLevelItem(top)
        top.setExpanded(True)

    def _item(self, parent: QTreeWidgetItem | None, name: str, node: JSValue) -> QTreeWidgetItem:
        type_text = node.kind
        value = _scalar(node)
        k = node.kind
        if value is None:
            if k == "Array":
                value = translate("IndexedDbViews", "length {n:,}").format(n=node.attrs.get("length", 0))
                if node.attrs.get("holes"):
                    value += translate("IndexedDbViews", ", {n:,} holes").format(n=node.attrs["holes"])
            elif k == "ArrayBuffer":
                value = translate("IndexedDbViews", "{n:,} bytes: {hex}").format(
                    n=len(node.value or b""), hex=_hex_preview(node.value))
            else:
                value = summary(node, 120)
        if node.id is not None and k != "ref":
            type_text += f"  #{node.id}"
        if node.status is not None:
            value = f"{value}  [{status_text([node.status])}]"
        item = QTreeWidgetItem([safe(name), type_text, value, node.wire or "",
                                f"0x{node.offset:x}" if node.offset is not None else ""])
        if parent is not None:
            parent.addChild(item)
        if node.id is not None and k != "ref":
            self._by_id[node.id] = item
        if k == "ref" and node.target is not None and node.target.id is not None:
            item.setData(0, _TARGET_ROLE, node.target.id)
        if k == "ArrayBuffer":
            item.setData(0, _BYTES_ROLE, node.value or b"")
        for key, v in node.attrs.items():
            if isinstance(v, (bytes, bytearray)):
                child = QTreeWidgetItem([key, "bytes", translate("IndexedDbViews", "{n:,} bytes: {hex}").format(
                    n=len(v), hex=_hex_preview(bytes(v)))])
                child.setData(0, _BYTES_ROLE, bytes(v))
                item.addChild(child)
            elif isinstance(v, JSValue):
                self._item(item, key, v)
            elif k not in ("Array", "Date", "RegExp") and key not in ("externalIndex",):
                text = safe(json.dumps(_plain(v), ensure_ascii=False)) if not isinstance(v, str) else safe(v)
                item.addChild(QTreeWidgetItem([key, "", text]))
        for i, v in node.items or []:
            self._item(item, f"[{i}]", v)
        for key, v in node.props or []:
            self._item(item, key, v)
        for n, (a, b) in enumerate(node.entries or []):
            entry = QTreeWidgetItem([f"entry {n}", "", ""])
            item.addChild(entry)
            self._item(entry, "key", a)
            self._item(entry, "value", b)
        for n, v in enumerate(node.elements or []):
            self._item(item, f"[{n}]", v)
        if node.buffer is not None:
            self._item(item, "buffer", node.buffer)
        if k in TYPED_ARRAY_KINDS:
            elements = QTreeWidgetItem([translate("IndexedDbViews", "elements"), "", ""])
            elements.setData(0, Qt.ItemDataRole.UserRole, (_LAZY, node))
            elements.addChild(QTreeWidgetItem(["…"]))
            item.addChild(elements)
        if node.stopped is not None:
            self._item(item, translate("IndexedDbViews", "(decoding stopped here)"), node.stopped)
        return item

    def _expand(self, item: QTreeWidgetItem) -> None:
        lazy = item.data(0, Qt.ItemDataRole.UserRole)
        if not (isinstance(lazy, tuple) and lazy[0] == _LAZY):
            return
        item.setData(0, Qt.ItemDataRole.UserRole, None)
        item.takeChildren()
        for i, text in enumerate(_typed_elements(lazy[1])):
            item.addChild(QTreeWidgetItem([f"[{i}]", lazy[1].kind[:-5].lower(), text]))

    def _double_clicked(self, item: QTreeWidgetItem, _column: int) -> None:
        target = item.data(0, _TARGET_ROLE)
        if target is not None and target in self._by_id:
            self.setCurrentItem(self._by_id[target])
            self.scrollToItem(self._by_id[target])
            return
        data = item.data(0, _BYTES_ROLE)
        if isinstance(data, (bytes, bytearray)) and data:
            path = []
            it: QTreeWidgetItem | None = item
            while it is not None:
                path.append(it.text(0))
                it = it.parent()
            where = "/".join(reversed(path))
            BlobInspector(bytes(data), self, artifact_path=f"/virtual/indexeddb/{where}",
                          provenance={**self.provenance, "Value path": where}).show()


def _plain(v: Any) -> Any:
    if isinstance(v, float):
        return js_number(v)
    if isinstance(v, dict):
        return {str(k): _plain(x) for k, x in v.items()}
    if isinstance(v, (list, tuple)):
        return [_plain(x) for x in v]
    if isinstance(v, Status):
        return render_value(to_issue(v), localized=True)
    if isinstance(v, (bytes, bytearray)):
        return f"hex:{bytes(v).hex()}"
    if isinstance(v, JSValue):
        return v.to_json(decoder_facts=False)
    return v


# -- shared grid ------------------------------------------------------------------


class _Filter(QSortFilterProxyModel):
    def __init__(self, state_col: int | None) -> None:
        super().__init__()
        self._state_col = state_col
        self._state: str | None = None
        self._text = ""

    def set_state(self, state: str | None) -> None:
        self._state = state
        self.invalidateFilter()

    def set_text(self, text: str) -> None:
        self._text = text.lower()
        self.invalidateFilter()

    def filterAcceptsRow(self, row: int, parent: QModelIndex) -> bool:  # noqa: N802
        model = self.sourceModel()
        if self._state is not None and self._state_col is not None:
            idx = model.index(row, self._state_col, parent)
            if model.data(idx, Qt.ItemDataRole.UserRole + 1) != self._state:
                return False
        if self._text:
            # The whole value (copy text), not the cell's shortened reading.
            return any(
                self._text in str(model.data(idx, COPY_TEXT_ROLE) or model.data(idx) or "").lower()
                for idx in (model.index(row, c, parent) for c in range(model.columnCount()))
            )
        return True


class _Grid(QWidget):
    """A table of one kind of IndexedDB item with search, optional state
    filter, CSV export, and a detail widget below."""

    STATES: tuple[str, ...] = ()

    def __init__(self, headers: list[str], rows: list[list[Any]], states: list[str] | None,
                 detail: QWidget | None, parent: QWidget | None = None, note: str = "") -> None:
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        bar = QToolBar()
        bar.setMovable(False)
        self._buttons: dict[str | None, QPushButton] = {}
        state_col = headers.index(QT_TRANSLATE_NOOP("GeneratedView", "State")) if states is not None else None
        if states is not None:
            bar.addWidget(QLabel(translate("IndexedDbViews", "  Show: ")))
            for code in (None, *self.STATES):
                count = len(rows) if code is None else sum(1 for s in states if s == code)
                label = (translate("IndexedDbViews", "All ({n:,})").format(n=len(rows)) if code is None
                         else f"{_state(code)} ({count:,})")
                btn = QPushButton(label)
                btn.setCheckable(True)
                btn.setFlat(True)
                btn.clicked.connect(lambda _=False, c=code: self._filter_state(c))
                bar.addWidget(btn)
                self._buttons[code] = btn
            bar.addSeparator()
        bar.addWidget(QLabel(translate("IndexedDbViews", "  Search: ")))
        self.search = QLineEdit()
        self.search.setPlaceholderText(translate("IndexedDbViews", "Filter rows…"))
        self.search.setClearButtonEnabled(True)
        self.search.setFixedWidth(220)
        bar.addWidget(self.search)
        bar.addSeparator()
        export = QPushButton(translate("IndexedDbViews", "Export CSV…"))
        export.clicked.connect(self._export_csv)
        bar.addWidget(export)
        layout.addWidget(bar)
        if note:
            label = QLabel(note)
            label.setWordWrap(True)
            label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            layout.addWidget(label)
        self.model = QStandardItemModel(0, len(headers))
        set_headers(self.model, gens(*headers))
        for n, row in enumerate(rows):
            self.model.appendRow(self._items(row, states[n] if states is not None else None, state_col))
        self.proxy = _Filter(state_col)
        self.proxy.setSourceModel(self.model)
        self.proxy.setSortRole(Qt.ItemDataRole.UserRole)
        self.table = QTableView()
        self.table.setModel(self.proxy)
        self.table.setSelectionBehavior(QTableView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QTableView.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QTableView.EditTrigger.NoEditTriggers)
        self.table.setSortingEnabled(True)
        self.table.horizontalHeader().setStretchLastSection(True)
        install_horizontal_wheel_scroll(self.table)
        install_cell_copy(self.table)
        self.search.textChanged.connect(self.proxy.set_text)
        if detail is not None:
            splitter = QSplitter(Qt.Orientation.Vertical)
            splitter.addWidget(self.table)
            splitter.addWidget(detail)
            splitter.setSizes([400, 250])
            layout.addWidget(splitter)
        else:
            layout.addWidget(self.table)
        self.table.resizeColumnsToContents()

    def _items(self, row: list[Any], state: str | None, state_col: int | None) -> list[QStandardItem]:
        items = []
        for col, cell in enumerate(row):
            if isinstance(cell, Gen):
                item = QStandardItem()
                mark_generated(item, cell)
                item.setData(item.text(), Qt.ItemDataRole.UserRole)
            elif isinstance(cell, tuple):  # (display, sort key, copy text)
                display, sort_key, copy = (*cell, None)[:3]
                item = QStandardItem(display)
                item.setData(sort_key, Qt.ItemDataRole.UserRole)
                if copy is not None:
                    item.setData(copy, COPY_TEXT_ROLE)
            else:
                text = "" if cell is None else str(cell)
                item = QStandardItem(text)
                item.setData(text, Qt.ItemDataRole.UserRole)
            item.setEditable(False)
            if state is not None and state in _STATE_COLORS:
                item.setForeground(_STATE_COLORS[state])
            if col == state_col:
                item.setData(state, Qt.ItemDataRole.UserRole + 1)
            items.append(item)
        return items

    def _filter_state(self, code: str | None) -> None:
        self.proxy.set_state(code)
        for c, btn in self._buttons.items():
            btn.setChecked(c == code)

    def source_row(self, proxy_index: QModelIndex) -> int:
        return self.proxy.mapToSource(proxy_index).row()

    def _export_csv(self) -> None:
        path, _ = QFileDialog.getSaveFileName(
            self, translate("IndexedDbViews", "Export CSV"), "", "CSV (*.csv)"  # i18n: keep -- file filter
        )
        if not path:
            return
        with open(path, "w", newline="", encoding="utf-8") as fh:
            writer = csv.writer(fh)
            writer.writerow([
                self.model.headerData(c, Qt.Orientation.Horizontal, EXPORT_TEXT_ROLE)
                or self.model.headerData(c, Qt.Orientation.Horizontal)
                for c in range(self.model.columnCount())
            ])
            for r in range(self.proxy.rowCount()):
                writer.writerow([cell_copy_text(self.proxy, self.proxy.index(r, c))
                                 for c in range(self.proxy.columnCount())])


# -- Databases ----------------------------------------------------------------------


class DatabasesView(QWidget):
    """Databases, their object stores and indexes, as stored."""

    HEADERS = (
        QT_TRANSLATE_NOOP("GeneratedView", "Name"),
        QT_TRANSLATE_NOOP("GeneratedView", "Kind"),
        QT_TRANSLATE_NOOP("GeneratedView", "State"),
        QT_TRANSLATE_NOOP("GeneratedView", "Version"),
        QT_TRANSLATE_NOOP("GeneratedView", "Key path"),
        QT_TRANSLATE_NOOP("GeneratedView", "Auto increment"),
        QT_TRANSLATE_NOOP("GeneratedView", "Key generator (current number)"),
        QT_TRANSLATE_NOOP("GeneratedView", "Unique"),
        QT_TRANSLATE_NOOP("GeneratedView", "Multi-entry"),
        QT_TRANSLATE_NOOP("GeneratedView", "Id"),
        QT_TRANSLATE_NOOP("GeneratedView", "Origin (as stored)"),
        QT_TRANSLATE_NOOP("GeneratedView", "Former names"),
        QT_TRANSLATE_NOOP("GeneratedView", "Stored facts"),
        QT_TRANSLATE_NOOP("GeneratedView", "Status"),
    )

    def __init__(self, source: IndexedDBSource, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        facts = [translate("IndexedDbViews", "Backend: {backend}").format(
            backend=BACKEND_LABELS.get(source.backend, source.backend))]
        for key, value in source.facts.items():
            if key == "blob_folder":
                continue
            facts.append(f"{key}: {safe(json.dumps(_plain(value), ensure_ascii=False))}")
        if source.statuses:
            facts.append(status_text(source.statuses))
        head = QLabel("\n".join(facts))
        head.setWordWrap(True)
        head.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        layout.addWidget(head)
        self.model = QStandardItemModel(0, len(self.HEADERS))
        set_headers(self.model, gens(*self.HEADERS))
        for db in source.databases:
            db_row = self._row(db.name, QT_TRANSLATE_NOOP("GeneratedView", "database"), db.state,
                               version=db.version, id_=db.id, origin=db.origin, facts=db.facts,
                               statuses=db.statuses)
            for store in db.stores:
                st_row = self._row(store.name, QT_TRANSLATE_NOOP("GeneratedView", "object store"), store.state,
                                   key_path=store.key_path.text() if store.key_path else "",
                                   auto=store.auto_increment, gen=store.key_generator_current_number,
                                   id_=store.id, former=store.former_names, facts=store.facts)
                for idx in store.indexes:
                    ix_row = self._row(idx.name, QT_TRANSLATE_NOOP("GeneratedView", "index"), idx.state,
                                       key_path=idx.key_path.text() if idx.key_path else "",
                                       unique=idx.unique, multi=idx.multi_entry, id_=idx.id,
                                       former=idx.former_names, facts=idx.facts)
                    st_row[0].appendRow(ix_row)
                db_row[0].appendRow(st_row)
            self.model.appendRow(db_row)
        self.tree = QTreeView()
        self.tree.setModel(self.model)
        self.tree.setEditTriggers(QTreeView.EditTrigger.NoEditTriggers)
        install_cell_copy(self.tree)
        self.tree.expandAll()
        for c in range(len(self.HEADERS)):
            self.tree.resizeColumnToContents(c)
        layout.addWidget(self.tree)

    @staticmethod
    def _row(name: str | None, kind: str, state: str, *, version: Any = None, key_path: str = "",
             auto: Any = None, gen: Any = None, unique: Any = None, multi: Any = None, id_: Any = None,
             origin: Any = None, former: list[str] | None = None, facts: dict[str, Any] | None = None,
             statuses: list[Status] | None = None) -> list[QStandardItem]:
        def b(v: Any) -> str:
            return "" if v is None else ("true" if v else "false")

        cells = [
            safe(name) if name is not None else translate("IndexedDbViews", "(name not stored)"),
            None, None, "" if version is None else str(version), safe(key_path), b(auto),
            "" if gen is None else str(gen), b(unique), b(multi), "" if id_ is None else str(id_),
            safe(origin or ""), safe(", ".join(former or [])),
            safe(json.dumps(_plain({k: v for k, v in (facts or {}).items() if k != "statuses"}),
                            ensure_ascii=False)) if facts else "",
            status_text(statuses or []),
        ]
        items = []
        for col, cell in enumerate(cells):
            item = QStandardItem()
            item.setEditable(False)
            if col == 1:
                mark_generated(item, Gen(kind))
            elif col == 2:
                mark_generated(item, Gen(STATE_TEXT.get(state, state)))
                if state in _STATE_COLORS:
                    item.setForeground(_STATE_COLORS[state])
            else:
                item.setText(str(cell))
            items.append(item)
        return items


# -- Records ------------------------------------------------------------------------


def _source_text(source: dict[str, Any]) -> str:
    parts = []
    if source.get("file"):
        offset = source.get("offset")
        parts.append(f"{source['file']} @ 0x{offset:x}" if isinstance(offset, int) else str(source["file"]))
    if source.get("seq") is not None:
        parts.append(f"seq {source['seq']}")
    if source.get("leveldb_state"):
        parts.append(f"LevelDB {source['leveldb_state']}")
    if source.get("copies"):
        parts.append(translate("IndexedDbViews", "{n} copies").format(n=source["copies"]))
    for key in ("table", "rowid", "record_row_id", "blob_row_id", "compression"):
        if source.get(key) is not None:
            parts.append(f"{key} {source[key]}")
    frames = source.get("wal_frames")
    if frames:
        parts.append(translate("IndexedDbViews", "WAL frames {frames}").format(
            frames=", ".join(str(f) for f in frames)))
    from_current = source.get("wal_frames_table_current")
    if from_current:
        # The table these frames were decoded as is the one their page has
        # now: the state they belong to was overwritten by a checkpoint.
        parts.append(translate(
            "IndexedDbViews",
            "table of WAL frames {frames} taken from the current state (their own state was overwritten "
            "by a checkpoint)",
        ).format(frames=", ".join(str(f) for f in from_current)))
    if source.get("page") is not None:
        parts.append(f"page {source['page']}")
    if source.get("freelist_page"):
        parts.append(f"freelist {source['freelist_page']}")
    return ", ".join(parts)


def _states_present(states: list[str]) -> tuple[str, ...]:
    present = set(states)
    return tuple(s for s in STATE_ORDER if s in present)


class RecordDetail(QTabWidget):
    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.tree = ValueTree()
        self.raw = HexViewer(b"")
        self.decompressed_label = QLabel()
        self.decompressed_label.setWordWrap(True)
        self.decompressed = HexViewer(b"")
        dec = QWidget()
        dl = QVBoxLayout(dec)
        dl.setContentsMargins(4, 4, 4, 0)
        dl.addWidget(self.decompressed_label)
        dl.addWidget(self.decompressed, 1)
        self.raw_key = HexViewer(b"")
        self.facts = ExactPlainTextEdit()
        self.facts.setReadOnly(True)
        self.addTab(self.tree, translate("IndexedDbViews", "Value"))
        self.addTab(self.raw, translate("IndexedDbViews", "Raw value"))
        self.addTab(dec, translate("IndexedDbViews", "Decompressed value (derived)"))
        self.addTab(self.raw_key, translate("IndexedDbViews", "Raw key"))
        self.addTab(self.facts, translate("IndexedDbViews", "Facts"))

    def show_record(self, rec: Record) -> None:
        value = rec.value
        self.tree.provenance = {
            "Source record": f"{rec.database}/{rec.store} key {key_text(rec.key)} ({rec.state})",
            "Location": _source_text(rec.source),
        }
        if value is None:
            reason = [Status("record.deletion_marker")] if rec.state == "deletion_marker" else rec.statuses
            self.tree.show_value(None, reason if rec.state != "deletion_marker" else [])
            if rec.state == "deletion_marker":
                self.tree.topLevelItem(0).setText(2, gen_text(QT_TRANSLATE_NOOP(
                    "GeneratedView", "A deletion marker holds no value")))
        else:
            self.tree.show_value(value.root, value.statuses)
        self.raw.set_data(rec.raw_value or b"")
        dec = value.decompressed if value is not None else None
        self.decompressed.set_data(dec or b"")
        self.decompressed_label.setText(
            translate("IndexedDbViews", "Derived: the stored value after decompression ({n:,} B), "
                      "not bytes of the file.").format(n=len(dec)) if dec else
            translate("IndexedDbViews", "The stored value was not compressed; see “Raw value”."))
        self.raw_key.set_data(rec.raw_key)
        lines = [
            f"database: {safe(str(rec.database))} (id {rec.database_id})",
            f"object store: {safe(str(rec.store))} (id {rec.store_id})",
            f"key: {key_text(rec.key)} ({key_type(rec.key)})",
            f"state: {_state(rec.state)}",
            f"location: {_source_text(rec.source)}",
        ]
        if value is not None:
            for k, v in value.facts.items():
                lines.append(f"{k}: {safe(json.dumps(_plain(v), ensure_ascii=False))}")
            if value.statuses:
                lines.append(translate("IndexedDbViews", "status: {s}").format(s=status_text(value.statuses)))
        if rec.statuses:
            lines.append(translate("IndexedDbViews", "status: {s}").format(s=status_text(rec.statuses)))
        for ext in rec.external:
            lines.append(f"external object {ext.position}: {ext.object_type} {ext.mime_type or ''} "
                         f"{ext.size if ext.size is not None else ''} {ext.path or ''} "
                         f"({gen_text(FILE_STATUS_TEXT.get(ext.file_status, ext.file_status))})")
        index_values = rec.source.get("indexDataValues")
        if index_values is not None:
            # Firefox object_data.index_data_values, entry by entry as stored
            lines.append(translate("IndexedDbViews", "index_data_values ({n} entries, as stored):").format(
                n=len(index_values)))
            for entry in index_values:
                lines.append("  " + safe(json.dumps(_plain(entry), ensure_ascii=False)))
        self.facts.setPlainText("\n".join(lines))


class RecordsView(_Grid):
    STATES = ("current", "superseded", "deletion_marker")
    HEADERS = [
        QT_TRANSLATE_NOOP("GeneratedView", "Database"),
        QT_TRANSLATE_NOOP("GeneratedView", "Object store"),
        QT_TRANSLATE_NOOP("GeneratedView", "Key"),
        QT_TRANSLATE_NOOP("GeneratedView", "Key type"),
        QT_TRANSLATE_NOOP("GeneratedView", "Value"),
        QT_TRANSLATE_NOOP("GeneratedView", "State"),
        QT_TRANSLATE_NOOP("GeneratedView", "Source"),
        QT_TRANSLATE_NOOP("GeneratedView", "Raw key (hex)"),
        QT_TRANSLATE_NOOP("GeneratedView", "Raw value (hex)"),
        QT_TRANSLATE_NOOP("GeneratedView", "Status"),
    ]

    def __init__(self, source: IndexedDBSource, parent: QWidget | None = None) -> None:
        self.records = source.records
        self.detail = RecordDetail()
        rows = []
        for rec in self.records:
            root = rec.value.root if rec.value is not None else None
            statuses = [*(rec.value.statuses if rec.value else []), *rec.statuses]
            rows.append([
                safe(str(rec.database)) if rec.database is not None else f"#{rec.database_id}",
                safe(str(rec.store)) if rec.store is not None else f"#{rec.store_id}",
                key_text(rec.key), key_type(rec.key),
                (summary(root), summary(root), value_json(root)) if root is not None else
                (Gen(QT_TRANSLATE_NOOP("GeneratedView", "(deletion marker)")) if rec.state == "deletion_marker"
                 else ""),
                Gen(STATE_TEXT.get(rec.state, rec.state)),
                _source_text(rec.source),
                (_hex_preview(rec.raw_key), rec.raw_key.hex(), rec.raw_key.hex(" ")),
                (_hex_preview(rec.raw_value), (rec.raw_value or b"").hex(),
                 (rec.raw_value or b"").hex(" ")),
                status_text(statuses),
            ])
        states = [r.state for r in self.records]
        self.STATES = _states_present(states) or self.STATES
        super().__init__(self.HEADERS, rows, states, self.detail, parent)
        self.table.selectionModel().currentRowChanged.connect(self._row_changed)
        self.table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self._menu)

    def _row_changed(self, current: QModelIndex, _previous: QModelIndex) -> None:
        row = self.source_row(current)
        if 0 <= row < len(self.records):
            self.detail.show_record(self.records[row])

    def _menu(self, pos: Any) -> None:
        index = self.table.indexAt(pos)
        row = self.source_row(index)
        if not (0 <= row < len(self.records)):
            return
        rec = self.records[row]
        menu = QMenu(self)
        actions: dict[Any, Callable[[], None]] = {}
        parts = [
            ("raw_key", translate("IndexedDbViews", "Inspect Raw Key… ({n:,} B)"), rec.raw_key),
            ("raw_value", translate("IndexedDbViews", "Inspect Raw Value… ({n:,} B)"), rec.raw_value or b""),
        ]
        if rec.value is not None and rec.value.decompressed:
            parts.append(("decompressed", translate("IndexedDbViews", "Inspect Decompressed Value… ({n:,} B)"),
                          rec.value.decompressed))
        for part, label, data in parts:
            act = menu.addAction(label.format(n=len(data)))
            act.setEnabled(bool(data))
            actions[act] = lambda p=part, d=data: self._inspect(rec, p, d)
        chosen = menu.exec(self.table.viewport().mapToGlobal(pos))
        if chosen in actions:
            actions[chosen]()

    def _inspect(self, rec: Record, part: str, data: bytes) -> None:
        provenance = {
            "Source record": f"{rec.database}/{rec.store} key {key_text(rec.key)} ({rec.state})",
            "Location": _source_text(rec.source),
            "Inspected bytes": part if part != "decompressed" else
            "the stored value after decompression (derived, not bytes of the file)",
        }
        BlobInspector(data, self, artifact_path=f"/virtual/indexeddb/{rec.database}/{rec.store}/{part}",
                      provenance=provenance).show()


# -- Index entries --------------------------------------------------------------------


class IndexEntriesView(_Grid):
    STATES = ("current", "superseded", "deletion_marker")
    HEADERS = [
        QT_TRANSLATE_NOOP("GeneratedView", "Database"),
        QT_TRANSLATE_NOOP("GeneratedView", "Object store"),
        QT_TRANSLATE_NOOP("GeneratedView", "Index"),
        QT_TRANSLATE_NOOP("GeneratedView", "Index key"),
        QT_TRANSLATE_NOOP("GeneratedView", "Primary key"),
        QT_TRANSLATE_NOOP("GeneratedView", "Record"),
        QT_TRANSLATE_NOOP("GeneratedView", "State"),
        QT_TRANSLATE_NOOP("GeneratedView", "Source"),
        QT_TRANSLATE_NOOP("GeneratedView", "Raw key (hex)"),
        QT_TRANSLATE_NOOP("GeneratedView", "Status"),
    ]

    def __init__(self, source: IndexedDBSource, parent: QWidget | None = None) -> None:
        self.entries: list[IndexEntry] = source.index_entries
        rows = [[
            safe(str(e.database)) if e.database is not None else f"#{e.database_id}",
            safe(str(e.store)) if e.store is not None else f"#{e.store_id}",
            safe(str(e.index)) if e.index is not None else f"#{e.index_id}",
            key_text(e.key), key_text(e.primary_key),
            # no record state: a deletion marker or an undecodable version
            Gen(RECORD_STATE_TEXT.get(e.record_state, e.record_state)) if e.record_state is not None else "–",
            Gen(STATE_TEXT.get(e.state, e.state)),
            _source_text(e.source),
            (_hex_preview(e.raw_key), e.raw_key.hex(), e.raw_key.hex(" ")),
            status_text(e.statuses),
        ] for e in self.entries]
        super().__init__(self.HEADERS, rows, [e.state for e in self.entries], None, parent)


# -- External blobs -------------------------------------------------------------------


class ExternalBlobsView(_Grid):
    STATES = ("current", "superseded")
    HEADERS = [
        QT_TRANSLATE_NOOP("GeneratedView", "Database"),
        QT_TRANSLATE_NOOP("GeneratedView", "Object store"),
        QT_TRANSLATE_NOOP("GeneratedView", "Record key"),
        QT_TRANSLATE_NOOP("GeneratedView", "Position"),
        QT_TRANSLATE_NOOP("GeneratedView", "Type"),
        QT_TRANSLATE_NOOP("GeneratedView", "MIME type"),
        QT_TRANSLATE_NOOP("GeneratedView", "Size (B)"),
        QT_TRANSLATE_NOOP("GeneratedView", "File name"),
        QT_TRANSLATE_NOOP("GeneratedView", "Last modified (UTC)"),
        QT_TRANSLATE_NOOP("GeneratedView", "Last modified (stored)"),
        QT_TRANSLATE_NOOP("GeneratedView", "Blob number"),
        QT_TRANSLATE_NOOP("GeneratedView", "Handle token (hex)"),
        QT_TRANSLATE_NOOP("GeneratedView", "Path"),
        QT_TRANSLATE_NOOP("GeneratedView", "File"),
        QT_TRANSLATE_NOOP("GeneratedView", "File size (B)"),
        QT_TRANSLATE_NOOP("GeneratedView", "State"),
        QT_TRANSLATE_NOOP("GeneratedView", "Source"),
    ]

    def __init__(self, source: IndexedDBSource, blob_store: Any = None, parent: QWidget | None = None) -> None:
        self.blob_store = blob_store
        self.items: list[ExternalObject | dict[str, Any]] = [*source.external_objects, *source.other_blob_files]
        names = {(d.id, s.id): (d.name, s.name) for d in source.databases for s in d.stores}
        rows: list[list[Any]] = []
        states: list[str] = []
        for e in source.external_objects:
            db_name, st_name = names.get((e.database_id, e.store_id), (None, None))
            iso = windows_us_to_iso(e.last_modified_us)[0] if e.last_modified_us is not None else ""
            rows.append([
                safe(str(db_name)) if db_name else f"#{e.database_id}",
                safe(str(st_name)) if st_name else ("" if e.store_id < 0 else f"#{e.store_id}"),
                key_text(e.record_key), "" if e.position < 0 else str(e.position), e.object_type,
                safe(e.mime_type or ""),
                ("" if e.size is None else f"{e.size:,}", e.size if e.size is not None else -1),
                safe(e.file_name or ""), iso or "",
                "" if e.last_modified_us is None else f"{e.last_modified_us} µs since 1601-01-01",
                "" if e.blob_number is None else str(e.blob_number),
                (_hex_preview(e.token), (e.token or b"").hex(), (e.token or b"").hex(" ")),
                e.path or "",
                Gen(FILE_STATUS_TEXT.get(e.file_status, e.file_status)),
                ("" if e.file_size is None else f"{e.file_size:,}", e.file_size if e.file_size is not None else -1),
                Gen(STATE_TEXT.get(e.state, e.state)), _source_text(e.source),
            ])
            states.append(e.state)
        for f in source.other_blob_files:
            rows.append(["", "", "", "", "", "", "", "", "", "", "", "", f["path"],
                         Gen(FILE_STATUS_TEXT.get(f["referenced_by"], f["referenced_by"])),
                         (f"{f['size']:,}", f["size"]), "", ""])
            states.append("")
        folder = source.facts.get("blob_folder") or {}
        self.blob_folder: str = folder.get("path", "") if folder.get("status") in (
            "blob_folder_found", "blob_folder_found_on_disk") else ""
        note = gen_text(FOLDER_STATUS_TEXT.get(folder.get("status", ""), "")).format(
            path=folder.get("path", "")) if folder.get("status") else ""
        if not source.external_objects:
            # said in words: an empty list could also read as "not looked at"
            none = (translate("IndexedDbViews", "This database references no blobs or files: no record version "
                              "this source holds has a blob or file reference.")
                    if len(source.databases) == 1 else
                    translate("IndexedDbViews", "These databases reference no blobs or files: no record version "
                              "this source holds has a blob or file reference."))
            note = f"{none} {note}".strip()
        self.STATES = _states_present([s for s in states if s]) or self.STATES
        super().__init__(self.HEADERS, rows, states, None, parent, note=note)
        self.table.doubleClicked.connect(self._open)

    def _open(self, index: QModelIndex) -> None:
        row = self.source_row(index)
        if not (0 <= row < len(self.items)):
            return
        item = self.items[row]
        if isinstance(item, ExternalObject) and item.file_status == "in_database" and item.content is not None:
            request_open_bytes(self, item.content, f"/virtual/indexeddb/blobs/{item.blob_number}", None, {
                "IndexedDB blob": f"blobs row {item.blob_number} (bytes in the database)",
                "Record key": key_text(item.record_key),
                "External object": f"{item.position} ({item.object_type}, {item.mime_type or ''})",
            })
            return
        if self.blob_store is None:
            return
        path = item.path if isinstance(item, ExternalObject) else item.get("path")
        status = item.file_status if isinstance(item, ExternalObject) else "found"
        if not path or status != "found":
            return
        data = self.blob_store.read(path)
        if data is None:
            PlainMessageBox.warning(
                self, translate("IndexedDbViews", "Open blob file"),
                translate("IndexedDbViews", "{path} is listed in the blob folder but couldn't be read: {error}")
                .format(path=path, error=getattr(self.blob_store, "last_error", None) or "?"),
            )
            return
        meta = {"IndexedDB blob file": path}
        if isinstance(item, ExternalObject):
            meta["Record key"] = key_text(item.record_key)
            meta["External object"] = f"{item.position} ({item.object_type}, {item.mime_type or ''})"
        folder = self.blob_folder.rstrip("/")
        request_open_bytes(self, data, f"{folder}/{path}" if folder else path, None, meta)


# -- Freelist candidates (SQLite backends) ----------------------------------------------


class CandidateDetail(QTabWidget):
    """The selected reading: the decoded value (records), the row's fields."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.tree = ValueTree()
        self.fields = ExactPlainTextEdit()
        self.fields.setReadOnly(True)
        self.addTab(self.tree, translate("IndexedDbViews", "Value"))
        self.addTab(self.fields, translate("IndexedDbViews", "Fields"))

    def show_candidate(self, cand: CarvedCandidate) -> None:
        self.tree.provenance = {"Carved row": str(cand.carved_id), "Read as": cand.table,
                                "Location": _source_text(cand.source)}
        if cand.value is not None:
            self.tree.show_value(cand.value.root, cand.value.statuses)
        else:
            self.tree.show_value(None, cand.statuses)
        lines = [translate("IndexedDbViews", "Heuristic: a freed page doesn't say which table it belonged to; "
                           "this is the row read as a row of {table}.").format(table=cand.table or "–")]
        for name, value in cand.fields.items():
            text = value.hex(" ") if isinstance(value, (bytes, bytearray)) else repr(value)
            lines.append(f"{safe(str(name))}: {safe(text)}")
        for name, value in cand.decoded.items():
            lines.append(f"{name} (decoded): {safe(json.dumps(_plain(value), ensure_ascii=False))}")
        if cand.statuses:
            lines.append(translate("IndexedDbViews", "status: {s}").format(s=status_text(cand.statuses)))
        self.fields.setPlainText("\n".join(lines))


class FreelistCandidatesView(_Grid):
    """Every reading of every row carved from a freelist page: one row per
    carved row and candidate table, side by side, all marked heuristic."""

    HEADERS = [
        QT_TRANSLATE_NOOP("GeneratedView", "Carved row"),
        QT_TRANSLATE_NOOP("GeneratedView", "Read as table (heuristic)"),
        QT_TRANSLATE_NOOP("GeneratedView", "IndexedDB role"),
        QT_TRANSLATE_NOOP("GeneratedView", "Key"),
        QT_TRANSLATE_NOOP("GeneratedView", "Key type"),
        QT_TRANSLATE_NOOP("GeneratedView", "Value"),
        QT_TRANSLATE_NOOP("GeneratedView", "Decoded fields"),
        QT_TRANSLATE_NOOP("GeneratedView", "Source"),
        QT_TRANSLATE_NOOP("GeneratedView", "Status"),
    ]

    def __init__(self, source: IndexedDBSource, parent: QWidget | None = None) -> None:
        self.candidates = source.carved
        self.detail = CandidateDetail()
        rows = []
        for c in self.candidates:
            root = c.value.root if c.value is not None else None
            statuses = [*(c.value.statuses if c.value else []), *c.statuses]
            rows.append([
                (str(c.carved_id), c.carved_id), c.table, Gen(ROLE_TEXT[c.role]) if c.role in ROLE_TEXT else "",
                key_text(c.key), key_type(c.key),
                (summary(root), summary(root), value_json(root)) if root is not None else "",
                safe(json.dumps(_plain(c.decoded), ensure_ascii=False)) if c.decoded else "",
                _source_text(c.source), status_text(statuses),
            ])
        freelist = source.facts.get("freelist") or {}
        note = translate(
            "IndexedDbViews",
            "Freelist: {pages:,} pages ({leaves:,} leaf, {trunks:,} trunk); {carved:,} still hold table rows, "
            "{zeroed:,} no longer hold a table page (zeroed or reused). Each carved row is read as every "
            "IndexedDB table its column count fits; none of the readings is chosen.",
        ).format(pages=freelist.get("pages", 0), leaves=freelist.get("leaves", 0),
                 trunks=freelist.get("trunks", 0), carved=freelist.get("carved", 0),
                 zeroed=freelist.get("not_leaf", 0))
        super().__init__(self.HEADERS, rows, None, self.detail, parent, note=note)
        self.table.selectionModel().currentRowChanged.connect(self._row_changed)

    def _row_changed(self, current: QModelIndex, _previous: QModelIndex) -> None:
        row = self.source_row(current)
        if 0 <= row < len(self.candidates):
            self.detail.show_candidate(self.candidates[row])


# -- Freeblocks (SQLite backends) -----------------------------------------------------------


class FreeblocksView(_Grid):
    """Freed space in pages of IndexedDB tables: the table (the page belongs
    to it) and its IndexedDB role, the bytes raw -- not decoded, the
    freeblock's own 4-byte header overwrote the start of the old cell."""

    HEADERS = [
        QT_TRANSLATE_NOOP("GeneratedView", "Table"),
        QT_TRANSLATE_NOOP("GeneratedView", "IndexedDB role"),
        QT_TRANSLATE_NOOP("GeneratedView", "Page"),
        QT_TRANSLATE_NOOP("GeneratedView", "Offset in page"),
        QT_TRANSLATE_NOOP("GeneratedView", "Size (B)"),
        QT_TRANSLATE_NOOP("GeneratedView", "Content"),
        QT_TRANSLATE_NOOP("GeneratedView", "Raw (hex)"),
        QT_TRANSLATE_NOOP("GeneratedView", "Page from"),
    ]

    def __init__(self, source: IndexedDBSource, parent: QWidget | None = None) -> None:
        self.freeblocks: list[Freeblock] = source.freeblocks
        rows = []
        for fb in self.freeblocks:
            content: Any = (Gen(QT_TRANSLATE_NOOP("GeneratedView", "(all zero — {size} B)"), size=len(fb.raw))
                            if not any(fb.raw) else safe(fb.raw.decode("utf-8", errors="replace")))
            rows.append([
                fb.table, Gen(ROLE_TEXT[fb.role]) if fb.role in ROLE_TEXT else "",
                (str(fb.page), fb.page), (str(fb.offset), fb.offset), (str(fb.size), fb.size), content,
                (_hex_preview(fb.raw), fb.raw.hex(), fb.raw.hex(" ")),
                fb.source.get("in", ""),
            ])
        outside = source.facts.get("freeblocksOutsideIndexedDBTables")
        note = translate(
            "IndexedDbViews",
            "Freeblocks in table pages of IndexedDB tables, raw. The SQLite Freeblocks view lists every freeblock "
            "of the file.",
        )
        if outside:
            note += " " + translate("IndexedDbViews", "{n:,} freeblocks lie in pages of no IndexedDB table.").format(
                n=outside)
        super().__init__(self.HEADERS, rows, None, None, parent, note=note)
        self.table.doubleClicked.connect(self._inspect)

    def _inspect(self, index: QModelIndex) -> None:
        row = self.source_row(index)
        if not (0 <= row < len(self.freeblocks)) or not self.freeblocks[row].raw:
            return
        fb = self.freeblocks[row]
        BlobInspector(fb.raw, self, artifact_path=f"/virtual/indexeddb/freeblocks/{fb.page}_{fb.offset}",
                      provenance={"Freeblock": f"page {fb.page} offset {fb.offset} ({fb.table})",
                                  "Inspected bytes": "the freeblock after its 4-byte header, raw"}).show()


def indexeddb_views(source: IndexedDBSource, blob_store: Any = None) -> list[tuple[str, Callable[[], QWidget]]]:
    """The IndexedDB views a backend has: (English title, factory). The
    SQLite backends add the freelist and freeblock views when the source's
    freelist was scanned (facts["freelist"])."""
    out: list[tuple[str, Callable[[], QWidget]]] = [
        (DATABASES_TITLE, lambda: DatabasesView(source)),
        (RECORDS_TITLE, lambda: RecordsView(source)),
        (INDEX_ENTRIES_TITLE, lambda: IndexEntriesView(source)),
        (EXTERNAL_TITLE, lambda: ExternalBlobsView(source, blob_store)),
    ]
    if source.backend != "chromium_leveldb" and "freelist" in source.facts:
        out.append((FREELIST_TITLE, lambda: FreelistCandidatesView(source)))
        out.append((FREEBLOCKS_TITLE, lambda: FreeblocksView(source)))
    return out


def add_indexeddb_tabs(tabs: QTabWidget, source: IndexedDBSource, blob_store: Any = None) -> None:
    """The IndexedDB views as tabs of a host viewer."""
    for title, make in indexeddb_views(source, blob_store):
        tabs.addTab(make(), gen_text(title))
