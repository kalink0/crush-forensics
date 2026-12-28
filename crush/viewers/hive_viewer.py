# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Hive box viewer -- Overview | Frames | Recovered, in the MMKV style.

Each frame is a row; its decoded value opens as child rows (fields, list
elements, map entries). The hex pane shows the whole file: selecting a row
highlights the frame, its key and its value; clicking a byte selects the
deepest row whose bytes hold it.
"""
from __future__ import annotations

import csv
from dataclasses import dataclass
from typing import Any

from PySide6.QtCore import QT_TRANSLATE_NOOP, QModelIndex, QPersistentModelIndex, Qt, Signal
from PySide6.QtGui import QColor, QStandardItem, QStandardItemModel
from PySide6.QtWidgets import (
    QApplication,
    QFileDialog,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMenu,
    QPushButton,
    QTabWidget,
    QToolBar,
    QTreeView,
    QVBoxLayout,
    QWidget,
)

from crush.core.issues import render_value
from crush.ui.exact_copy import cell_copy_text, install_cell_copy
from crush.ui.i18n import translate
from crush.ui.tab_titles import show_full_titles
from crush.ui.wheel_scroll import install_horizontal_wheel_scroll
from crush.viewers.blob_inspector import BlobInspector
from crush.viewers.byte_mapped_tree_hex import ByteMappedTreeHex
from crush.viewers.generated_text import (
    COPY_TEXT_ROLE,
    EXPORT_TEXT_ROLE,
    Gen,
    gens,
    mark_generated,
    set_headers,
)
from crush.viewers.tree_viewer import TreeViewer
from crush.viewers.value_field import ValueField, show_value, wrap_checkbox

# Index into _HiveModel.entries. The row's data stays on the Python side:
# Qt would copy a dict put into item data on every read.
_ENTRY_ROLE = Qt.ItemDataRole.UserRole + 1

# English: the export header and the index lookups below; shown translated.
_COLUMNS = [
    QT_TRANSLATE_NOOP("GeneratedView", "#"),
    QT_TRANSLATE_NOOP("GeneratedView", "Offset"),
    QT_TRANSLATE_NOOP("GeneratedView", "Length (B)"),
    QT_TRANSLATE_NOOP("GeneratedView", "State"),
    QT_TRANSLATE_NOOP("GeneratedView", "Key type"),
    QT_TRANSLATE_NOOP("GeneratedView", "Key"),
    QT_TRANSLATE_NOOP("GeneratedView", "Value type"),
    QT_TRANSLATE_NOOP("GeneratedView", "Value"),
    QT_TRANSLATE_NOOP("GeneratedView", "Note"),
]
# Frame states and key types from the parser (shown translated, kept English
# for the filter and export).
_STATES = (
    QT_TRANSLATE_NOOP("GeneratedView", "Live"),
    QT_TRANSLATE_NOOP("GeneratedView", "Overwritten"),
    QT_TRANSLATE_NOOP("GeneratedView", "Deleted"),
    QT_TRANSLATE_NOOP("GeneratedView", "Recovered"),
    QT_TRANSLATE_NOOP("GeneratedView", "Unverified"),
)
_KEY_TYPES = (
    QT_TRANSLATE_NOOP("GeneratedView", "int"),
    QT_TRANSLATE_NOOP("GeneratedView", "string"),
)
_COL = {name: i for i, name in enumerate(_COLUMNS)}
_STATE_COLORS: dict[str, QColor] = {
    "Deleted": QColor("#cc3333"),
    "Overwritten": QColor("#b8860b"),
    "Recovered": QColor("#7b4fb0"),
    "Unverified": QColor("#808080"),
}
# Row background of unverified frames, so they read as a class of their own
# even with the foreground colour of another state nearby.
_UNVERIFIED_BACKGROUND = QColor(128, 128, 128, 40)

# A cell's display text only (as the MMKV viewer): Qt lays out a cell's whole
# text on every repaint, and a box can hold multi-megabyte values. The full
# value stays in the Value field, Copy Value, search and CSV export.
_CELL_PREVIEW_LEN = 256


def _cell_text(text: str) -> str:
    if len(text) <= _CELL_PREVIEW_LEN:
        return text
    return translate("HiveFramesWidget", "{preview}… ({total:,} chars total)").format(
        preview=text[:_CELL_PREVIEW_LEN], total=len(text)
    )


def _set_value_cell(item: QStandardItem, text: str) -> None:
    item.setText(_cell_text(text))
    item.setData(text, COPY_TEXT_ROLE)


def _note_text(issues: list[Any]) -> str:
    return "; ".join(render_value(i, localized=True) for i in issues)


def _note_export(issues: list[Any]) -> str:
    return "; ".join(str(i) for i in issues)


def _item(text: str) -> QStandardItem:
    item = QStandardItem(text)
    item.setEditable(False)
    return item


def _node_inspect_bytes(node: dict[str, Any], buf: bytes) -> bytes:
    """The node's content range where the parser gives one (a string's or
    byte list's bytes without Hive's type ID and length), else its stored
    bytes."""
    start, end = node.get("content") or (node["start"], node["end"])
    return bytes(buf[start:end])


@dataclass
class _Entry:
    """What a row stands for."""

    rec: dict[str, Any]
    node: dict[str, Any] | None
    byte_range: tuple[int, int]
    highlights: list[tuple[int, int]]
    inspect: bytes
    fetched: bool = False


class _HiveModel(QStandardItemModel):
    """Builds a frame's value rows when the frame is first expanded (or a
    clicked byte leads into it), so a large box opens without building
    every nested row up front."""

    def __init__(self, file_bytes: bytes) -> None:
        super().__init__(0, len(_COLUMNS))
        self._file = file_bytes
        self.entries: list[_Entry] = []

    def entry(self, item: QStandardItem | None) -> _Entry | None:
        if item is None:
            return None
        idx = item.data(_ENTRY_ROLE)
        return self.entries[idx] if isinstance(idx, int) else None

    def add_entry(self, item: QStandardItem, entry: _Entry) -> None:
        item.setData(len(self.entries), _ENTRY_ROLE)
        self.entries.append(entry)

    def _first_item(self, parent: QModelIndex | QPersistentModelIndex) -> QStandardItem | None:
        if not parent.isValid():
            return None
        return self.itemFromIndex(self.index(parent.row(), 0, parent.parent()))

    def _unfetched(self, parent: QModelIndex | QPersistentModelIndex) -> _Entry | None:
        entry = self.entry(self._first_item(parent))
        if entry is None or entry.fetched or entry.node is None:
            return None
        if not (entry.node.get("children") or entry.node.get("interpretations")):
            return None
        return entry

    def hasChildren(self, parent: QModelIndex | QPersistentModelIndex = QModelIndex()) -> bool:  # noqa: B008
        if self._unfetched(parent) is not None:
            return True
        return super().hasChildren(parent)

    def canFetchMore(self, parent: QModelIndex | QPersistentModelIndex) -> bool:
        return self._unfetched(parent) is not None

    def fetchMore(self, parent: QModelIndex | QPersistentModelIndex) -> None:
        entry = self._unfetched(parent)
        item = self._first_item(parent)
        if entry is None or item is None or entry.node is None:
            return
        entry.fetched = True
        interpretations = entry.node.get("interpretations") or []
        if interpretations:
            rows = [
                (translate("HiveFramesWidget", "reading {n}").format(n=i + 1), alt)
                for i, alt in enumerate(interpretations)
            ]
        else:
            rows = [(c["label"], c["node"]) for c in entry.node.get("children") or []]
        for label, child in rows:
            item.appendRow(self.node_row(label, child, entry.rec))

    def node_row(self, label: str, node: dict[str, Any], rec: dict[str, Any]) -> list[QStandardItem]:
        encrypted = rec.get("value_plain") is not None
        buf = rec["value_plain"] if encrypted else self._file
        if encrypted:
            # Plaintext offsets don't exist in the file: the whole stored
            # (encrypted) value is what holds this node.
            rng = rec["value_range"]
            offset_text = "—"  # i18n: keep -- placeholder
        else:
            rng = (node["start"], node["end"])
            offset_text = f"{node['start']:,}"
        cells = [_item("") for _ in _COLUMNS]
        cells[_COL["#"]].setText(label)
        cells[_COL["Offset"]].setText(offset_text)
        cells[_COL["Length (B)"]].setText(f"{node['end'] - node['start']:,}")  # i18n: keep -- number
        cells[_COL["Value type"]].setText(node["type"])
        _set_value_cell(cells[_COL["Value"]], node["text"])
        notes = [node["issue"]] if node.get("issue") is not None else []
        cells[_COL["Note"]].setText(_note_text(notes))
        cells[_COL["Note"]].setData(_note_export(notes), EXPORT_TEXT_ROLE)
        if node.get("heuristic"):
            tip = translate("HiveFramesWidget", "Heuristic: custom type read without its adapter")
            for c in cells:
                c.setToolTip(tip)
        self.add_entry(cells[0], _Entry(
            rec=rec, node=node, byte_range=rng, highlights=[rng],
            inspect=_node_inspect_bytes(node, buf),
        ))
        return cells


class HiveFramesWidget(QWidget):
    """Frame rows with their value trees + the file's hex view."""

    def __init__(
        self,
        records: list[dict[str, Any]],
        file_bytes: bytes,
        parent: QWidget | None = None,
        *,
        state_filter: bool = True,
    ) -> None:
        super().__init__(parent)
        self._records = records
        self._file = file_bytes
        self._state: str | None = None
        self._text = ""
        self._build_ui(state_filter)

    def _build_ui(self, state_filter: bool) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)

        toolbar = QToolBar()
        toolbar.setMovable(False)
        self._filter_buttons: dict[str | None, QPushButton] = {}
        if state_filter:
            toolbar.addWidget(QLabel(translate("HiveFramesWidget", "  Show: ")))
            for label, state in [
                (translate("HiveFramesWidget", "All ({total})").format(total=len(self._records)), None),
                (translate("HiveFramesWidget", "Live"), "Live"),
                (translate("HiveFramesWidget", "Overwritten"), "Overwritten"),
                (translate("HiveFramesWidget", "Deleted"), "Deleted"),
            ]:
                if state is not None:
                    count = sum(1 for r in self._records if r["state"] == state)
                    label = f"{label} ({count})"  # i18n: keep -- layout
                btn = QPushButton(label)
                btn.setCheckable(True)
                btn.setFlat(True)
                btn.clicked.connect(lambda _checked, s=state: self._apply_state(s))
                toolbar.addWidget(btn)
                self._filter_buttons[state] = btn
            self._filter_buttons[None].setChecked(True)
            toolbar.addSeparator()
        toolbar.addWidget(QLabel(translate("HiveFramesWidget", "  Search: ")))
        self._search = QLineEdit()
        self._search.setPlaceholderText(translate("HiveFramesWidget", "Filter frames…"))
        self._search.setClearButtonEnabled(True)
        self._search.setFixedWidth(220)
        self._search.textChanged.connect(self._apply_text)
        toolbar.addWidget(self._search)
        toolbar.addSeparator()
        export_btn = QPushButton(translate("HiveFramesWidget", "Export CSV…"))
        export_btn.clicked.connect(self._export_csv)
        toolbar.addWidget(export_btn)

        self._model = _HiveModel(self._file)
        set_headers(self._model, gens(*_COLUMNS))
        for rec in self._records:
            self._model.appendRow(self._frame_row(rec))

        self._tree = QTreeView()
        self._tree.setModel(self._model)
        self._tree.setUniformRowHeights(True)
        self._tree.setSelectionBehavior(QTreeView.SelectionBehavior.SelectRows)
        self._tree.setEditTriggers(QTreeView.EditTrigger.NoEditTriggers)
        self._tree.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self._tree.customContextMenuRequested.connect(self._on_context_menu)
        install_horizontal_wheel_scroll(self._tree)
        install_cell_copy(self._tree)
        for col in range(len(_COLUMNS) - 2):
            self._tree.resizeColumnToContents(col)

        value_bar = QWidget()
        vb = QHBoxLayout(value_bar)
        vb.setContentsMargins(8, 4, 8, 4)
        vb.setSpacing(8)
        vb.addWidget(QLabel(translate("HiveFramesWidget", "Value:")))
        self._value_field = ValueField()
        vb.addWidget(self._value_field, 1)
        vb.addWidget(wrap_checkbox(self._value_field))

        def range_for(item: QStandardItem) -> tuple[int, int] | None:
            entry = self._model.entry(item)
            return entry.byte_range if entry is not None else None

        def highlights_for(item: QStandardItem) -> list[tuple[int, int]]:
            entry = self._model.entry(item)
            return entry.highlights if entry is not None else []

        self._split = ByteMappedTreeHex(
            raw=self._file,
            tree=self._tree,
            model=self._model,
            range_for_item=range_for,
            highlight_ranges_for_item=highlights_for,
            selection_changed=self._on_selection,
            header=toolbar,
            footer=value_bar,
            parent=self,
        )
        layout.addWidget(self._split)

    def _frame_row(self, rec: dict[str, Any]) -> list[QStandardItem]:
        cells = [_item("") for _ in _COLUMNS]
        cells[_COL["#"]].setText(str(rec["index"]))
        cells[_COL["Offset"]].setText(f"{rec['offset']:,}")  # i18n: keep -- number
        cells[_COL["Length (B)"]].setText(f"{rec['length']:,}")  # i18n: keep -- number
        state = rec["state"]
        cells[_COL["State"]].setText(state)
        mark_generated(cells[_COL["State"]], Gen(state))
        key_type = "int" if rec["key_type"] == 0 else "string"
        cells[_COL["Key type"]].setText(key_type)
        mark_generated(cells[_COL["Key type"]], Gen(key_type))
        cells[_COL["Key"]].setText(rec["key_text"])
        cells[_COL["Value type"]].setText(rec["value_type"])
        _set_value_cell(cells[_COL["Value"]], rec["value_text"])
        cells[_COL["Note"]].setText(_note_text(rec["issues"]))
        cells[_COL["Note"]].setData(_note_export(rec["issues"]), EXPORT_TEXT_ROLE)
        color = _STATE_COLORS.get(state)
        if color is not None:
            for c in cells:
                c.setForeground(color)
        if state == "Unverified":
            tip = translate("HiveFramesWidget", "Unverified: CRC not checked without the key")
            for c in cells:
                c.setBackground(_UNVERIFIED_BACKGROUND)
                c.setToolTip(tip)
        if rec.get("heuristic"):
            tip = translate("HiveFramesWidget", "Heuristic: custom type read without its adapter")
            for c in cells:
                c.setToolTip(tip)
        highlights = [rec["entry_range"], rec["key_range"]]
        if rec["value_range"][1] > rec["value_range"][0]:
            highlights.append(rec["value_range"])
        self._model.add_entry(cells[0], _Entry(
            rec=rec, node=rec.get("value"), byte_range=rec["entry_range"],
            highlights=highlights, inspect=rec["inspect_bytes"],
        ))
        return cells

    # -- filter -------------------------------------------------------------

    def _apply_state(self, state: str | None) -> None:
        self._state = state
        for s, btn in self._filter_buttons.items():
            btn.setChecked(s == state)
        self._refilter()

    def _apply_text(self, text: str) -> None:
        self._text = text.lower()
        self._refilter()

    def _refilter(self) -> None:
        root = QModelIndex()
        for row, rec in enumerate(self._records):
            hide = self._state is not None and rec["state"] != self._state
            if not hide and self._text:
                hay = " ".join((
                    rec["key_text"], rec["value_text"], rec["value_type"],
                    _note_text(rec["issues"]),
                )).lower()
                hide = self._text not in hay
            self._tree.setRowHidden(row, root, hide)

    def visible_frame_count(self) -> int:
        root = QModelIndex()
        return sum(1 for row in range(self._model.rowCount()) if not self._tree.isRowHidden(row, root))

    # -- selection / actions -------------------------------------------------

    def _current_item(self) -> QStandardItem | None:
        index = self._tree.currentIndex()
        if not index.isValid():
            return None
        return self._model.itemFromIndex(self._model.index(index.row(), 0, index.parent()))

    def current_entry(self) -> _Entry | None:
        return self._model.entry(self._current_item())

    def _row_value_item(self, item: QStandardItem) -> QStandardItem | None:
        parent = item.parent() or self._model.invisibleRootItem()
        return parent.child(item.row(), _COL["Value"])

    def _on_selection(self) -> None:
        item = self._current_item()
        if item is None:
            return
        value_item = self._row_value_item(item)
        full = value_item.data(COPY_TEXT_ROLE) if value_item is not None else None
        show_value(self._value_field, full if full is not None else "")

    def _on_context_menu(self, pos) -> None:
        index = self._tree.indexAt(pos)
        if not index.isValid():
            return
        item = self._model.itemFromIndex(self._model.index(index.row(), 0, index.parent()))
        entry = self._model.entry(item)
        if item is None or entry is None:
            return
        rec = entry.rec
        menu = QMenu(self)
        inspect_act = menu.addAction(
            translate("HiveFramesWidget", "Inspect Value… ({count} B)").format(count=len(entry.inspect))
        )
        inspect_act.setEnabled(bool(entry.inspect))
        menu.addSeparator()
        copy_key = menu.addAction(translate("HiveFramesWidget", "Copy Key"))
        copy_value = menu.addAction(translate("HiveFramesWidget", "Copy Value"))
        copy_raw = menu.addAction(translate("HiveFramesWidget", "Copy Stored Value Bytes (hex)"))
        copy_raw.setEnabled(bool(rec.get("value_raw")))
        action = menu.exec(self._tree.viewport().mapToGlobal(pos))
        value_item = self._row_value_item(item)
        if action == inspect_act:
            BlobInspector(
                entry.inspect, self,
                display_text=value_item.data(COPY_TEXT_ROLE) if value_item is not None else None,
                artifact_path=f"/virtual/hive/{rec.get('index', '')}/value",
                provenance={
                    "Source frame": translate(
                        "HiveFramesWidget", "Frame {index} at offset {offset:,} ({state})"
                    ).format(index=rec.get("index", ""), offset=rec.get("offset", 0), state=rec.get("state", "")),
                    "Source key": rec.get("key_text", ""),
                },
            ).show()
        elif action == copy_key:
            QApplication.clipboard().setText(str(rec.get("key_text", "")))
        elif action == copy_value and value_item is not None:
            QApplication.clipboard().setText(cell_copy_text(self._model, value_item.index()))
        elif action == copy_raw:
            QApplication.clipboard().setText(bytes(rec.get("value_raw") or b"").hex())

    def _export_csv(self) -> None:
        path, _ = QFileDialog.getSaveFileName(
            self, translate("HiveFramesWidget", "Export CSV"), "", "CSV (*.csv)"  # i18n: keep -- file filter
        )
        if path:
            self.write_csv(path)

    def write_csv(self, path: str) -> None:
        """Visible frames, with their stored key and value bytes in hex."""
        root = QModelIndex()
        with open(path, "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow([*_COLUMNS, "CRC seed", "Stored value (hex)", "Decrypted value (hex)"])
            for row, rec in enumerate(self._records):
                if self._tree.isRowHidden(row, root):
                    continue
                writer.writerow([
                    rec["index"], rec["offset"], rec["length"], rec["state"],
                    "int" if rec["key_type"] == 0 else "string", rec["key_text"],
                    rec["value_type"], rec["value_text"], _note_export(rec["issues"]),
                    rec["crc_seed"], bytes(rec["value_raw"]).hex(),
                    bytes(rec["value_plain"]).hex() if rec["value_plain"] is not None else "",
                ])


class HiveViewer(QWidget):
    """Hive viewer with tabs: Overview | Frames | Recovered."""

    open_bytes_with_format_requested = Signal(bytes, str, object, dict)

    def __init__(self, data: dict[str, Any], parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._data = data
        self._build_ui()

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        tabs = show_full_titles(QTabWidget())
        records: list[dict[str, Any]] = self._data.get("records", [])
        recovered: list[dict[str, Any]] = self._data.get("recovered", [])
        unverified: list[dict[str, Any]] = self._data.get("unverified", [])
        unverified_info = self._data.get("unverified_info")
        stop = self._data.get("stop")
        file_bytes: bytes = self._data.get("__hive_file_bytes", b"")

        overview: dict[str, Any] = {
            "Frames read": len(records),
            "Live": sum(1 for r in records if r["state"] == "Live"),
            "Overwritten": sum(1 for r in records if r["state"] == "Overwritten"),
            "Deleted": sum(1 for r in records if r["state"] == "Deleted"),
            "Encrypted": "yes (key given)" if self._data.get("encrypted") else "read without a key",
        }
        if self._data.get("empty"):
            overview["Content"] = "the file is empty (0 B) and holds no frames"
        elif stop is None:
            overview["Read stopped"] = "no, the frames reach exactly to the end of the file"
        else:
            stop_view: dict[str, Any] = {
                "Offset": f"{stop['offset']:,}",
                "Reason": render_value(stop["reason"], localized=True),
                "What Hive does": render_value(stop["behaviour"], localized=True),
                "Bytes from here to the end": f"{stop['bytes_after']:,}",
            }
            if stop.get("declared_length") is not None:
                stop_view["Declared frame length"] = f"{stop['declared_length']:,}"
            if stop.get("hint") is not None:
                stop_view["Hint"] = render_value(stop["hint"], localized=True)
            overview["Read stopped"] = stop_view
            if unverified_info is not None:
                chain_view: dict[str, Any] = {
                    "Frames": unverified_info["count"],
                    "CRC": "not checked (needs the key)",
                    "Chain reaches the end of the file": "yes" if unverified_info["reaches_end"] else "no",
                }
                if not unverified_info["reaches_end"]:
                    chain_view["Chain ends at offset"] = f"{unverified_info['end_offset']:,}"
                    chain_view["Why"] = render_value(unverified_info["end_reason"], localized=True)
                overview["Unverified frames (no key)"] = chain_view
            overview["Recovered frames (heuristic)"] = len(recovered)
        aes = sum(1 for r in records + recovered if r.get("aes_shaped"))
        if aes:
            overview["Values of AES-CBC shape"] = aes
        tabs.addTab(TreeViewer(overview, tabs), translate("HiveViewer", "Overview"))

        if records:
            tabs.addTab(
                HiveFramesWidget(records, file_bytes, tabs),
                translate("HiveViewer", "Frames ({count:,})").format(count=len(records)),
            )
        else:
            lbl = QLabel(
                translate("HiveViewer", "The file is empty (0 B).") if self._data.get("empty")
                else translate("HiveViewer", "No frames read from offset 0.")
            )
            lbl.setWordWrap(True)
            tabs.addTab(lbl, translate("HiveViewer", "Frames"))
        if unverified:
            tabs.addTab(
                HiveFramesWidget(unverified, file_bytes, tabs, state_filter=False),
                translate("HiveViewer", "Unverified, no key ({count:,})").format(count=len(unverified)),
            )
        if stop is not None:
            if recovered:
                tabs.addTab(
                    HiveFramesWidget(recovered, file_bytes, tabs, state_filter=False),
                    translate("HiveViewer", "Recovered ({count:,})").format(count=len(recovered)),
                )
            else:
                lbl = QLabel(translate(
                    "HiveViewer", "No CRC-valid frames found after the offset where reading stopped."
                ))
                lbl.setWordWrap(True)
                tabs.addTab(lbl, translate("HiveViewer", "Recovered"))
        layout.addWidget(tabs)
