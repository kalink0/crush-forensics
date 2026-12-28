# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""LevelDB viewer — overview, files, records (all + deleted)."""
from __future__ import annotations

import csv
from typing import Any

from PySide6.QtCore import QT_TRANSLATE_NOOP, QModelIndex, Qt, QSortFilterProxyModel, Signal
from PySide6.QtGui import QColor, QStandardItem, QStandardItemModel, QTextCursor
from PySide6.QtWidgets import (
    QFileDialog,
    QLabel,
    QLineEdit,
    QMenu,
    QPlainTextEdit,
    QPushButton,
    QSplitter,
    QTabWidget,
    QTableView,
    QToolBar,
    QVBoxLayout,
    QWidget,
)

from crush.core.issues import render_value
from crush.viewers.hex_viewer import HexViewer
from crush.ui.tab_titles import show_full_titles
from crush.viewers.indexeddb_views import add_indexeddb_tabs
from crush.viewers.table_viewer import BlobInspector
from crush.viewers.tree_viewer import TreeViewer
from crush.ui.exact_copy import ExactPlainTextEdit, cell_copy_text, install_cell_copy
from crush.ui.fonts import monospace_font
from crush.ui.wheel_scroll import install_horizontal_wheel_scroll
from crush.ui.i18n import translate
from crush.viewers.generated_text import (
    EXPORT_TEXT_ROLE,
    Gen,
    gen_text,
    gens,
    mark_generated,
    set_headers,
)

# Raw bytes stored alongside display text via custom item data roles
_KEY_BYTES_ROLE = Qt.ItemDataRole.UserRole + 1
_VAL_BYTES_ROLE = Qt.ItemDataRole.UserRole + 2
_IKEY_BYTES_ROLE = Qt.ItemDataRole.UserRole + 3  # full internal key (LDB: includes seq/type suffix)

_STATE_COLORS: dict[str, QColor] = {
    "Deleted": QColor("#cc3333"),
    "Unknown": QColor("#888888"),
}

# Shown translated; the CSV export writes its own English header.
_COLUMNS = [
    QT_TRANSLATE_NOOP("GeneratedView", "Seq"),
    QT_TRANSLATE_NOOP("GeneratedView", "State"),
    QT_TRANSLATE_NOOP("GeneratedView", "File"),
    QT_TRANSLATE_NOOP("GeneratedView", "Offset"),
    QT_TRANSLATE_NOOP("GeneratedView", "User Key (text)"),
    QT_TRANSLATE_NOOP("GeneratedView", "User Key (hex)"),
    QT_TRANSLATE_NOOP("GeneratedView", "Value (text)"),
    QT_TRANSLATE_NOOP("GeneratedView", "Value (hex)"),
    QT_TRANSLATE_NOOP("GeneratedView", "Compressed"),
    QT_TRANSLATE_NOOP("GeneratedView", "Checksum"),
]
# Columns showing a preview of a record's key or value: which part
# ("user_key" / "value", the parser's field prefix) each one shows.
_FULL_VALUE_COLUMNS = {
    _COLUMNS.index("User Key (text)"): "user_key",
    _COLUMNS.index("User Key (hex)"): "user_key",
    _COLUMNS.index("Value (text)"): "value",
    _COLUMNS.index("Value (hex)"): "value",
}
_HEX_COLUMNS = {_COLUMNS.index("User Key (hex)"), _COLUMNS.index("Value (hex)")}


def _checksum_text(checksum_ok: bool | None) -> str:
    """The parser's checksum_ok as shown: True/False for a .log record's
    stored checksum, None where it isn't checked (table blocks)."""
    if checksum_ok is None:
        return QT_TRANSLATE_NOOP("GeneratedView", "not checked")
    if checksum_ok:
        return QT_TRANSLATE_NOOP("GeneratedView", "matches")
    return QT_TRANSLATE_NOOP("GeneratedView", "doesn't match")


# Record states from the parser (shown translated, kept English for the filter).
_STATES = (
    QT_TRANSLATE_NOOP("GeneratedView", "Live"),
    QT_TRANSLATE_NOOP("GeneratedView", "Deleted"),
    QT_TRANSLATE_NOOP("GeneratedView", "Unknown"),
)

# Number of bytes shown as hex preview in the table columns
_HEX_PREVIEW_BYTES = 16


def _hex_preview(raw: bytes) -> str:
    if not raw:
        return ""
    preview = raw[:_HEX_PREVIEW_BYTES].hex(" ")
    if len(raw) > _HEX_PREVIEW_BYTES:
        preview += f"  ({len(raw)} B)"
    return preview


def _text_preview(text: str | None, raw: bytes) -> str:
    if text is not None:
        if len(text) > 120:
            return text[:120] + "…"
        return text
    return f"<binary {len(raw)} B>"


def _text_sort_key(text: str | None, raw: bytes) -> str:
    """Sort key for a _text_preview column: values without text (shown as
    "<binary N B>") together and by size, text values by their full text.
    One string type for both, so the proxy compares them consistently."""
    if text is not None:
        return "1" + text
    return f"0{len(raw):020d}"


# The parts of a record the parser locates, in the order they're
# highlighted (later ones paint over earlier ones) and named.
_PARTS = (
    ("entry", QT_TRANSLATE_NOOP("LevelDbRecordsWidget", "entry")),
    ("batch_header", QT_TRANSLATE_NOOP("LevelDbRecordsWidget", "batch header (sequence, count)")),
    ("type", QT_TRANSLATE_NOOP("LevelDbRecordsWidget", "type")),
    ("key", QT_TRANSLATE_NOOP("LevelDbRecordsWidget", "user key")),
    ("tag", QT_TRANSLATE_NOOP("LevelDbRecordsWidget", "tag (sequence, type)")),
    ("value", QT_TRANSLATE_NOOP("LevelDbRecordsWidget", "value")),
)


def _part_groups(parts: dict[str, Any]) -> list[list[tuple[int, int]]]:
    """The highlight groups for a record's located parts: one per part,
    its pieces together (a key stored partly in earlier entries, a value
    crossing log fragments)."""
    return [
        [(int(s), int(e)) for s, e in parts[name]]
        for name, _label in _PARTS
        if parts.get(name)
    ]


def _parts_text(parts: dict[str, Any]) -> str:
    """Each located part with its ranges, in highlight order."""
    lines = []
    for name, label in _PARTS:
        ranges = parts.get(name) or []
        if name == "value" and not any(e > s for s, e in ranges):
            if name in parts:
                lines.append(translate("LevelDbRecordsWidget", "value: none (0 bytes)"))
            continue
        if not ranges:
            continue
        spans = ", ".join(f"0x{s:x}–0x{e:x}" for s, e in ranges)
        size = sum(e - s for s, e in ranges)
        lines.append(f"{translate('LevelDbRecordsWidget', label)}: {spans} ({size:,} B)")  # i18n: keep -- layout
    return "\n".join(lines)


def _make_item(display: str, sort_val: Any = None) -> QStandardItem:
    item = QStandardItem(display)
    item.setEditable(False)
    item.setData(display if sort_val is None else sort_val, Qt.ItemDataRole.UserRole)
    return item


class _StateFilterProxy(QSortFilterProxyModel):
    """Filters rows by State column and optional full-text search."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._state: str | None = None
        self._text: str = ""

    def set_state(self, state: str | None) -> None:
        self._state = state
        self.invalidateFilter()

    def set_text(self, text: str) -> None:
        self._text = text.lower()
        self.invalidateFilter()

    def filterAcceptsRow(self, source_row: int, source_parent: Any) -> bool:
        model = self.sourceModel()
        if self._state is not None:
            idx = model.index(source_row, 1, source_parent)
            # The state's English original, not the (translated) display.
            if (model.data(idx, EXPORT_TEXT_ROLE) or model.data(idx)) != self._state:
                return False
        if self._text:
            for col in range(model.columnCount()):
                idx = model.index(source_row, col, source_parent)
                if self._text in (model.data(idx) or "").lower():
                    return True
            return False
        return True


class LevelDbRecordsWidget(QWidget):
    """Reusable splitter: records table (top) + HexViewer of selected row (bottom).

    initial_filter: "Live" | "Deleted" | "Unknown" | None (show all)
    """

    def __init__(
        self,
        records: list[dict[str, Any]],
        initial_filter: str | None = None,
        parent: QWidget | None = None,
        file_bytes: Any = None,
    ) -> None:
        super().__init__(parent)
        self._records = records
        self._initial_filter = initial_filter
        # The parser's data files' bytes (data["__file_bytes"]): file(name),
        # decompressed_block(name, offset, length).
        self._file_bytes = file_bytes
        self._shown_file: str | None = None
        self._build_ui()

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)

        # --- filter toolbar ---
        toolbar = QToolBar()
        toolbar.setMovable(False)
        toolbar.addWidget(QLabel(translate("LevelDbRecordsWidget", "  Show: ")))

        self._filter_buttons: dict[str | None, QPushButton] = {}
        for label, state in [
            (translate("LevelDbRecordsWidget", "All"), None),
            (gen_text("Live"), "Live"),
            (gen_text("Deleted"), "Deleted"),
            (gen_text("Unknown"), "Unknown"),
        ]:
            btn = QPushButton(label)
            btn.setCheckable(True)
            btn.setFlat(True)
            btn.clicked.connect(lambda checked, s=state: self._apply_filter(s))
            toolbar.addWidget(btn)
            self._filter_buttons[state] = btn

        toolbar.addSeparator()
        toolbar.addWidget(QLabel(translate("LevelDbRecordsWidget", "  Search: ")))
        self._search = QLineEdit()
        self._search.setPlaceholderText(translate("LevelDbRecordsWidget", "Filter rows…"))
        self._search.setClearButtonEnabled(True)
        self._search.setFixedWidth(220)
        self._search.textChanged.connect(lambda t: self._proxy.set_text(t))
        toolbar.addWidget(self._search)

        toolbar.addSeparator()
        export_btn = QPushButton(translate("LevelDbRecordsWidget", "Export CSV…"))
        export_btn.clicked.connect(self._export_csv)
        toolbar.addWidget(export_btn)

        layout.addWidget(toolbar)

        # --- splitter: table + hex ---
        splitter = QSplitter(Qt.Orientation.Vertical)

        self._model = QStandardItemModel(0, len(_COLUMNS))
        set_headers(self._model, gens(*_COLUMNS))
        self._model.setSortRole(Qt.ItemDataRole.UserRole)
        self._populate_model()

        self._proxy = _StateFilterProxy()
        self._proxy.setSourceModel(self._model)
        # QSortFilterProxyModel has its own independent sortRole (defaults to
        # DisplayRole) — setting it only on the source model above doesn't propagate
        # here, so the table would sort Seq/Offset as text without this.
        self._proxy.setSortRole(Qt.ItemDataRole.UserRole)

        self._table = QTableView()
        self._table.setModel(self._proxy)
        self._table.setSelectionBehavior(QTableView.SelectionBehavior.SelectRows)
        self._table.setSelectionMode(QTableView.SelectionMode.SingleSelection)
        self._table.setEditTriggers(QTableView.EditTrigger.NoEditTriggers)
        self._table.setSortingEnabled(True)
        install_horizontal_wheel_scroll(self._table)
        self._table.horizontalHeader().setStretchLastSection(True)
        self._table.resizeColumnsToContents()
        self._table.selectionModel().currentRowChanged.connect(self._on_row_changed)
        self._table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self._table.customContextMenuRequested.connect(self._on_context_menu)
        install_cell_copy(self._table, self._cell_copy_text)
        splitter.addWidget(self._table)

        hex_tabs = QTabWidget()
        self._hex_tabs = hex_tabs
        self._file_label, self._hex_file, file_tab = self._labelled_hex()
        self._block_label, self._hex_block, block_tab = self._labelled_hex()
        self._file_label.setText(translate("LevelDbRecordsWidget", "Select a record."))
        self._block_label.setText(translate("LevelDbRecordsWidget", "Select a record."))
        self._hex_key = HexViewer(b"")
        self._hex_val = HexViewer(b"")
        self._hex_ikey = HexViewer(b"")
        hex_tabs.addTab(file_tab, translate("LevelDbRecordsWidget", "In file"))
        hex_tabs.addTab(block_tab, translate("LevelDbRecordsWidget", "Decompressed block"))
        hex_tabs.addTab(self._hex_key, translate("LevelDbRecordsWidget", "Key"))
        hex_tabs.addTab(self._hex_val, translate("LevelDbRecordsWidget", "Value"))
        hex_tabs.addTab(self._hex_ikey, translate("LevelDbRecordsWidget", "Internal Key"))
        splitter.addWidget(hex_tabs)
        splitter.setSizes([400, 200])

        layout.addWidget(splitter)

        # activate initial filter
        self._apply_filter(self._initial_filter)

    def _populate_model(self) -> None:
        for rec in self._records:
            state = rec["state"]
            color = _STATE_COLORS.get(state)

            uk_bytes: bytes = rec.get("user_key_bytes") or b""
            val_bytes: bytes = rec.get("value_bytes") or b""
            ik_bytes: bytes = rec.get("internal_key_bytes") or b""

            seq = rec.get("seq", 0)
            offset = rec.get("offset", 0)
            cells: list[tuple[str, Any]] = [
                (str(seq), seq),
                (state, None),
                (rec.get("file", ""), None),
                (f"0x{offset:08x}", offset),
                (
                    _text_preview(rec.get("user_key_text"), uk_bytes),
                    _text_sort_key(rec.get("user_key_text"), uk_bytes),
                ),
                (_hex_preview(uk_bytes), None),
                (
                    _text_preview(rec.get("value_text"), val_bytes),
                    _text_sort_key(rec.get("value_text"), val_bytes),
                ),
                (_hex_preview(val_bytes), None),
                ("yes" if rec.get("compressed") else "no", None),  # translated below
                (_checksum_text(rec.get("checksum_ok")), None),  # translated below
            ]

            items = []
            for display, sort_val in cells:
                item = _make_item(display, sort_val)
                if color:
                    item.setForeground(color)
                items.append(item)
            mark_generated(items[_COLUMNS.index("State")], Gen(state))
            mark_generated(
                items[_COLUMNS.index("Compressed")],
                Gen(
                    QT_TRANSLATE_NOOP("GeneratedView", "yes")
                    if rec.get("compressed")
                    else QT_TRANSLATE_NOOP("GeneratedView", "no")
                ),
            )
            checksum_item = items[_COLUMNS.index("Checksum")]
            mark_generated(checksum_item, Gen(_checksum_text(rec.get("checksum_ok"))))

            # Store raw bytes for hex pane and inspector
            items[0].setData(uk_bytes, _KEY_BYTES_ROLE)
            items[0].setData(val_bytes, _VAL_BYTES_ROLE)
            items[0].setData(ik_bytes, _IKEY_BYTES_ROLE)

            self._model.appendRow(items)

    def _apply_filter(self, state: str | None) -> None:
        self._proxy.set_state(state)
        for s, btn in self._filter_buttons.items():
            btn.setChecked(s == state)

        # update label to show visible / total
        total = self._model.rowCount()
        for s, btn in self._filter_buttons.items():
            if s is None:
                btn.setText(translate("LevelDbRecordsWidget", "All ({total})").format(total=total))
            else:
                count = sum(1 for r in self._records if r["state"] == s)
                btn.setText(f"{gen_text(s)} ({count})")  # i18n: keep -- layout

    def _source_row(self, proxy_index) -> int:
        return self._proxy.mapToSource(proxy_index).row()

    def _cell_copy_text(self, proxy_index: QModelIndex) -> str:
        """What Ctrl+C copies for a cell: a key's or value's whole text, or
        every byte as hex (the cells show the first 120 characters / 16
        bytes); a key or value without text copies as the cell names it."""
        row = self._source_row(proxy_index)
        part = _FULL_VALUE_COLUMNS.get(proxy_index.column())
        if part is not None and 0 <= row < len(self._records):
            rec = self._records[row]
            data: bytes = rec.get(f"{part}_bytes") or b""
            if proxy_index.column() in _HEX_COLUMNS:
                return data.hex(" ")
            text = rec.get(f"{part}_text")
            if text is not None:
                return text
        return cell_copy_text(self._proxy, proxy_index)

    def _on_row_changed(self, current, _previous) -> None:
        row = self._source_row(current)
        if 0 <= row < self._model.rowCount():
            item = self._model.item(row, 0)
            uk = item.data(_KEY_BYTES_ROLE) or b""
            val = item.data(_VAL_BYTES_ROLE) or b""
            ik = item.data(_IKEY_BYTES_ROLE) or b""
            self._hex_key.set_data(uk)
            self._hex_val.set_data(val)
            self._hex_ikey.set_data(ik)
            self._show_location(self._records[row] if row < len(self._records) else {})

    @staticmethod
    def _labelled_hex() -> tuple[QLabel, HexViewer, QWidget]:
        """A hex pane with a label above it saying what it shows."""
        widget = QWidget()
        layout = QVBoxLayout(widget)
        layout.setContentsMargins(4, 4, 4, 0)
        layout.setSpacing(4)
        label = QLabel()
        label.setWordWrap(True)
        label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        hex_viewer = HexViewer(b"")
        layout.addWidget(label)
        layout.addWidget(hex_viewer, 1)
        return label, hex_viewer, widget

    def _show_file(self, name: str) -> bool:
        """Load data file *name* into the In file pane (once per file);
        False when its bytes aren't available."""
        if self._shown_file == name:
            return True
        raw = self._file_bytes.file(name) if self._file_bytes is not None else None
        if raw is None:
            self._shown_file = None
            self._hex_file.set_data(b"")
            return False
        self._hex_file.set_data(raw)
        self._shown_file = name
        return True

    def _show_location(self, rec: dict[str, Any]) -> None:
        """The record in its file (In file) and, for a record of a
        compressed table block, in the decompressed block."""
        fname = rec.get("file", "")
        location = rec.get("location") or {}
        in_file = location.get("in_file")
        block = location.get("compressed_block")

        if (in_file or block) and not self._show_file(fname):
            self._file_label.setText(translate(
                "LevelDbRecordsWidget", "The bytes of {file} weren't kept, so the record can't be shown in it."
            ).format(file=fname))
        elif in_file:
            self._hex_file.highlight_byte_range_groups(_part_groups(in_file))
            self._file_label.setText(
                translate("LevelDbRecordsWidget", "{file}, highlighted:").format(file=fname)
                + "\n" + _parts_text(in_file)
            )
        elif block:
            start = int(block["offset"])
            end = start + int(block["length"]) + int(block.get("trailer", 0))
            self._hex_file.highlight_byte_range_groups([[(start, end)]])
            self._file_label.setText(translate(
                "LevelDbRecordsWidget",
                "{file}, highlighted: the {compression}-compressed block at 0x{start:x}–0x{end:x} "
                "({length:,} B and a {trailer} B trailer: compression type, checksum). "
                "{records:,} records were read from this block; this record's own bytes exist "
                "only after decompression and can't be pointed at in the file. "
                "See “Decompressed block”.",
            ).format(
                file=fname, compression=block.get("compression", ""), start=start, end=end,
                length=int(block["length"]), trailer=int(block.get("trailer", 0)),
                records=int(block.get("records", 0)),
            ))
        else:
            self._shown_file = None
            self._hex_file.set_data(b"")
            self._file_label.setText(translate(
                "LevelDbRecordsWidget", "No location in the file was recorded for this record."
            ))

        if not block:
            self._hex_block.set_data(b"")
            self._block_label.setText(
                translate(
                    "LevelDbRecordsWidget",
                    "This record isn't from a compressed block; its bytes are shown in “In file”.",
                ) if in_file else translate(
                    "LevelDbRecordsWidget", "No location in the file was recorded for this record."
                )
            )
            return
        try:
            raw_block = self._file_bytes.decompressed_block(
                fname, int(block["offset"]), int(block["length"])
            ) if self._file_bytes is not None else None
        except ValueError as exc:
            raw_block = None
            reason = str(exc)
        else:
            reason = translate("LevelDbRecordsWidget", "The bytes of {file} weren't kept.").format(
                file=fname
            )
        if raw_block is None:
            self._hex_block.set_data(b"")
            self._block_label.setText(translate(
                "LevelDbRecordsWidget", "The block can't be decompressed: {reason}"
            ).format(reason=reason))
            return
        self._hex_block.set_data(raw_block)
        self._hex_block.highlight_byte_range_groups(_part_groups(block))
        self._block_label.setText(
            translate(
                "LevelDbRecordsWidget",
                "Derived: the block at 0x{offset:x} of {file}, {compression}-decompressed "
                "({size:,} B). Offsets are in the decompressed block, not in the file. Highlighted:",
            ).format(
                offset=int(block["offset"]), file=fname, compression=block.get("compression", ""),
                size=len(raw_block),
            )
            + "\n" + _parts_text(block)
        )

    def _export_csv(self) -> None:
        path, _ = QFileDialog.getSaveFileName(
            self, translate("LevelDbRecordsWidget", "Export CSV"), "", "CSV (*.csv)"  # i18n: keep -- file filter
        )
        if not path:
            return
        headers = [
            "Seq", "State", "File", "Offset",
            "User Key (text)", "User Key (hex)",
            "Internal Key (hex)",
            "Value (text)", "Value (hex)",
            "Compressed", "Checksum",
        ]
        with open(path, "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(headers)
            for proxy_row in range(self._proxy.rowCount()):
                src_row = self._proxy.mapToSource(
                    self._proxy.index(proxy_row, 0)
                ).row()
                if src_row < 0 or src_row >= len(self._records):
                    continue
                rec = self._records[src_row]
                uk: bytes = rec.get("user_key_bytes") or b""
                val: bytes = rec.get("value_bytes") or b""
                ik: bytes = rec.get("internal_key_bytes") or b""
                writer.writerow([
                    rec.get("seq", 0),
                    rec.get("state", ""),
                    rec.get("file", ""),
                    f"0x{rec.get('offset', 0):08x}",
                    rec.get("user_key_text") or "",
                    uk.hex(),
                    ik.hex(),
                    rec.get("value_text") or "",
                    val.hex(),
                    "yes" if rec.get("compressed") else "no",
                    _checksum_text(rec.get("checksum_ok")),
                ])

    def _on_context_menu(self, pos) -> None:
        proxy_index = self._table.indexAt(pos)
        if not proxy_index.isValid():
            return
        row = self._source_row(proxy_index)
        if row < 0 or row >= self._model.rowCount():
            return
        item = self._model.item(row, 0)
        uk: bytes = item.data(_KEY_BYTES_ROLE) or b""
        val: bytes = item.data(_VAL_BYTES_ROLE) or b""
        ik: bytes = item.data(_IKEY_BYTES_ROLE) or b""

        menu = QMenu(self)
        inspect_key = menu.addAction(
            translate("LevelDbRecordsWidget", "Inspect Key… ({uk_count} B)").format(
                uk_count=len(uk)
            )
        )
        inspect_val = menu.addAction(
            translate("LevelDbRecordsWidget", "Inspect Value… ({val_count} B)").format(
                val_count=len(val)
            )
        )
        inspect_ikey = menu.addAction(
            translate("LevelDbRecordsWidget", "Inspect Internal Key… ({ik_count} B)").format(
                ik_count=len(ik)
            )
        )
        action = menu.exec(self._table.viewport().mapToGlobal(pos))
        if action == inspect_key and uk:
            self._inspect(row, uk, "user-key", translate("LevelDbRecordsWidget", "the record's user key"))
        elif action == inspect_val and val:
            self._inspect(row, val, "value", translate("LevelDbRecordsWidget", "the record's value"))
        elif action == inspect_ikey and ik:
            self._inspect(
                row, ik, "internal-key", translate("LevelDbRecordsWidget", "the record's internal key")
            )

    def _inspect(self, row: int, data: bytes, part: str, inspected: str) -> None:
        """BLOB Inspector on one part of a record, with the record's
        sequence number, state, file and offset as provenance."""
        def cell(name: str) -> str:
            item = self._model.item(row, _COLUMNS.index(name))
            return item.text() if item is not None else ""

        record = translate(
            "LevelDbRecordsWidget", "Seq {seq} ({state}) in {file} at offset {offset}"
        ).format(seq=cell("Seq"), state=cell("State"), file=cell("File"), offset=cell("Offset"))
        path = f"/virtual/leveldb/{cell('File') or 'file'}/{cell('Offset') or row}/{part}"
        BlobInspector(
            data, self, artifact_path=path,
            provenance={"Source record": record, "Inspected bytes": inspected},
        ).show()


class LevelDbViewer(QWidget):
    """LevelDB viewer with tabs: Overview | Files | Records | Deleted Records."""

    # Bytes from a widget inside this viewer (a nested table, the BLOB
    # Inspector, ...) to open as a new tab -- see crush/viewers/open_bytes.py.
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
        files: list[dict[str, Any]] = self._data.get("files", [])
        manifests: dict[str, Any] = self._data.get("manifests", {})

        # --- Overview ---
        if manifests:
            tabs.addTab(TreeViewer(manifests, tabs), translate("LevelDbViewer", "Overview"))
        else:
            lbl = QLabel(translate("LevelDbViewer", "No MANIFEST file found."))
            lbl.setWordWrap(True)
            tabs.addTab(lbl, translate("LevelDbViewer", "Overview"))

        # --- Files ---
        if files:
            tabs.addTab(self._build_files_tab(files, tabs), translate("LevelDbViewer", "Files"))

        # --- Records (all, with filter toolbar) ---
        if records:
            total = len(records)
            tabs.addTab(
                LevelDbRecordsWidget(
                    records, initial_filter=None, parent=tabs,
                    file_bytes=self._data.get("__file_bytes"),
                ),
                translate("LevelDbViewer", "Records ({total:,})").format(total=total),
            )

        # --- IndexedDB (the parser recognised the idb_cmp1 comparator) ---
        idb_source = self._data.get("__indexeddb")
        if idb_source is not None:
            add_indexeddb_tabs(tabs, idb_source, self._data.get("__indexeddb_blob_store"))

        # --- LOG / LOG.old (full content, own tab each) ---
        log_files: dict[str, str] = self._data.get("log_files", {})
        for log_name, content in log_files.items():
            if content:
                tabs.addTab(self._build_log_tab(content, tabs), log_name)

        layout.addWidget(tabs)

    def _build_files_tab(self, files: list[dict[str, Any]], parent: QWidget) -> QWidget:
        columns = gens(
            QT_TRANSLATE_NOOP("GeneratedView", "File"),
            QT_TRANSLATE_NOOP("GeneratedView", "Type"),
            QT_TRANSLATE_NOOP("GeneratedView", "Level"),
            QT_TRANSLATE_NOOP("GeneratedView", "Size (B)"),
            QT_TRANSLATE_NOOP("GeneratedView", "Total"),
            QT_TRANSLATE_NOOP("GeneratedView", "Live"),
            QT_TRANSLATE_NOOP("GeneratedView", "Deleted"),
            QT_TRANSLATE_NOOP("GeneratedView", "Unknown"),
            QT_TRANSLATE_NOOP("GeneratedView", "Smallest Key (text)"),
            QT_TRANSLATE_NOOP("GeneratedView", "Smallest Key (hex)"),
            QT_TRANSLATE_NOOP("GeneratedView", "Largest Key (text)"),
            QT_TRANSLATE_NOOP("GeneratedView", "Largest Key (hex)"),
            QT_TRANSLATE_NOOP("GeneratedView", "Note"),
        )
        model = QStandardItemModel(0, len(columns))
        set_headers(model, columns)

        for f in files:
            level = f.get("level", -1)
            level_str = str(level) if level >= 0 else "—"
            size = f.get("size")
            size_str = f"{size:,}" if size is not None else "—"
            row = [
                _make_item(f.get("name", "")),
                _make_item(f.get("type", "")),
                _make_item(level_str, level),
                _make_item(size_str, size if size is not None else -1),
                _make_item(str(f.get("total", 0)), f.get("total", 0)),
                _make_item(str(f.get("live", 0)), f.get("live", 0)),
                _make_item(str(f.get("deleted", 0)), f.get("deleted", 0)),
                _make_item(str(f.get("unknown", 0)), f.get("unknown", 0)),
                _make_item(f.get("smallest_key_text", "")),
                _make_item(f.get("smallest_key_hex", "")),
                _make_item(f.get("largest_key_text", "")),
                _make_item(f.get("largest_key_hex", "")),
                _make_item(render_value(f.get("note", ""), localized=True)),
            ]
            # Color files that contain deleted records
            if f.get("deleted", 0) > 0:
                for item in row:
                    item.setForeground(_STATE_COLORS["Deleted"])
            model.appendRow(row)

        table = QTableView()
        model.setSortRole(Qt.ItemDataRole.UserRole)
        table.setModel(model)
        table.setSelectionBehavior(QTableView.SelectionBehavior.SelectRows)
        table.setEditTriggers(QTableView.EditTrigger.NoEditTriggers)
        table.setSortingEnabled(True)
        install_horizontal_wheel_scroll(table)
        install_cell_copy(table)
        table.horizontalHeader().setStretchLastSection(True)
        table.resizeColumnsToContents()

        widget = QWidget(parent)
        layout = QVBoxLayout(widget)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.addWidget(table)
        return widget

    def _build_log_tab(self, content: str, parent: QWidget) -> QWidget:
        widget = QWidget(parent)
        layout = QVBoxLayout(widget)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)

        line_count = len(content.splitlines())
        toolbar = QToolBar()
        toolbar.setMovable(False)
        toolbar.addWidget(
            QLabel(
                translate("LevelDbViewer", "  {line_count:,} lines   ").format(
                    line_count=line_count
                )
            )
        )
        toolbar.addSeparator()
        toolbar.addWidget(QLabel(translate("LevelDbViewer", "  Find: ")))
        search = QLineEdit()
        search.setPlaceholderText(translate("LevelDbViewer", "Find in log…"))
        search.setClearButtonEnabled(True)
        search.setFixedWidth(240)
        toolbar.addWidget(search)
        find_next_btn = QPushButton(translate("LevelDbViewer", "Next"))
        toolbar.addWidget(find_next_btn)
        layout.addWidget(toolbar)

        text_view = ExactPlainTextEdit()
        text_view.setReadOnly(True)
        text_view.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse
            | Qt.TextInteractionFlag.TextSelectableByKeyboard
        )
        text_view.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        install_horizontal_wheel_scroll(text_view, smooth_item_scroll=False)
        text_view.document().setDefaultFont(monospace_font(9))
        text_view.setPlainText(content)
        layout.addWidget(text_view)

        def find_next() -> None:
            term = search.text()
            if not term:
                return
            if not text_view.find(term):
                text_view.moveCursor(QTextCursor.MoveOperation.Start)
                text_view.find(term)

        search.returnPressed.connect(find_next)
        find_next_btn.clicked.connect(find_next)
        return widget
