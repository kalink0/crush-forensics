# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Protobuf viewer — schema-less decode with optional schema-based decoding."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from PySide6.QtCore import QT_TRANSLATE_NOOP, QModelIndex, Qt, Signal
from PySide6.QtGui import QColor, QStandardItem, QStandardItemModel
from PySide6.QtWidgets import (
    QApplication,
    QFileDialog,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMenu,
    QPushButton,
    QComboBox,
    QSizePolicy,
    QTreeView,
    QVBoxLayout,
    QWidget,
)

from crush.core.formatters import escape_control_chars
from crush.parsers.protobuf_schema import (
    SchemaLoadError,
    decode_for_tree,
    load_descriptor_set,
)
from crush.ui.exact_copy import cell_copy_text, install_cell_copy
from crush.ui.wheel_scroll import install_horizontal_wheel_scroll
from crush.viewers.byte_mapped_tree_hex import ByteMappedTreeHex
from crush.viewers.tree_viewer import TreeViewer
from crush.ui.i18n import translate
from crush.viewers.generated_text import EXPORT_TEXT_ROLE, Gen, gen_item
from crush.viewers.value_field import ValueField, wrap_checkbox, show_value


def _index_path(index: QModelIndex) -> list[str]:
    """The keys from the tree's root down to *index* (column 0 texts)."""
    keys: list[str] = []
    while index.isValid():
        keys.append(str(index.siblingAtColumn(0).data() or ""))
        index = index.parent()
    return keys[::-1]


class ProtobufViewer(QWidget):
    """Viewer for Protobuf data.

    data shape:
      {"raw": bytes, "decoded": {"entries": [...]}}
    """

    # Bytes from a widget inside this viewer (a nested table, the BLOB
    # Inspector, ...) to open as a new tab -- see crush/viewers/open_bytes.py.
    open_bytes_with_format_requested = Signal(bytes, str, object, dict)

    def __init__(self, data: dict[str, Any], parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._raw = data.get("raw", b"") if isinstance(data, dict) else b""
        self._decoded = data.get("decoded", {}) if isinstance(data, dict) else {}
        self._pool = None
        self._descriptor_set = None
        self._message_names: list[str] = []
        self._build_ui()
        self._show_schema_less()

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)

        toolbar = QWidget()
        tb_layout = QHBoxLayout(toolbar)
        tb_layout.setContentsMargins(8, 4, 8, 4)
        tb_layout.setSpacing(8)

        tb_layout.addWidget(QLabel(translate("ProtobufViewer", "Schema:")))
        self._schema_label = QLabel(translate("ProtobufViewer", "None"))
        self._schema_label.setStyleSheet("color: gray;")
        tb_layout.addWidget(self._schema_label)

        self._load_btn = QPushButton(translate("ProtobufViewer", "Load .proto / descriptor…"))
        self._load_btn.clicked.connect(self._on_load_schema)
        tb_layout.addWidget(self._load_btn)

        self._clear_btn = QPushButton(translate("ProtobufViewer", "Clear"))
        self._clear_btn.clicked.connect(self._clear_schema)
        self._clear_btn.setEnabled(False)
        tb_layout.addWidget(self._clear_btn)

        tb_layout.addSpacing(12)
        tb_layout.addWidget(QLabel(translate("ProtobufViewer", "Message:")))
        self._msg_combo = QComboBox()
        self._msg_combo.setEnabled(False)
        tb_layout.addWidget(self._msg_combo)

        self._decode_btn = QPushButton(translate("ProtobufViewer", "Decode"))
        self._decode_btn.clicked.connect(self._decode_with_schema)
        self._decode_btn.setEnabled(False)
        tb_layout.addWidget(self._decode_btn)

        self._raw_btn = QPushButton(translate("ProtobufViewer", "Show Raw Decode"))
        self._raw_btn.clicked.connect(self._show_schema_less)
        tb_layout.addWidget(self._raw_btn)

        tb_layout.addStretch()

        self._status = QLabel("")
        tb_layout.addWidget(self._status)

        layout.addWidget(toolbar, 0)

        self._content = QWidget()
        self._content_layout = QVBoxLayout(self._content)
        self._content_layout.setContentsMargins(0, 0, 0, 0)
        self._content_layout.setSpacing(0)
        layout.addWidget(self._content, 1)

    def _replace_view(self, widget: QWidget) -> None:
        while self._content_layout.count():
            item = self._content_layout.takeAt(0)
            w = item.widget()
            if w is not None:
                w.deleteLater()
        self._content_layout.addWidget(widget, 1)

    def _current_hex_visible(self) -> bool:
        if not self._content_layout.count():
            return False
        widget = self._content_layout.itemAt(0).widget()
        mapped_view = getattr(widget, "_mapped_view", None)
        if mapped_view is None:
            return False
        return bool(mapped_view.is_hex_visible())

    def _show_schema_less(self) -> None:
        hex_visible = self._current_hex_visible()
        self._status.setText(translate("ProtobufViewer", "Schema-less decode"))
        self._replace_view(
            ProtobufTreeWidget(
                self._decoded,
                raw=self._raw,
                hex_visible=hex_visible,
                parent=self,
            )
        )

    def _clear_schema(self) -> None:
        self._pool = None
        self._descriptor_set = None
        self._message_names = []
        self._schema_label.setText(translate("ProtobufViewer", "None"))
        self._schema_label.setStyleSheet("color: gray;")
        self._msg_combo.clear()
        self._msg_combo.setEnabled(False)
        self._decode_btn.setEnabled(False)
        self._clear_btn.setEnabled(False)
        self._status.setText(translate("ProtobufViewer", "Schema cleared"))

    def _on_load_schema(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self,
            translate("ProtobufViewer", "Load Protobuf schema"),
            "",
            translate("ProtobufViewer", "Protobuf schema")
            + " (*.proto *.pb *.desc *.fds);;"  # i18n: keep -- file filter pattern
            + translate("ProtobufViewer", "All files")
            + " (*)",  # i18n: keep -- file filter pattern
        )
        if not path:
            return
        try:
            loaded = load_descriptor_set(Path(path))
        except SchemaLoadError as exc:
            self._status.setText(str(exc))
            return
        self._descriptor_set = loaded
        self._pool = loaded["pool"]
        self._message_names = loaded["message_names"]
        self._msg_combo.clear()
        self._msg_combo.addItems(self._message_names)
        self._msg_combo.setEnabled(bool(self._message_names))
        self._decode_btn.setEnabled(bool(self._message_names))
        self._clear_btn.setEnabled(True)
        self._schema_label.setText(Path(path).name)
        self._schema_label.setStyleSheet("color: palette(text);")
        self._status.setText(
            translate("ProtobufViewer", "Loaded {message_names_count} message types").format(
                message_names_count=len(self._message_names)
            )
        )

    def _decode_with_schema(self) -> None:
        if self._pool is None:
            self._status.setText(translate("ProtobufViewer", "Load a schema first"))
            return
        name = self._msg_combo.currentText().strip()
        if not name:
            self._status.setText(translate("ProtobufViewer", "Select a message type"))
            return
        try:
            decoded, byte_ranges = decode_for_tree(self._pool, name, self._raw)
        except Exception as exc:
            self._status.setText(
                translate("ProtobufViewer", "Decode failed: {exc}").format(exc=exc)
            )
            return

        hex_visible = self._current_hex_visible()
        self._status.setText(translate("ProtobufViewer", "Decoded as {name}").format(name=name))
        self._replace_view(
            schema_tree(decoded, byte_ranges, self._raw, self, hex_visible=hex_visible)
        )


def schema_tree(
    decoded: dict[str, Any],
    byte_ranges: dict[tuple[str, ...], Any],
    raw: bytes,
    parent: QWidget | None,
    *,
    hex_visible: bool = False,
) -> TreeViewer:
    """The tree a schema decode (decode_for_tree) is shown in -- the same in
    the Protobuf viewer and the BLOB Inspector."""
    return TreeViewer(
        decoded,
        parent,
        raw=raw,
        byte_ranges_by_path=byte_ranges,
        hex_visible=hex_visible,
    )


# ---------------------------------------------------------------------------
# Protobuf-specific tree widget
# ---------------------------------------------------------------------------

_GRAY = QColor(130, 130, 130)
_INTERP_FONT_SIZE_DELTA = -1  # points smaller than parent
_RAW_ROLE = Qt.ItemDataRole.UserRole
_FULLTEXT_ROLE = Qt.ItemDataRole.UserRole + 1
_ENTRY_ROLE = Qt.ItemDataRole.UserRole + 2  # the field's original decoded entry dict
_BYTE_RANGE_ROLE = Qt.ItemDataRole.UserRole + 3


class _EntryRef:
    """Keep decoded entries opaque to Qt's QVariant conversion."""

    def __init__(self, entry: dict[str, Any]) -> None:
        self.entry = entry


# Interpretations (by code) the exports leave out: the field's own value repeated.
_PROTOBUF_INTERP_SKIP = {"uint64", "uint32"}

# A length-delimited payload that decodes both as a nested message and as
# UTF-8 text (parser value type "candidates"): the field row says so, its
# child rows hold both readings, neither is shown as the field's value.
_CANDIDATES_LABEL = QT_TRANSLATE_NOOP("GeneratedView", "{count} candidates (heuristic)")
_CANDIDATE_LABELS = {
    "message": QT_TRANSLATE_NOOP("GeneratedView", "candidate: as message"),
    "string": QT_TRANSLATE_NOOP("GeneratedView", "candidate: as string"),
}


def _interpretation_value(interp: Any, raw: bytes | None) -> str:
    """An interpretation's value for an export: the full payload for "raw
    bytes" (the parser's value is the 64-byte-capped preview)."""
    if interp.code == "raw_bytes" and raw:
        return raw.hex(" ")
    return escape_control_chars(interp.value)


def _entry_to_jsonable(entry: dict[str, Any]) -> dict[str, Any]:
    """Convert one decoded protobuf entry to a JSON-safe dict.

    Uses the entry's full raw payload for a bytes field's value (not the parser's
    64-byte-capped hex_preview, per #60) so an export never contains less than the
    field actually holds.
    """
    out: dict[str, Any] = {"field": entry.get("field"), "wire_type": entry.get("wire_type")}
    val = entry.get("value")
    raw = entry.get("raw")
    if isinstance(val, dict):
        vtype = val.get("type")
        if vtype == "message":
            out["type"] = "message"
            out["entries"] = [_entry_to_jsonable(e) for e in val.get("entries", [])]
        elif vtype == "string":
            out["type"] = "string"
            out["value"] = val.get("text", "")
        elif vtype == "candidates":
            out["type"] = "candidates (heuristic)"
            out["candidates"] = [_candidate_to_jsonable(c) for c in val.get("candidates", [])]
        else:
            out["type"] = "bytes"
            out["length"] = val.get("length")
            out["value_hex"] = raw.hex() if raw else val.get("hex_preview", "")
    else:
        out["type"] = "scalar"
        out["value"] = val
    interpretations = [
        i for i in entry.get("interpretations", [])
        if i.code not in _PROTOBUF_INTERP_SKIP
    ]
    if interpretations:
        out["interpretations"] = {
            i.label: (raw.hex(" ") if i.code == "raw_bytes" and raw else i.value)
            for i in interpretations
        }
    return out


def _candidate_to_jsonable(candidate: dict[str, Any]) -> dict[str, Any]:
    if candidate.get("type") == "message":
        return {
            "as": "message",
            "entries": [_entry_to_jsonable(e) for e in candidate.get("entries", [])],
        }
    return {"as": "string", "value": candidate.get("text", "")}


def entries_to_json(entries: list[dict[str, Any]]) -> str:
    """The tree's JSON export of decoded entries (complete payloads)."""
    return json.dumps([_entry_to_jsonable(e) for e in entries], indent=2, ensure_ascii=False)


def entries_to_text(entries: list[dict[str, Any]], indent: int = 0) -> str:
    """The tree's text export of decoded entries: one line per field,
    interpretations as ``#`` lines below it, complete payloads, strings with
    their control characters escaped so each field stays on its line."""
    lines: list[str] = []
    pad = "  " * indent
    ipad = pad + "    "
    for entry in entries:
        field = entry.get("field", "?")
        wt = entry.get("wire_type", "?")
        val = entry.get("value")
        raw = entry.get("raw")  # full payload; only set for length-delimited entries
        interpretations = [
            i for i in entry.get("interpretations", [])
            if i.code not in _PROTOBUF_INTERP_SKIP
        ]
        candidates: list[dict[str, Any]] = []
        if isinstance(val, dict):
            vtype = val.get("type")
            if vtype == "message":
                lines.append(f"{pad}{field} {{")
                lines.append(entries_to_text(val.get("entries", []), indent + 1))
                lines.append(f"{pad}}}")
            elif vtype == "string":
                lines.append(f'{pad}{field}: "{escape_control_chars(val.get("text", ""))}"')
            elif vtype == "candidates":
                candidates = val.get("candidates", [])
                lines.append(
                    f"{pad}{field} [{wt}]: "
                    + _CANDIDATES_LABEL.format(count=len(candidates))
                )
            else:
                # hex_preview is capped at 64 bytes by the parser — show the complete
                # payload here instead of repeating that truncated preview.
                hex_full = raw.hex(" ") if raw else val.get("hex_preview", "")
                lines.append(f"{pad}{field}: <{hex_full}>")
        elif isinstance(val, bytes):
            lines.append(f"{pad}{field}: {val.hex()}")
        else:
            lines.append(f"{pad}{field} [{wt}]: {val}")
        for interp in interpretations:
            lines.append(f"{ipad}# {interp.label}: {_interpretation_value(interp, raw)}")
        for candidate in candidates:
            label = _CANDIDATE_LABELS.get(candidate.get("type", ""), "candidate")
            if candidate.get("type") == "message":
                lines.append(f"{ipad}{label} {{")
                lines.append(entries_to_text(candidate.get("entries", []), indent + 3))
                lines.append(f"{ipad}}}")
            else:
                text = escape_control_chars(candidate.get("text", ""))
                lines.append(f'{ipad}{label}: "{text}"')
    return "\n".join(lines)


def _valid_byte_range(value: object) -> bool:
    return (
        isinstance(value, tuple)
        and len(value) == 2
        and isinstance(value[0], int)
        and isinstance(value[1], int)
        and value[0] <= value[1]
    )


def _byte_range_from_item(item: QStandardItem) -> tuple[int, int] | None:
    value = item.data(_BYTE_RANGE_ROLE)
    if isinstance(value, _EntryRef):
        # "range": the node shape of the FlatBuffers tree (subclass below).
        value = value.entry.get("byte_range", value.entry.get("range"))
    if _valid_byte_range(value):
        return value
    return None


def _byte_highlight_ranges_from_item(item: QStandardItem) -> list[tuple[int, int]]:
    value = item.data(_BYTE_RANGE_ROLE)
    if not isinstance(value, _EntryRef):
        return [value] if _valid_byte_range(value) else []
    entry = value.entry
    if "highlight" in entry:
        # A FlatBuffers node lists its exact ranges itself.
        return [rng for rng in entry["highlight"] if _valid_byte_range(rng)]
    ranges = [
        entry.get("key_range"),
        entry.get("length_range"),
        entry.get("value_range"),
    ]
    out = [rng for rng in ranges if _valid_byte_range(rng)]
    if out:
        return out
    fallback = entry.get("byte_range")
    return [fallback] if _valid_byte_range(fallback) else []


class ProtobufTreeWidget(QWidget):
    """Tree view tailored for schema-less protobuf entries.

    Each field is a top-level row; its interpretations appear as dimmed child
    rows so analysts can immediately see all candidate type readings.
    Nested messages expand recursively.

    The FlatBuffers tree (flatbuffers_viewer.FlatBuffersTreeWidget) reuses
    the toolbar, search, hex mapping, value bar and context menu through the
    hooks below (_make_model, _column_labels, _populate_root,
    _item_search_text, _item_full_text, _item_raw, _top_entries,
    _export_content, _write_export).
    """

    # Default export file name stem and the Inspect BLOB tab path prefix.
    _EXPORT_STEM = "protobuf"
    _VIRTUAL_PREFIX = "/virtual/protobuf/"

    def __init__(
        self,
        decoded: dict[str, Any],
        raw: bytes | None = None,
        hex_visible: bool = False,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._decoded = decoded
        self._raw = raw or b""
        self._initial_hex_visible = hex_visible
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)

        # Toolbar, two rows (Expand/Collapse/Export, then search + Show Hex),
        # above the tree half of the split (see ByteMappedTreeHex's header)
        # so the filter stays next to the rows it filters.
        toolbar = QWidget()
        toolbar.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Fixed)
        tb_rows = QVBoxLayout(toolbar)
        tb_rows.setContentsMargins(8, 4, 8, 4)
        tb_rows.setSpacing(4)
        buttons_row = QHBoxLayout()
        buttons_row.setSpacing(8)
        tb_rows.addLayout(buttons_row)
        self._expand_all_btn = QPushButton(translate("ProtobufTreeWidget", "Expand All"))
        self._expand_all_btn.clicked.connect(self._tree_expand_all)
        buttons_row.addWidget(self._expand_all_btn)
        self._collapse_all_btn = QPushButton(translate("ProtobufTreeWidget", "Collapse All"))
        self._collapse_all_btn.clicked.connect(self._tree_collapse_all)
        buttons_row.addWidget(self._collapse_all_btn)
        self._export_btn = QPushButton(translate("ProtobufTreeWidget", "Export…"))
        self._export_btn.clicked.connect(self._show_export_menu)
        buttons_row.addWidget(self._export_btn)
        buttons_row.addStretch()
        tb_layout = QHBoxLayout()
        tb_layout.setSpacing(8)
        tb_rows.addLayout(tb_layout)
        tb_layout.addWidget(QLabel(translate("ProtobufTreeWidget", "Search:")))
        self._search = QLineEdit()
        self._search.setPlaceholderText(translate("ProtobufTreeWidget", "Filter fields / values…"))
        self._search.setClearButtonEnabled(True)
        self._search.setMinimumWidth(self._search.fontMetrics().horizontalAdvance("0" * 20) + 12)
        self._search.textChanged.connect(self._apply_filter)
        tb_layout.addWidget(self._search, stretch=1)
        self._hex_toggle_btn = QPushButton(translate("ProtobufTreeWidget", "Show Hex"))
        self._hex_toggle_btn.clicked.connect(self._toggle_hex_view)
        tb_layout.addWidget(self._hex_toggle_btn)

        self._model = self._make_model()
        self._model.setHorizontalHeaderLabels(self._column_labels())

        self._tree = QTreeView()
        self._tree.setModel(self._model)
        self._tree.setAlternatingRowColors(True)
        self._tree.setAnimated(True)
        install_horizontal_wheel_scroll(self._tree)
        self._tree.header().setStretchLastSection(False)
        self._tree.setColumnWidth(0, 140)
        self._tree.setColumnWidth(1, 340)
        self._tree.setColumnWidth(2, 120)
        self._tree.setSelectionBehavior(QTreeView.SelectionBehavior.SelectRows)
        self._tree.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self._tree.customContextMenuRequested.connect(self._on_context_menu)
        install_cell_copy(self._tree, self._cell_copy_text)

        value_bar = QWidget()
        vb_layout = QHBoxLayout(value_bar)
        vb_layout.setContentsMargins(8, 4, 8, 4)
        vb_layout.setSpacing(8)
        vb_layout.addWidget(QLabel(translate("ProtobufTreeWidget", "Value:")))
        self._value_field = ValueField()
        vb_layout.addWidget(self._value_field, 1)
        self._value_wrap = wrap_checkbox(self._value_field)
        vb_layout.addWidget(self._value_wrap)

        self._mapped_view = ByteMappedTreeHex(
            raw=self._raw,
            tree=self._tree,
            model=self._model,
            range_for_item=_byte_range_from_item,
            highlight_ranges_for_item=_byte_highlight_ranges_from_item,
            selection_changed=self._update_value_field,
            header=toolbar,
            footer=value_bar,
            hex_visible=self._initial_hex_visible,
            parent=self,
        )
        self._hex = self._mapped_view.hex_viewer
        layout.addWidget(self._mapped_view, 1)
        self._hex_toggle_btn.setText(
            translate("ProtobufTreeWidget", "Hide Hex")
            if self._initial_hex_visible
            else translate("ProtobufTreeWidget", "Show Hex")
        )

        self._populate_root()
        self._tree.expandToDepth(1)

    # -- hooks (overridden by the FlatBuffers tree) ---------------------------

    def _make_model(self) -> QStandardItemModel:
        return QStandardItemModel()

    def _column_labels(self) -> list[str]:
        return [
            translate("ProtobufTreeWidget", "Field"),
            translate("ProtobufTreeWidget", "Value"),
            translate("ProtobufTreeWidget", "Wire type"),
        ]

    def _populate_root(self) -> None:
        self._populate(self._decoded.get("entries", []), self._model.invisibleRootItem())

    def _item_full_text(self, val_item: QStandardItem) -> str:
        """The complete value of a row (the value bar, Copy value)."""
        full_text = val_item.data(_FULLTEXT_ROLE)
        return full_text if full_text is not None else val_item.text()

    def _item_search_text(self, val_item: QStandardItem) -> str:
        """What the search filter matches a row's value against."""
        return self._item_full_text(val_item)

    def _item_raw(self, val_item: QStandardItem) -> bytes | None:
        """The bytes Inspect BLOB opens for a row."""
        return val_item.data(_RAW_ROLE)

    def _top_entries(self) -> list[dict[str, Any]]:
        return self._decoded.get("entries", [])

    def _export_content(self, entries: list[dict[str, Any]], fmt: str) -> str:
        return entries_to_json(entries) if fmt == "json" else entries_to_text(entries)

    def _write_export(self, path: str, entries: list[dict[str, Any]], fmt: str) -> None:
        with open(path, "w", encoding="utf-8") as f:
            f.write(self._export_content(entries, fmt))

    # -------------------------------------------------------------------------

    def _toggle_hex_view(self) -> None:
        visible = not self._mapped_view.is_hex_visible()
        self._mapped_view.set_hex_visible(visible)
        self._hex_toggle_btn.setText(
            translate("ProtobufTreeWidget", "Hide Hex")
            if visible
            else translate("ProtobufTreeWidget", "Show Hex")
        )

    def _populate(self, entries: list[dict[str, Any]], parent: QStandardItem) -> None:
        for entry in entries:
            field = entry.get("field", "?")
            wire_type = entry.get("wire_type", "?")
            val = entry.get("value")
            interpretations = entry.get("interpretations", [])

            # Primary value display
            raw_bytes = entry.get("raw")  # full payload; only set for length-delimited entries
            label: str | Gen
            if isinstance(val, dict):
                vtype = val.get("type")
                if vtype == "message":
                    label = Gen(
                        QT_TRANSLATE_NOOP("GeneratedView", "{{ {count} field(s) }}"),
                        count=len(val.get("entries", [])),
                    )
                    full_text = label.pair()[1]
                elif vtype == "string":
                    # Escaped, so a control character (\n, \x0e, ...) in
                    # the text can't break or shift the row.
                    text = escape_control_chars(val.get("text", ""))
                    label = f'"{text}"'
                    full_text = text
                elif vtype == "candidates":
                    label = Gen(_CANDIDATES_LABEL, count=len(val.get("candidates", [])))
                    full_text = label.pair()[1]
                else:
                    label = f'<{val.get("hex_preview", "")}>'
                    # hex_preview is capped at 64 bytes by the parser — show the complete
                    # payload here instead of repeating that truncated preview.
                    full_text = raw_bytes.hex(" ") if raw_bytes else label
            else:
                label = str(val) if val is not None else ""
                full_text = label

            field_item = gen_item(
                Gen(QT_TRANSLATE_NOOP("GeneratedView", "field {number}"), number=field)
            )
            val_item = gen_item(label) if isinstance(label, Gen) else QStandardItem(label)
            wt_item = QStandardItem(wire_type)
            val_item.setData(raw_bytes, _RAW_ROLE)
            val_item.setData(full_text, _FULLTEXT_ROLE)
            field_item.setData(_EntryRef(entry), _ENTRY_ROLE)
            field_item.setData(_EntryRef(entry), _BYTE_RANGE_ROLE)
            for item in (field_item, val_item, wt_item):
                item.setEditable(False)
            parent.appendRow([field_item, val_item, wt_item])

            # Interpretations as dimmed child rows
            if interpretations:
                interp_font = field_item.font()
                interp_font.setPointSize(max(7, interp_font.pointSize() + _INTERP_FONT_SIZE_DELTA))
                for interp in interpretations:
                    # interp.label is the decoder's English label; descriptive
                    # labels are marked in protobuf_parser.INTERPRETATION_LABELS.
                    lbl_item = gen_item(
                        Gen("  {label}", label=Gen(interp.label))  # i18n: keep -- layout
                    )
                    lbl_item.setForeground(_GRAY)
                    lbl_item.setFont(interp_font)
                    lbl_item.setEditable(False)
                    v_item = QStandardItem(escape_control_chars(interp.value))
                    v_item.setForeground(_GRAY)
                    v_item.setFont(interp_font)
                    v_item.setEditable(False)
                    if interp.code == "raw_bytes" and raw_bytes:
                        # interp.value is the same 64-byte-capped preview as the field's
                        # own hex_preview — point the value box / Inspect BLOB at the
                        # full payload instead of repeating that truncated text.
                        v_item.setData(raw_bytes, _RAW_ROLE)
                        v_item.setData(raw_bytes.hex(" "), _FULLTEXT_ROLE)
                        value_range = entry.get("value_range")
                        if _valid_byte_range(value_range):
                            lbl_item.setData(value_range, _BYTE_RANGE_ROLE)
                    empty = QStandardItem("")
                    empty.setEditable(False)
                    field_item.appendRow([lbl_item, v_item, empty])

            # Recurse into nested messages
            if isinstance(val, dict) and val.get("type") == "message":
                self._populate(val.get("entries", []), field_item)
            elif isinstance(val, dict) and val.get("type") == "candidates":
                self._populate_candidates(val.get("candidates", []), entry, field_item)

    def _populate_candidates(
        self, candidates: list[dict[str, Any]], entry: dict[str, Any], parent: QStandardItem
    ) -> None:
        """One collapsible row per reading of an ambiguous payload, styled
        alike: "as message" with the nested fields below it, "as string"
        with the text below it. Both point at the field's payload bytes."""
        raw_bytes = entry.get("raw")
        value_range = entry.get("value_range")
        for candidate in candidates:
            kind = candidate.get("type", "")
            key_item = gen_item(
                Gen("  {label}", label=Gen(_CANDIDATE_LABELS.get(kind, kind)))  # i18n: keep -- layout
            )
            if kind == "message":
                summary = Gen(
                    QT_TRANSLATE_NOOP("GeneratedView", "{{ {count} field(s) }}"),
                    count=len(candidate.get("entries", [])),
                )
            else:
                summary = Gen(
                    QT_TRANSLATE_NOOP("GeneratedView", "{count} character(s)"),
                    count=len(candidate.get("text", "")),
                )
            val_item = gen_item(summary)
            val_item.setData(summary.pair()[1], _FULLTEXT_ROLE)
            val_item.setData(raw_bytes, _RAW_ROLE)
            if _valid_byte_range(value_range):
                key_item.setData(value_range, _BYTE_RANGE_ROLE)
            empty = QStandardItem("")
            for item in (key_item, val_item, empty):
                item.setEditable(False)
            parent.appendRow([key_item, val_item, empty])
            if kind == "message":
                self._populate(candidate.get("entries", []), key_item)
            else:
                text = escape_control_chars(candidate.get("text", ""))
                text_key = gen_item(
                    Gen("  {label}", label=Gen(  # i18n: keep -- layout
                        QT_TRANSLATE_NOOP("GeneratedView", "string (UTF-8)")
                    ))
                )
                text_item = QStandardItem(f'"{text}"')
                text_item.setData(text, _FULLTEXT_ROLE)
                text_item.setData(raw_bytes, _RAW_ROLE)
                if _valid_byte_range(value_range):
                    text_key.setData(value_range, _BYTE_RANGE_ROLE)
                text_empty = QStandardItem("")
                for item in (text_key, text_item, text_empty):
                    item.setEditable(False)
                key_item.appendRow([text_key, text_item, text_empty])

    def _tree_expand_all(self) -> None:
        self._tree.expandAll()

    def _tree_collapse_all(self) -> None:
        self._tree.collapseAll()

    def _apply_filter(self, text: str) -> None:
        """Show/hide rows whose field name or value contains the search text."""
        self._filter_items(self._model.invisibleRootItem(), text.lower())

    def _filter_items(self, parent: QStandardItem, text: str) -> bool:
        any_visible = False
        for row in range(parent.rowCount()):
            key_item = parent.child(row, 0)
            val_item = parent.child(row, 1)
            if key_item is None:
                continue
            child_visible = self._filter_items(key_item, text)
            # Match against the full (untruncated) value where available, so a search
            # can find text even in a value the tree cell itself shows truncated.
            val_text = self._item_search_text(val_item) if val_item else ""
            key_match = not text or text in key_item.text().lower()
            val_match = text in val_text.lower()
            visible = key_match or val_match or child_visible
            self._tree.setRowHidden(
                row,
                self._model.indexFromItem(parent),
                not visible,
            )
            any_visible = any_visible or visible
        return any_visible

    def _show_export_menu(self) -> None:
        menu = QMenu(self)
        export_text = menu.addAction(translate("ProtobufTreeWidget", "Export All as Text…"))
        export_json = menu.addAction(translate("ProtobufTreeWidget", "Export All as JSON…"))
        action = menu.exec(self._export_btn.mapToGlobal(self._export_btn.rect().bottomLeft()))
        entries = self._top_entries()
        if action == export_text:
            self._export_entries(entries, "text", f"{self._EXPORT_STEM}.txt")
        elif action == export_json:
            self._export_entries(entries, "json", f"{self._EXPORT_STEM}.json")

    def _export_entries(self, entries: list[dict[str, Any]], fmt: str, default_name: str) -> None:
        name_filter = "JSON (*.json)" if fmt == "json" else "Text (*.txt)"
        path, _ = QFileDialog.getSaveFileName(
            self, self._export_title(), default_name, name_filter
        )
        if not path:
            return
        self._write_export(path, entries, fmt)

    def _export_title(self) -> str:
        return translate("ProtobufTreeWidget", "Export Protobuf")

    def _current_row_items(self) -> tuple[QStandardItem, QStandardItem] | None:
        index = self._tree.currentIndex()
        if not index.isValid():
            return None
        row, parent_index = index.row(), index.parent()
        key_item = self._model.itemFromIndex(self._model.index(row, 0, parent_index))
        val_item = self._model.itemFromIndex(self._model.index(row, 1, parent_index))
        if key_item is None or val_item is None:
            return None
        return key_item, val_item

    def _cell_copy_text(self, index: QModelIndex) -> str:
        """What copying a cell gives (Ctrl+C, Copy key / Copy value): the
        English original of Crush's own words, a value complete (a cell
        shows a payload's first bytes), else the cell's text."""
        item = self._model.itemFromIndex(index)
        if item is None:
            return ""
        original = item.data(EXPORT_TEXT_ROLE)
        if original is not None:
            return str(original)
        if index.column() == 1:
            return self._item_full_text(item)
        return cell_copy_text(self._model, index)

    def _update_value_field(self) -> None:
        items = self._current_row_items()
        if items is None:
            self._value_field.clear()
            return
        _, val_item = items
        show_value(self._value_field, self._item_full_text(val_item))

    def _on_context_menu(self, pos: object) -> None:
        index = self._tree.indexAt(pos)
        if not index.isValid():
            return
        self._tree.setCurrentIndex(index)
        items = self._current_row_items()
        if items is None:
            return
        key_item, val_item = items
        # Copy and export file names use the English originals of Crush's
        # own words ("field 7", "{ 3 field(s) }") -- what Ctrl+C copies too.
        key = self._cell_copy_text(index.siblingAtColumn(0))
        value = self._cell_copy_text(index.siblingAtColumn(1))
        raw_bytes = self._item_raw(val_item)
        subtree_ref = key_item.data(_ENTRY_ROLE)  # None for interpretation hint rows
        subtree_entry = subtree_ref.entry if isinstance(subtree_ref, _EntryRef) else None

        menu = QMenu(self)
        inspect_action = menu.addAction(translate("ProtobufTreeWidget", "Inspect BLOB…"))
        inspect_action.setEnabled(bool(raw_bytes))
        menu.addSeparator()
        copy_key = menu.addAction(translate("ProtobufTreeWidget", "Copy key"))
        copy_value = menu.addAction(translate("ProtobufTreeWidget", "Copy value"))
        copy_pair = menu.addAction(translate("ProtobufTreeWidget", "Copy key = value"))
        menu.addSeparator()
        export_text = menu.addAction(translate("ProtobufTreeWidget", "Export Subtree as Text…"))
        export_text.setEnabled(subtree_entry is not None)
        export_json = menu.addAction(translate("ProtobufTreeWidget", "Export Subtree as JSON…"))
        export_json.setEnabled(subtree_entry is not None)
        action = menu.exec(self._tree.viewport().mapToGlobal(pos))
        if action == inspect_action:
            from crush.viewers.table_viewer import BlobInspector
            field_path = _index_path(index)
            BlobInspector(
                raw_bytes, self,
                artifact_path=self._VIRTUAL_PREFIX + "/".join(field_path),
                provenance={
                    "Source field": " / ".join(field_path),
                    "Inspected bytes": translate(
                        "ProtobufTreeWidget", "the field's payload bytes"
                    ),
                },
            ).show()
        elif action == copy_key:
            QApplication.clipboard().setText(key)
        elif action == copy_value:
            QApplication.clipboard().setText(value)
        elif action == copy_pair:
            QApplication.clipboard().setText(f"{key} = {value}")
        elif action == export_text:
            self._export_entries([subtree_entry], "text", f"{key.replace(' ', '_')}.txt")
        elif action == export_json:
            self._export_entries([subtree_entry], "json", f"{key.replace(' ', '_')}.json")
