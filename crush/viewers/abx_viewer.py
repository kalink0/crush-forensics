# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""ABX viewer — split pane showing the parsed tree and reconstructed XML.

The left pane reuses the standard TreeViewer for the nested dict structure.
The right pane shows the reconstructed human-readable XML for copy/reference.
The data dict passed in has the shape:

    {
        "tree":    { ... },   # nested dict for TreeViewer
        "xml_str": "...",     # reconstructed XML string
        "raw":     b"...",    # the file's bytes, for the tree's Show Hex pane
        "ranges":  { ... },   # tree path -> its bytes (TreeViewer byte_ranges_by_path)
    }
"""
from __future__ import annotations

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QLabel,
    QSplitter,
    QVBoxLayout,
    QWidget,
)

from crush.viewers.text_viewer import TextView
from crush.viewers.tree_viewer import TreeViewer
from crush.ui.i18n import translate


class AbxViewer(QWidget):
    """Split-pane viewer for Android Binary XML (ABX) files."""

    # Bytes from a widget inside this viewer (a nested table, the BLOB
    # Inspector, ...) to open as a new tab -- see crush/viewers/open_bytes.py.
    open_bytes_with_format_requested = Signal(bytes, str, object, dict)

    def __init__(self, data: dict, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._build_ui(data)

    def _build_ui(self, data: dict) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)

        splitter = QSplitter(Qt.Orientation.Horizontal)

        # Left: tree view of parsed structure
        left = QWidget()
        left_layout = QVBoxLayout(left)
        left_layout.setContentsMargins(0, 0, 0, 0)
        left_layout.setSpacing(0)

        left_header = QLabel(translate("AbxViewer", "  Parsed structure"))
        left_header.setFixedHeight(28)
        left_header.setStyleSheet(
            "background: palette(mid); color: palette(text); font-size: 11px;"
        )
        left_layout.addWidget(left_header)

        # With the file's bytes, the tree has a Show Hex pane: each row
        # highlights the bytes it was decoded from (abx_parser._byte_ranges).
        tree_widget = TreeViewer(
            data.get("tree", {}),
            self,
            raw=data.get("raw"),
            byte_ranges_by_path=data.get("ranges") or {},
        )
        self._tree = tree_widget
        left_layout.addWidget(tree_widget)
        splitter.addWidget(left)

        # Right: reconstructed XML
        right = QWidget()
        right_layout = QVBoxLayout(right)
        right_layout.setContentsMargins(0, 0, 0, 0)
        right_layout.setSpacing(0)

        right_header = QLabel(translate("AbxViewer", "  Reconstructed XML"))
        right_header.setFixedHeight(28)
        right_header.setStyleSheet(
            "background: palette(mid); color: palette(text); font-size: 11px;"
        )
        right_layout.addWidget(right_header)

        # TextView brings its own XML syntax highlighting (auto-detected from
        # the leading "<?xml") plus a Ctrl+F search bar with regex/case
        # options and hit navigation — no need to duplicate either here.
        # Its toolbar's Wrap lines checkbox wraps long attribute values, so
        # the narrow split pane needs no horizontal scrolling.
        xml_view = TextView(data.get("xml_str", ""), right)
        right_layout.addWidget(xml_view)

        splitter.addWidget(right)
        splitter.setSizes([400, 400])

        layout.addWidget(splitter)
