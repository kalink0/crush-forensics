# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Properties panel — right dock, shows file metadata for the selected artifact."""
from __future__ import annotations

import html
from collections.abc import Callable
from typing import Any

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QFormLayout,
    QHBoxLayout,
    QLabel,
    QMenu,
    QPushButton,
    QScrollArea,
    QVBoxLayout,
    QWidget,
)

from crush.core.stored_times import (
    ACCESSED,
    BACKUP,
    BIRTH,
    CHANGED,
    EXTRA_KINDS,
    KINDS,
    MODIFIED,
    StoredTime,
)
from crush.core.hashing import ALGORITHMS, DISPLAY_NAMES
from crush.core.ios_containers import read_identifier
from crush.core.ts_decode import unix_to_utc
from crush.core.vfs import VFS, ITunesBackupVFS, VFSNode
from crush.core.issues import CatalogText, ParseIssue, render_value
from crush.ui import open_url
from crush.ui.fonts import MONOSPACE_CSS
from crush.ui.hash_dialog import add_hash_actions, content_note
from crush.ui.wheel_scroll import install_horizontal_wheel_scroll
from crush.ui.i18n import translate
from crush.ui.knowledge_toggle import follow_knowledge_original, knowledge_original_checkbox
from crush.ui.plain_text import BreakAnywhereLabel, plain_label

_SELECTABLE = (
    Qt.TextInteractionFlag.TextSelectableByMouse
    | Qt.TextInteractionFlag.TextSelectableByKeyboard
)


def _header_label(text: str) -> QLabel:
    label = plain_label(text, break_anywhere=True)
    font = label.font()
    font.setBold(True)
    label.setFont(font)
    return label


class PropertiesPanel(QScrollArea):
    # (node, vfs) — emitted when the user clicks "Open Format Info…"; the
    # panel itself has no format knowledge base access, that's up to whoever
    # connects this (see MainWindow._show_format_info, which also already
    # handles the "no format identified" case gracefully).
    format_info_requested = Signal(object, object)
    # (node, vfs, algorithms) -- "Compute Hash…"; MainWindow runs it.
    hash_requested = Signal(object, object, object)

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWidgetResizable(True)
        self._container = QWidget()
        self._layout = QFormLayout(self._container)
        self._layout.setContentsMargins(8, 8, 8, 8)
        self._layout.setSpacing(4)
        # Narrow panel: a field goes under its label instead of beside it,
        # and long values wrap (BreakAnywhereLabel), so the panel fits its
        # width rather than scrolling sideways.
        self._layout.setRowWrapPolicy(QFormLayout.RowWrapPolicy.WrapLongRows)
        self._layout.setFieldGrowthPolicy(QFormLayout.FieldGrowthPolicy.AllNonFixedFieldsGrow)
        self._button_row: QHBoxLayout | None = None
        self.setWidget(self._container)
        install_horizontal_wheel_scroll(self, smooth_item_scroll=False)
        self._current_node: VFSNode | None = None
        self._current_vfs: VFS | None = None
        self._current_metadata: dict[str, Any] = {}
        # (vfs, node) -> algorithm -> every value computed (see HashStore.get)
        self._hash_lookup: Callable[[VFS, VFSNode], dict[str, list[bytes]]] | None = None

    def set_hash_lookup(
        self, lookup: Callable[[VFS, VFSNode], dict[str, list[bytes]]] | None,
    ) -> None:
        """Where the computed hashes of the shown entry come from."""
        self._hash_lookup = lookup

    def refresh_hashes(self) -> None:
        """Show the entry again, with hashes computed since it was shown."""
        if self._current_node is not None and self._current_vfs is not None:
            self.update_properties(self._current_node, self._current_metadata, self._current_vfs)

    def resizeEvent(self, event) -> None:  # type: ignore[override]
        super().resizeEvent(event)
        self._fit_buttons()

    def _fit_buttons(self) -> None:
        """Stack the buttons when the panel is too narrow for them side
        by side."""
        row = self._button_row
        if row is None:
            return
        wide = sum(
            row.itemAt(i).widget().sizeHint().width()
            for i in range(row.count()) if row.itemAt(i).widget() is not None
        ) + row.spacing() * max(row.count() - 2, 0)
        margins = self._layout.contentsMargins()
        room = self.viewport().width() - margins.left() - margins.right()
        direction = (
            QHBoxLayout.Direction.LeftToRight if wide <= room
            else QHBoxLayout.Direction.TopToBottom
        )
        if row.direction() != direction:
            row.setDirection(direction)

    def clear(self) -> None:
        self._button_row = None
        while self._layout.rowCount():
            self._layout.removeRow(0)

    def update_properties(
        self, node: VFSNode, metadata: dict[str, Any], vfs: VFS | None = None,
    ) -> None:
        """Repopulate the panel with metadata for the given node.

        *vfs*, when supplied alongside a format having actually been
        identified (metadata contains "Format"), enables an "Open Format
        Info…" button that re-identifies the format and opens the full
        reference dialog (all known links, not just one).
        """
        self.clear()
        self._current_node = node
        self._current_vfs = vfs
        self._current_metadata = metadata

        # File name as header
        self._layout.addRow(_header_label(node.name))

        # Path (may be long — allow wrapping)
        path_label = plain_label(node.path, break_anywhere=True)
        self._layout.addRow(translate("PropertiesPanel", "Path:"), path_label)

        # iTunes backups store files flat under a fileID (SHA1) sharded
        # directory layout; the tree above shows the resolved domain/
        # relativePath, but the original on-disk name is forensically
        # relevant too. Also for a backup inside another source (a UFD's dump).
        inner_vfs, inner_node = vfs.delegate(node) if vfs is not None else (None, node)
        if isinstance(inner_vfs, ITunesBackupVFS):
            original = inner_vfs.original_backup_path(inner_node)
            if original is not None:
                orig_label = plain_label(original, break_anywhere=True)
                self._layout.addRow(translate("PropertiesPanel", "Backup File ID:"), orig_label)

        # An iOS container folder (GUID-named): its owner's identifier from
        # the metadata plist, or why the plist gives none.
        if vfs is not None:
            container = read_identifier(node, vfs)
            if container is not None:
                id_label = plain_label(render_value(container, localized=True), break_anywhere=True)
                self._layout.addRow(
                    translate("PropertiesPanel", "Container Identifier:"), id_label
                )

        # Fixed position (not after the parser metadata, whose length varies).
        # Format Info only once a format was actually identified; Compute
        # Hash for every entry.
        if vfs is not None:
            buttons = QWidget()
            row = QHBoxLayout(buttons)
            row.setContentsMargins(0, 0, 0, 0)
            if "Format" in metadata:
                info_btn = QPushButton(translate("PropertiesPanel", "Open Format Info…"))
                info_btn.clicked.connect(
                    lambda: self.format_info_requested.emit(self._current_node, self._current_vfs)
                )
                row.addWidget(info_btn)
            hash_btn = QPushButton(translate("PropertiesPanel", "Compute Hash…"))
            hash_menu = QMenu(hash_btn)
            for action, algorithms in add_hash_actions(hash_menu).items():
                action.triggered.connect(
                    lambda _=False, algs=algorithms: self.hash_requested.emit(
                        self._current_node, self._current_vfs, algs
                    )
                )
            hash_btn.setMenu(hash_menu)
            row.addWidget(hash_btn)
            row.addStretch(1)
            self._button_row = row
            self._layout.addRow(buttons)
            self._fit_buttons()
            self._add_computed_hashes(vfs, node)

        # Timestamps (MACB) — always show all four, mark unavailable ones clearly
        stored = vfs.stored_times(node) if vfs is not None else node.stored_times
        not_read = stored if isinstance(stored, ParseIssue) else None
        if not_read is not None:
            stored = node.stored_times
        if stored:
            self._add_stored_times(stored)
            if not_read is not None:
                self._add_note(render_value(not_read, localized=True))
        else:
            # The label names the kind only; the value says its zone, as
            # for stored times (_add_stored_times).
            self._add_timestamp(translate("PropertiesPanel", "Modified"), node.modified)
            self._add_timestamp(translate("PropertiesPanel", "Accessed"), node.accessed)
            self._add_timestamp(translate("PropertiesPanel", "Changed"), node.changed)
            self._add_timestamp(translate("PropertiesPanel", "Birth"), node.birth)

            has_modified = node.modified is not None
            has_others = any(t is not None for t in (node.accessed, node.changed, node.birth))
            if has_modified and not has_others:
                self._add_note(translate(
                    "PropertiesPanel",
                    "Only the modification time is read from this source. "
                    "Accessed, Changed, and Birth are not available.",
                ))

        # Parser-supplied metadata: the key is an English label (marked in
        # crush.core.metadata_labels), a value may be a ParseIssue or a
        # CatalogText -- both are shown in the UI language.
        toggle_added = False
        for key, val in metadata.items():
            lbl = plain_label(render_value(val, localized=True), break_anywhere=True)
            shown_key = translate("MetadataLabel", key)  # i18n: keep -- marked in metadata_labels
            self._layout.addRow(
                translate("PropertiesPanel", "{key}:").format(key=shown_key), lbl
            )
            if isinstance(val, CatalogText) and val.knowledge:
                self._follow(lbl, val)
                if not toggle_added:
                    toggle_added = self._add_knowledge_toggle()

    def show_analyzer_result(
        self,
        result: dict[str, Any],
        title: str | None = None,
        relevance: CatalogText | str | None = None,
    ) -> None:
        """Populates the panel with a crush-analyze contract v1 result's
        own analyzer/run metadata instead of file metadata.

        An analyzer result has no single owning VFSNode — its source was a
        temp extraction, already deleted by the time the tab is shown — so
        update_properties() doesn't apply here. Provenance (what ran, when,
        against what input, with which tool version) is the forensically
        relevant analogue: the same kind of question the timestamps/format
        info above answer for an ordinary file, answered for an analysis
        run instead -- including which underlying parser this result is
        actually based on: a "Source" link pinned to the exact upstream
        commit crush-analyze's vendored copy was fetched from (contract
        v1's `analyzer.source`). And which evidence this result is based
        on: every file that matched the module's own declared paths glob
        (`run.source_files`).

        *title* is the display name the caller already resolved for the tab
        (curated modules go through MainWindow's own
        _ANALYZER_MODULE_DISPLAY_NAMES override, e.g. "Installed
        Applications" instead of the contract's raw LEAPP-internal
        "Application State") -- passed in so the header matches the tab
        instead of re-deriving a possibly different name from the contract
        directly. Falls back to the contract's own name/id when the caller
        has none (e.g. a bare result with no tab context).

        *relevance* is Crush's own curated "what does this result actually
        tell you" text (MainWindow's `_ANALYZER_MODULE_FORENSIC_RELEVANCE`)
        -- the analyzer-module analogue of formats.db's hand-written
        forensic_relevance field, not something read from crush-analyze's
        own manifest. `None` for any module without a curated entry yet --
        omitted rather than shown empty.
        """
        self.clear()
        self._current_node = None
        self._current_vfs = None

        analyzer = result.get("analyzer", {})
        run = result.get("run", {})

        name = title or analyzer.get(
            "name", analyzer.get("id", translate("PropertiesPanel", "Analyzer result"))
        )
        self._layout.addRow(_header_label(str(name)))

        if relevance:
            relevance_lbl = plain_label(render_value(relevance, localized=True), break_anywhere=True)
            self._layout.addRow(relevance_lbl)
            if isinstance(relevance, CatalogText) and relevance.knowledge:
                self._follow(relevance_lbl, relevance)
                self._add_knowledge_toggle()

        def _row(label: str, value: object) -> None:
            lbl = plain_label(str(value) if value not in (None, "") else "—", break_anywhere=True)
            self._layout.addRow(translate("PropertiesPanel", "{label}:").format(label=label), lbl)

        _row(translate("PropertiesPanel", "Module ID"), analyzer.get("id"))
        tool = f"{analyzer.get('tool', 'crush-analyze')} {analyzer.get('tool_version', '')}".strip()
        _row(translate("PropertiesPanel", "Tool"), tool)
        _row(translate("PropertiesPanel", "Module version"), analyzer.get("module_version"))

        # Which underlying parser this result is based on -- a curated
        # module's *own* version (module_version, above) is LEAPP's own
        # declared last-update date, not the same thing as which upstream
        # commit crush-analyze's vendored copy was fetched from. `source` is
        # None for the stub module (no commit to pin to).
        source = analyzer.get("source")
        if source:
            parser_file = source.get("path", "").rsplit("/", 1)[-1] or source.get("path")
            _row(translate("PropertiesPanel", "Parser file"), parser_file)
            repo_name = source.get("repo", "").rstrip("/").rsplit("/", 1)[-1]
            commit = source.get("commit", "")
            link_text = f"{repo_name} @ {commit[:8]}" if commit else repo_name
            # Rich text for the link, so the values going into it are escaped:
            # the label shows them as they are in the result.
            url = html.escape(str(source.get("url", "")), quote=True)
            link = QLabel(
                f'<a href="{url}">{html.escape(link_text, quote=True)}</a>'  # i18n: keep -- markup only
            )
            link.setTextFormat(Qt.TextFormat.RichText)
            link.linkActivated.connect(open_url)
            link.setTextInteractionFlags(Qt.TextInteractionFlag.TextBrowserInteraction)
            if commit:
                link.setToolTip(commit)
            self._layout.addRow(translate("PropertiesPanel", "Source:"), link)

        _row(translate("PropertiesPanel", "Input path"), run.get("input_path"))

        # Every file (relative to input_path) that matched the module's own
        # declared paths glob -- what the data in this result is actually
        # based on, the data-side analogue of the Source link above (which
        # answers the same question for the code). Missing on an older
        # crush-analyze result (added after this field existed) -> no row,
        # not a misleading empty one. Plain text, not rich text: these are
        # real filenames out of the analyzed evidence, not something Crush
        # itself controls -- must never be interpreted as HTML.
        source_files = run.get("source_files") or []
        if source_files:
            files_lbl = BreakAnywhereLabel("\n".join(str(f) for f in source_files))
            files_lbl.setTextFormat(Qt.TextFormat.PlainText)
            files_lbl.setWordWrap(True)
            files_lbl.setTextInteractionFlags(_SELECTABLE)
            self._layout.addRow(
                translate("PropertiesPanel", "Source files ({source_files_count}):").format(
                    source_files_count=len(source_files)
                ),
                files_lbl,
            )

        _row(translate("PropertiesPanel", "Started at"), run.get("started_at"))
        _row(
            translate("PropertiesPanel", "Duration"),
            f"{run.get('duration_ms', 0):,} ms",  # i18n: keep -- number + unit
        )

        status = result.get("status", "ok")
        status_lbl = QLabel(str(status))
        status_lbl.setTextFormat(Qt.TextFormat.PlainText)
        status_lbl.setTextInteractionFlags(_SELECTABLE)
        if status == "error":
            status_lbl.setStyleSheet("color: #b02a37; font-weight: bold;")
        elif status == "partial":
            status_lbl.setStyleSheet("color: #997404; font-weight: bold;")
        self._layout.addRow(translate("PropertiesPanel", "Status:"), status_lbl)

        warnings = result.get("warnings", [])
        if warnings:
            _row(translate("PropertiesPanel", "Warnings"), str(len(warnings)))

    def _add_computed_hashes(self, vfs: VFS, node: VFSNode) -> None:
        """One row per algorithm computed for the entry in this window; a
        second value (the content read differed) is shown, not dropped."""
        if self._hash_lookup is None or node.is_dir:
            return
        computed = self._hash_lookup(vfs, node)
        if not computed:
            return
        differs = False
        for alg in ALGORITHMS:
            values = computed.get(alg)
            if not values:
                continue
            differs = differs or len(values) > 1
            lbl = BreakAnywhereLabel("\n".join(v.hex() for v in values))
            lbl.setTextFormat(Qt.TextFormat.PlainText)
            lbl.setWordWrap(True)
            lbl.setTextInteractionFlags(_SELECTABLE)
            lbl.setStyleSheet(f"font-family: {MONOSPACE_CSS};")
            self._layout.addRow(
                translate("PropertiesPanel", "{algorithm} (computed):").format(
                    algorithm=DISPLAY_NAMES[alg]
                ),
                lbl,
            )
        if differs:
            warn = QLabel(translate(
                "PropertiesPanel",
                "Different values were computed for this entry: its content as read "
                "changed between computations.",
            ))
            warn.setTextFormat(Qt.TextFormat.PlainText)
            warn.setWordWrap(True)
            warn.setStyleSheet("color: #b02a37; font-weight: bold;")
            self._layout.addRow(warn)
        self._add_note(content_note())

    def _follow(self, label: QLabel, text: CatalogText) -> None:
        follow_knowledge_original(label, lambda: label.setText(text.localized()))

    def _add_knowledge_toggle(self) -> bool:
        box = knowledge_original_checkbox(self._container)
        if box is None:
            return False
        self._layout.addRow(box)
        return True

    def _add_note(self, text: str) -> None:
        note = QLabel(text)
        note.setTextFormat(Qt.TextFormat.PlainText)
        note.setWordWrap(True)
        note.setTextInteractionFlags(_SELECTABLE)
        note.setStyleSheet("color: gray; font-size: 10px; font-style: italic;")
        self._layout.addRow(note)

    def _add_stored_times(self, times: list[StoredTime]) -> None:
        """Each timestamp as the source stores it, grouped by kind: one row
        per kind, holding every stored value of it in stored order. A value
        says its zone (UTC, or a reading as stored with no time zone); below
        it, where it is stored and what else to know about it."""
        names = {
            MODIFIED: translate("PropertiesPanel", "Modified"),
            ACCESSED: translate("PropertiesPanel", "Accessed"),
            CHANGED: translate("PropertiesPanel", "Changed"),
            BIRTH: translate("PropertiesPanel", "Birth"),
            BACKUP: translate("PropertiesPanel", "Backup"),
        }
        # The four MACB rows always; a kind only some sources store, where stored
        extra = [k for k in EXTRA_KINDS if any(t.kind == k for t in times)]
        for kind in (*KINDS, *extra):
            rows = [t for t in times if t.kind == kind]
            if not rows:
                self._add_timestamp(names[kind], None)
                continue
            box = QWidget()
            column = QVBoxLayout(box)
            column.setContentsMargins(0, 0, 0, 0)
            column.setSpacing(0)
            for i, t in enumerate(rows):
                if i:
                    column.addSpacing(6)
                if t.utc is not None:
                    ts = unix_to_utc(t.utc)
                    value = (
                        ts.strftime("%Y-%m-%d %H:%M:%S UTC") if ts is not None
                        else translate("PropertiesPanel", "{value} (out of range)").format(
                            value=t.utc)
                    )
                elif t.reading:
                    value = translate(
                        "PropertiesPanel", "{reading} (as stored, no time zone)"
                    ).format(reading=t.reading)
                else:
                    value = "—"
                column.addWidget(self._time_label(value))
                column.addWidget(self._time_label(
                    render_value(t.source, localized=True), "color: gray; font-size: 10px;",
                ))
                if t.note is not None:
                    column.addWidget(self._time_label(
                        render_value(t.note, localized=True),
                        "color: gray; font-size: 10px; font-style: italic;",
                    ))
            self._layout.addRow(
                translate("PropertiesPanel", "{label}:").format(label=names[kind]), box
            )

    @staticmethod
    def _time_label(text: str, style: str = "") -> QLabel:
        lbl = BreakAnywhereLabel(text)
        lbl.setTextFormat(Qt.TextFormat.PlainText)
        lbl.setWordWrap(True)
        lbl.setTextInteractionFlags(_SELECTABLE)
        if style:
            lbl.setStyleSheet(style)
        return lbl

    def _add_timestamp(self, label: str, ts_value: float | None) -> None:
        """One instant, or "—" when the source gives none (None; 0.0 is
        1970-01-01 00:00:00 UTC like any other value)."""
        if ts_value is not None:
            ts = unix_to_utc(ts_value)
            if ts is None:
                text = translate("PropertiesPanel", "{value} (out of range)").format(
                    value=ts_value
                )
            else:
                text = ts.strftime("%Y-%m-%d %H:%M:%S UTC")
        else:
            text = "—"
        lbl = BreakAnywhereLabel(text)
        lbl.setTextInteractionFlags(_SELECTABLE)
        if ts_value is None:
            lbl.setStyleSheet("color: gray;")
        self._layout.addRow(translate("PropertiesPanel", "{label}:").format(label=label), lbl)
