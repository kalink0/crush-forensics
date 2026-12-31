# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Table viewer — displays SQLite tables as a sortable, searchable grid."""
from __future__ import annotations

from collections.abc import Callable
from typing import Any, NamedTuple

import bisect
import html
import logging
import re
import sqlite3
import zlib
from contextlib import contextmanager
import struct
import time
from collections import Counter
from pathlib import Path

from PySide6.QtCore import (
    QT_TRANSLATE_NOOP,
    QAbstractTableModel,
    QModelIndex,
    QObject,
    QRegularExpression,
    QSortFilterProxyModel,
    QStringListModel,
    Qt,
    QTimer,
    Signal,
)
from PySide6.QtGui import (
    QColor,
    QFont,
    QKeyEvent,
    QKeySequence,
    QStandardItem,
    QStandardItemModel,
    QSyntaxHighlighter,
    QTextCharFormat,
    QTextCursor,
)
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QCompleter,
    QDialog,
    QFileDialog,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMenu,
    QPushButton,
    QPlainTextEdit,
    QSizePolicy,
    QSpinBox,
    QSplitter,
    QTableView,
    QTreeView,
    QVBoxLayout,
    QWidget,
)

from crush.core import tempdir
from crush.core.byte_strings import DEFAULT_MIN_CHARS
from crush.core.cell_locator import CellLocator
from crush.core.cell_values import DecodedValue, RenderedBytes
from crush.core.sql_ident import quote_ident
from crush.core.sqlite_freeblocks import scan_database_freeblocks
from crush.core.sqlite_freelist import (
    CarveTarget,
    candidate_tiers,
    carve_freelist_rows,
    carve_targets,
    cell_as_target,
    read_raw_page as _read_freelist_page,
    target_columns,
    unmatched_targets,
    walk_freelist_pages,
)
from crush.core.sqlite_journal import (
    JournalParseResult,
    build_journal_page_overlay,
    extract_journal_rows,
    parse_rollback_journal,
)
from crush.core.sqlite_structure import (
    StructureNode,
    build_page_detail_nodes,
    build_sqlite_structure_tree,
)
from crush.core.sqlite_rows import all_rows_reader
from crush.core.sqlite_states import StateCopy, StateEntry, list_states, write_state_copy
from crush.core.sqlite_strings import ATTRIBUTION_TYPE_BYTE, scan_sqlite_strings
from crush.core.sqlite_unallocated import scan_database_unallocated
from crush.core.sqlite_wal import (
    PAGE_EMPTY,
    PAGE_INDEX_NOT_TABLE,
    PAGE_TYPE_INDEX_INTERIOR,
    PAGE_TYPE_INDEX_LEAF,
    ListedCell,
    SqliteCellLocator,
    TableRecordLayout,
    build_page_table_map,
    build_wal_page_index,
    build_wal_page_overlay,
    classify_wal_frames,
    column_ranges_from_layout,
    decode_table_page,
    list_page_cells,
    page_accessors,
    page_tables_of_state,
    read_table_layouts,
    record_field_names,
    placement_issue,
    record_to_columns,
    row_ranges_from_layout,
    rows_not_mapped_issue,
    wal_frame_tables,
    wal_log_end,
)
from crush.core.ts_decode import TS_FORMATS as _TS_FORMATS
from crush.core.ts_decode import decode_cell as _decode_cell
from crush.core.ts_sql import SQL_UNSUPPORTED as _TS_SQL_UNSUPPORTED
from crush.core.ts_sql import sql_covers as _ts_sql_covers
from crush.core.ts_sql import sql_expression as _ts_sql_expression
from crush.core.ts_sql import sql_supported as _ts_sql_supported
from crush.core.work_priority import (
    acquire_foreground_io,
    foreground_io,
    release_foreground_io,
)
from crush.core.issues import ParseIssue, render_value
from crush.core.load_phase import LoadCancelled
from crush.ui.busy_dialog import busy_call, run_with_busy_dialog
from crush.ui.elided_label import ElidedLabel
from crush.ui.exact_copy import ExactPlainTextEdit, install_cell_copy
from crush.ui.wheel_scroll import install_horizontal_wheel_scroll
from crush.viewers.blob_inspector import BlobInspector
from crush.viewers import coredata_views as _cdv
from crush.viewers.open_bytes import request_open_bytes
from crush.viewers.hex_viewer import HexViewer
from crush.viewers.table_export import BASE64_SUFFIX, ExportResult, iter_value_rows, write_csv
from crush.viewers.table_export import Cell as _ExportCell
from crush.viewers.table_export import grid_texts as _grid_texts
from crush.ui.i18n import translate
from crush.ui.plain_text import PlainMessageBox, make_plain, plain_tooltip
from crush.viewers.generated_text import (
    EXPORT_TEXT_ROLE as _EXPORT_TEXT_ROLE,
    Gen as _Gen,
    Localized as _Localized,
    export_cell_text as _export_cell_text,
    export_header_text as _export_header_text,
    gen_item as _gen_item,
    gen_text as _gen_text,
    gens as _gens,
    set_headers as _set_headers,
)


_logger = logging.getLogger(__name__)

_MAX_COL_WIDTH = 400
_QUERY_ROW_LIMIT = 10_000
# Rows of a view the grid shows (a view is read here, not by the parser).
_VIEW_ROW_LIMIT = 10_000
_COLUMN_SIZE_SAMPLE = 250
_VIRTUAL_PATH_BAD_CHARS = re.compile(r"[\\/:\x00-\x1f]+")
# Characters no file name may hold on one of Windows, macOS, Linux.
_FILE_NAME_BAD_CHARS = re.compile(r'[\\/:*?"<>|\x00-\x1f]+')

# Custom role (distinct from the plain UserRole already used for the "Row"
# column's display index) storing a real table row's SQLite rowid, when
# known -- see _append_row()'s rowid param and the embedded Hex pane.
_ROWID_ROLE = Qt.ItemDataRole.UserRole + 1
# _STRUCTURE_FILE_KIND_ROLE / _STRUCTURE_BYTE_RANGE_ROLE: which file a row's
# bytes live in ("base"/"wal") and their range in it. Introduced for the File
# Structure tree, but also set on WAL Frames rows (_load_wal_frames()) --
# same need, a row with no rowid/table-name identity a CellLocator could
# resolve, just knowing its own exact bytes instead. See _sync_wal_hex_pane().
_STRUCTURE_FILE_KIND_ROLE = Qt.ItemDataRole.UserRole + 20
_STRUCTURE_BYTE_RANGE_ROLE = Qt.ItemDataRole.UserRole + 21
_STRUCTURE_HIGHLIGHT_RANGES_ROLE = Qt.ItemDataRole.UserRole + 22
# Set on a "Page N" item until its detail children (cells/columns/etc.) are
# actually built -- cleared once populated, so it doubles as the "already
# loaded?" check. See _populate_structure_page_if_needed().
_STRUCTURE_LAZY_PAGE_ROLE = Qt.ItemDataRole.UserRole + 23
# Finer-grained companions to _STRUCTURE_BYTE_RANGE_ROLE for a WAL-history
# row injected by _inject_wal_rows(): _STRUCTURE_BYTE_RANGE_ROLE alone only
# gets a coarse whole-frame range (enough for the Hex → Table reverse
# lookup to know which row a click landed in), but a click that lands on
# one specific COLUMN deserves that column's own exact bytes drawn on top,
# same as a real row's CellLocation.row_ranges/column_ranges. Row 0's item
# gets _WAL_ROW_RANGES_ROLE (list[tuple[int, int]], mirroring
# CellLocation.row_ranges) and _WAL_COLUMN_RANGES_ROLE (one entry per value
# column, each a list[tuple[int, int]] or None if unresolvable -- e.g. an
# overflow segment that itself later became WAL-resident and no longer
# matches the row's own home file). WAL Frames rows for a decoded record
# (_load_wal_frames()) carry _WAL_ROW_RANGES_ROLE too, for the same reason:
# several records share one frame.
_WAL_ROW_RANGES_ROLE = Qt.ItemDataRole.UserRole + 24
_WAL_COLUMN_RANGES_ROLE = Qt.ItemDataRole.UserRole + 25
# "Decode column as timestamp" on the QStandardItemModel path rewrites a cell's
# displayed text (and, for a cell that can't be decoded, its colour), so the
# as-stored text and the original foreground are kept here to restore exactly on
# "Clear timestamp format" -- the raw value itself is never touched.
_TS_ORIGINAL_TEXT_ROLE = Qt.ItemDataRole.UserRole + 26
_TS_ORIGINAL_FG_ROLE = Qt.ItemDataRole.UserRole + 27  # False = no foreground was set
_TS_UNDECODED_COLOR = QColor("#cc8800")
# A header's own tooltip (why a column is derived, what "Row" is), kept so the
# timestamp decoding's header tooltip can give way to it and restore it.
_HEADER_BASE_TIP_ROLE = Qt.ItemDataRole.UserRole + 29
# True on a cell whose text is its value although its stored bytes are in
# UserRole (a DecodedValue): Copy cell copies the text, not the bytes as hex.
_COPY_AS_TEXT_ROLE = Qt.ItemDataRole.UserRole + 30
# Values a generated view gets from crush.core at runtime (so they can't be
# marked where they're written). Marked here, translated by their English
# text via _gen_text(); anything not listed is shown as it is.
_GENERATED_VALUES = (
    # sqlite_wal frame status
    QT_TRANSLATE_NOOP("GeneratedView", "Active"),
    QT_TRANSLATE_NOOP("GeneratedView", "Superseded"),
    QT_TRANSLATE_NOOP("GeneratedView", "Uncommitted"),
    QT_TRANSLATE_NOOP("GeneratedView", "Invalid"),
    QT_TRANSLATE_NOOP("GeneratedView", "WAL slack"),
    # sqlite_journal row kind
    QT_TRANSLATE_NOOP("GeneratedView", "Live cell"),
    QT_TRANSLATE_NOOP("GeneratedView", "Index cell"),
    QT_TRANSLATE_NOOP("GeneratedView", "Freeblock (deleted)"),
    QT_TRANSLATE_NOOP("GeneratedView", "Unallocated slack"),
)


def _row_header_tooltip() -> str:
    return translate(
        "TableViewer",
        "Crush's number for this row in the order it was read (table) or "
        "returned (query) -- not stored in the file.",
    )


def _derived_header_tooltip(reason: object) -> str:
    return translate(
        "TableViewer", "Derived by Crush, not stored in the file: {reason}"
    ).format(reason=render_value(reason, localized=True))


def _ts_suffix(fmt: str) -> str:
    return next(s for key, _, s, _ in _TS_FORMATS if key == fmt)


def _ts_header_pair(
    base_english: str, base_display: str, fmt: str, decoded: int, failed: int
) -> tuple[str, str]:
    """(English original, display) header label for a column decoded as
    *fmt*. When nothing in the column decoded, say so in the header itself
    rather than showing a suffix that looks like a working decode."""
    suffix = _ts_suffix(fmt)
    if decoded == 0 and failed > 0:
        template = QT_TRANSLATE_NOOP("GeneratedView", "{base} [{suffix}: none decodable]")
        english = template.format(base=base_english, suffix=suffix)
        try:
            display = _gen_text(template).format(base=base_display, suffix=suffix)
        except (KeyError, IndexError, ValueError):
            display = english
        return english, display
    return f"{base_english} [{suffix}]", f"{base_display} [{suffix}]"


def _ts_header_tooltip(fmt: str, decoded: int, failed: int) -> str | None:
    if not failed:
        return None
    return translate(
        "TableViewer",
        "{failed:,} of {total:,} values could not be decoded as "
        "{format} and are shown as stored (orange) -- hover a cell for the reason.",
    ).format(failed=failed, total=decoded + failed, format=_ts_suffix(fmt))


def _ts_cell_tooltip(fmt: str, problem: object) -> str:
    # The problem can quote the cell's value: shown literally.
    return plain_tooltip(translate(
        "TableViewer", "Not decoded as {format}: {problem}. Shown as stored."
    ).format(format=_ts_suffix(fmt), problem=render_value(problem, localized=True)))


def _valid_structure_range(value: object) -> bool:
    return (
        isinstance(value, tuple)
        and len(value) == 2
        and isinstance(value[0], int)
        and isinstance(value[1], int)
        and value[0] <= value[1]
    )


def _page_file_location(
    page_num: int, page_size: int, wal_index: dict[int, tuple[int, bytes]]
) -> tuple[str, int]:
    """Which file *page_num* currently lives in ("base"/"wal") and that
    file's own absolute byte offset for it -- same small helper
    sqlite_structure.py's File Structure tab uses, duplicated rather than
    imported to avoid coupling two independent tabs' internals together."""
    if page_num in wal_index:
        return "wal", wal_index[page_num][0]
    return "base", (page_num - 1) * page_size


def _virtual_path_component(value: object, fallback: str) -> str:
    text = str(value or "").strip()
    text = _VIRTUAL_PATH_BAD_CHARS.sub("_", text)
    text = text.strip(" .")
    return text or fallback



class _CdCell(NamedTuple):
    """One cell of a Core Data store's table, for provenance and the Core
    Data cell actions. *entity*: the row's own entity (a record's concrete
    entity, a plain row's Z_ENT), None when not known. *derived*: the kind
    of a derived reading the grid shows (a decoded date, the entity name),
    None for the stored value itself."""

    table: str
    column: str | None
    raw: Any
    pk: Any
    rowid: Any
    entity: str | None
    derived: str | None


class _FullExport(NamedTuple):
    """What a CSV export reads every row of when the grid shows only the
    first ones: a table or view (*table*) or a query (*query*). *base_rows*:
    the grid's rows of it, before any it adds (WAL, pre-rollback state);
    *source_column*: whether the grid shows a source column."""

    table: str
    query: str
    base_rows: int
    source_column: bool


def _release_state_copy(holder: dict[str, Any]) -> None:
    """Close an earlier state's copy connection, then remove its folder
    (closed first: Windows doesn't remove an open file)."""
    conn, folder = holder.get("conn"), holder.get("dir")
    holder["conn"] = holder["dir"] = None
    if conn is not None:
        try:
            conn.close()
        except Exception:  # noqa: BLE001 -- the folder is removed either way
            _logger.debug("Closing a WAL state copy failed", exc_info=True)
    if folder is not None:
        tempdir.remove(folder)  # logs what it can't remove


def _rows_label(total: int) -> str:
    """"(1 row)" / "(12,345 rows)" for the row-count label."""
    return (
        translate("TableViewer", "({total:,} row)")
        if total == 1
        else translate("TableViewer", "({total:,} rows)")
    ).format(total=total)

class _QueryResultModel(QAbstractTableModel):
    """Virtual SQL result model that creates cell values only when requested."""

    def __init__(
        self,
        columns: list[str],
        rows: list[list[Any]],
        parent: QObject | None = None,
    ) -> None:
        super().__init__(parent)
        self._headers = ["Row"] + columns
        self._rows = rows
        self._ts_formats: dict[int, str] = {}
        # col -> (cells decoded, cells left as stored because they couldn't be)
        self._ts_stats: dict[int, tuple[int, int]] = {}

    def rowCount(self, parent: QModelIndex = QModelIndex()) -> int:
        return 0 if parent.isValid() else len(self._rows)

    def columnCount(self, parent: QModelIndex = QModelIndex()) -> int:
        return 0 if parent.isValid() else len(self._headers)

    def headerData(
        self,
        section: int,
        orientation: Qt.Orientation,
        role: int = Qt.ItemDataRole.DisplayRole,
    ) -> Any:
        if orientation != Qt.Orientation.Horizontal:
            return None
        if role not in (
            Qt.ItemDataRole.DisplayRole, Qt.ItemDataRole.ToolTipRole, _EXPORT_TEXT_ROLE
        ):
            return None
        header = self._headers[section]
        # Column 0 is Crush's "Row"; the others are the query's column names.
        english, display = (
            _Gen(QT_TRANSLATE_NOOP("GeneratedView", "Row")).pair()
            if section == 0
            else (header, header)
        )
        fmt = self._ts_formats.get(section)
        if fmt is not None:
            decoded, failed = self._ts_stats.get(section, (0, 0))
            if role == Qt.ItemDataRole.ToolTipRole:
                return _ts_header_tooltip(fmt, decoded, failed)
            english, display = _ts_header_pair(english, display, fmt, decoded, failed)
        elif role == Qt.ItemDataRole.ToolTipRole:
            return _row_header_tooltip() if section == 0 else None
        if role == _EXPORT_TEXT_ROLE:
            return english if english != display else None
        return display

    def data(self, index: QModelIndex, role: int = Qt.ItemDataRole.DisplayRole) -> Any:
        if not index.isValid():
            return None
        col = index.column()
        value: Any = index.row() + 1 if col == 0 else self._rows[index.row()][col - 1]

        if role == Qt.ItemDataRole.DisplayRole:
            if value is None:
                return ""
            fmt = self._ts_formats.get(col)
            if fmt is not None:
                decoded, _problem = _decode_cell(value, fmt)
                if decoded is not None:
                    return decoded
            if isinstance(value, (bytes, bytearray, memoryview)):
                return f"<BLOB {len(value):,} B>"
            return str(value)
        if role == Qt.ItemDataRole.UserRole:
            if isinstance(value, memoryview):
                return value.tobytes()
            if isinstance(value, bytearray):
                return bytes(value)
            return value
        if role == Qt.ItemDataRole.ForegroundRole:
            if value is None:
                return Qt.GlobalColor.gray
            fmt = self._ts_formats.get(col)
            if fmt is not None and _decode_cell(value, fmt)[1] is not None:
                return _TS_UNDECODED_COLOR
            if isinstance(value, (bytes, bytearray, memoryview)):
                return Qt.GlobalColor.blue
        if role == Qt.ItemDataRole.ToolTipRole:
            fmt = self._ts_formats.get(col)
            if fmt is not None:
                problem = _decode_cell(value, fmt)[1]
                if problem is not None:
                    return _ts_cell_tooltip(fmt, problem)
        return None

    def column_name(self, section: int) -> str:
        """The query's own name for column *section* (no format suffix)."""
        return self._headers[section]

    def column_values(self, section: int) -> list[Any]:
        """Column *section*'s values as the query returned them."""
        return [row[section - 1] for row in self._rows]

    def set_timestamp_format(self, col: int, fmt: str | None) -> None:
        if fmt is None:
            self._ts_formats.pop(col, None)
            self._ts_stats.pop(col, None)
        else:
            self._ts_formats[col] = fmt
            decoded = failed = 0
            for row in self._rows:
                text, problem = _decode_cell(row[col - 1], fmt)
                if text is not None:
                    decoded += 1
                elif problem is not None:
                    failed += 1
            self._ts_stats[col] = (decoded, failed)
        self.headerDataChanged.emit(Qt.Orientation.Horizontal, col, col)
        if self._rows:
            self.dataChanged.emit(
                self.index(0, col),
                self.index(len(self._rows) - 1, col),
                [
                    Qt.ItemDataRole.DisplayRole,
                    Qt.ItemDataRole.ForegroundRole,
                    Qt.ItemDataRole.ToolTipRole,
                ],
            )


_STRINGS_FILE_LABELS = {
    "base": QT_TRANSLATE_NOOP("GeneratedView", "db file"),
    "wal": QT_TRANSLATE_NOOP("GeneratedView", "-wal file"),
    "journal": QT_TRANSLATE_NOOP("GeneratedView", "-journal file"),
}
# Region kinds and page areas sqlite_strings reports (its own English words).
_STRINGS_REGION_WORDS = (
    QT_TRANSLATE_NOOP("GeneratedView", "table leaf"),
    QT_TRANSLATE_NOOP("GeneratedView", "table interior"),
    QT_TRANSLATE_NOOP("GeneratedView", "index leaf"),
    QT_TRANSLATE_NOOP("GeneratedView", "index interior"),
    QT_TRANSLATE_NOOP("GeneratedView", "overflow"),
    QT_TRANSLATE_NOOP("GeneratedView", "freelist trunk"),
    QT_TRANSLATE_NOOP("GeneratedView", "freelist leaf"),
    QT_TRANSLATE_NOOP("GeneratedView", "pointer map"),
    QT_TRANSLATE_NOOP("GeneratedView", "lock-byte page"),
    QT_TRANSLATE_NOOP("GeneratedView", "unattributed page"),
    QT_TRANSLATE_NOOP("GeneratedView", "partial page"),
    QT_TRANSLATE_NOOP("GeneratedView", "WAL header"),
    QT_TRANSLATE_NOOP("GeneratedView", "WAL frame header"),
    QT_TRANSLATE_NOOP("GeneratedView", "after last WAL frame"),
    QT_TRANSLATE_NOOP("GeneratedView", "journal header"),
    QT_TRANSLATE_NOOP("GeneratedView", "journal record page number"),
    QT_TRANSLATE_NOOP("GeneratedView", "journal record checksum"),
    QT_TRANSLATE_NOOP("GeneratedView", "after last journal record"),
    QT_TRANSLATE_NOOP("GeneratedView", "no structure read"),
    QT_TRANSLATE_NOOP("GeneratedView", "database header"),
    QT_TRANSLATE_NOOP("GeneratedView", "page header"),
    QT_TRANSLATE_NOOP("GeneratedView", "cell pointer array"),
    QT_TRANSLATE_NOOP("GeneratedView", "unallocated"),
    QT_TRANSLATE_NOOP("GeneratedView", "freeblock"),
    QT_TRANSLATE_NOOP("GeneratedView", "cell content area"),
    QT_TRANSLATE_NOOP("GeneratedView", "reserved bytes"),
    QT_TRANSLATE_NOOP("GeneratedView", "page body (header values inconsistent)"),
)


def _strings_region_pair(region: Any) -> tuple[str, str]:
    """One sqlite_strings Region as Crush's words, (English, display): the
    WAL frame / journal record it sits in, its kind (and whether only the
    page's type byte gave it), and its area within the page."""
    parts: list[_Gen] = []
    if region.frame is not None:
        parts.append(_Gen(
            QT_TRANSLATE_NOOP("GeneratedView", "WAL frame {frame:,} ({status})"),
            frame=region.frame, status=_Gen(region.frame_status),
        ))
    if region.record is not None:
        parts.append(_Gen(
            QT_TRANSLATE_NOOP("GeneratedView", "journal record {segment}/{record}"),
            segment=region.record[0], record=region.record[1],
        ))
    if region.attribution == ATTRIBUTION_TYPE_BYTE:
        parts.append(_Gen(
            QT_TRANSLATE_NOOP("GeneratedView", "{kind} (type byte only)"), kind=_Gen(region.kind),
        ))
    else:
        parts.append(_Gen(region.kind))
    if region.area:
        parts.append(_Gen(region.area))
    pairs = [p.pair() for p in parts]
    return ", ".join(e for e, _d in pairs), ", ".join(d for _e, d in pairs)


class _StringsTexts:
    """Cell texts of the Strings view for one SqliteStringsResult, rows
    numbered across its files. Holds no Qt objects, so the scan's worker
    thread can build the filter text of every row (build_haystack()) along
    with the scan -- translate() is thread-safe.

    Cells are addressed by logical column (0 File ... 6 Value); *cols* are
    the ones shown, in order -- the Page column only where the regions
    have pages (SQLite, not Realm)."""

    def __init__(
        self, result: Any, file_labels: dict[str, str] | None = None, pages: bool = True,
    ) -> None:
        self.file_labels = file_labels or _STRINGS_FILE_LABELS
        self.cols: tuple[int, ...] = (0, 1, 2, 3, 4, 5, 6) if pages else (0, 1, 2, 3, 5, 6)
        self.files = list(result.files)
        self.starts: list[int] = []
        total = 0
        for fs in self.files:
            self.starts.append(total)
            total += len(fs.hits)
        self.total = total
        self.haystack: list[str] = []
        self._region_text: dict[tuple[int, int], tuple[str, str]] = {}

    def locate(self, g: int) -> tuple[Any, int, int]:
        """(FileStrings, file index, hit index) of row *g*."""
        fi = bisect.bisect_right(self.starts, g) - 1
        return self.files[fi], fi, g - self.starts[fi]

    def regions_pair(self, fi: int, fs: Any, hi: int) -> tuple[str, str]:
        english: list[str] = []
        display: list[str] = []
        for ri in fs.hit_regions[hi]:
            pair = self._region_text.get((fi, ri))
            if pair is None:
                pair = _strings_region_pair(fs.regions[ri])
                self._region_text[(fi, ri)] = pair
            english.append(pair[0])
            display.append(pair[1])
        return " | ".join(english), " | ".join(display)

    @staticmethod
    def pages(fs: Any, hi: int) -> list[int]:
        pages: list[int] = []
        for ri in fs.hit_regions[hi]:
            page = fs.regions[ri].page
            if page is not None and page not in pages:
                pages.append(page)
        return pages

    def cell(self, fs: Any, fi: int, hi: int, col: int) -> tuple[str, str]:
        """(English, display) text of one cell."""
        hit = fs.hits[hi]
        if col == 0:
            return _Gen(self.file_labels[fs.file_kind]).pair()
        if col == 1:
            text = str(hit.offset)
        elif col == 2:
            text = str(hit.length)
        elif col == 3:
            text = hit.encoding
        elif col == 4:
            text = ", ".join(str(p) for p in self.pages(fs, hi))
        elif col == 5:
            return self.regions_pair(fi, fs, hi)
        else:
            text = hit.value
        return text, text

    def build_haystack(self) -> None:
        """Every row's shown cell texts, case-folded, for the filter."""
        haystack: list[str] = []
        for fi, fs in enumerate(self.files):
            for hi in range(len(fs.hits)):
                haystack.append("\x00".join(
                    self.cell(fs, fi, hi, col)[1] for col in self.cols
                ).casefold())
        self.haystack = haystack


class _StringsModel(QAbstractTableModel):
    """The Strings view's rows, straight from a SqliteStringsResult -- one
    row per hit, cells built only when shown. Sorts and filters itself
    (see _NumericSortProxy.sort / TableViewer._apply_filter): a database
    can hold millions of strings, far beyond what QStandardItems or a
    Python lessThan() per comparison can handle."""

    sorts_itself = True
    _HEADERS = (
        QT_TRANSLATE_NOOP("GeneratedView", "File"),
        QT_TRANSLATE_NOOP("GeneratedView", "Offset (B)"),
        QT_TRANSLATE_NOOP("GeneratedView", "Length (B)"),
        QT_TRANSLATE_NOOP("GeneratedView", "Encoding"),
        QT_TRANSLATE_NOOP("GeneratedView", "Page"),
        QT_TRANSLATE_NOOP("GeneratedView", "Region"),
        QT_TRANSLATE_NOOP("GeneratedView", "Value"),
    )

    def __init__(self, texts: _StringsTexts, parent: QObject | None = None) -> None:
        super().__init__(parent)
        self._t = texts
        self._order: list[int] = list(range(texts.total))
        self._rows: list[int] = self._order
        self._sorted = False
        self._filter = ""
        # Per file: hit start offsets and the longest hit (see row_for_offset).
        self._hit_starts: dict[int, tuple[list[int], int]] = {}

    def total_rows(self) -> int:
        return self._t.total

    def _locate(self, row: int) -> tuple[Any, int, int]:
        return self._t.locate(self._rows[row])

    def _cell(self, fs: Any, fi: int, hi: int, col: int) -> tuple[str, str]:
        return self._t.cell(fs, fi, hi, col)

    def rowCount(self, parent: QModelIndex = QModelIndex()) -> int:
        return 0 if parent.isValid() else len(self._rows)

    def columnCount(self, parent: QModelIndex = QModelIndex()) -> int:
        return 0 if parent.isValid() else len(self._t.cols)

    def headerData(
        self,
        section: int,
        orientation: Qt.Orientation,
        role: int = Qt.ItemDataRole.DisplayRole,
    ) -> Any:
        if orientation != Qt.Orientation.Horizontal or not 0 <= section < len(self._t.cols):
            return None
        english, display = _Gen(self._HEADERS[self._t.cols[section]]).pair()
        if role == Qt.ItemDataRole.DisplayRole:
            return display
        if role == _EXPORT_TEXT_ROLE:
            return english if english != display else None
        return None

    def data(self, index: QModelIndex, role: int = Qt.ItemDataRole.DisplayRole) -> Any:
        if not index.isValid():
            return None
        fs, fi, hi = self._locate(index.row())
        col = self._t.cols[index.column()]
        if role == Qt.ItemDataRole.DisplayRole:
            return self._cell(fs, fi, hi, col)[1]
        if role == _EXPORT_TEXT_ROLE:
            english, display = self._cell(fs, fi, hi, col)
            return english if english != display else None
        if role == Qt.ItemDataRole.UserRole:
            hit = fs.hits[hi]
            if col == 1:
                return hit.offset
            if col == 2:
                return hit.length
            return None
        if col == 0 and role == _STRUCTURE_FILE_KIND_ROLE:
            return fs.file_kind
        if col == 0 and role == _STRUCTURE_BYTE_RANGE_ROLE:
            hit = fs.hits[hi]
            return (hit.offset, hit.end)
        return None

    def sort(self, column: int, order: Qt.SortOrder = Qt.SortOrder.AscendingOrder) -> None:
        if column < 0 or column >= len(self._t.cols):
            return
        column = self._t.cols[column]
        self.layoutAboutToBeChanged.emit()

        def key(g: int) -> Any:
            fs, fi, hi = self._t.locate(g)
            hit = fs.hits[hi]
            if column == 0:
                return (fi, hit.offset)
            if column == 1:
                return hit.offset
            if column == 2:
                return hit.length
            if column == 3:
                return hit.encoding
            if column == 4:
                pages = self._t.pages(fs, hi)
                return pages[0] if pages else -1
            if column == 5:
                return self._t.regions_pair(fi, fs, hi)[1]
            return hit.value.casefold()

        self._order = sorted(
            range(self._t.total), key=key, reverse=order == Qt.SortOrder.DescendingOrder
        )
        self._sorted = True
        self._apply_filter_rows()
        self.layoutChanged.emit()

    def set_filter(self, text: str) -> None:
        """Keep rows where any cell's shown text contains *text*,
        case-insensitively -- what the proxy's fixed-string filter does
        for every other view."""
        self.beginResetModel()
        self._filter = text.casefold()
        self._apply_filter_rows()
        self.endResetModel()

    def _apply_filter_rows(self) -> None:
        if not self._filter:
            self._rows = self._order
            return
        if len(self._t.haystack) != self._t.total:
            self._t.build_haystack()  # normally done on the scan's worker thread
        needle = self._filter
        hay = self._t.haystack
        self._rows = [g for g in self._order if needle in hay[g]]

    def row_for_offset(self, file_kind: str, offset: int) -> int | None:
        """The first shown row whose string covers *offset* in *file_kind*.
        In scan order (not sorted, not filtered) rows are ordered by offset
        within each file, so the candidates are found by bisection."""
        if not self._sorted and not self._filter:
            for fi, fs in enumerate(self._t.files):
                if fs.file_kind != file_kind:
                    continue
                starts, longest = self._file_hit_starts(fi, fs)
                lo = bisect.bisect_left(starts, offset - longest + 1)
                hi_end = bisect.bisect_right(starts, offset)
                for hi in range(lo, hi_end):
                    if fs.hits[hi].end > offset:
                        return self._t.starts[fi] + hi
            return None
        for row, g in enumerate(self._rows):
            fs, _fi, hi = self._t.locate(g)
            if fs.file_kind != file_kind:
                continue
            hit = fs.hits[hi]
            if hit.offset <= offset < hit.end:
                return row
        return None

    def _file_hit_starts(self, fi: int, fs: Any) -> tuple[list[int], int]:
        cached = self._hit_starts.get(fi)
        if cached is None:
            cached = (
                [h.offset for h in fs.hits],
                max((h.length for h in fs.hits), default=1),
            )
            self._hit_starts[fi] = cached
        return cached


def _cap_columns(view: QTableView) -> None:
    """Clamp every column to _MAX_COL_WIDTH so wide cells don't force horizontal scrolling."""
    header = view.horizontalHeader()
    for col in range(view.model().columnCount()):
        if header.sectionSize(col) > _MAX_COL_WIDTH:
            header.resizeSection(col, _MAX_COL_WIDTH)


def _table_from_current_tip() -> str:
    """Why a WAL frame's table is the one its page has now."""
    return translate(
        "TableViewer",
        "The database state this frame belongs to could not be rebuilt from the files (the status line "
        "says why); the table shown is the one its page has in the current state.",
    )


def _wal_diag(db_path: "str | None", parser_diag: "_Localized | None" = None) -> _Gen:
    """A short diagnostic explaining why WAL parsing failed."""
    if db_path is None:
        return _Gen(QT_TRANSLATE_NOOP("GeneratedView", "db_path is None"))
    wal_path = Path(str(db_path) + "-wal")
    if not wal_path.exists():
        if parser_diag:
            return _Gen(
                QT_TRANSLATE_NOOP(
                    "GeneratedView", "WAL file not found at temp path (parser: {diag})"
                ),
                diag=parser_diag,
            )
        return _Gen(QT_TRANSLATE_NOOP("GeneratedView", "WAL file not found at temp path"))
    size = wal_path.stat().st_size
    if size < 32:
        if parser_diag:
            return _Gen(
                QT_TRANSLATE_NOOP("GeneratedView", "WAL too small ({size} B) — parser: {diag}"),
                size=size,
                diag=parser_diag,
            )
        return _Gen(QT_TRANSLATE_NOOP("GeneratedView", "WAL too small ({size} B)"), size=size)
    try:
        magic = struct.unpack_from(">I", wal_path.read_bytes(), 0)[0]
    except Exception as exc:
        return _Gen(QT_TRANSLATE_NOOP("GeneratedView", "read error: {error}"), error=exc)
    if magic not in _WAL_MAGIC:
        return _Gen(QT_TRANSLATE_NOOP("GeneratedView", "invalid magic 0x{magic:08x}"), magic=magic)
    return _Gen(
        QT_TRANSLATE_NOOP(
            "GeneratedView", "WAL ok (size={size} B, magic=0x{magic:08x}) — frames list empty"
        ),
        size=size,
        magic=magic,
    )


def _page_origin(
    page: int, page_type: int | None, page_table_map: dict[int, str], freelist_pages: set[int]
) -> str | _Gen:
    """Where a scanned page belongs: a table name (file data), Crush's
    "Freelist", an index b-tree page outside every table's b-tree (an
    ordinary index or no longer in use), or "—"."""
    if page in page_table_map:
        return page_table_map[page]
    if page in freelist_pages:
        return _Gen(QT_TRANSLATE_NOOP("GeneratedView", "Freelist"))
    if page_type in (PAGE_TYPE_INDEX_LEAF, PAGE_TYPE_INDEX_INTERIOR):
        return _Gen(QT_TRANSLATE_NOOP("GeneratedView", "Index b-tree (not a table)"))
    return "—"


def _format_wal_row_content(values: list[Any], col_names: list[str]) -> str:
    """Render one decoded record from a WAL frame's page as one compact
    string for the WAL Frames Content column — real column names when the
    record is placed into a known table's columns, otherwise its fields as
    stored, numbered from 1. The rowid has its own column."""
    if col_names and len(col_names) == len(values):
        return ", ".join(f"{c}={v}" for c, v in zip(col_names, values))
    return ", ".join(f"{i}={v}" for i, v in enumerate(values, 1))


def _stored_row(
    values: list[Any], issue: ParseIssue, n_cols: int, label: _Gen, color: object,
    reason_tip: str | None, **ranges: Any,
) -> dict[str, Any]:
    """_append_row() keywords for a WAL / pre-rollback record that doesn't
    fit the table's columns: the table's cells empty (not NULL -- nothing
    is placed there), the record's fields as stored, numbered, in the
    "Stored record" column, and why in the tooltip."""
    why = render_value(issue, localized=True)
    return {
        "row_data": [""] * n_cols, "source_label": label, "row_color": color,
        "wal_column_ranges": None,
        "source_tooltip": f"{reason_tip}\n{why}" if reason_tip else why,
        "stored": _format_wal_row_content(values, []),
        **ranges,
    }


class _SqlHighlighter(QSyntaxHighlighter):
    _KEYWORDS = (
        "SELECT FROM WHERE INSERT UPDATE DELETE CREATE DROP TABLE VIEW INDEX TRIGGER "
        "JOIN LEFT RIGHT INNER OUTER CROSS ON AS AND OR NOT IN IS NULL LIKE GLOB "
        "LIMIT OFFSET ORDER BY GROUP HAVING DISTINCT UNION ALL WITH PRAGMA BETWEEN "
        "CASE WHEN THEN ELSE END EXISTS PRIMARY KEY FOREIGN REFERENCES UNIQUE "
        "INTO VALUES SET BEGIN COMMIT ROLLBACK REPLACE UPSERT RETURNING "
        "COUNT SUM AVG MIN MAX COALESCE IFNULL NULLIF CAST TYPEOF LENGTH "
        "SUBSTR TRIM UPPER LOWER DATE TIME DATETIME STRFTIME"
    ).split()

    def __init__(self, document: object) -> None:
        super().__init__(document)
        is_dark = QApplication.palette().window().color().lightness() < 128

        def fmt(color: str, bold: bool = False, italic: bool = False) -> QTextCharFormat:
            f = QTextCharFormat()
            f.setForeground(QColor(color))
            if bold:
                f.setFontWeight(QFont.Weight.Bold)
            if italic:
                f.setFontItalic(True)
            return f

        if is_dark:
            kw  = fmt("#569cd6", bold=True)
            str_ = fmt("#ce9178")
            num  = fmt("#b5cea8")
            cmt  = fmt("#6a9955", italic=True)
        else:
            kw  = fmt("#0000cc", bold=True)
            str_ = fmt("#a31515")
            num  = fmt("#098658")
            cmt  = fmt("#008000", italic=True)

        ci = QRegularExpression.PatternOption.CaseInsensitiveOption
        kw_rx = r"\b(?:" + "|".join(self._KEYWORDS) + r")\b"
        self._rules: list[tuple[QRegularExpression, QTextCharFormat]] = [
            (QRegularExpression(kw_rx, ci),         kw),
            (QRegularExpression(r"'(?:[^'\\]|\\.)*'"),  str_),
            (QRegularExpression(r'"(?:[^"\\]|\\.)*"'),  str_),
            (QRegularExpression(r"\[([^\]]*)\]"),        str_),
            (QRegularExpression(r"\b\d+\.?\d*\b"),       num),
            (QRegularExpression(r"--[^\n]*"),            cmt),
        ]

    def highlightBlock(self, text: str) -> None:
        for rx, fmt in self._rules:
            it = rx.globalMatch(text)
            while it.hasNext():
                m = it.next()
                self.setFormat(m.capturedStart(), m.capturedLength(), fmt)


class _SqlEditor(QPlainTextEdit):
    """Plain-text SQL editor with F5 run and context-aware identifier autocomplete."""

    run_requested = Signal()

    # After FROM/JOIN/INTO/UPDATE/TABLE and before any clause-breaking keyword
    # → complete table names only.
    _TABLE_CTX_RX = re.compile(r"\b(FROM|JOIN|INTO|UPDATE|TABLE)\b", re.IGNORECASE)
    _BREAK_CTX_RX = re.compile(
        r"\b(SELECT|SET|WHERE|ON|HAVING|LIMIT|OFFSET|ORDER|GROUP|AND|OR|CASE|WHEN|THEN|ELSE)\b",
        re.IGNORECASE,
    )
    # FROM/JOIN table_name [AS] alias  → captures (table_name, as_alias, bare_alias)
    _ALIAS_RX = re.compile(
        r"\b(?:FROM|JOIN)\s+(\w+)(?:\s+AS\s+(\w+)|\s+(\w+))?",
        re.IGNORECASE,
    )
    _ALIAS_KW = frozenset({
        "ON", "WHERE", "SET", "LEFT", "RIGHT", "INNER", "OUTER", "CROSS",
        "NATURAL", "JOIN", "HAVING", "GROUP", "ORDER", "LIMIT", "OFFSET",
        "UNION", "INTERSECT", "EXCEPT", "SELECT", "AND", "OR", "NOT",
        "AS", "FROM", "INTO", "UPDATE", "TABLE",
    })

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._completer: QCompleter | None = None
        self._completer_model: QStringListModel | None = None
        self._schema: dict[str, list[str]] = {}

    def set_schema(self, schema: dict[str, list[str]]) -> None:
        """Set the DB schema for context-aware autocomplete. schema = {table: [col, ...]}."""
        self._schema = schema
        if not schema:
            return
        all_words = sorted(
            set(list(schema.keys()) + [c for cols in schema.values() for c in cols])
        )
        self._completer_model = QStringListModel(all_words, self)
        if self._completer is not None:
            self._completer.setParent(None)
        self._completer = QCompleter(self._completer_model, self)
        self._completer.setWidget(self)
        self._completer.setCaseSensitivity(Qt.CaseSensitivity.CaseInsensitive)
        self._completer.setCompletionMode(QCompleter.CompletionMode.PopupCompletion)
        self._completer.activated.connect(self._insert_completion)

    def _get_context(self) -> tuple[str, str, str]:
        """Return (mode, prefix, table_name).

        mode 'table'  → complete table/view names only (after FROM/JOIN/…)
        mode 'column' → complete columns of table_name (dot notation: table.col)
        mode 'any'    → complete tables + all columns
        """
        text = self.toPlainText()
        pos = self.textCursor().position()

        start = pos
        while start > 0 and (text[start - 1].isalnum() or text[start - 1] == "_"):
            start -= 1
        prefix = text[start:pos]

        # Dot notation: users.na or alias.na → complete columns of resolved table
        if start > 0 and text[start - 1] == ".":
            tbl_end = start - 1
            tbl_start = tbl_end
            while tbl_start > 0 and (text[tbl_start - 1].isalnum() or text[tbl_start - 1] == "_"):
                tbl_start -= 1
            identifier = text[tbl_start:tbl_end]
            # Resolve alias (e.g. 'o' → 'orders') using FROM/JOIN declarations in the text
            aliases = self._parse_aliases(text)
            table_name = aliases.get(identifier.lower(), identifier)
            return "column", prefix, table_name

        # FROM/JOIN context: last table-keyword has no clause-breaking keyword after it
        before = text[:start]
        last_tbl_kw = None
        for m in self._TABLE_CTX_RX.finditer(before):
            last_tbl_kw = m
        if last_tbl_kw and not self._BREAK_CTX_RX.search(before[last_tbl_kw.end():]):
            return "table", prefix, ""

        return "any", prefix, ""

    def _parse_aliases(self, text: str) -> dict[str, str]:
        """Return {alias_lower: table_name} for all FROM/JOIN references in text."""
        result: dict[str, str] = {}
        for m in self._ALIAS_RX.finditer(text):
            table_name = m.group(1)
            alias = m.group(2) or m.group(3)
            if alias and alias.upper() not in self._ALIAS_KW:
                result[alias.lower()] = table_name
        return result

    def _words_for_context(self, mode: str, table_name: str) -> list[str]:
        if mode == "column":
            cols = self._schema.get(table_name)
            if cols is None:
                for t, c in self._schema.items():
                    if t.lower() == table_name.lower():
                        cols = c
                        break
            return sorted(cols or [])
        if mode == "table":
            return sorted(self._schema.keys())
        return sorted(
            set(list(self._schema.keys()) + [c for cols in self._schema.values() for c in cols])
        )

    def _insert_completion(self, completion: str) -> None:
        cursor = self.textCursor()
        text = self.toPlainText()
        pos = cursor.position()
        start = pos
        while start > 0 and (text[start - 1].isalnum() or text[start - 1] == "_"):
            start -= 1
        cursor.setPosition(start)
        cursor.setPosition(pos, QTextCursor.MoveMode.KeepAnchor)
        cursor.removeSelectedText()
        cursor.insertText(completion)
        self.setTextCursor(cursor)

    def keyPressEvent(self, event: QKeyEvent) -> None:
        run_modifiers = (
            Qt.KeyboardModifier.ControlModifier
            | Qt.KeyboardModifier.MetaModifier
        )
        if event.key() == Qt.Key.Key_F5 or (
            event.key() in (Qt.Key.Key_Return, Qt.Key.Key_Enter)
            and event.modifiers() & run_modifiers
        ):
            self.run_requested.emit()
            return

        # Let the completer popup consume its own navigation keys
        if self._completer and self._completer.popup().isVisible():
            if event.key() in (
                Qt.Key.Key_Return, Qt.Key.Key_Enter,
                Qt.Key.Key_Escape, Qt.Key.Key_Tab, Qt.Key.Key_Backtab,
            ):
                event.ignore()
                return

        super().keyPressEvent(event)

        if not self._completer or not self._schema:
            return

        mode, prefix, table_name = self._get_context()

        if not prefix:
            self._completer.popup().hide()
            return

        words = self._words_for_context(mode, table_name)
        if not words:
            self._completer.popup().hide()
            return

        assert self._completer_model is not None
        self._completer_model.setStringList(words)
        self._completer.setCompletionPrefix(prefix)
        self._completer.popup().setCurrentIndex(
            self._completer.completionModel().index(0, 0)
        )

        if self._completer.completionCount() == 0:
            self._completer.popup().hide()
            return

        # Show popup only when user typed an identifier char or used backspace
        ch = event.text()
        if (ch and (ch.isalnum() or ch == "_")) or event.key() == Qt.Key.Key_Backspace:
            rect = self.cursorRect()
            rect.setWidth(
                self._completer.popup().sizeHintForColumn(0)
                + self._completer.popup().verticalScrollBar().sizeHint().width()
            )
            self._completer.complete(rect)
        else:
            self._completer.popup().hide()


_WAL_MAGIC = (0x377F0682, 0x377F0683)

# (pragma, display label, kind, enum_map | None, description)
# kind values: "int" | "bool" | "enum" | "str"
_PRAGMA_CATALOG: list[tuple[str, str, str, dict[int, str] | None, str]] = [
    # File format
    (
        "application_id",
        QT_TRANSLATE_NOOP("GeneratedView", "Application ID"),
        "int",
        None,
        QT_TRANSLATE_NOOP(
            "GeneratedView",
            "32-bit magic number identifying the application that created this database",
        ),
    ),
    (
        "user_version",
        QT_TRANSLATE_NOOP("GeneratedView", "User version"),
        "int",
        None,
        QT_TRANSLATE_NOOP("GeneratedView", "Application-defined schema version number"),
    ),
    (
        "schema_version",
        QT_TRANSLATE_NOOP("GeneratedView", "Schema version"),
        "int",
        None,
        QT_TRANSLATE_NOOP("GeneratedView", "Internal counter incremented on every schema change"),
    ),
    (
        "encoding",
        QT_TRANSLATE_NOOP("GeneratedView", "Encoding"),
        "str",
        None,
        QT_TRANSLATE_NOOP("GeneratedView", "Text encoding for all string data in this database"),
    ),
    (
        "page_size",
        QT_TRANSLATE_NOOP("GeneratedView", "Page size (B)"),
        "int",
        None,
        QT_TRANSLATE_NOOP(
            "GeneratedView", "Size of each B-tree page; fixed at database creation time"
        ),
    ),
    (
        "page_count",
        QT_TRANSLATE_NOOP("GeneratedView", "Page count"),
        "int",
        None,
        QT_TRANSLATE_NOOP(
            "GeneratedView",
            "Total allocated pages; multiply by page_size to get expected file size",
        ),
    ),
    (
        "freelist_count",
        QT_TRANSLATE_NOOP("GeneratedView", "Free pages"),
        "int",
        None,
        QT_TRANSLATE_NOOP(
            "GeneratedView",
            "Unallocated pages that may contain deleted data — forensically significant. "
            "See the 'Freelist Recovery' tab to carve any leftover rows",
        ),
    ),
    # Journal / safety
    (
        "journal_mode",
        QT_TRANSLATE_NOOP("GeneratedView", "Journal mode"),
        "str",
        None,
        QT_TRANSLATE_NOOP(
            "GeneratedView",
            "Rollback journal strategy (delete / wal / truncate / persist / memory / off). "
            "Only the WAL/non-WAL distinction is stored in the file header — that part is "
            "reliable; any other value is this connection's default, not necessarily what "
            "was active historically (though the specific non-WAL sub-mode has no effect "
            "on recoverable data, only on journal file cleanup)",
        ),
    ),
    # Vacuum / storage
    (
        "auto_vacuum",
        QT_TRANSLATE_NOOP("GeneratedView", "Auto vacuum"),
        "enum",
        {0: "NONE", 1: "FULL", 2: "INCREMENTAL"},
        QT_TRANSLATE_NOOP("GeneratedView", "Automatic reclamation of free pages after DELETE"),
    ),
]


class TableViewer(QWidget):
    """Viewer for SQLite databases.

    data shape:
        {
          "table_name": {
              "columns": ["col1", "col2", ...],
              "rows":    [[val, val, ...], ...]
          },
          ...
        }
    """
    open_bytes_requested = Signal(bytes, str)
    open_bytes_with_format_requested = Signal(bytes, str, object, dict)

    def __init__(
        self,
        data: dict[str, Any],
        parent: QWidget | None = None,
        show_db_tabs: bool = True,
        summary_nav_table: str | None = None,
        source_name: str = "sqlite",
    ) -> None:
        super().__init__(parent)
        self._data = data
        self._source_name = source_name
        self._show_db_tabs = show_db_tabs
        self._summary_nav_table = summary_nav_table
        self._col_ts_formats: dict[int, str] = {}
        db_path_value = data.get("__db_path") if isinstance(data, dict) else None
        if isinstance(db_path_value, str) and db_path_value:
            candidate = Path(db_path_value)
            self._db_path = candidate if candidate.is_file() else None
        else:
            self._db_path = None
        # The folder holding the parse's working copies (the database and
        # everything derived from it), removed as a whole on close. Only this
        # folder is ever removed: a __db_path on its own stays untouched.
        temp_dir_value = data.get("__temp_dir") if isinstance(data, dict) else None
        self._temp_dir: Path | None = (
            Path(temp_dir_value) if isinstance(temp_dir_value, str) and temp_dir_value else None
        )
        # Set only when SQLiteParser found a valid/hot rollback journal and
        # reconstructed the post-rollback "current" state -- _ensure_db()
        # opens this instead of __db_path so the main table grid, SQL bar,
        # and DB Info PRAGMAs all consistently reflect it. Physical/raw tabs
        # (File Structure, Freelist, Freeblocks, Unallocated Space, WAL
        # Frames) keep reading __db_path directly regardless -- their whole
        # purpose is showing actual on-disk layout, recovered or not.
        recovered_db_value = data.get("__recovered_db_path") if isinstance(data, dict) else None
        if isinstance(recovered_db_value, str) and recovered_db_value:
            candidate = Path(recovered_db_value)
            self._recovered_db_path = candidate if candidate.is_file() else None
        else:
            self._recovered_db_path = None
        journal_path_value = data.get("__journal_path") if isinstance(data, dict) else None
        if isinstance(journal_path_value, str) and journal_path_value:
            candidate = Path(journal_path_value)
            self._journal_path = candidate if candidate.is_file() else None
        else:
            self._journal_path = None
        self._db_conn: sqlite3.Connection | None = None
        # A connection to __db_path that's never redirected to
        # __recovered_db_path -- see _ensure_raw_db(). The physical/raw tabs
        # need this for build_page_table_map() (it resolves its own file via
        # PRAGMA database_list on whatever connection it's given), so they
        # don't inherit _ensure_db()'s post-rollback redirect.
        self._raw_db_conn: sqlite3.Connection | None = None
        # Embedded Hex pane byte-provenance: a caller (e.g. RealmViewer) may
        # supply its own CellLocator against the real source file, via
        # "__cell_locator" -- takes priority over the default SqliteCellLocator
        # built from __db_path (which, for Realm, points at a synthetic
        # SQLite copy of the data used only for querying/sorting, not for
        # hex bytes -- see crush/core/realm_offsets.py).
        external_locator = data.get("__cell_locator") if isinstance(data, dict) else None
        self._cell_locator: CellLocator | None
        if external_locator is not None:
            self._cell_locator = external_locator
        elif self._db_path is not None:
            self._cell_locator = SqliteCellLocator(
                self._db_path, self._get_page_size, self._ensure_page_table_map, self._get_wal_data,
                self._get_table_layouts,
            )
        else:
            self._cell_locator = None
        # The generated views' names: the English name is the key (item data
        # in the table combo, used by every check below); only the combo
        # shows it translated -- see _add_generated_view()/_current_table().
        self._summary_label = QT_TRANSLATE_NOOP("GeneratedView", "Summary (generated)")
        self._db_structure_label = QT_TRANSLATE_NOOP("GeneratedView", "DB Structure (generated)")
        self._file_structure_label = QT_TRANSLATE_NOOP(
            "GeneratedView", "File Structure (generated)"
        )
        self._db_info_label = QT_TRANSLATE_NOOP("GeneratedView", "DB Info (generated)")
        self._wal_label = QT_TRANSLATE_NOOP("GeneratedView", "WAL Frames (generated)")
        self._journal_label = QT_TRANSLATE_NOOP("GeneratedView", "Rollback Journal (generated)")
        self._freelist_label = QT_TRANSLATE_NOOP("GeneratedView", "Freelist Recovery (generated)")
        self._freeblocks_label = QT_TRANSLATE_NOOP("GeneratedView", "Freeblocks (generated)")
        self._unallocated_label = QT_TRANSLATE_NOOP(
            "GeneratedView", "Unallocated Space (generated)"
        )
        self._strings_label = QT_TRANSLATE_NOOP("GeneratedView", "Strings (generated)")
        # Core Data views: only for a detected store (the parser's
        # "__coredata" object, which every one of them reads from).
        self._coredata: Any = data.get("__coredata") if isinstance(data, dict) else None
        self._cd_entities_label = QT_TRANSLATE_NOOP("GeneratedView", "Core Data Entities (generated)")
        self._cd_store_label = QT_TRANSLATE_NOOP("GeneratedView", "Core Data Store (generated)")
        self._cd_model_label = QT_TRANSLATE_NOOP("GeneratedView", "Core Data Model (generated)")
        self._cd_history_label = QT_TRANSLATE_NOOP("GeneratedView", "Core Data History (generated)")
        self._cd_keys_label = QT_TRANSLATE_NOOP("GeneratedView", "Core Data Keys (generated)")
        # IndexedDB (an SQLite IndexedDB backend the parser decoded): the
        # shared IndexedDB views, each its own widget shown in place of the
        # grid (crush/viewers/indexeddb_views.py), built when first shown.
        self._idb_factories: dict[str, Callable[[], QWidget]] = {}
        self._idb_widgets: dict[str, QWidget] = {}
        idb_source = data.get("__indexeddb") if isinstance(data, dict) else None
        if idb_source is not None:
            from crush.viewers.indexeddb_views import indexeddb_views  # imports this module

            self._idb_factories = dict(indexeddb_views(idb_source, data.get("__indexeddb_blob_store")))
        self._cd_external_label = QT_TRANSLATE_NOOP(
            "GeneratedView", "Core Data External Data (generated)"
        )
        self._cd_record_model: _cdv.RecordModel | None = None
        self._cd_rows_model: _cdv.RowsModel | None = None
        self._cd_model_active = False
        self._cd_counts: dict[str, Any] | None = None
        # The record the detail panel shows, as its own identity (records,
        # row values, Z_PK, rowid) -- not the grid's current row, which a
        # filter or another selection can change -- and its dedup key.
        self._cd_detail_record: tuple[Any, tuple[Any, ...], Any, Any] | None = None
        self._cd_detail_row: Any = None
        self._cd_external_rows: list[Any] = []
        self._cd_entity_shows = 0  # counts _show_cd_entity() calls
        self._cd_history_cache: Any = None
        self._cd_external_cache: Any = None
        self._cd_keys_cache: Any = None
        self._cd_model_rows: list[Any] = []
        self._cd_back_stack: list[tuple[str, Any]] = []
        self._cd_current_entity: str | None = None
        self._cd_pending_pk: Any = None
        # The last scan, keyed by its minimum length, and the model showing
        # it while the Strings view is active (see _load_strings()).
        self._strings_cache: tuple[int, Any, _StringsTexts] | None = None
        self._strings_model: _StringsModel | None = None
        self._strings_active = False
        # A caller's own Strings source ("__strings_source", e.g. RealmViewer
        # for a .realm file's bytes) in place of the SQLite db/-wal/-journal
        # scan: scan(min_chars) -> result like scan_sqlite_strings(),
        # file_labels {file_kind: English label}, read_file(file_kind),
        # default_file_kind, show_pages, status_text().
        self._strings_source: Any = (
            data.get("__strings_source") if isinstance(data, dict) else None
        )
        self._strings_scan_pending = False
        # A caller's per-row detail ("__row_detail"): detail(rowid) -> {"raw",
        # "decoded", "offset", "notes"} or None, shown under the table for
        # the selected row (kind "protobuf": ProtobufTreeWidget).
        self._row_detail: Any = data.get("__row_detail") if isinstance(data, dict) else None
        self._journal_result_cache: JournalParseResult | None = None
        self._journal_result_loaded = False
        self._wal_frames_cache: list[dict] | None = None
        self._wal_frame_tables: dict[int, str] = {}
        # Frames whose table is the one their page has in the current state:
        # the state they belong to was overwritten by a checkpoint (see
        # wal_frame_tables()). Shown on every row that names their table.
        self._wal_tables_from_current: set[int] = set()
        # Why no frame is part of the current state (header checksum), if so.
        self._wal_problems: list[Any] = []
        self._wal_page_size: int = 0
        self._db_page_size: int = 0
        self._wal_data_loaded = False
        self._wal_data_cache: bytes | None = None
        self._wal_page_overlay_cache: dict[int, bytes] | None = None
        self._freelist_cache: tuple[list[dict], list[dict]] | None = None
        self._freelist_render_state: (
            tuple[list[dict], list[dict], dict[str, CarveTarget]] | None
        ) = None
        self._freeblocks_cache: list[dict] | None = None
        self._unallocated_cache: list[dict] | None = None
        self._page_table_map: dict[int, str] = {}  # page_num → table_name
        self._table_layouts: dict[str, TableRecordLayout] | None = None  # see _get_table_layouts()
        # Why a scan's result may be empty or partial (see _set_source_status).
        self._freelist_problems: list[Any] = []
        self._freeblocks_problems: list[Any] = []
        self._unallocated_problems: list[Any] = []
        self._page_table_problems: list[Any] = []
        # What wal_frame_tables() found in earlier database states (a WAL
        # transaction's state): facts of those states, shown only by WAL
        # history and WAL Frames; kept when the current page map is rebuilt.
        self._wal_state_problems: list[Any] = []
        self._injection_problems: list[Any] = []
        self._structure_table_columns: dict[str, list[str]] = {}
        # Whether this viewer holds a foreground I/O claim (scrolling pauses
        # the background type scan of every window). A one-item list so the
        # destroyed hook below can release it without referencing self: a
        # viewer deleted with its window gets no closeEvent of its own, and
        # a claim left behind would stall background I/O for the session.
        held = [False]
        self._table_interaction_claim = held

        def _release_claim_on_destroy() -> None:
            if held[0]:
                held[0] = False
                release_foreground_io()

        self.destroyed.connect(_release_claim_on_destroy)
        # The database states the WAL gives (list_states(); None until read,
        # empty when there is none but the current one), the chosen one, and
        # -- while an earlier one is chosen -- its copy. The copy's connection
        # and folder sit in a holder the destroyed hook below can reach
        # without self: a viewer deleted with its window gets no closeEvent.
        self._states: list[StateEntry] | None = None
        self._state_index = 0
        self._state_copy: StateCopy | None = None
        # Tables and views of the chosen earlier state's schema.
        self._state_tables: list[str] = []
        self._state_views: list[str] = []
        # {table: WAL transactions with a frame of that table, exactly
        # attributed} -- the marks in the state list.
        self._state_changes: dict[str, set[int]] | None = None
        state_holder: dict[str, Any] = {"conn": None, "dir": None}
        self._state_holder = state_holder
        self.destroyed.connect(lambda: _release_state_copy(state_holder))
        self._hex_pane_loaded = False
        self._hex_file_kind: str | None = None  # "base" or "wal" -- whichever is currently loaded
        self._syncing_hex_selection = False
        # The table combo: its generated views come first, then the tables
        # and views of the database (the current state's, kept here, or an
        # earlier state's -- see _fill_object_entries()).
        self._generated_count = 0
        self._current_views: list[str] = []
        self._build_ui()
        if data:
            table_names = [k for k in data.keys() if not k.startswith("__")]
            if self._db_path:
                self._table_combo.clear()
                if show_db_tabs:
                    self._add_generated_view(self._summary_label)
                    if self._coredata is not None:
                        self._add_generated_view(self._cd_entities_label)
                        self._add_generated_view(self._cd_store_label)
                        self._add_generated_view(self._cd_model_label)
                        if self._coredata.history_tables().get("CHANGE"):
                            self._add_generated_view(self._cd_history_label)
                        self._add_generated_view(self._cd_keys_label)
                        self._add_generated_view(self._cd_external_label)
                    for idb_title in self._idb_factories:
                        self._add_generated_view(idb_title)
                    self._add_generated_view(self._db_structure_label)
                    self._add_generated_view(self._file_structure_label)
                    self._add_generated_view(self._db_info_label)
                    if self._db_path and Path(str(self._db_path) + "-wal").exists():
                        self._add_generated_view(self._wal_label)
                    if self._journal_path is not None:
                        self._add_generated_view(self._journal_label)
                    self._add_generated_view(self._freelist_label)
                    self._add_generated_view(self._freeblocks_label)
                    self._add_generated_view(self._unallocated_label)
                    self._add_generated_view(self._strings_label)
                self._generated_count = self._table_combo.count()
                for name in table_names:
                    self._add_table_item(name)
                if show_db_tabs:
                    conn = self._ensure_db()
                    if conn:
                        try:
                            view_names = [
                                r[0] for r in conn.execute(
                                    "SELECT name FROM sqlite_master WHERE type='view' ORDER BY name"
                                ).fetchall()
                            ]
                            self._current_views = view_names
                            if view_names:
                                self._table_combo.insertSeparator(self._table_combo.count())
                                self._table_combo.addItems(view_names)
                        except Exception:
                            pass
                    self._load_summary()
                else:
                    if table_names:
                        self._load_table(table_names[0])
                    self._refresh_sql_completions()
            elif self._strings_source is not None:
                # Scanned when first shown (showEvent), not while the
                # viewer holding this tab is built -- adding the combo's
                # first entry would load it.
                self._table_combo.blockSignals(True)
                self._add_generated_view(self._strings_label)
                self._table_combo.blockSignals(False)
                self._strings_scan_pending = True
            else:
                if table_names:
                    self._load_table(table_names[0])

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)

        # Toolbar, two rows: table selector + row count + per-view controls,
        # then search + Show Hex.
        toolbar = QWidget()
        toolbar.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Fixed)
        toolbar_rows = QVBoxLayout(toolbar)
        toolbar_rows.setContentsMargins(8, 4, 8, 4)
        toolbar_rows.setSpacing(4)
        toolbar_layout = QHBoxLayout()
        toolbar_layout.setContentsMargins(0, 0, 0, 0)
        toolbar_layout.setSpacing(8)
        toolbar_rows.addLayout(toolbar_layout)

        toolbar_layout.addWidget(QLabel(translate("TableViewer", "Table:")))

        self._table_combo = QComboBox()
        for name in [k for k in self._data.keys() if not k.startswith("__")]:
            self._add_table_item(name)
        self._table_combo.currentIndexChanged.connect(
            lambda _index: self._load_table(self._current_table())
        )
        toolbar_layout.addWidget(self._table_combo)

        # Gives up its width first when the table half is narrow.
        self._row_count_label = ElidedLabel("")
        toolbar_layout.addWidget(self._row_count_label)

        self._wal_toggle = QCheckBox(translate("TableViewer", "Show WAL history"))
        self._wal_toggle.setVisible(False)
        self._wal_toggle.stateChanged.connect(self._on_wal_toggle)
        toolbar_layout.addWidget(self._wal_toggle)

        self._journal_toggle = QCheckBox(translate("TableViewer", "Show pre-rollback state"))
        self._journal_toggle.setVisible(False)
        self._journal_toggle.stateChanged.connect(self._on_journal_toggle)
        toolbar_layout.addWidget(self._journal_toggle)

        self._prev_ref_toggle = QCheckBox(translate("TableViewer", "Show diff to prev ref"))
        self._prev_ref_toggle.setVisible(False)
        self._prev_ref_toggle.stateChanged.connect(self._on_prev_ref_toggle)
        toolbar_layout.addWidget(self._prev_ref_toggle)

        # The database state the grid and the SQL bar read (see
        # _ensure_states()); only shown when the WAL gives another state.
        self._state_widgets = QWidget()
        state_layout = QHBoxLayout(self._state_widgets)
        state_layout.setContentsMargins(0, 0, 0, 0)
        state_layout.setSpacing(4)
        state_layout.addWidget(QLabel(translate("TableViewer", "State:")))
        self._state_combo = QComboBox()
        self._state_combo.setToolTip(translate(
            "TableViewer",
            "The database state the tables and the SQL bar show: after each WAL transaction, newest "
            "first. ● marks a state in which the open table changed.",
        ))
        self._state_combo.currentIndexChanged.connect(self._on_state_chosen)
        state_layout.addWidget(self._state_combo)
        self._state_older_btn = QPushButton(translate("TableViewer", "Older"))
        self._state_older_btn.setToolTip(translate("TableViewer", "Show the next older state"))
        self._state_older_btn.clicked.connect(lambda: self._step_state(1))
        state_layout.addWidget(self._state_older_btn)
        self._state_newer_btn = QPushButton(translate("TableViewer", "Newer"))
        self._state_newer_btn.setToolTip(translate("TableViewer", "Show the next newer state"))
        self._state_newer_btn.clicked.connect(lambda: self._step_state(-1))
        state_layout.addWidget(self._state_newer_btn)
        self._state_widgets.setVisible(False)
        toolbar_layout.addWidget(self._state_widgets)

        self._freelist_table_filter_label = QLabel(translate("TableViewer", "View as:"))
        self._freelist_table_filter_label.setVisible(False)
        toolbar_layout.addWidget(self._freelist_table_filter_label)

        self._freelist_table_filter = QComboBox()
        self._freelist_table_filter.setVisible(False)
        self._freelist_table_filter.setMinimumWidth(160)
        self._freelist_table_filter.currentIndexChanged.connect(
            self._on_freelist_table_filter_changed
        )
        toolbar_layout.addWidget(self._freelist_table_filter)

        min_tip = translate(
            "TableViewer",
            "Threshold: only runs of at least this many characters are listed. "
            "Shorter runs exist in the file but are not shown.",
        )
        self._strings_min_label = QLabel(translate("TableViewer", "Min. length:"))
        self._strings_min_label.setToolTip(min_tip)
        self._strings_min_label.setVisible(False)
        toolbar_layout.addWidget(self._strings_min_label)
        self._strings_min = QSpinBox()
        self._strings_min.setRange(1, 1_000_000)
        self._strings_min.setValue(DEFAULT_MIN_CHARS)
        self._strings_min.setToolTip(min_tip)
        # Rescan once the value is committed (Enter, focus out, arrows),
        # not on every typed digit.
        self._strings_min.setKeyboardTracking(False)
        self._strings_min.setVisible(False)
        self._strings_min.valueChanged.connect(self._on_strings_min_changed)
        toolbar_layout.addWidget(self._strings_min)

        toolbar_layout.addStretch()

        # Second row: the filter and the Hex toggle. Two rows keep the
        # toolbar narrow enough to sit above the table half only (see
        # table_side below) without widening the viewer when Hex is open.
        search_row = QHBoxLayout()
        search_row.setContentsMargins(0, 0, 0, 0)
        search_row.setSpacing(8)
        toolbar_rows.addLayout(search_row)

        search_label = QLabel(translate("TableViewer", "Search:"))
        search_row.addWidget(search_label)

        self._search = QLineEdit()
        self._search.setPlaceholderText(translate("TableViewer", "Filter rows…"))
        self._search.setClearButtonEnabled(True)
        self._search.setMinimumWidth(self._search.fontMetrics().horizontalAdvance("0" * 20) + 12)
        self._search.textChanged.connect(self._on_search_text_changed)
        # The Strings view filters in Python over every row: wait for a
        # pause in typing there (same 200 ms as TreeViewer's filter).
        self._strings_filter_timer = QTimer(self)
        self._strings_filter_timer.setSingleShot(True)
        self._strings_filter_timer.setInterval(200)
        self._strings_filter_timer.timeout.connect(
            lambda: self._apply_filter(self._search.text())
        )
        search_row.addWidget(self._search, stretch=1)

        self._hex_toggle_btn = QPushButton(translate("TableViewer", "Show Hex"))
        self._hex_toggle_btn.clicked.connect(self._toggle_hex_pane)
        search_row.addWidget(self._hex_toggle_btn)

        # SQL section: input row + status row below
        self._sql_bar = QWidget()
        sql_outer = QVBoxLayout(self._sql_bar)
        sql_outer.setContentsMargins(8, 4, 8, 2)
        sql_outer.setSpacing(2)

        sql_row = QWidget()
        sql_layout = QHBoxLayout(sql_row)
        sql_layout.setContentsMargins(0, 0, 0, 0)
        sql_layout.setSpacing(8)
        sql_layout.addWidget(QLabel(translate("TableViewer", "SQL:")))
        self._sql_input = _SqlEditor()
        self._sql_input.run_requested.connect(self._run_sql)
        self._sql_input.setPlaceholderText("SELECT * FROM table LIMIT 100;")  # i18n: keep -- SQL
        line_h = self._sql_input.fontMetrics().lineSpacing()
        self._sql_input.setMinimumHeight(line_h * 6 + 8)
        self._sql_highlighter = _SqlHighlighter(self._sql_input.document())
        sql_layout.addWidget(self._sql_input, stretch=1)

        run_controls = QWidget()
        run_controls_layout = QVBoxLayout(run_controls)
        run_controls_layout.setContentsMargins(0, 0, 0, 0)
        run_controls_layout.setSpacing(4)
        self._run_sql_btn = QPushButton(translate("TableViewer", "Run"))
        self._run_sql_btn.setToolTip(
            translate("TableViewer", "Run query (F5 or Command+Enter / Ctrl+Enter)")
        )
        self._run_sql_btn.clicked.connect(self._run_sql)
        run_controls_layout.addWidget(self._run_sql_btn)
        self._auto_limit = QCheckBox(translate("TableViewer", "Auto limit"))
        self._auto_limit.setChecked(True)
        self._auto_limit.setToolTip(
            translate(
                "TableViewer",
                "Cap query results at {_QUERY_ROW_LIMIT:,} rows. Turn off to fetch every row.",
            ).format(_QUERY_ROW_LIMIT=_QUERY_ROW_LIMIT)
        )
        run_controls_layout.addWidget(self._auto_limit)
        run_controls_layout.addStretch()
        sql_layout.addWidget(run_controls)

        export_controls = QWidget()
        export_controls_layout = QVBoxLayout(export_controls)
        export_controls_layout.setContentsMargins(0, 0, 0, 0)
        export_controls_layout.setSpacing(4)
        self._export_btn = QPushButton(translate("TableViewer", "Export CSV…"))
        self._export_btn.clicked.connect(self._export_csv)
        export_controls_layout.addWidget(self._export_btn)
        export_controls_layout.addStretch()
        sql_layout.addWidget(export_controls)
        sql_outer.addWidget(sql_row)

        # Status and detail labels name tables, columns, entities and files
        # of the evidence: plain text, never read as markup.
        self._sql_status = make_plain(QLabel(""))
        self._sql_status.setContentsMargins(4, 0, 0, 2)
        self._sql_status.setWordWrap(True)
        self._sql_status.setSizePolicy(
            QSizePolicy.Policy.Ignored,
            QSizePolicy.Policy.Fixed,
        )
        self._sql_status.setMinimumWidth(0)
        sql_outer.addWidget(self._sql_status)

        # Table view
        self._source_model = QStandardItemModel()
        self._query_model: _QueryResultModel | None = None
        self._query_results_active = False
        self._last_executed_query = ""
        # Where a CSV export reads every row when the grid shows only the
        # first ones (see _load_table_impl / _load_table_from_query); None
        # when the grid shows them all.
        self._full_export: _FullExport | None = None
        self._proxy_model = _NumericSortProxy()
        self._proxy_model.setSourceModel(self._source_model)
        self._proxy_model.setFilterCaseSensitivity(Qt.CaseSensitivity.CaseInsensitive)
        self._proxy_model.setFilterKeyColumn(-1)  # Search all columns

        self._table_view = QTableView()
        self._table_view.setModel(self._proxy_model)
        self._table_view.setSortingEnabled(True)
        self._table_view.setAlternatingRowColors(True)
        self._table_view.setSelectionBehavior(
            QTableView.SelectionBehavior.SelectRows
        )
        self._table_view.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self._table_view.customContextMenuRequested.connect(self._on_context_menu)
        self._table_view.horizontalHeader().setStretchLastSection(True)
        self._table_view.horizontalHeader().setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self._table_view.horizontalHeader().customContextMenuRequested.connect(self._on_header_context_menu)
        self._table_view.verticalHeader().setDefaultSectionSize(22)
        self._table_view.doubleClicked.connect(self._on_table_double_clicked)
        install_horizontal_wheel_scroll(
            self._table_view, on_wheel=self._on_table_scroll_activity
        )
        self._table_view.verticalScrollBar().valueChanged.connect(
            self._on_table_scroll_activity
        )
        self._table_view.horizontalScrollBar().valueChanged.connect(
            self._on_table_scroll_activity
        )
        self._table_interaction_timer = QTimer(self)
        self._table_interaction_timer.setSingleShot(True)
        self._table_interaction_timer.setInterval(250)
        self._table_interaction_timer.timeout.connect(self._end_table_interaction)

        # Cell detail panel — shown below the table, updates on selection
        self._structure_model = QStandardItemModel(self)
        _set_headers(
            self._structure_model,
            _gens(
                QT_TRANSLATE_NOOP("GeneratedView", "Structure"),
                QT_TRANSLATE_NOOP("GeneratedView", "Value"),
                QT_TRANSLATE_NOOP("GeneratedView", "Type"),
            ),
        )
        self._structure_tree = QTreeView()
        self._structure_tree.setModel(self._structure_model)
        self._structure_tree.setAlternatingRowColors(True)
        self._structure_tree.setAnimated(True)
        self._structure_tree.setSelectionBehavior(QTreeView.SelectionBehavior.SelectRows)
        self._structure_tree.header().setStretchLastSection(False)
        self._structure_tree.setColumnWidth(0, 260)
        self._structure_tree.setColumnWidth(1, 420)
        install_horizontal_wheel_scroll(self._structure_tree)
        # Its own Ctrl+C (the cell), not the viewer's (rows of the grid).
        install_cell_copy(self._structure_tree)
        self._structure_tree.selectionModel().currentChanged.connect(
            self._on_structure_current_changed
        )
        self._structure_tree.expanded.connect(self._on_structure_item_expanded)
        self._structure_tree.setVisible(False)

        self._cell_detail_panel = QWidget()
        cell_detail_layout = QVBoxLayout(self._cell_detail_panel)
        cell_detail_layout.setContentsMargins(4, 2, 4, 2)
        cell_detail_layout.setSpacing(2)
        self._cell_detail_label = make_plain(QLabel(translate("TableViewer", "—  No cell selected")))
        self._cell_detail_label.setStyleSheet("color: gray; font-size: 11px;")
        cell_detail_layout.addWidget(self._cell_detail_label)
        self._cell_detail_view = ExactPlainTextEdit()
        self._cell_detail_view.setReadOnly(True)
        self._cell_detail_view.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse
            | Qt.TextInteractionFlag.TextSelectableByKeyboard
        )
        self._cell_detail_view.setLineWrapMode(QPlainTextEdit.LineWrapMode.WidgetWidth)
        cell_detail_layout.addWidget(self._cell_detail_view, stretch=1)

        # Why a generated view (Freelist Recovery, Freeblocks, Unallocated,
        # WAL history) is empty or partial -- hidden unless a scan reported
        # something (see _set_source_status).
        self._source_status = make_plain(QLabel(""))
        self._source_status.setWordWrap(True)
        self._source_status.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self._source_status.setStyleSheet("padding: 2px 8px; color: palette(mid);")
        self._source_status.setVisible(False)
        table_container = QWidget()
        table_container_layout = QVBoxLayout(table_container)
        table_container_layout.setContentsMargins(0, 0, 0, 0)
        table_container_layout.setSpacing(0)
        # Names the earlier database state a result belongs to, or says that
        # a view shows the current database although an earlier state is
        # chosen -- hidden while the current state is (see _update_state_banner).
        self._state_banner = make_plain(QLabel(""))
        self._state_banner.setWordWrap(True)
        self._state_banner.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self._state_banner.setStyleSheet(
            "padding: 3px 8px; font-weight: bold; border: 1px solid palette(highlight);"
        )
        self._state_banner.setVisible(False)
        table_container_layout.addWidget(self._state_banner)
        table_container_layout.addWidget(self._source_status)
        # Core Data Entities: the entity tree left of the grid (hidden in
        # every other view); the grid itself shows the records.
        self._cd_entity_panel = _cdv.EntityTreePanel()
        self._cd_entity_panel.entitySelected.connect(self._on_cd_entity_selected)
        self._cd_entity_panel.backRequested.connect(self._on_cd_back)
        self._cd_entity_panel.setVisible(False)
        grid_splitter = QSplitter(Qt.Orientation.Horizontal)
        grid_splitter.addWidget(self._cd_entity_panel)
        grid_splitter.addWidget(self._table_view)
        grid_splitter.setStretchFactor(0, 0)
        grid_splitter.setStretchFactor(1, 1)
        grid_splitter.setSizes([260, 800])
        table_container_layout.addWidget(grid_splitter, stretch=1)
        self._grid_splitter = grid_splitter
        # An IndexedDB view replaces the grid (and its cell detail) while shown.
        self._idb_host = QWidget()
        idb_host_layout = QVBoxLayout(self._idb_host)
        idb_host_layout.setContentsMargins(0, 0, 0, 0)
        self._idb_host.setVisible(False)
        table_container_layout.addWidget(self._idb_host, stretch=1)

        # The selected row's own detail from the caller ("__row_detail", e.g.
        # a SEGB record's payload with every candidate reading), under the
        # table; only there when the data brings one.
        self._row_detail_panel = QWidget()
        row_detail_layout = QVBoxLayout(self._row_detail_panel)
        row_detail_layout.setContentsMargins(0, 0, 0, 0)
        row_detail_layout.setSpacing(2)
        self._row_detail_label = make_plain(QLabel(
            translate("TableViewer", "Select a row to show its payload with every candidate reading.")
        ))
        self._row_detail_label.setWordWrap(True)
        self._row_detail_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self._row_detail_label.setStyleSheet("padding: 2px 8px; color: palette(mid);")
        row_detail_layout.addWidget(self._row_detail_label)
        self._row_detail_host = QVBoxLayout()
        self._row_detail_host.setContentsMargins(0, 0, 0, 0)
        row_detail_layout.addLayout(self._row_detail_host, stretch=1)
        self._row_detail_widget: QWidget | None = None
        self._row_detail_rowid: Any = None
        self._row_detail_panel.setVisible(self._row_detail is not None)

        # Core Data: the selected record (Entities) or model object (Model)
        # under the grid; hidden in every other view.
        self._cd_record_panel = _cdv.RecordDetailPanel()
        self._cd_record_panel.navigateRequested.connect(self._on_cd_navigate)
        self._cd_record_panel.openBytesRequested.connect(self._on_cd_open_value)
        self._cd_record_panel.setVisible(False)
        self._cd_object_panel = _cdv.ObjectDetailPanel()
        self._cd_object_panel.setVisible(False)

        splitter = QSplitter(Qt.Orientation.Vertical)
        splitter.addWidget(self._sql_bar)
        splitter.addWidget(table_container)
        splitter.addWidget(self._row_detail_panel)
        splitter.addWidget(self._structure_tree)
        splitter.addWidget(self._cell_detail_panel)
        splitter.addWidget(self._cd_record_panel)
        splitter.addWidget(self._cd_object_panel)
        splitter.setStretchFactor(0, 0)
        splitter.setStretchFactor(1, 1)
        splitter.setStretchFactor(2, 1)
        splitter.setStretchFactor(3, 1)
        splitter.setStretchFactor(4, 0)
        splitter.setStretchFactor(5, 1)
        splitter.setStretchFactor(6, 1)
        splitter.setSizes([140, 500, 400, 500, 80, 300, 300])

        # Embedded, bidirectional Hex pane -- same "Show Hex" toggle
        # convention as TreeViewer/ProtobufTreeWidget, hidden until toggled
        # on and loaded lazily then (see _ensure_hex_pane_loaded). The
        # label above it names which physical file's bytes are currently
        # loaded -- a row whose current version is only in a not-yet-
        # checkpointed -wal frame switches the pane to that file instead of
        # ever implying the base file's (stale) bytes are it.
        self._hex_panel = QWidget()
        hex_panel_layout = QVBoxLayout(self._hex_panel)
        hex_panel_layout.setContentsMargins(0, 0, 0, 0)
        hex_panel_layout.setSpacing(2)
        self._hex_file_label = make_plain(QLabel(""))
        self._hex_file_label.setStyleSheet("color: gray; font-size: 11px;")
        hex_panel_layout.addWidget(self._hex_file_label)
        self._hex_viewer = HexViewer(b"")
        self._hex_viewer.byteOffsetFocused.connect(self._on_hex_offset_focused)
        hex_panel_layout.addWidget(self._hex_viewer, stretch=1)
        self._hex_panel.setVisible(False)

        # The toolbar (table choice, filter, Show Hex) sits above the table
        # half only, so the filter stays next to the rows it filters while
        # the Hex pane uses the full height on the right.
        table_side = QWidget()
        table_side_layout = QVBoxLayout(table_side)
        table_side_layout.setContentsMargins(0, 0, 0, 0)
        table_side_layout.setSpacing(0)
        table_side_layout.addWidget(toolbar)
        table_side_layout.addWidget(splitter, stretch=1)

        hex_splitter = QSplitter(Qt.Orientation.Horizontal)
        hex_splitter.addWidget(table_side)
        hex_splitter.addWidget(self._hex_panel)
        hex_splitter.setStretchFactor(0, 1)
        hex_splitter.setStretchFactor(1, 1)
        layout.addWidget(hex_splitter, stretch=1)

        self._table_view.selectionModel().currentChanged.connect(
            self._on_current_cell_changed
        )

    def _add_generated_view(self, name: str) -> None:
        self._table_combo.addItem(_gen_text(name), name)

    def _add_table_item(self, name: str) -> None:
        """A table from the data dict. One another viewer generated can carry
        a "__label" (_Gen) -- shown translated, keyed by its name; its
        columns and cells may be _Gen too (see _set_headers / _append_row)."""
        table = self._data.get(name) if isinstance(self._data, dict) else None
        label = table.get("__label") if isinstance(table, dict) else None
        if isinstance(label, _Gen):
            self._table_combo.addItem(label.pair()[1], name)
        else:
            self._table_combo.addItem(name, name)

    def _current_table(self) -> str:
        """The selected table's name, or a generated view's English name
        (whatever the combo shows in the UI language)."""
        key = self._table_combo.currentData()
        return key if isinstance(key, str) else self._table_combo.currentText()

    def _load_table(self, table_name: str) -> None:
        """Populate the model with the selected table's data.

        Disables the proxy model's dynamic sorting for the duration of the
        population loop below (which does self._reset_source_model() +
        many appendRow() calls) and re-sorts once at the end, instead of
        re-sorting incrementally on every single row insertion -- for a
        table with hundreds/thousands of rows and wide text columns (e.g.
        the Freeblocks tab's raw carved bytes), incremental re-sort turned
        an already-fast, cached data fetch into a many-second UI freeze on
        every tab switch.
        """
        # Switching tables must not leave the previous table's last-selected
        # cell visible in the detail box below — nothing is selected in the
        # freshly loaded table yet, so the box should say so too (#73).
        self._cell_detail_label.setText(translate("TableViewer", "—  No cell selected"))
        self._cell_detail_view.setPlainText("")

        # Same bug class: the status line below the SQL box is tab-specific
        # (e.g. WAL Frames' "double-click to open in hex viewer", Freelist
        # Recovery's carve summary) but was never cleared on switch, so it
        # kept describing the *previous* tab after landing on a plain table
        # -- which never sets it itself and so never overwrote the leftover
        # text. Every generated tab sets its own status right after loading,
        # so clearing here is always immediately superseded except for plain
        # tables, which is exactly the case that needs it cleared.
        self._sql_status.setText("")
        self._sql_status.setStyleSheet("")

        # _activate_standard_model() itself turns dynamic sorting back on
        # (when leaving query-results mode), so it must run *before* it's
        # switched off here, or that reset would win.
        self._activate_standard_model()
        self._full_export = None
        self._proxy_model.setDynamicSortFilter(False)
        try:
            self._load_table_impl(table_name)
        finally:
            self._proxy_model.setDynamicSortFilter(True)
            self._proxy_model.sort(
                self._proxy_model.sortColumn(), self._proxy_model.sortOrder()
            )

    def _show_idb_view(self, title: str | None) -> None:
        """Show the IndexedDB view *title* in place of the grid, or (None)
        the grid again."""
        showing = title is not None
        self._idb_host.setVisible(showing)
        self._grid_splitter.setVisible(not showing)
        self._cell_detail_panel.setVisible(not showing)
        if not showing:
            return
        for toggle in (self._wal_toggle, self._journal_toggle, self._prev_ref_toggle):
            toggle.setVisible(False)
        # Each view has its own search and export.
        self._search.setVisible(False)
        self._set_structure_view_visible(False)
        # _set_structure_view_visible(False) shows the grid's companions; an
        # IndexedDB view has neither a grid cell to detail nor SQL to run.
        # A plain table shows them again (_load_table_impl).
        self._cell_detail_panel.setVisible(False)
        self._sql_bar.setVisible(False)
        self._row_count_label.setText("")
        self._set_source_status([])
        layout = self._idb_host.layout()
        for existing in self._idb_widgets.values():
            existing.setVisible(False)
        widget = self._idb_widgets.get(title)  # type: ignore[arg-type]
        if widget is None:
            widget = self._idb_factories[title]()  # type: ignore[index]
            self._idb_widgets[title] = widget  # type: ignore[index]
            layout.addWidget(widget)
        widget.setVisible(True)

    def _load_table_impl(self, table_name: str) -> None:
        self._update_state_banner(table_name)
        if table_name in self._idb_factories:
            self._show_idb_view(table_name)
            return
        self._show_idb_view(None)
        self._freelist_table_filter.setVisible(False)
        self._freelist_table_filter_label.setVisible(False)
        self._strings_min_label.setVisible(table_name == self._strings_label)
        self._strings_min.setVisible(table_name == self._strings_label)
        # File Structure has no text search of its own -- see _apply_filter.
        self._search.setVisible(table_name != self._file_structure_label)
        if table_name != self._file_structure_label:
            self._set_structure_view_visible(False)
        self._cd_entity_panel.setVisible(table_name == self._cd_entities_label)
        self._cd_record_panel.setVisible(table_name == self._cd_entities_label)
        self._cd_object_panel.setVisible(table_name == self._cd_model_label)
        cd_loaders = {
            self._cd_entities_label: self._load_cd_entities,
            self._cd_store_label: self._load_cd_store,
            self._cd_model_label: self._load_cd_model,
            self._cd_history_label: self._load_cd_history,
            self._cd_keys_label: self._load_cd_keys,
            self._cd_external_label: self._load_cd_external,
        }
        if table_name in cd_loaders:
            self._wal_toggle.setVisible(False)
            self._journal_toggle.setVisible(False)
            self._prev_ref_toggle.setVisible(False)
            if self._coredata is not None:
                cd_loaders[table_name]()
            return
        if table_name == self._summary_label:
            self._load_summary()
            return
        if table_name == self._db_structure_label:
            self._load_db_structure()
            return
        if table_name == self._file_structure_label:
            self._load_file_structure()
            return
        if table_name == self._db_info_label:
            self._load_db_info()
            return
        if table_name == self._wal_label:
            self._wal_toggle.setVisible(False)
            self._journal_toggle.setVisible(False)
            self._load_wal_frames()
            return
        if table_name == self._journal_label:
            self._wal_toggle.setVisible(False)
            self._journal_toggle.setVisible(False)
            self._load_journal_records()
            return
        if table_name == self._freelist_label:
            self._wal_toggle.setVisible(False)
            self._journal_toggle.setVisible(False)
            self._load_freelist_recovery()
            return
        if table_name == self._freeblocks_label:
            self._wal_toggle.setVisible(False)
            self._journal_toggle.setVisible(False)
            self._load_freeblocks()
            return
        if table_name == self._unallocated_label:
            self._wal_toggle.setVisible(False)
            self._journal_toggle.setVisible(False)
            self._load_unallocated_space()
            return
        if table_name == self._strings_label:
            self._wal_toggle.setVisible(False)
            self._journal_toggle.setVisible(False)
            self._load_strings()
            return
        # The states the WAL gives: read once a table of the database is
        # first shown (they apply to tables and the SQL bar).
        self._ensure_states()
        self._mark_state_entries(table_name)
        in_state = self._state_copy is not None
        if in_state:
            # The toggles compare with the current state; an earlier one has
            # none of that.
            for toggle in (self._wal_toggle, self._journal_toggle, self._prev_ref_toggle):
                toggle.setVisible(False)
            shown, table = self._state_table(table_name)
            if not shown:
                return
        else:
            table = self._data.get(table_name)
        if table is None:
            # Not pre-loaded (e.g. a view) — query live from the DB
            conn = self._query_db()
            if conn is None:
                return
            try:
                cur = conn.execute(
                    f"SELECT * FROM {quote_ident(table_name)} "  # noqa: S608
                    f"LIMIT {_VIEW_ROW_LIMIT + 1}"
                )
                raw_rows = cur.fetchall()
                was_truncated = len(raw_rows) > _VIEW_ROW_LIMIT
                table = {
                    "columns": [d[0] for d in cur.description or []],
                    "rows": [list(r) for r in raw_rows[:_VIEW_ROW_LIMIT]],
                    "truncated": was_truncated,
                }
            except Exception as exc:
                self._sql_status.setStyleSheet("color: red;")
                self._sql_status.setText(str(exc))
                return

        # Ensure _page_table_map is populated before checking has_wal/has_journal
        # (each cached after its first call; _get_wal_frames() only builds the
        # map as a side effect when a -wal file exists, so a non-WAL database
        # with a rollback journal still needs the explicit build below -- only
        # attempted when a journal actually exists, since _ensure_page_table_map()
        # unconditionally calls _ensure_db(), which sets an error status as a
        # side effect for callers with no real db file at all).
        self._get_wal_frames()
        if self._journal_path is not None:
            self._ensure_page_table_map()

        # Show WAL toggle only for real tables that have WAL data
        has_wal = not in_state and (table_name in self._wal_frame_tables.values() or (
            bool(self._page_table_map) and any(v == table_name for v in self._page_table_map.values())
        ))
        self._wal_toggle.setVisible(has_wal)

        # Show prev-ref diff toggle only for tables that have inactive-ref data
        _prev_ref_all: dict | None = (
            self._data.get("__prev_ref_data") if isinstance(self._data, dict) else None
        )
        has_prev_ref = not in_state and bool(_prev_ref_all and _prev_ref_all.get(table_name))
        self._prev_ref_toggle.setVisible(has_prev_ref)

        # Show "pre-rollback state" toggle only for tables with at least one
        # page a valid/hot journal overrode -- see _get_journal_overlay().
        journal_overlay = {} if in_state else self._get_journal_overlay()
        has_journal = bool(journal_overlay) and any(
            self._page_table_map.get(pn) == table_name for pn in journal_overlay
        )
        self._journal_toggle.setVisible(has_journal)

        self._col_ts_formats.clear()
        columns: list[str] = table["columns"]
        rows: list[list[Any]] = table["rows"]
        # A row of an earlier state has no place in the current file's
        # bytes: no rowid a cell locator would find there.
        rowids: list[int] | None = None if in_state else table.get("rowids")
        if rowids is not None and len(rowids) != len(rows):
            rowids = None  # defensive: should always line up 1:1 with rows

        self._reset_source_model()
        show_wal = has_wal and self._wal_toggle.isChecked()
        show_prev_ref = has_prev_ref and self._prev_ref_toggle.isChecked()
        show_journal = has_journal and self._journal_toggle.isChecked()
        show_source_col = show_wal or show_prev_ref or show_journal
        # WAL / pre-rollback rows, decoded before the headers are set: a
        # record that doesn't fit the table's columns needs its own column.
        # Cells those pages held but that couldn't be decoded, and records
        # shown as stored, end up in _injection_problems.
        self._injection_problems = []
        wal_rows = self._wal_history_rows(table_name, columns) if show_wal else []
        journal_rows = self._pre_rollback_rows(table_name, columns) if show_journal else []
        show_stored = any(r.get("stored") for r in wal_rows + journal_rows)
        source_col_name = _Gen(
            QT_TRANSLATE_NOOP("GeneratedView", "WAL Source")
            if show_wal
            else QT_TRANSLATE_NOOP("GeneratedView", "Journal Source")
            if show_journal
            else QT_TRANSLATE_NOOP("GeneratedView", "Source")
        )
        # "Row" and the source column are Crush's; the others are the
        # table's own column names (file data, never translated).
        # A column the parser computed rather than read from the file
        # (table["derived_columns"]: name -> why) is marked in its header.
        derived: dict[str, Any] = table.get("derived_columns") or {}
        headers: list[str | _Gen] = [_Gen(QT_TRANSLATE_NOOP("GeneratedView", "Row"))]
        headers += [
            _Gen(QT_TRANSLATE_NOOP("GeneratedView", "{name} [derived]"), name=col)
            if col in derived
            else col
            for col in columns
        ]
        if show_source_col:
            headers.append(source_col_name)
        if show_stored:
            headers.append(_Gen(QT_TRANSLATE_NOOP("GeneratedView", "Stored record (not placed)")))
        _set_headers(self._source_model, headers)
        header_tips = {0: _row_header_tooltip()}
        header_tips.update(
            {i + 1: _derived_header_tooltip(derived[col]) for i, col in enumerate(columns) if col in derived}
        )
        for col_idx, tip in header_tips.items():
            h_item = self._source_model.horizontalHeaderItem(col_idx)
            if h_item is not None:
                h_item.setData(tip, _HEADER_BASE_TIP_ROLE)
                h_item.setToolTip(tip)

        def _append_row(row_data: list[Any], source_label: _Gen | None = None,
                        row_color: object = None, rowid: int | None = None,
                        wal_byte_range: tuple[int, int] | None = None,
                        wal_row_ranges: list[tuple[int, int]] | None = None,
                        wal_column_ranges: list[list[tuple[int, int]] | None] | None = None,
                        injected_file_kind: str = "wal",
                        source_tooltip: str | None = None,
                        stored: str | None = None,
                        ) -> None:
            row_index = self._source_model.rowCount() + 1
            row_item = QStandardItem(str(row_index))
            row_item.setEditable(False)
            row_item.setData(row_index, Qt.ItemDataRole.UserRole)
            if rowid is not None:
                row_item.setData(rowid, _ROWID_ROLE)
            if wal_byte_range is not None:
                # A row injected from a WAL frame (see _inject_wal_rows()) or
                # a journal-overridden page (see _inject_journal_rows()) has
                # no rowid a CellLocator could resolve -- several frames/
                # versions of the same page can share one, and the whole
                # point here is showing a *superseded*/*pre-rollback*
                # version. Stash its own exact bytes instead, same roles the
                # WAL Frames/Rollback Journal tabs and File Structure tree
                # use, so _sync_hex_pane()'s fallback can highlight it
                # directly. wal_row_ranges/wal_column_ranges (when
                # resolvable) refine that fallback to the row's own cell, and
                # one specific column's own bytes, instead of the whole frame.
                row_item.setData(injected_file_kind, _STRUCTURE_FILE_KIND_ROLE)
                row_item.setData(wal_byte_range, _STRUCTURE_BYTE_RANGE_ROLE)
                if wal_row_ranges:
                    row_item.setData(wal_row_ranges, _WAL_ROW_RANGES_ROLE)
                if wal_column_ranges is not None:
                    row_item.setData(wal_column_ranges, _WAL_COLUMN_RANGES_ROLE)
            if row_color:
                row_item.setForeground(row_color)
            if source_tooltip:
                # Why the injected row's source has its status (e.g. an
                # Invalid WAL frame's reason), next to the label saying which.
                row_item.setToolTip(plain_tooltip(source_tooltip))
            items = [row_item]
            for val in row_data:
                # The cell's text, made where the CSV export makes it for
                # rows the grid doesn't show (table_export.grid_texts).
                text = _grid_texts(val)[1]
                if isinstance(val, _Gen):
                    # Crush's own words in a table another viewer generated
                    # (e.g. Realm's Summary notes): translated, English kept.
                    cell = _gen_item(val)
                elif val is None:
                    cell = QStandardItem(text)
                    cell.setForeground(Qt.GlobalColor.gray)
                elif isinstance(val, (bytes, bytearray, memoryview)):
                    blob = val if isinstance(val, bytes) else bytes(val)
                    cell = QStandardItem(text)
                    cell.setForeground(Qt.GlobalColor.blue)
                    cell.setData(blob, Qt.ItemDataRole.UserRole)
                elif isinstance(val, (DecodedValue, RenderedBytes)):
                    # Text and the stored bytes behind it; the type says
                    # which one is the value (crush/core/cell_values.py).
                    cell = QStandardItem(text)
                    cell.setData(bytes(val.raw), Qt.ItemDataRole.UserRole)
                    if isinstance(val, DecodedValue):
                        cell.setData(True, _COPY_AS_TEXT_ROLE)
                    if row_color:
                        cell.setForeground(row_color)
                elif isinstance(val, list):
                    # Realm List/Set/LinkList columns decode to a Python list.
                    # Flag it visibly -- it otherwise looks like plain bracketed
                    # text, and in SQL exports the same value is JSON text
                    # (queryable via json_each(), or already resolved in the
                    # auto-generated "v_<table>" view). A two-part item shows
                    # its text (ESE multi-valued text and dates).
                    cell = QStandardItem(text)
                    cell.setForeground(Qt.GlobalColor.gray if not val else QColor("#8844cc"))
                    # Plain: "v_<table>" would otherwise be read as markup.
                    cell.setToolTip(plain_tooltip(
                        translate(
                            "TableViewer",
                            'List/Set column — {val_count} item(s). Stored as JSON text in SQL exports; query with json_each(...) or use the matching "v_<table>" view for already-resolved link names.',
                        ).format(val_count=len(val))
                    ))
                    cell.setData(val, Qt.ItemDataRole.UserRole)
                elif isinstance(val, dict):
                    # Realm Dictionary<K,Mixed> columns decode to a Python dict.
                    cell = QStandardItem(text)
                    cell.setForeground(Qt.GlobalColor.gray if not val else QColor("#2a9d8f"))
                    cell.setToolTip(plain_tooltip(
                        translate(
                            "TableViewer",
                            "Dictionary column — {val_count} entries. Stored as JSON text in SQL exports; query with json_each(..., 'value').",
                        ).format(val_count=len(val))
                    ))
                    cell.setData(val, Qt.ItemDataRole.UserRole)
                else:
                    cell = QStandardItem(text)
                    if row_color:
                        cell.setForeground(row_color)
                if isinstance(val, (int, float)):
                    try:
                        cell.setData(val, Qt.ItemDataRole.UserRole)
                    except (OverflowError, Exception):
                        pass
                cell.setEditable(False)
                items.append(cell)
            if show_source_col:
                src = _gen_item(source_label) if source_label else QStandardItem("")
                src.setEditable(False)
                if source_tooltip:
                    src.setToolTip(plain_tooltip(source_tooltip))
                if row_color:
                    src.setForeground(row_color)
                items.append(src)
            if show_stored:
                # A record that doesn't fit the table's columns: its fields
                # as stored, numbered, the reason in the tooltip.
                stored_item = QStandardItem(stored or "")
                stored_item.setEditable(False)
                if stored and source_tooltip:
                    stored_item.setToolTip(plain_tooltip(source_tooltip))
                if row_color:
                    stored_item.setForeground(row_color)
                items.append(stored_item)
            self._source_model.appendRow(items)

        if show_prev_ref:
            prev_ref_table = (_prev_ref_all or {}).get(table_name, {})
            prev_obj_keys_set = {
                k for k in (prev_ref_table.get("__obj_keys") or []) if k is not None
            }
            active_obj_keys: list = (self._data.get(table_name) or {}).get("__obj_keys") or []
            _added_color = QColor("#228833")
            for r, row_data in enumerate(rows):
                objkey = active_obj_keys[r] if r < len(active_obj_keys) else None
                rowid = rowids[r] if rowids is not None else None
                if objkey is not None and objkey not in prev_obj_keys_set:
                    _append_row(
                        row_data,
                        _Gen(QT_TRANSLATE_NOOP("GeneratedView", "added")),
                        _added_color,
                        rowid=rowid,
                    )
                else:
                    _append_row(row_data, rowid=rowid)
        else:
            for r, row_data in enumerate(rows):
                _append_row(row_data, rowid=rowids[r] if rowids is not None else None)
        if not in_state:
            # Entity names from the current Core Data model.
            self._cd_tooltip_z_ent(columns)

        for injected in wal_rows:
            _append_row(**injected)
        wal_row_count = len(wal_rows)

        prev_ref_count = 0
        if show_prev_ref:
            prev_ref_count = self._inject_prev_ref_rows(table_name, columns, _append_row)

        for injected in journal_rows:
            _append_row(**injected)
        journal_row_count = len(journal_rows)
        if show_wal or show_journal:
            self._set_source_status(
                (self._wal_problems + self._page_table_problems + self._wal_state_problems if show_wal else [])
                + self._injection_problems
            )

        self._resize_and_cap()
        # The table's own flag: also set for a view read above, which is
        # not in self._data.
        was_truncated = bool(table.get("truncated", False))
        total = len(rows)
        if was_truncated:
            self._full_export = _FullExport(
                table=table_name, query="", base_rows=total, source_column=show_source_col,
            )
            label = (
                translate("TableViewer", "(first {total:,} row — use SQL to load more)")
                if total == 1
                else translate("TableViewer", "(first {total:,} rows — use SQL to load more)")
            ).format(total=total)
        else:
            label = _rows_label(total)
        if wal_row_count:
            label += translate("TableViewer", "  +{count} from WAL").format(count=wal_row_count)
        if prev_ref_count:
            label += translate("TableViewer", "  +{count} from prev ref").format(
                count=prev_ref_count
            )
        if journal_row_count:
            label += translate("TableViewer", "  +{count} from pre-rollback state").format(
                count=journal_row_count
            )
        self._row_count_label.setText(label)

    def _wal_history_rows(self, table_name: str, columns: list[str]) -> list[dict[str, Any]]:
        """Decode non-Active WAL frames for *table_name*: one _append_row()
        keyword set per decoded record. A record that doesn't fit the
        table's columns keeps every record: its cells stay empty and its
        fields go, numbered and as stored, to "stored" (see _stored_row())."""
        frames = self._get_wal_frames()
        if not frames or self._db_path is None or self._wal_page_size == 0:
            return []

        _status_color: dict[str, object] = {
            "Superseded":  QColor("#cc8800"),
            "Uncommitted": QColor("#4488ff"),
            "Invalid":     QColor("#cc4444"),
            "WAL slack":   Qt.GlobalColor.darkGray,
        }

        try:
            wal_data = Path(str(self._db_path) + "-wal").read_bytes()
        except OSError:
            return []

        wal_index = build_wal_page_index(wal_data, self._wal_page_size)
        page_locator, read_page = page_accessors(self._db_path, self._wal_page_size, wal_index)
        table = self._get_table_layouts().get(table_name)
        if table is None:
            return []

        injected: list[dict[str, Any]] = []
        for f in frames:
            if f["status"] == "Active":
                continue
            if self._wal_frame_tables.get(f["frame"]) != table_name:
                continue

            page_start = f["offset"] + 24
            page_bytes = wal_data[page_start: page_start + self._wal_page_size]
            btree_offset = 100 if f["page"] == 1 else 0
            parsed = decode_table_page(
                page_bytes,
                table,
                page_size=self._wal_page_size,
                btree_offset=btree_offset,
                overflow_reader=read_page,
                problems=self._injection_problems,
                page_num=f"{f['page']} (WAL frame {f['frame']})",
            )
            if not parsed:
                continue

            color = _status_color.get(f["status"])
            from_current = f["frame"] in self._wal_tables_from_current
            label = _Gen(
                QT_TRANSLATE_NOOP("GeneratedView", "WAL {status} (frame {frame}; table from the current state)")
                if from_current
                else QT_TRANSLATE_NOOP("GeneratedView", "WAL {status} (frame {frame})"),
                status=_Gen(f["status"]),
                frame=f["frame"],
            )
            reason_tip = (
                render_value(f["reason"], localized=True) if f["reason"] is not None else None
            )
            if from_current:
                reason_tip = "\n".join(t for t in (reason_tip, _table_from_current_tip()) if t)
            n_cols = len(columns)
            byte_range = (f["offset"], f["offset"] + 24 + self._wal_page_size)
            for row in parsed:
                row_ranges = row_ranges_from_layout(row.layout, page_start, "wal", page_locator)
                if row.issue is not None:
                    injected.append(_stored_row(
                        row.values, row.issue, n_cols, label, color, reason_tip,
                        wal_byte_range=byte_range, wal_row_ranges=row_ranges,
                    ))
                    continue
                padded: list[Any] = (row.values + [None] * n_cols)[:n_cols]
                fields = row.column_fields + [None] * n_cols
                col_ranges: list[list[tuple[int, int]] | None] = [
                    column_ranges_from_layout(row.layout, field, page_start, "wal", page_locator)
                    if field is not None else None
                    for field in fields[:n_cols]
                ]
                injected.append({
                    "row_data": padded, "source_label": label, "row_color": color,
                    "wal_byte_range": byte_range,
                    "wal_row_ranges": row_ranges,
                    "wal_column_ranges": col_ranges,
                    "source_tooltip": reason_tip,
                })

        return injected

    def _get_journal_result(self) -> JournalParseResult | None:
        """Parse (and cache) the -journal companion's copy the parser staged
        next to the working copy, if any. Never re-parses on every call --
        this can be invoked once per table switch (has_journal check)."""
        if self._journal_result_loaded:
            return self._journal_result_cache
        self._journal_result_loaded = True
        if self._journal_path is None:
            return None
        try:
            data = self._journal_path.read_bytes()
        except OSError:
            return None
        self._journal_result_cache = parse_rollback_journal(data)
        return self._journal_result_cache

    def _get_journal_overlay(self) -> dict[int, bytes]:
        result = self._get_journal_result()
        return build_journal_page_overlay(result) if result is not None else {}

    def _pre_rollback_rows(self, table_name: str, columns: list[str]) -> list[dict[str, Any]]:
        """Decode the as-found, pre-rollback version of every page a valid
        journal overrode for *table_name* -- straight from the *base* file's
        own raw bytes, not the journal.

        This is easy to get backwards: the journal holds each overridden
        page's *old* (pre-transaction) content, and that is exactly what
        becomes the default/recovered view once merged (see
        reconstruct_post_rollback_image()) -- the default table view is
        already showing it. What "Show pre-rollback state" (the
        _inject_wal_rows()-style Superseded/Uncommitted analog) needs to
        reveal instead is what the interrupted transaction actually wrote,
        which never got rolled back on disk: the base file's current,
        as-found bytes for that same page. Overflow values show as
        "<OVERFLOW>" rather than being chased -- a page number a valid
        journal overrode says nothing about whether ITS overflow chain was
        also part of the interrupted write. Returns one _append_row()
        keyword set per decoded record; a record that doesn't fit the
        table's columns as in _wal_history_rows().
        """
        result = self._get_journal_result()
        if result is None or not result.mergeable or self._db_path is None:
            return []

        overlay_pages = build_journal_page_overlay(result)  # only page numbers are used here
        if not overlay_pages:
            return []
        page_size = result.page_size
        table = self._get_table_layouts().get(table_name)
        if table is None:
            return []

        injected: list[dict[str, Any]] = []
        n_cols = len(columns)
        label = _Gen(QT_TRANSLATE_NOOP("GeneratedView", "As found (pre-rollback)"))
        color = QColor("#cc8800")
        try:
            with open(self._db_path, "rb") as fh:
                for page_num in overlay_pages:
                    if self._page_table_map.get(page_num) != table_name:
                        continue
                    fh.seek((page_num - 1) * page_size)
                    page_bytes = fh.read(page_size)
                    if len(page_bytes) != page_size:
                        continue
                    btree_offset = 100 if page_num == 1 else 0
                    parsed = decode_table_page(
                        page_bytes, table, page_size=page_size, btree_offset=btree_offset,
                        problems=self._injection_problems, page_num=page_num,
                    )
                    if not parsed:
                        continue

                    page_file_offset = (page_num - 1) * page_size
                    byte_range = (page_file_offset, page_file_offset + page_size)
                    for row in parsed:
                        cell_start, cell_end = row.layout.page_local_range
                        row_ranges = [(page_file_offset + cell_start, page_file_offset + cell_end)]
                        if row.issue is not None:
                            injected.append(_stored_row(
                                row.values, row.issue, n_cols, label, color, None,
                                wal_byte_range=byte_range, wal_row_ranges=row_ranges,
                                injected_file_kind="base",
                            ))
                            continue
                        padded: list[Any] = (row.values + [None] * n_cols)[:n_cols]
                        injected.append({
                            "row_data": padded, "source_label": label, "row_color": color,
                            "wal_byte_range": byte_range,
                            "wal_row_ranges": row_ranges,
                            "wal_column_ranges": None,
                            "injected_file_kind": "base",
                        })
        except OSError:
            return []

        return injected

    def _on_wal_toggle(self, _state: int) -> None:
        """Re-load the current table when the WAL history toggle changes."""
        current = self._current_table()
        if current and not self._is_generated_view(current):
            self._load_table(current)

    def _on_journal_toggle(self, _state: int) -> None:
        """Re-load the current table when the pre-rollback-state toggle changes."""
        current = self._current_table()
        if current and not self._is_generated_view(current):
            self._load_table(current)

    def _on_prev_ref_toggle(self, _state: int) -> None:
        """Re-load the current table when the prev-ref diff toggle changes."""
        current = self._current_table()
        if current and not self._is_generated_view(current):
            self._load_table(current)

    def _inject_prev_ref_rows(
        self,
        table_name: str,
        columns: list[str],
        append_row: object,
    ) -> int:
        """Append deleted and modified-previous-version rows from the inactive Realm ref.

        Color coding mirrors the WAL viewer:
          - deleted  (in prev ref, not in active): red
          - prev version (modified row, previous state): orange
        Returns the number of rows injected.
        """
        prev_ref_all: dict | None = (
            self._data.get("__prev_ref_data") if isinstance(self._data, dict) else None
        )
        if not prev_ref_all:
            return 0
        prev_data = prev_ref_all.get(table_name)
        if not prev_data:
            return 0

        active_data = self._data.get(table_name) or {}
        active_obj_keys: list = active_data.get("__obj_keys") or []
        active_rows: list = active_data.get("rows") or []
        prev_obj_keys: list = prev_data.get("__obj_keys") or []
        prev_rows: list = prev_data.get("rows") or []

        active_by_key = {
            k: list(r) for k, r in zip(active_obj_keys, active_rows) if k is not None
        }
        prev_by_key = {
            k: list(r) for k, r in zip(prev_obj_keys, prev_rows) if k is not None
        }

        n_cols = len(columns)
        del_color = QColor("#cc3333")
        mod_color = QColor("#cc8800")
        injected = 0

        for key, prev_row in prev_by_key.items():
            padded_prev = (prev_row + [None] * n_cols)[:n_cols]
            if key not in active_by_key:
                append_row(  # type: ignore[operator]
                    padded_prev, _Gen(QT_TRANSLATE_NOOP("GeneratedView", "deleted")), del_color
                )
                injected += 1
            else:
                padded_active = (active_by_key[key] + [None] * n_cols)[:n_cols]
                if padded_prev != padded_active:
                    append_row(  # type: ignore[operator]
                        padded_prev,
                        _Gen(QT_TRANSLATE_NOOP("GeneratedView", "prev version")),
                        mod_color,
                    )
                    injected += 1

        return injected

    def _load_summary(self) -> None:
        """Show tables and views with row counts; label includes full schema object counts."""
        conn = self._ensure_db()
        if conn is None:
            return
        cursor = conn.cursor()
        try:
            rows_tv = cursor.execute(
                "SELECT name, type FROM sqlite_master "
                "WHERE type IN ('table', 'view') ORDER BY type, name"
            ).fetchall()
            counts = dict(
                cursor.execute(
                    "SELECT type, COUNT(*) FROM sqlite_master "
                    "WHERE type IN ('table', 'view', 'index', 'trigger') GROUP BY type"
                ).fetchall()
            )
        except Exception as exc:
            self._sql_status.setStyleSheet("color: red;")
            self._sql_status.setText(str(exc))
            return

        self._reset_source_model()
        _set_headers(
            self._source_model,
            _gens(
                QT_TRANSLATE_NOOP("GeneratedView", "Name (generated)"),
                QT_TRANSLATE_NOOP("GeneratedView", "Type"),
                QT_TRANSLATE_NOOP("GeneratedView", "Rows"),
            ),
        )
        self._sql_status.setStyleSheet("")

        for name, obj_type in rows_tv:
            try:
                count = cursor.execute(
                    f"SELECT COUNT(*) FROM {quote_ident(name)}"  # noqa: S608
                ).fetchone()[0]
            except Exception:
                count = "?"
            name_item = QStandardItem(name)
            name_item.setEditable(False)
            type_item = QStandardItem(obj_type)
            type_item.setEditable(False)
            if isinstance(count, int):
                count_item = _gen_item(
                    _Gen(QT_TRANSLATE_NOOP("GeneratedView", "{count:,} row"), count=count)
                    if count == 1
                    else _Gen(QT_TRANSLATE_NOOP("GeneratedView", "{count:,} rows"), count=count)
                )
            else:
                count_item = QStandardItem("?")
            count_item.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            count_item.setEditable(False)
            if isinstance(count, int):
                count_item.setData(count, Qt.ItemDataRole.UserRole)
            self._source_model.appendRow([name_item, type_item, count_item])

        self._resize_and_cap()

        def _c(key: str) -> int:
            return counts.get(key, 0)

        def _count(n: int, one: str, many: str) -> str:
            return (one if n == 1 else many).format(count=n)

        parts = [
            _count(
                _c("table"),
                translate("TableViewer", "{count} table"),
                translate("TableViewer", "{count} tables"),
            ),
            _count(
                _c("view"),
                translate("TableViewer", "{count} view"),
                translate("TableViewer", "{count} views"),
            ),
            _count(
                _c("index"),
                translate("TableViewer", "{count} index"),
                translate("TableViewer", "{count} indexes"),
            ),
            _count(
                _c("trigger"),
                translate("TableViewer", "{count} trigger"),
                translate("TableViewer", "{count} triggers"),
            ),
        ]
        summary = ", ".join(parts)
        self._row_count_label.setText(f"({summary})")  # i18n: keep -- layout
        self._sql_status.setText(summary)
        self._refresh_sql_completions()

    def _load_db_structure(self) -> None:
        """Show all schema objects (tables, views, indexes, triggers) with structural info."""
        conn = self._ensure_db()
        if conn is None:
            return
        cursor = conn.cursor()
        try:
            objects = cursor.execute(
                "SELECT name, type, tbl_name, sql FROM sqlite_master "
                "WHERE type IN ('table', 'view', 'index', 'trigger') ORDER BY type, name"
            ).fetchall()
        except Exception as exc:
            self._sql_status.setStyleSheet("color: red;")
            self._sql_status.setText(str(exc))
            return

        self._reset_source_model()
        _set_headers(
            self._source_model,
            _gens(
                QT_TRANSLATE_NOOP("GeneratedView", "Name (generated)"),
                QT_TRANSLATE_NOOP("GeneratedView", "Type"),
                QT_TRANSLATE_NOOP("GeneratedView", "Info"),
            ),
        )
        self._sql_status.setStyleSheet("")

        for name, obj_type, tbl_name, sql in objects:
            name_item = QStandardItem(name)
            name_item.setEditable(False)
            type_item = QStandardItem(obj_type)
            type_item.setEditable(False)

            info_text: str | _Gen
            if obj_type == "table":
                try:
                    cols = cursor.execute(f"PRAGMA table_info({quote_ident(name)})").fetchall()
                    col_names = ", ".join(r[1] for r in cols)
                    info_text = f"({col_names})"
                except Exception:
                    info_text = ""
            elif obj_type == "view":
                info_text = (sql or "").replace("\n", " ").strip()
            elif obj_type == "index":
                try:
                    idx_rows = cursor.execute(
                        f"PRAGMA index_info({quote_ident(name)})"
                    ).fetchall()
                    cols = ", ".join(r[2] for r in idx_rows if r[2])
                    if cols:
                        info_text = f"ON {tbl_name} ({cols})"
                    else:
                        # SQL keeps its keyword; only Crush's placeholder is translated.
                        info_text = _Gen(
                            "ON {table} ({columns})",  # i18n: keep -- SQL, not translated
                            table=tbl_name,
                            columns=_Gen(QT_TRANSLATE_NOOP("GeneratedView", "(expression)")),
                        )
                except Exception:
                    info_text = f"ON {tbl_name}"
            elif obj_type == "trigger":
                first_line = (sql or "").split("\n")[0].strip()
                info_text = first_line if first_line else f"ON {tbl_name}"
            else:
                info_text = ""

            info_item = (
                _gen_item(info_text) if isinstance(info_text, _Gen) else QStandardItem(info_text)
            )
            info_item.setEditable(False)
            self._source_model.appendRow([name_item, type_item, info_item])

        self._resize_and_cap()
        total = self._source_model.rowCount()
        self._row_count_label.setText(
            (
                translate("TableViewer", "({total} schema object)")
                if total == 1
                else translate("TableViewer", "({total} schema objects)")
            ).format(total=total)
        )
        self._sql_status.setText("")

    def _get_wal_frames(self) -> list[dict] | None:
        """Parse WAL file and return classified frame list (cached)."""
        if self._wal_frames_cache is not None:
            return self._wal_frames_cache
        if self._db_path is None:
            return None
        wal_path = Path(str(self._db_path) + "-wal")
        if not wal_path.exists():
            return None
        try:
            data = wal_path.read_bytes()
        except OSError:
            return None

        self._wal_problems = []
        classified = classify_wal_frames(data, self._wal_problems)
        if classified is None:
            return None
        page_size, raw = classified
        self._wal_page_size = page_size
        self._wal_frames_cache = raw

        # Build page→table map (best-effort; silently ignore errors)
        conn = self._ensure_raw_db()
        if conn is not None:
            try:
                self._page_table_map = self._build_page_table_map(conn, data, page_size)
            except Exception:
                self._page_table_map = {}
        # Each frame's table as of the state its transaction wrote (a page
        # freed or reused later keeps the table it had then).
        self._wal_state_problems = []
        self._wal_tables_from_current = set()
        checkpoint = self._data.get("__wal_checkpoint") if isinstance(self._data, dict) else None
        try:
            self._wal_frame_tables = wal_frame_tables(
                Path(self._db_path), data, raw, page_size, self._page_table_map,
                self._wal_state_problems, checkpoint, self._wal_tables_from_current,
            )
        except Exception as exc:  # noqa: BLE001 -- the frames keep the current map, marked
            # No earlier state could be rebuilt: every frame gets the table
            # its page has now; a Superseded/Uncommitted frame's row says so.
            _logger.warning("Earlier WAL states of %s could not be rebuilt: %s", self._db_path, exc, exc_info=True)
            self._wal_state_problems = [ParseIssue("sqlite_wal.states_failed", detail=str(exc))]
            self._wal_frame_tables = {
                f["frame"]: self._page_table_map[f["page"]] for f in raw if f["page"] in self._page_table_map
            }
            self._wal_tables_from_current = {
                f["frame"] for f in raw
                if f["status"] in ("Superseded", "Uncommitted") and f["frame"] in self._wal_frame_tables
            }

        return raw

    def _load_wal_frames(self) -> None:
        """Show full WAL frame inventory."""
        frames = self._get_wal_frames()
        self._reset_source_model()
        _set_headers(
            self._source_model,
            _gens(
                QT_TRANSLATE_NOOP("GeneratedView", "Frame"),
                QT_TRANSLATE_NOOP("GeneratedView", "Page"),
                QT_TRANSLATE_NOOP("GeneratedView", "Transaction"),
                QT_TRANSLATE_NOOP("GeneratedView", "Status"),
                QT_TRANSLATE_NOOP("GeneratedView", "Table"),
                QT_TRANSLATE_NOOP("GeneratedView", "RowID"),
                QT_TRANSLATE_NOOP("GeneratedView", "Offset (B)"),
                QT_TRANSLATE_NOOP("GeneratedView", "Content"),
            ),
        )
        if not frames:
            diag_issues = self._data.get("__wal_diag", []) if isinstance(self._data, dict) else []
            parser_diag = (
                _Localized(
                    " | ".join(render_value(i) for i in diag_issues),
                    " | ".join(render_value(i, localized=True) for i in diag_issues),
                )
                if diag_issues
                else None
            )
            diag = _wal_diag(self._db_path, parser_diag)
            item = _gen_item(
                _Gen(
                    QT_TRANSLATE_NOOP(
                        "GeneratedView", "No WAL file found or format not recognised — {diag}"
                    ),
                    diag=diag,
                )
            )
            item.setEditable(False)
            self._source_model.appendRow([item])
            self._row_count_label.setText("")
            return

        _status_color: dict[str, object] = {
            "Superseded":  QColor("#cc8800"),
            "Uncommitted": QColor("#4488ff"),
            "Invalid":     QColor("#cc4444"),
            "WAL slack":   Qt.GlobalColor.darkGray,
        }

        wal_data = self._get_wal_data()
        wal_page_overlay = self._get_wal_page_overlay()

        def _overflow_reader(page_num: int) -> bytes | None:
            return _read_freelist_page(self._db_path, page_num, self._wal_page_size, wal_page_overlay)

        layouts = self._get_table_layouts()

        # Resolves where a decoded row's overflow segments live, so a row's
        # byte provenance covers them too (same as _inject_wal_rows()).
        page_locator: Callable[[int], tuple[str, int] | None] | None = None
        if self._db_path is not None and self._wal_page_size:
            page_locator, _read = page_accessors(
                self._db_path, self._wal_page_size,
                build_wal_page_index(wal_data, self._wal_page_size),
            )

        frame_problems: list[Any] = []
        for f in frames:
            color = _status_color.get(f["status"])
            table_name = self._wal_frame_tables.get(f["frame"], "—")
            page_start = f["offset"] + 24

            # One table row per decoded record; a frame without any keeps
            # exactly one row saying why, so no frame drops out of the list.
            table = layouts.get(table_name)
            records: list[ListedCell] = []
            placeholder: str | _Gen = "—"
            if f["salt_ok"] and wal_data is not None and self._wal_page_size:
                page_bytes = wal_data[page_start: page_start + self._wal_page_size]
                btree_offset = 100 if f["page"] == 1 else 0
                records, state = list_page_cells(
                    page_bytes,
                    table,
                    page_size=self._wal_page_size,
                    btree_offset=btree_offset,
                    overflow_reader=_overflow_reader,
                    problems=frame_problems,
                    page_num=f"{f['page']} (WAL frame {f['frame']})",
                )
                if state == PAGE_INDEX_NOT_TABLE:
                    placeholder = _Gen(QT_TRANSLATE_NOOP(
                        "GeneratedView",
                        "(index b-tree page outside every table's b-tree: an ordinary index or no longer in use — not table rows)",
                    ))
                elif state == PAGE_EMPTY:
                    placeholder = _Gen(QT_TRANSLATE_NOOP("GeneratedView", "(empty leaf page)"))
                elif not records:
                    placeholder = _Gen(QT_TRANSLATE_NOOP("GeneratedView", "(not a leaf page)"))
            no_rowid = (
                _Gen(QT_TRANSLATE_NOOP("GeneratedView", "no rowid (WITHOUT ROWID)"))
                if table is not None and table.without_rowid
                else None
            )

            def _item(
                text: str | _Gen, sort_val: object = None, _c: object = color
            ) -> QStandardItem:
                it = _gen_item(text) if isinstance(text, _Gen) else QStandardItem(text)
                it.setEditable(False)
                if sort_val is not None:
                    it.setData(sort_val, Qt.ItemDataRole.UserRole)
                if _c is not None:
                    it.setForeground(_c)
                return it

            def _append(
                rowid: int | None, content: str | _Gen,
                row_ranges: list[tuple[int, int]] | None,
                is_record: bool = True,
                issue: Any = None,
            ) -> None:
                frame_item = _item(str(f["frame"]), f["frame"])
                if self._wal_page_size:
                    frame_item.setData("wal", _STRUCTURE_FILE_KIND_ROLE)
                    frame_item.setData(
                        (f["offset"], f["offset"] + 24 + self._wal_page_size),
                        _STRUCTURE_BYTE_RANGE_ROLE,
                    )
                    if row_ranges:
                        frame_item.setData(row_ranges, _WAL_ROW_RANGES_ROLE)

                status_item = _item(_Gen(f["status"]))
                if f["reason"] is not None:
                    status_item.setToolTip(plain_tooltip(render_value(f["reason"], localized=True)))
                content_item = _item(content)
                if issue is not None:
                    # Shown as stored: why it isn't placed into the columns.
                    content_item.setToolTip(plain_tooltip(render_value(issue, localized=True)))

                if f["frame"] in self._wal_tables_from_current:
                    table_item = _item(_Gen(
                        QT_TRANSLATE_NOOP("GeneratedView", "{table} (from the current state)"), table=table_name,
                    ))
                    table_item.setToolTip(plain_tooltip(_table_from_current_tip()))
                else:
                    table_item = _item(table_name)

                self._source_model.appendRow([
                    frame_item,
                    _item(str(f["page"]),                    f["page"]),
                    _item(str(f["tx"]) if f["tx"] else "—",  f["tx"] or 0),
                    status_item,
                    table_item,
                    _item(
                        str(rowid) if rowid is not None
                        else no_rowid if no_rowid is not None and is_record
                        else "—",
                        rowid,
                    ),
                    _item(str(f["offset"]),                  f["offset"]),
                    content_item,
                ])

            if not records:
                _append(None, placeholder, None, is_record=False)
            for cell in records:
                row_ranges = (
                    row_ranges_from_layout(cell.layout, page_start, "wal", page_locator)
                    if page_locator is not None else None
                )
                _append(
                    cell.rowid,
                    _format_wal_row_content(cell.values, list(cell.names or ())),
                    row_ranges,
                    issue=cell.issue,
                )

        self._resize_and_cap()
        self._set_source_status(
            self._wal_problems + self._page_table_problems + self._wal_state_problems + frame_problems)

        # Rows are records, the status breakdown counts frames -- say both.
        counts = Counter(f["status"] for f in frames)
        totals = translate("TableViewer", "{frames} frames, {rows} rows").format(
            frames=len(frames), rows=self._source_model.rowCount()
        )
        parts = []
        for status in ("Active", "Superseded", "Uncommitted", "Invalid", "WAL slack"):
            n = counts.get(status, 0)
            if n:
                parts.append(f"{n} {_gen_text(status).lower()}")  # i18n: keep -- layout
        frame_breakdown = translate("TableViewer", "frames: {breakdown}").format(
            breakdown=", ".join(parts)  # i18n: keep -- layout
        )
        self._row_count_label.setText(f"({totals}; {frame_breakdown})")  # i18n: keep -- layout
        self._sql_status.setText(
            translate("TableViewer", "Double-click a row to open the raw page in the hex viewer — "
            "click a Content cell to see the full decoded value below")
        )

    def _load_journal_records(self) -> None:
        """Full raw inventory of a -journal companion's page records: every
        live cell, every deleted-but-still-recoverable freeblock, and every
        non-zero unallocated-space gap on each journaled page -- reusing the
        same decoders as the WAL Frames/Freeblocks/Unallocated Space tabs,
        since a journal page record is byte-for-byte the same page format
        (see crush.core.sqlite_journal.extract_journal_rows()). Shown
        regardless of whether the journal validated as mergeable, so an
        examiner can still inspect a corrupt/partial journal's raw content --
        only the default table view's automatic merge (see _ensure_db())
        requires full validation.
        """
        self._reset_source_model()
        _set_headers(
            self._source_model,
            _gens(
                QT_TRANSLATE_NOOP("GeneratedView", "Segment"),
                QT_TRANSLATE_NOOP("GeneratedView", "Record"),
                QT_TRANSLATE_NOOP("GeneratedView", "Page"),
                QT_TRANSLATE_NOOP("GeneratedView", "Table"),
                QT_TRANSLATE_NOOP("GeneratedView", "Kind"),
                QT_TRANSLATE_NOOP("GeneratedView", "RowID"),
                QT_TRANSLATE_NOOP("GeneratedView", "Value"),
                QT_TRANSLATE_NOOP("GeneratedView", "Checksum"),
                QT_TRANSLATE_NOOP("GeneratedView", "Offset (B)"),
            ),
        )
        result = self._get_journal_result()
        if result is None or self._journal_path is None:
            item = _gen_item(
                _Gen(
                    QT_TRANSLATE_NOOP(
                        "GeneratedView", "No -journal companion found or it could not be read"
                    )
                )
            )
            item.setEditable(False)
            self._source_model.appendRow([item])
            self._row_count_label.setText("")
            return
        if not result.segments:
            item = _gen_item(
                _Gen(
                    QT_TRANSLATE_NOOP(
                        "GeneratedView", "Journal present but not a valid rollback journal -- {error}"
                    ),
                    error=result.error,
                )
            )
            item.setEditable(False)
            self._source_model.appendRow([item])
            self._row_count_label.setText("")
            return

        self._ensure_page_table_map()  # cached after first call; works with or without a -wal file
        # A journal record holds a page as it was before the interrupted
        # transaction: its table is the one of the state the rollback
        # restores (base file + every journaled page). A journal that doesn't
        # validate restores no state that can be trusted; then the current
        # map, as for WAL frames outside the log.
        journal_problems: list[Any] = []
        journal_tables = self._page_table_map
        overlay = build_journal_page_overlay(result)
        if overlay and self._db_path is not None:
            try:
                journal_tables = page_tables_of_state(
                    Path(self._db_path), result.page_size, overlay, journal_problems,
                )
            except Exception:  # noqa: BLE001 -- same fallback as an unvalidated journal
                journal_tables = self._page_table_map

        _kind_color: dict[str, object] = {
            "Live cell":              None,
            "Index cell":             Qt.GlobalColor.darkGray,
            "Freeblock (deleted)":    QColor("#cc4444"),
            "Unallocated slack":      Qt.GlobalColor.darkGray,
        }

        rows = extract_journal_rows(result, journal_problems)
        layouts = self._get_table_layouts()
        unplaced: dict[tuple[int, str], list[list[Any]]] = {}
        kind_counts: Counter[str] = Counter()
        with self._dynamic_sort_suspended():
            for row in rows:
                table_name = journal_tables.get(row.page_num, "—")
                kind = row.kind
                rowid_text: str | _Gen = str(row.rowid) if row.rowid is not None else "—"
                values = row.values
                table = layouts.get(table_name)
                issue: ParseIssue | None = None
                if kind == "Index cell" and table is not None and table.without_rowid:
                    # A WITHOUT ROWID table's row: its PRIMARY KEY columns,
                    # not a rowid, identify it.
                    kind = "Live cell"
                    rowid_text = _Gen(QT_TRANSLATE_NOOP("GeneratedView", "no rowid (WITHOUT ROWID)"))
                    placed = record_to_columns(table, row.values or [])
                    if placed is not None:
                        values = placed[0]
                    else:
                        issue = placement_issue(table, row.values or [])
                        unplaced.setdefault((row.page_num, table_name), []).append(row.values or [])
                color = _kind_color.get(kind)

                value_text: str | _Gen
                if issue is not None:
                    # Doesn't fit the table's columns: fields as stored, numbered.
                    value_text = _format_wal_row_content(row.values or [], [])
                elif row.values is not None:
                    value_text = str(values)
                elif row.raw is not None and not any(row.raw):
                    value_text = _Gen(
                        QT_TRANSLATE_NOOP("GeneratedView", "(all zero — {size} B)"),
                        size=len(row.raw),
                    )
                elif row.raw is not None:
                    value_text = row.raw.decode("utf-8", errors="replace")
                else:
                    value_text = ""

                seg_item = QStandardItem(str(row.segment_index))
                seg_item.setData("journal", _STRUCTURE_FILE_KIND_ROLE)
                seg_item.setData(
                    (row.file_offset, row.file_offset + row.byte_length),
                    _STRUCTURE_BYTE_RANGE_ROLE,
                )

                def _item(
                    text: str | _Gen, sort_val: object = None, _c: object = color
                ) -> QStandardItem:
                    it = _gen_item(text) if isinstance(text, _Gen) else QStandardItem(text)
                    it.setEditable(False)
                    if sort_val is not None:
                        it.setData(sort_val, Qt.ItemDataRole.UserRole)
                    if _c is not None:
                        it.setForeground(_c)
                    return it

                if color is not None:
                    seg_item.setForeground(color)
                seg_item.setEditable(False)
                value_item = _item(value_text)
                if issue is not None:
                    value_item.setToolTip(plain_tooltip(render_value(issue, localized=True)))

                self._source_model.appendRow([
                    seg_item,
                    _item(str(row.record_index),               row.record_index),
                    _item(str(row.page_num),                   row.page_num),
                    _item(table_name),
                    _item(_Gen(kind)),
                    _item(rowid_text, row.rowid if row.rowid is not None else 0),
                    value_item,
                    _item(
                        _Gen(QT_TRANSLATE_NOOP("GeneratedView", "valid"))
                        if row.checksum_valid
                        else _Gen(QT_TRANSLATE_NOOP("GeneratedView", "MISMATCH"))
                    ),
                    _item(str(row.file_offset),                 row.file_offset),
                ])

                kind_counts[kind] += 1

        self._set_source_status(journal_problems + [
            rows_not_mapped_issue(layouts[name], page_num, records)
            for (page_num, name), records in unplaced.items()
        ])
        self._resize_and_cap()
        n_bad = sum(1 for r in rows if not r.checksum_valid)
        parts = [translate("TableViewer", "{count} total").format(count=len(rows))]
        for kind in ("Live cell", "Index cell", "Freeblock (deleted)", "Unallocated slack"):
            n = kind_counts.get(kind, 0)
            if n:
                parts.append(f"{n} {_gen_text(kind).lower()}")  # i18n: keep -- layout
        if n_bad:
            parts.append(
                translate("TableViewer", "{count} checksum mismatch").format(count=n_bad)
            )
        self._row_count_label.setText(f"({', '.join(parts)})")  # i18n: keep -- layout
        merged_note = (
            translate("TableViewer", "already merged into the current view above")
            if result.mergeable
            else translate("TableViewer", "NOT merged into the current view -- {reason}").format(
                reason=result.error
                or translate("TableViewer", "checksum validation failed")
            )
        )
        self._sql_status.setText(
            translate(
                "TableViewer",
                "Every entry's own bytes are in this -journal file ({merged_note}). Double-click a row to open its exact bytes in the hex viewer.",
            ).format(merged_note=merged_note)
        )

    def _get_wal_data(self) -> bytes | None:
        """Return (and cache) the raw -wal sidecar's bytes, or None if there
        isn't one. Shared by every caller that needs the live WAL's content
        (as opposed to _get_wal_frames()'s classified, page-size-validated
        frame list) so the file is only read once per viewer instance."""
        if self._wal_data_loaded:
            return self._wal_data_cache
        self._wal_data_loaded = True
        if self._db_path is not None:
            try:
                self._wal_data_cache = Path(str(self._db_path) + "-wal").read_bytes()
            except OSError:
                self._wal_data_cache = None
        return self._wal_data_cache

    def _get_wal_page_overlay(self) -> dict[int, bytes]:
        """Return (and cache) {page_num: bytes} for whatever the live -wal
        file has committed but not yet checkpointed into the base file.

        Every SQLite-recovery scanner (sqlite_freelist, sqlite_freeblocks,
        sqlite_unallocated) reads the base file's raw bytes directly rather
        than through sqlite3, so none of them see WAL content on their own —
        a page whose current, forensically-relevant content sits only in a
        not-yet-checkpointed WAL frame would otherwise look stale, missing,
        or (for the freelist header itself) simply absent even though
        PRAGMA freelist_count on a live connection already reports it.
        """
        if self._wal_page_overlay_cache is not None:
            return self._wal_page_overlay_cache
        page_size = self._get_page_size()
        self._wal_page_overlay_cache = build_wal_page_overlay(self._get_wal_data(), page_size)
        return self._wal_page_overlay_cache

    def _get_page_size(self) -> int:
        """Return (and cache) the database file's page size via PRAGMA --
        on the file as stored (_ensure_raw_db()): every caller reads the
        file's raw pages, which for an encrypted database are ciphertext and
        must not be parsed (no page size: those views say so)."""
        if self._db_page_size:
            return self._db_page_size
        conn = self._ensure_raw_db()
        if conn is None:
            return 0
        try:
            row = conn.execute("PRAGMA page_size").fetchone()
            self._db_page_size = int(row[0]) if row else 0
        except Exception:
            self._db_page_size = 0
        return self._db_page_size

    def _ensure_page_table_map(self) -> dict[int, str]:
        """Return (and cache) self._page_table_map, building it on demand.

        _get_wal_frames() also populates it, but only as a side effect of a
        live -wal file existing — most forensic SQLite files have long
        since been checkpointed and have no -wal sidecar, so the embedded
        Hex pane's sync can't rely on that path alone.
        """
        if self._page_table_map:
            return self._page_table_map
        page_size = self._get_page_size()
        conn = self._ensure_raw_db()
        if conn is None or page_size == 0:
            return self._page_table_map
        try:
            self._page_table_map = self._build_page_table_map(conn, self._get_wal_data(), page_size)
        except Exception:
            pass
        return self._page_table_map

    def _get_table_layouts(self) -> dict[str, TableRecordLayout]:
        """Return (and cache) every table's record layout from the declared
        schema (rowid vs WITHOUT ROWID, record column order) -- read on the
        raw database like the page→table map."""
        if self._table_layouts is not None:
            return self._table_layouts
        conn = self._ensure_raw_db()
        if conn is None:
            return {}
        try:
            self._table_layouts = read_table_layouts(conn)
        except Exception:
            self._table_layouts = {}
        return self._table_layouts

    def _get_freelist_data(self) -> tuple[list[dict], list[dict]]:
        """Return (and cache) (freelist entries, carved leftover rows)."""
        if self._freelist_cache is not None:
            return self._freelist_cache
        page_size = self._get_page_size()
        if self._db_path is None or page_size == 0:
            self._freelist_cache = ([], [])
            return self._freelist_cache
        wal_pages = self._get_wal_page_overlay()
        problems: list[Any] = []
        entries = walk_freelist_pages(self._db_path, page_size, wal_pages, problems)
        carved = carve_freelist_rows(self._db_path, page_size, entries, wal_pages, problems)
        self._freelist_problems = problems
        self._freelist_cache = (entries, carved)
        return self._freelist_cache

    def _carve_targets(self, conn: sqlite3.Connection | None) -> dict[str, CarveTarget]:
        """Every table and index a carved freelist cell could match."""
        if conn is None:
            return {}
        try:
            return carve_targets(conn)
        except Exception:
            return {}

    def _table_record_columns(self) -> dict[str, list[str]]:
        """Each table's column names in record order, for structure-view
        labels (a WITHOUT ROWID table's PRIMARY KEY columns first)."""
        return {name: record_field_names(t) for name, t in self._get_table_layouts().items()}

    def _load_freelist_recovery(self) -> None:
        """Carve leftover cells out of freed (freelist) pages: table-leaf
        pages and index b-tree pages.

        SQLite does not zero freed pages by default, so a page that used to
        hold table data can still carry its old cells until reused. Since a
        freed page is no longer referenced by any B-tree, the table it
        originally belonged to cannot be determined with certainty —
        "Candidate Tables" is a heuristic match by column count, refined by
        whether each value's storage class is possible under the candidate
        column's type affinity (see candidate_tiers() in sqlite_freelist.py).
        Table-leaf cells match rowid tables, index b-tree cells WITHOUT ROWID
        tables and ordinary indexes. All matches are shown, tiered by
        confidence, rather than guessing a single one.
        """
        self._reset_source_model()
        conn = self._ensure_db()
        page_size = self._get_page_size()

        if conn is None or self._db_path is None or page_size == 0:
            _set_headers(
                self._source_model,
                _gens(
                    QT_TRANSLATE_NOOP("GeneratedView", "Freelist Recovery (generated)"),
                ),
            )
            item = _gen_item(
                _Gen(QT_TRANSLATE_NOOP("GeneratedView", "Database file or page size unavailable"))
            )
            item.setEditable(False)
            self._source_model.appendRow([item])
            self._row_count_label.setText("")
            return

        # Fast path: already cached, populate directly.
        if self._freelist_cache is not None:
            entries, carved = self._freelist_cache
            schema_cols = self._carve_targets(conn)
            self._render_freelist_recovery(entries, carved, schema_cols)
            return

        # Slow path: walk_freelist_pages/carve_freelist_rows haven't run yet
        # for this database -- do the full scan off the UI thread.
        def _work() -> tuple[list[dict], list[dict], dict[str, CarveTarget]]:
            entries, carved = self._get_freelist_data()
            schema_cols = self._carve_targets(self._ensure_db())
            return entries, carved, schema_cols

        def _on_done(result: object) -> None:
            entries, carved, schema_cols = result  # type: ignore[misc]
            self._render_freelist_recovery(entries, carved, schema_cols)

        def _on_error(message: str) -> None:
            self._sql_status.setStyleSheet("color: red;")
            self._sql_status.setText(
                translate("TableViewer", "Error scanning freelist pages: {message}").format(
                    message=message
                )
            )

        run_with_busy_dialog(
            self, translate("TableViewer", "Scanning freelist pages…"), _work, _on_done, _on_error
        )

    def _render_freelist_recovery(
        self,
        entries: list[dict],
        carved: list[dict],
        schema_cols: dict[str, CarveTarget],
    ) -> None:
        """Store freshly (re)scanned freelist data and (re)populate the
        table, refreshing the 'View as' pivot options against it."""
        self._freelist_render_state = (entries, carved, schema_cols)
        self._refresh_freelist_table_filter_options(carved, schema_cols)
        self._populate_freelist_recovery_table(
            entries, carved, schema_cols, self._freelist_table_filter.currentData()
        )

    def _refresh_freelist_table_filter_options(
        self, carved: list[dict], schema_cols: dict[str, CarveTarget]
    ) -> None:
        """Populate the 'View as' combo with every table or index that is a
        candidate (either tier) for at least one carved row, keeping the
        current selection if it is still valid."""
        candidate_tables: set[str] = set()
        for c in carved:
            for _rowid, values in c["rows"]:
                full, count_only = candidate_tiers(values, c["btree"], schema_cols)
                candidate_tables.update(full)
                candidate_tables.update(count_only)

        # Item data is the table name (None = all tables); the text is only
        # the display, so a table that happens to be called like the
        # "all tables" entry can't be confused with it.
        previous = self._freelist_table_filter.currentData()
        self._freelist_table_filter.blockSignals(True)
        self._freelist_table_filter.clear()
        self._freelist_table_filter.addItem(translate("TableViewer", "(all tables)"), None)
        for name in sorted(candidate_tables):
            self._freelist_table_filter.addItem(self._candidate_label(name, schema_cols), name)
        idx = self._freelist_table_filter.findData(previous) if previous is not None else 0
        self._freelist_table_filter.setCurrentIndex(idx if idx >= 0 else 0)
        self._freelist_table_filter.blockSignals(False)

        visible = bool(candidate_tables)
        self._freelist_table_filter.setVisible(visible)
        self._freelist_table_filter_label.setVisible(visible)

    def _on_freelist_table_filter_changed(self, _index: object) -> None:
        if self._freelist_render_state is None:
            return
        self._cell_detail_label.setText(translate("TableViewer", "—  No cell selected"))
        self._cell_detail_view.setPlainText("")
        entries, carved, schema_cols = self._freelist_render_state
        self._populate_freelist_recovery_table(
            entries, carved, schema_cols, self._freelist_table_filter.currentData()
        )

    @staticmethod
    def _candidate_label(name: str, targets: dict[str, CarveTarget]) -> str:
        """A candidate's name; an ordinary index's marked as one."""
        target = targets.get(name)
        if target is not None and target.kind == "index":
            return translate("TableViewer", "{name} (index)").format(name=name)
        return name

    @staticmethod
    def _freelist_cell_text(v: Any) -> str:
        if v is None:
            return ""
        if isinstance(v, bytes):
            return v.decode("utf-8", errors="replace")
        return str(v)

    def _populate_freelist_recovery_table(
        self,
        entries: list[dict],
        carved: list[dict],
        schema_cols: dict[str, CarveTarget],
        selected_table: str | None = None,
    ) -> None:
        problems = self._freelist_problems
        not_matched = unmatched_targets(schema_cols)
        self._reset_source_model()
        self._set_source_status(problems + ([not_matched] if not_matched is not None else []))
        if not entries:
            _set_headers(
                self._source_model,
                _gens(
                    QT_TRANSLATE_NOOP("GeneratedView", "Freelist Recovery (generated)"),
                ),
            )
            item = (
                QStandardItem("")
                if problems
                else _gen_item(_Gen(QT_TRANSLATE_NOOP("GeneratedView", "No freelist pages found")))
            )
            item.setEditable(False)
            self._source_model.appendRow([item])
            self._row_count_label.setText("")
            return

        pivot_table = selected_table or None
        pivot_target = schema_cols.get(pivot_table) if pivot_table else None
        pivot_cols = list(target_columns(pivot_target)) if pivot_target is not None else []

        # The pivoted table's own column names are file data; the rest is Crush's.
        headers: list[str | _Gen]
        if pivot_table:
            headers = _gens(
                QT_TRANSLATE_NOOP("GeneratedView", "Page"),
                QT_TRANSLATE_NOOP("GeneratedView", "Kind"),
                QT_TRANSLATE_NOOP("GeneratedView", "RowID"),
                QT_TRANSLATE_NOOP("GeneratedView", "Match"),
            )
            headers += pivot_cols
        else:
            max_cols = max(
                (len(values) for c in carved for _rowid, values in c["rows"]), default=0
            )
            headers = _gens(
                QT_TRANSLATE_NOOP("GeneratedView", "Page"),
                QT_TRANSLATE_NOOP("GeneratedView", "Kind"),
                QT_TRANSLATE_NOOP("GeneratedView", "RowID"),
                QT_TRANSLATE_NOOP("GeneratedView", "Candidate Tables"),
            )
            headers += [
                _Gen(QT_TRANSLATE_NOOP("GeneratedView", "col{index}"), index=i)
                for i in range(max_cols)
            ]
        _set_headers(self._source_model, headers)

        cand_tooltip = translate(
            "TableViewer",
            "✓ = column count and value types both match (higher confidence). "
            "Others match column count only — value types don't rule them out, "
            "but don't confirm them either.",
        )
        total_rows = 0
        with self._dynamic_sort_suspended():
            for c in carved:
                page = c["page"]
                # An index b-tree cell is a WITHOUT ROWID table's row or an
                # ordinary index's entry: no rowid, values in record order.
                kind = (
                    translate("TableViewer", "{kind}, index b-tree").format(kind=c["kind"])
                    if c["btree"] == "index" else c["kind"]
                )
                for rowid, values in c["rows"]:
                    full, count_only = candidate_tiers(values, c["btree"], schema_cols)
                    full_labels = [self._candidate_label(n, schema_cols) for n in full]
                    count_labels = [self._candidate_label(n, schema_cols) for n in count_only]
                    rowid_text = "—" if rowid is None else str(rowid)

                    if pivot_table:
                        if pivot_table in full:
                            match_item = _gen_item(
                                _Gen(QT_TRANSLATE_NOOP("GeneratedView", "✓ types match"))
                            )
                            match_item.setForeground(QColor("#2a9d8f"))
                        elif pivot_table in count_only:
                            match_item = _gen_item(
                                _Gen(QT_TRANSLATE_NOOP("GeneratedView", "count only"))
                            )
                            match_item.setForeground(Qt.GlobalColor.gray)
                        else:
                            continue  # row isn't a candidate for the pivoted table at all
                        match_item.setToolTip(cand_tooltip)
                        lead_items = [
                            QStandardItem(str(page)),
                            QStandardItem(kind),
                            QStandardItem(rowid_text),
                            match_item,
                        ]
                        n_value_cols = len(pivot_cols)
                        if pivot_target is not None:
                            values = cell_as_target(pivot_target, values)
                    else:
                        if full and count_only:
                            cand_text = (
                                "✓ " + ", ".join(full_labels) + "   |   " + ", ".join(count_labels)
                            )
                        elif full:
                            cand_text = "✓ " + ", ".join(full_labels)
                        elif count_only:
                            cand_text = ", ".join(count_labels)
                        else:
                            cand_text = "—"
                        cand_item = QStandardItem(cand_text)
                        cand_item.setToolTip(cand_tooltip)
                        if full and not count_only:
                            cand_item.setForeground(QColor("#2a9d8f"))
                        elif count_only and not full:
                            cand_item.setForeground(Qt.GlobalColor.gray)
                        lead_items = [
                            QStandardItem(str(page)),
                            QStandardItem(kind),
                            QStandardItem(rowid_text),
                            cand_item,
                        ]
                        n_value_cols = len(headers) - 4

                    items = lead_items
                    for i in range(n_value_cols):
                        text = self._freelist_cell_text(values[i]) if i < len(values) else ""
                        items.append(QStandardItem(text))
                    for it in items:
                        it.setEditable(False)
                    self._source_model.appendRow(items)
                    total_rows += 1

        self._resize_and_cap()
        n_pages_with_data = len({c["page"] for c in carved})
        if pivot_table:
            self._row_count_label.setText(
                translate(
                    "TableViewer", "({total_rows} rows carved matching '{pivot_table}')"
                ).format(total_rows=total_rows, pivot_table=pivot_table)
            )
            self._sql_status.setText(
                translate(
                    "TableViewer",
                    "Showing carved rows candidate for table '{pivot_table}', columns mapped to its real names — this is still a candidate match, not a confirmed recovery. ✓ rows also match on value types (higher confidence); 'count only' rows match column count alone. Double-click a row to open the raw page in the hex viewer.",
                ).format(pivot_table=pivot_table)
            )
        else:
            self._row_count_label.setText(
                translate(
                    "TableViewer",
                    "({entries_count} freelist pages, {n_pages_with_data} with recoverable data, {total_rows} rows carved)",
                ).format(
                    entries_count=len(entries),
                    n_pages_with_data=n_pages_with_data,
                    total_rows=total_rows,
                )
            )
            if total_rows == 0:
                self._sql_status.setText(
                    translate(
                        "TableViewer",
                        "{entries_count} freed page(s) found, but none still carry leftover cell data — not a parsing failure. Either a later allocation already overwrote them, or secure_delete was enabled at write time.",
                    ).format(entries_count=len(entries))
                )
            else:
                self._sql_status.setText(
                    translate(
                        "TableViewer",
                        "Candidate tables are a heuristic match — the source table cannot be "
                        "determined with certainty from a freed page. ✓-marked candidates match on "
                        "both column count and value types (higher confidence); unmarked candidates "
                        "match column count only. Cells from index b-tree pages are rows of a "
                        "WITHOUT ROWID table or entries of an ordinary index (marked '(index)'; "
                        "an index entry is not table data); their values are in stored order, "
                        "PRIMARY KEY first. Values spilling onto overflow "
                        "pages are reconstructed when those pages are still on the freelist "
                        "unmodified; otherwise shown as '<OVERFLOW>'. Double-click a row to open the "
                        "raw page in the hex viewer.",
                    )
                )

    def _get_page_table_map(self) -> dict[int, str]:
        """Return (and cache) {page_num: table_name}, WAL-aware like
        _get_wal_frames() builds it -- unlike that method, this one is
        reachable without ever visiting the WAL Frames tab first (Freeblocks
        and Unallocated Space use it too), so it has to fetch the WAL data
        itself rather than assume _page_table_map was already populated."""
        if self._page_table_map:
            return self._page_table_map
        conn = self._ensure_raw_db()
        page_size = self._get_page_size()
        if conn is None or page_size == 0:
            return {}
        try:
            self._page_table_map = self._build_page_table_map(conn, self._get_wal_data(), page_size)
        except Exception:
            self._page_table_map = {}
        return self._page_table_map

    def _get_freeblocks_data(self) -> list[dict]:
        """Return (and cache) every freeblock found anywhere in the database file."""
        if self._freeblocks_cache is not None:
            return self._freeblocks_cache
        page_size = self._get_page_size()
        if self._db_path is None or page_size == 0:
            self._freeblocks_cache = []
            return self._freeblocks_cache
        self._freeblocks_problems = []
        self._freeblocks_cache = scan_database_freeblocks(
            self._db_path, page_size, self._get_wal_page_overlay(), self._freeblocks_problems
        )
        return self._freeblocks_cache

    def _load_freeblocks(self) -> None:
        """Carve leftover cell fragments out of in-page freeblocks.

        Unlike the Freelist Recovery tab (whole freed pages), this catches
        ordinary single-row DELETEs that never freed an entire page — SQLite
        splices the deleted cell into the page's freeblock list instead of
        zeroing it. The freeblock's own 4-byte header overwrites the start
        of the old cell, so the leftover bytes are shown raw rather than
        decoded into columns.
        """
        self._reset_source_model()
        conn = self._ensure_db()
        page_size = self._get_page_size()

        if conn is None or self._db_path is None or page_size == 0:
            _set_headers(
                self._source_model,
                _gens(
                    QT_TRANSLATE_NOOP("GeneratedView", "Freeblocks (generated)"),
                ),
            )
            item = _gen_item(
                _Gen(QT_TRANSLATE_NOOP("GeneratedView", "Database file or page size unavailable"))
            )
            item.setEditable(False)
            self._source_model.appendRow([item])
            self._row_count_label.setText("")
            return

        # Fast path: everything needed is already cached from a previous
        # visit to this or another SQLite-recovery tab -- populate directly,
        # no need for a background thread/busy dialog.
        if (
            self._freeblocks_cache is not None
            and self._page_table_map
            and self._freelist_cache is not None
        ):
            freelist_pages = {e["page"] for e in self._freelist_cache[0]}
            self._populate_freeblocks_table(
                self._freeblocks_cache, self._page_table_map, freelist_pages
            )
            return

        # Slow path: at least one of these caches is cold and needs a full
        # file scan (scan_database_freeblocks / build_page_table_map /
        # walk_freelist_pages+carve_freelist_rows) -- do that off the UI
        # thread so the window stays responsive instead of freezing for
        # however long the scan takes on this particular database.
        def _work() -> tuple[list[dict], dict[int, str], set[int]]:
            freeblocks = self._get_freeblocks_data()
            page_table_map = self._get_page_table_map()
            freelist_pages = {e["page"] for e in self._get_freelist_data()[0]}
            return freeblocks, page_table_map, freelist_pages

        def _on_done(result: object) -> None:
            freeblocks, page_table_map, freelist_pages = result  # type: ignore[misc]
            self._populate_freeblocks_table(freeblocks, page_table_map, freelist_pages)

        def _on_error(message: str) -> None:
            self._sql_status.setStyleSheet("color: red;")
            self._sql_status.setText(
                translate("TableViewer", "Error scanning freeblocks: {message}").format(
                    message=message
                )
            )

        run_with_busy_dialog(
            self, translate("TableViewer", "Scanning for freeblocks…"), _work, _on_done, _on_error
        )

    def _populate_freeblocks_table(
        self,
        freeblocks: list[dict],
        page_table_map: dict[int, str],
        freelist_pages: set[int],
    ) -> None:
        problems = self._freeblocks_problems + self._page_table_problems
        self._set_source_status(problems)
        if not freeblocks:
            _set_headers(
                self._source_model,
                _gens(
                    QT_TRANSLATE_NOOP("GeneratedView", "Freeblocks (generated)"),
                ),
            )
            item = (
                QStandardItem("")
                if problems
                else _gen_item(_Gen(QT_TRANSLATE_NOOP("GeneratedView", "No freeblocks found")))
            )
            item.setEditable(False)
            self._source_model.appendRow([item])
            self._row_count_label.setText("")
            return

        _set_headers(
            self._source_model,
            _gens(
                QT_TRANSLATE_NOOP("GeneratedView", "Page"),
                QT_TRANSLATE_NOOP("GeneratedView", "Table"),
                QT_TRANSLATE_NOOP("GeneratedView", "Offset (B)"),
                QT_TRANSLATE_NOOP("GeneratedView", "Size (B)"),
                QT_TRANSLATE_NOOP("GeneratedView", "Data"),
            ),
        )

        page_size = self._get_page_size()
        wal_index = build_wal_page_index(self._get_wal_data(), page_size)

        with self._dynamic_sort_suspended():
            for fb in freeblocks:
                page = fb["page"]
                origin = _page_origin(page, fb.get("page_type"), page_table_map, freelist_pages)
                raw = fb["data"]
                text: str | _Gen
                if not raw:
                    text = ""
                elif not any(raw):
                    # A string of NUL bytes decodes fine but renders as an
                    # invisible blank cell in the table -- indistinguishable
                    # from "nothing here" even though Size (B) shows this
                    # freeblock is real. Say so explicitly instead (this is
                    # itself a legitimate, forensically meaningful result:
                    # e.g. secure_delete was on, or the space was never
                    # written to before being linked into the freeblock).
                    text = _Gen(
                        QT_TRANSLATE_NOOP("GeneratedView", "(all zero — {size} B)"), size=len(raw)
                    )
                else:
                    text = raw.decode("utf-8", errors="replace")

                page_item = QStandardItem(str(page))
                if page_size:
                    file_kind, page_file_offset = _page_file_location(page, page_size, wal_index)
                    page_item.setData(file_kind, _STRUCTURE_FILE_KIND_ROLE)
                    # A freeblock declaring more bytes than its page has left
                    # (freeblock.overruns_page) is marked up to the page end
                    # only: the bytes after it belong to the next page.
                    end = min(fb["offset"] + fb["size"], page_size)
                    page_item.setData(
                        (page_file_offset + fb["offset"], page_file_offset + end),
                        _STRUCTURE_BYTE_RANGE_ROLE,
                    )
                items = [
                    page_item,
                    _gen_item(origin) if isinstance(origin, _Gen) else QStandardItem(origin),
                    QStandardItem(str(fb["offset"])),
                    QStandardItem(str(fb["size"])),
                    _gen_item(text) if isinstance(text, _Gen) else QStandardItem(text),
                ]
                for it in items:
                    it.setEditable(False)
                self._source_model.appendRow(items)

        self._resize_and_cap()
        self._row_count_label.setText(
            translate("TableViewer", "({freeblocks_count} freeblocks)").format(
                freeblocks_count=len(freeblocks)
            )
        )
        self._sql_status.setText(
            translate(
                "TableViewer",
                "Raw leftover bytes from deleted cells still linked in each page's freeblock "
                "list — not decoded into columns, since the freeblock's own header overwrites "
                "the start of the original cell. Double-click a row to open the raw page in "
                "the hex viewer.",
            )
        )

    def _get_unallocated_data(self) -> list[dict]:
        """Return (and cache) every non-empty unallocated-space gap in the file."""
        if self._unallocated_cache is not None:
            return self._unallocated_cache
        page_size = self._get_page_size()
        if self._db_path is None or page_size == 0:
            self._unallocated_cache = []
            return self._unallocated_cache
        self._unallocated_problems = []
        self._unallocated_cache = scan_database_unallocated(
            self._db_path, page_size, self._get_wal_page_overlay(), self._unallocated_problems
        )
        return self._unallocated_cache

    def _load_unallocated_space(self) -> None:
        """Show raw bytes from the gap between each table-leaf page's cell-pointer
        array and its cell-content area.

        Unlike Freeblocks, this space isn't a maintained structure — it's
        just whatever bytes happen to be sitting there, and SQLite makes no
        promise they're leftover row content rather than zeroed space or
        stale pointer values from a shrunk pointer array. Shown raw and
        unfiltered so the analyst can judge each entry themselves; entries
        that were entirely zero are not shown at all (nothing to judge).
        """
        self._reset_source_model()
        conn = self._ensure_db()
        page_size = self._get_page_size()

        if conn is None or self._db_path is None or page_size == 0:
            _set_headers(
                self._source_model,
                _gens(
                    QT_TRANSLATE_NOOP("GeneratedView", "Unallocated Space (generated)"),
                ),
            )
            item = _gen_item(
                _Gen(QT_TRANSLATE_NOOP("GeneratedView", "Database file or page size unavailable"))
            )
            item.setEditable(False)
            self._source_model.appendRow([item])
            self._row_count_label.setText("")
            return

        # Fast path: already cached, populate directly.
        if (
            self._unallocated_cache is not None
            and self._page_table_map
            and self._freelist_cache is not None
        ):
            freelist_pages = {e["page"] for e in self._freelist_cache[0]}
            self._populate_unallocated_table(
                self._unallocated_cache, self._page_table_map, freelist_pages
            )
            return

        # Slow path: at least one of these needs a fresh full-file scan.
        def _work() -> tuple[list[dict], dict[int, str], set[int]]:
            entries = self._get_unallocated_data()
            page_table_map = self._get_page_table_map()
            freelist_pages = {e["page"] for e in self._get_freelist_data()[0]}
            return entries, page_table_map, freelist_pages

        def _on_done(result: object) -> None:
            entries, page_table_map, freelist_pages = result  # type: ignore[misc]
            self._populate_unallocated_table(entries, page_table_map, freelist_pages)

        def _on_error(message: str) -> None:
            self._sql_status.setStyleSheet("color: red;")
            self._sql_status.setText(
                translate("TableViewer", "Error scanning unallocated space: {message}").format(
                    message=message
                )
            )

        run_with_busy_dialog(
            self,
            translate("TableViewer", "Scanning unallocated space…"),
            _work,
            _on_done,
            _on_error,
        )

    def _populate_unallocated_table(
        self,
        entries: list[dict],
        page_table_map: dict[int, str],
        freelist_pages: set[int],
    ) -> None:
        problems = self._unallocated_problems + self._page_table_problems
        self._set_source_status(problems)
        if not entries:
            _set_headers(
                self._source_model,
                _gens(
                    QT_TRANSLATE_NOOP("GeneratedView", "Unallocated Space (generated)"),
                ),
            )
            item = (
                QStandardItem("")
                if problems
                else _gen_item(
                    _Gen(QT_TRANSLATE_NOOP("GeneratedView", "No non-empty unallocated space found"))
                )
            )
            item.setEditable(False)
            self._source_model.appendRow([item])
            self._row_count_label.setText("")
            return

        _set_headers(
            self._source_model,
            _gens(
                QT_TRANSLATE_NOOP("GeneratedView", "Page"),
                QT_TRANSLATE_NOOP("GeneratedView", "Table"),
                QT_TRANSLATE_NOOP("GeneratedView", "Offset (B)"),
                QT_TRANSLATE_NOOP("GeneratedView", "Size (B)"),
                QT_TRANSLATE_NOOP("GeneratedView", "Data"),
            ),
        )

        page_size = self._get_page_size()
        wal_index = build_wal_page_index(self._get_wal_data(), page_size)

        with self._dynamic_sort_suspended():
            for entry in entries:
                page = entry["page"]
                origin = _page_origin(page, entry.get("page_type"), page_table_map, freelist_pages)
                text = entry["data"].decode("utf-8", errors="replace")

                page_item = QStandardItem(str(page))
                if page_size:
                    file_kind, page_file_offset = _page_file_location(page, page_size, wal_index)
                    page_item.setData(file_kind, _STRUCTURE_FILE_KIND_ROLE)
                    page_item.setData(
                        (
                            page_file_offset + entry["offset"],
                            page_file_offset + entry["offset"] + entry["size"],
                        ),
                        _STRUCTURE_BYTE_RANGE_ROLE,
                    )
                items = [
                    page_item,
                    _gen_item(origin) if isinstance(origin, _Gen) else QStandardItem(origin),
                    QStandardItem(str(entry["offset"])),
                    QStandardItem(str(entry["size"])),
                    QStandardItem(text),
                ]
                for it in items:
                    it.setEditable(False)
                self._source_model.appendRow(items)

        self._resize_and_cap()
        self._row_count_label.setText(
            translate(
                "TableViewer", "({entries_count} pages with non-empty unallocated space)"
            ).format(entries_count=len(entries))
        )
        self._sql_status.setText(
            translate(
                "TableViewer",
                "Raw bytes only, not verified as recoverable row content — SQLite doesn't "
                "guarantee anything meaningful survives here, unlike Freeblocks. Often noise "
                "(stale pointer values) or empty. Double-click a row to open the raw page in "
                "the hex viewer.",
            )
        )

    def _on_strings_min_changed(self, _value: int) -> None:
        if self._current_table() == self._strings_label:
            self._load_table(self._strings_label)

    def _load_strings(self) -> None:
        """Every text run in the raw bytes of the db file and, when present,
        its -wal and -journal file, each with the region its bytes sit in
        (see crush.core.sqlite_strings). One row per run: equal values are
        not merged, nothing is trimmed, nothing is capped."""
        self._reset_source_model()
        source = self._strings_source
        if self._db_path is None and source is None:
            _set_headers(self._source_model, _gens(self._strings_label))
            item = _gen_item(_Gen(QT_TRANSLATE_NOOP("GeneratedView", "Database file unavailable")))
            item.setEditable(False)
            self._source_model.appendRow([item])
            self._row_count_label.setText("")
            return

        min_chars = self._strings_min.value()
        if self._strings_cache is not None and self._strings_cache[0] == min_chars:
            _min, result, texts = self._strings_cache
        else:
            def _work() -> tuple[Any, _StringsTexts]:
                if source is not None:
                    scanned = source.scan(min_chars)
                    cell_texts = _StringsTexts(scanned, source.file_labels, source.show_pages)
                else:
                    db_path = self._db_path
                    assert db_path is not None
                    wal_path = Path(str(db_path) + "-wal")
                    wal = wal_path if wal_path.exists() else None
                    scanned = scan_sqlite_strings(db_path, wal, self._journal_path, min_chars)
                    cell_texts = _StringsTexts(scanned)
                # The filter text too, so the first keystroke doesn't build it.
                cell_texts.build_haystack()
                return scanned, cell_texts

            try:
                result, texts = busy_call(
                    self, translate("TableViewer", "Scanning for strings…"), _work,
                )
            except RuntimeError as exc:
                self._sql_status.setStyleSheet("color: red;")
                self._sql_status.setText(
                    translate("TableViewer", "Error scanning for strings: {message}").format(
                        message=str(exc)
                    )
                )
                self._row_count_label.setText("")
                return
            self._strings_cache = (min_chars, result, texts)

        self._set_source_status(result.problems)
        total = texts.total
        if not total:
            _set_headers(self._source_model, _gens(self._strings_label))
            item = _gen_item(
                _Gen(
                    QT_TRANSLATE_NOOP(
                        "GeneratedView", "No strings of at least {count} characters found"
                    ),
                    count=min_chars,
                )
                if result.files
                # Not one file could be read: nothing was searched (the
                # reason is in the status line above).
                else _Gen(QT_TRANSLATE_NOOP(
                    "GeneratedView", "No file could be read -- nothing was searched"
                ))
            )
            item.setEditable(False)
            self._source_model.appendRow([item])
            self._row_count_label.setText("")
        else:
            self._activate_strings_model(_StringsModel(texts, self))
            self._resize_and_cap()
            self._row_count_label.setText(
                translate("TableViewer", "({count:,} strings)").format(count=total)
            )
        if source is not None:
            self._sql_status.setText(source.status_text())
            return
        self._sql_status.setText(
            translate(
                "TableViewer",
                "Text runs in the raw bytes of the db file, -wal and -journal file. "
                "ASCII/UTF-8: printable characters plus tab, LF and CR, and any well-formed "
                "multi-byte UTF-8 character. UTF-16LE/BE: only U+0020–U+007E and "
                "U+00A0–U+00FF plus tab, LF and CR -- other scripts in UTF-16 are not found. "
                "Runs shorter than the minimum length are not listed. "
                "\"type byte only\": no walk from the schema reaches this page copy; its kind "
                "comes from its own b-tree type byte. With Show Hex on, selecting a row "
                "marks the string in its file.",
            )
        )

    def _activate_strings_model(self, model: _StringsModel) -> None:
        """Show *model* through the proxy (the way _load_table_from_query()
        shows a query result), with the search box's text as its filter."""
        old = self._strings_model
        self._strings_model = model
        self._strings_active = True
        self._show_self_sorting_model(model)
        model.set_filter(self._search.text())
        if old is not None and old is not model:
            old.deleteLater()

    def _show_self_sorting_model(self, model: QAbstractTableModel) -> None:
        """Show a model that sorts and filters itself (Strings, Core Data)
        through the proxy: no proxy sorting or filtering, unsorted."""
        self._proxy_model.setDynamicSortFilter(False)
        self._proxy_model.setFilterFixedString("")
        self._table_view.horizontalHeader().setSortIndicator(-1, Qt.SortOrder.AscendingOrder)
        self._proxy_model.sort(-1, Qt.SortOrder.AscendingOrder)
        self._proxy_model.setSourceModel(model)

    def _show_standard_model(self) -> None:
        """Back from a self-sorting model to the standard one, with the
        search box's text as the proxy's filter again."""
        self._proxy_model.setSourceModel(self._source_model)
        self._proxy_model.setDynamicSortFilter(True)
        self._proxy_model.setFilterFixedString(self._search.text())

    def _drop_strings_model(self) -> None:
        """Leave the Strings view's model: back to the standard one, with
        the search box's text as the proxy's filter again."""
        if not self._strings_active:
            return
        self._strings_active = False
        self._show_standard_model()
        if self._strings_model is not None:
            self._strings_model.deleteLater()
            self._strings_model = None

    def _on_table_double_clicked(self, index: object) -> None:
        """Double-click handler: navigate to table from summary, open WAL page in hex viewer, or inspect bytes cell."""
        current = self._current_table()

        if self._cd_rows_shown(self._cd_history_label):
            self._on_cd_history_activated(index, jump=True)  # type: ignore[arg-type]
            return
        if self._cd_rows_shown(self._cd_external_label):
            self._open_cd_external_row(index)  # type: ignore[arg-type]
            return
        if self._query_results_active or self._cd_rows_shown(self._cd_entities_label):
            model_index = self._proxy_model.index(index.row(), index.column())  # type: ignore[union-attr]
            raw = self._proxy_model.data(model_index, Qt.ItemDataRole.UserRole)
            display = self._proxy_model.data(model_index, Qt.ItemDataRole.DisplayRole)
            blob = _coerce_blob(raw)
            display_text = str(display) if display is not None else ""
            if blob is not None:
                is_placeholder = display_text.startswith("<BLOB ") and display_text.endswith(" B>")
                self._preview_blob(
                    blob,
                    display_text=display_text if display_text and not is_placeholder else None,
                    index=index,
                )
            elif display_text:
                self._preview_blob(
                    display_text.encode("utf-8", errors="replace"),
                    display_text=display_text,
                    index=index,
                    from_text=True,
                )
            return

        if self._strings_active:
            # A string's own bytes are marked in the Hex pane on selection;
            # its row holds no cell bytes of its own to open.
            return

        if current in (self._summary_label, self._summary_nav_table):
            src_row = self._proxy_model.mapToSource(
                self._proxy_model.index(index.row(), 0)  # type: ignore[union-attr]
            ).row()
            # _summary_label rows are built by _load_summary (no "Row" prefix col → name at col 0).
            # _summary_nav_table rows go through _load_table which prepends a "Row" col → name at col 1.
            name_col = 0 if current == self._summary_label else 1
            name_item = self._source_model.item(src_row, name_col)
            if name_item and self._table_combo.findText(name_item.text()) >= 0:
                self._table_combo.setCurrentText(name_item.text())
            return

        if current == self._freelist_label:
            if self._db_path is None:
                return
            page_size = self._get_page_size()
            if page_size == 0:
                return
            row = self._proxy_model.mapToSource(self._proxy_model.index(index.row(), 0)).row()  # type: ignore[union-attr]
            page_item = self._source_model.item(row, 0)
            if page_item is None:
                return
            try:
                page_num = int(page_item.text())
            except ValueError:
                return
            page_bytes = _read_freelist_page(
                self._db_path, page_num, page_size, self._get_wal_page_overlay()
            )
            if page_bytes:
                self.open_bytes_requested.emit(page_bytes, f"Freelist page {page_num}")
            return

        if current == self._freeblocks_label:
            if self._db_path is None:
                return
            page_size = self._get_page_size()
            if page_size == 0:
                return
            row = self._proxy_model.mapToSource(self._proxy_model.index(index.row(), 0)).row()  # type: ignore[union-attr]
            page_item = self._source_model.item(row, 0)
            if page_item is None:
                return
            try:
                page_num = int(page_item.text())
            except ValueError:
                return
            page_bytes = _read_freelist_page(
                self._db_path, page_num, page_size, self._get_wal_page_overlay()
            )
            if page_bytes:
                self.open_bytes_requested.emit(page_bytes, f"Page {page_num} (freeblock)")
            return

        if current == self._unallocated_label:
            if self._db_path is None:
                return
            page_size = self._get_page_size()
            if page_size == 0:
                return
            row = self._proxy_model.mapToSource(self._proxy_model.index(index.row(), 0)).row()  # type: ignore[union-attr]
            page_item = self._source_model.item(row, 0)
            if page_item is None:
                return
            try:
                page_num = int(page_item.text())
            except ValueError:
                return
            page_bytes = _read_freelist_page(
                self._db_path, page_num, page_size, self._get_wal_page_overlay()
            )
            if page_bytes:
                self.open_bytes_requested.emit(page_bytes, f"Page {page_num} (unallocated space)")
            return

        if current != self._wal_label:
            source = self._proxy_model.mapToSource(index)
            item = self._source_model.item(source.row(), source.column())
            if item is not None:
                blob = _coerce_blob(item.data(Qt.ItemDataRole.UserRole))
                display_val = item.text()
                if blob is not None:
                    is_blob_placeholder = display_val.startswith("<BLOB ") and display_val.endswith(" B>")
                    decoded = display_val if not is_blob_placeholder and display_val else None
                    self._preview_blob(blob, display_text=decoded, index=index)
                elif display_val:
                    # SQL result cells: no raw bytes, but display text is the decoded content
                    self._preview_blob(
                        display_val.encode("utf-8", errors="replace"),
                        display_text=display_val, index=index, from_text=True,
                    )
            return
        if self._db_path is None or self._wal_page_size == 0:
            return

        row = self._proxy_model.mapToSource(self._proxy_model.index(index.row(), 0)).row()  # type: ignore[union-attr]

        def _user(col: int) -> object:
            return self._source_model.item(row, col).data(Qt.ItemDataRole.UserRole)

        frame_num = _user(0)
        page_num  = _user(1)
        offset    = _user(6)
        if offset is None:
            return

        wal_path = Path(str(self._db_path) + "-wal")
        try:
            wal_data = wal_path.read_bytes()
            page_start = int(offset) + 24  # skip 24-byte frame header
            page_bytes = wal_data[page_start : page_start + self._wal_page_size]
        except OSError:
            return

        if page_bytes:
            self.open_bytes_requested.emit(
                page_bytes,
                f"WAL frame {frame_num} — page {page_num}",
            )

    def _set_structure_view_visible(self, visible: bool) -> None:
        self._sql_bar.setVisible(not visible)
        self._structure_tree.setVisible(visible)
        self._table_view.setVisible(not visible)
        self._cell_detail_panel.setVisible(not visible)

    def _load_file_structure(self) -> None:
        self._set_structure_view_visible(True)
        self._wal_toggle.setVisible(False)
        self._prev_ref_toggle.setVisible(False)
        self._freelist_table_filter.setVisible(False)
        self._freelist_table_filter_label.setVisible(False)
        self._row_count_label.setText("")
        self._sql_status.setStyleSheet("")
        self._sql_status.setText("")
        self._structure_model.removeRows(0, self._structure_model.rowCount())
        _set_headers(
            self._structure_model,
            _gens(
                QT_TRANSLATE_NOOP("GeneratedView", "Structure"),
                QT_TRANSLATE_NOOP("GeneratedView", "Value"),
                QT_TRANSLATE_NOOP("GeneratedView", "Type"),
            ),
        )

        if self._db_path is None:
            self._append_structure_node(
                self._structure_model.invisibleRootItem(),
                StructureNode(
                    "SQLite file",
                    translate("GeneratedView", "database file unavailable"),
                ),
            )
            return

        page_size = self._get_page_size()
        if page_size == 0:
            self._append_structure_node(
                self._structure_model.invisibleRootItem(),
                StructureNode("SQLite file", translate("GeneratedView", "page size unavailable")),
            )
            return

        page_table_map = self._ensure_page_table_map()
        conn = self._ensure_db()
        self._structure_table_columns = self._table_record_columns() if conn is not None else {}
        freelist_entries = self._get_freelist_data()[0]
        try:
            nodes = build_sqlite_structure_tree(
                self._db_path,
                page_size,
                page_table_map,
                freelist_entries,
                self._get_wal_data(),
            )
        except Exception as exc:
            self._append_structure_node(
                self._structure_model.invisibleRootItem(),
                StructureNode(
                    "SQLite file",
                    translate("GeneratedView", "structure parse failed: {error}").format(
                        error=exc
                    ),
                ),
            )
            return

        root = self._structure_model.invisibleRootItem()
        for node in nodes:
            self._append_structure_node(root, node)
        # depth 0 only -- expandToDepth(1) would also expand every "Page N"
        # item itself, firing this tab's lazy-populate-on-expand for all of
        # them immediately and reintroducing the exact eager-decode hang
        # this lazy loading exists to avoid.
        self._structure_tree.expandToDepth(0)
        pages = next((n for n in nodes if n.label == "Pages"), None)
        page_count = len(pages.children) if pages is not None else 0
        self._row_count_label.setText(
            translate("TableViewer", "({page_count:,} pages)").format(page_count=page_count)
        )
        self._sql_status.setText(
            translate(
                "TableViewer",
                "Select a structure item to highlight its bytes; click the hex pane to "
                "select the deepest matching header, page, cell, freeblock, or unallocated entry. "
                "Pages load their cell/column detail on first expand. To find specific content, "
                "query the table itself (SQL) and use Locate in Hex, or search in the hex pane.",
            )
        )
        if self._hex_panel.isVisible():
            self._ensure_hex_pane_loaded()
            self._sync_structure_hex_pane(self._structure_tree.currentIndex())

    def _append_structure_node(self, parent: QStandardItem, node: StructureNode) -> None:
        label = QStandardItem(node.label)
        # A value can be a ParseIssue (unreadable page etc.): UI language.
        value_text = render_value(node.value, localized=True)
        value = QStandardItem(value_text)
        # The cell is one line, elided at the column edge; the tooltip wraps
        # the whole value (nothing is cut off, see _display_cell_value).
        value.setToolTip(
            f"<p style='white-space: pre-wrap'>{html.escape(value_text)}</p>"  # i18n: keep -- markup
        )
        kind = QStandardItem(node.kind)
        for item in (label, value, kind):
            item.setEditable(False)
        if node.file_kind == "wal":
            label.setForeground(QColor("#4488ff"))
            value.setForeground(QColor("#4488ff"))
        label.setData(node.file_kind, _STRUCTURE_FILE_KIND_ROLE)
        if node.byte_range is not None:
            label.setData(node.byte_range, _STRUCTURE_BYTE_RANGE_ROLE)
        if node.highlight_ranges:
            label.setData(node.highlight_ranges, _STRUCTURE_HIGHLIGHT_RANGES_ROLE)
        parent.appendRow([label, value, kind])
        for child in node.children:
            self._append_structure_node(label, child)
        if node.lazy_page is not None:
            label.setData(node.lazy_page, _STRUCTURE_LAZY_PAGE_ROLE)
            placeholder = QStandardItem(translate("GeneratedView", "Loading…"))
            placeholder.setEditable(False)
            placeholder.setSelectable(False)
            label.appendRow([placeholder, QStandardItem(""), QStandardItem("")])

    def _on_structure_item_expanded(self, index: QModelIndex) -> None:
        item = self._structure_model.itemFromIndex(index)
        if item is not None:
            self._populate_structure_page_if_needed(item)

    def _populate_structure_page_if_needed(self, item: QStandardItem) -> bool:
        """Build a "Page N" item's detail children (header/cells/etc.) the
        first time it's expanded -- see StructureNode.lazy_page. Returns
        whether this item actually needed (and got) populating, so callers
        that jump straight to a byte offset can tell whether to re-search
        the now-real children for a more specific match."""
        page_num = item.data(_STRUCTURE_LAZY_PAGE_ROLE)
        if page_num is None:
            return False
        item.setData(None, _STRUCTURE_LAZY_PAGE_ROLE)
        item.removeRows(0, item.rowCount())
        if self._db_path is None:
            return True
        page_size = self._get_page_size()
        try:
            detail_nodes = build_page_detail_nodes(
                self._db_path,
                page_size,
                page_num,
                self._ensure_page_table_map(),
                self._structure_table_columns,
                self._get_wal_data(),
            )
        except Exception as exc:
            self._append_structure_node(
                item, StructureNode(translate("GeneratedView", "Error"), f"{exc}")
            )
            return True
        for node in detail_nodes:
            self._append_structure_node(item, node)
        return True

    # -- Core Data views ------------------------------------------------------

    def _enter_cd_view(self, model: QAbstractTableModel | None = None) -> None:
        """The one way into a Core Data view's grid, whatever the grid
        showed before: leaves query results, the Strings model and the
        previous Core Data model, and replaces the standard model's rows
        with none -- so nothing of the previous view (its rows, their byte
        ranges, the query text) is read for this one. Then shows *model*
        (a Core Data view's own model) when given; otherwise the view fills
        the empty standard model itself."""
        if self._leave_query_results():
            # The status describes the query, not this view.
            self._sql_status.setText("")
            self._sql_status.setStyleSheet("")
        self._drop_strings_model()
        self._drop_cd_model()
        self._reset_source_model()
        if model is not None:
            self._activate_cd_model(model)

    def _activate_cd_model(self, model: QAbstractTableModel) -> None:
        """Show a Core Data view's own model through the proxy (as the
        Strings view does), unsorted, with the search text as its filter.
        Only through _enter_cd_view()."""
        old = [m for m in (self._cd_record_model, self._cd_rows_model) if m is not None and m is not model]
        self._cd_model_active = True
        self._show_self_sorting_model(model)
        if self._search.text():
            self._cd_filter(model, self._search.text())
        if isinstance(model, _cdv.RecordModel):
            self._cd_record_model, self._cd_rows_model = model, None
        else:
            self._cd_record_model, self._cd_rows_model = None, model  # type: ignore[assignment]
        for m in old:
            m.deleteLater()

    def _drop_cd_model(self) -> None:
        if not self._cd_model_active:
            return
        self._cd_model_active = False
        self._show_standard_model()
        for m in (self._cd_record_model, self._cd_rows_model):
            if m is not None:
                m.deleteLater()
        self._cd_record_model = None
        self._cd_rows_model = None

    def _cd_filter(self, model: Any, text: str) -> None:
        """Filter a Core Data view's own model; its search text is built
        behind the wait dialog the first time (every cell of every row)."""
        if text and model.needs_haystack():
            haystack = self._cd_busy(
                translate("TableViewer", "Preparing the search…"), model.build_haystack,
            )
            if haystack is None:
                return
            model.set_haystack(haystack)
        model.set_filter(text)

    def _cd_active_model(self) -> Any:
        return self._cd_record_model or self._cd_rows_model

    def _cd_rows_shown(self, label: str) -> bool:
        """Whether the grid shows the rows of the Core Data view *label*:
        it is the current view and the proxy shows that view's own model --
        not query results, not an empty grid after a failed read. Every row
        action of a Core Data view (detail, double-click, provenance, hex)
        asks this first, so a grid row is never taken for a row of the view."""
        if self._coredata is None or self._current_table() != label or self._query_results_active:
            return False
        source = self._proxy_model.sourceModel()
        if label == self._cd_entities_label:
            return self._cd_record_model is not None and source is self._cd_record_model
        if label == self._cd_history_label:
            return self._cd_rows_model is not None and source is self._cd_rows_model
        return label in self._cd_labels() and source is self._source_model

    def _cd_busy(self, text: str, work: Callable[[], Any]) -> Any:
        """Run Core Data reading off the UI thread behind the wait dialog;
        None (and the error in the status line) when it failed."""
        return self._cd_busy_result(text, work)[0]

    def _cd_busy_result(self, text: str, work: Callable[[], Any]) -> tuple[Any, str | None]:
        """_cd_busy(), also returning the error text (None: it worked)."""
        try:
            return busy_call(self, text, work), None
        except RuntimeError as exc:
            self._sql_status.setStyleSheet("color: red;")
            self._sql_status.setText(str(exc))
            return None, str(exc)

    def _cd_read_failed(self, message: str) -> None:
        """A Core Data view whose rows couldn't be read: an empty grid (the
        previous rows never stay) and *message* -- which read failed and
        why -- in the status line."""
        self._enter_cd_view()
        self._row_count_label.setText("")
        self._sql_status.setStyleSheet("color: red;")
        self._sql_status.setText(message)

    def _cd_rows_text(self, model: Any) -> str:
        """The row count of a Core Data view's model: "(3 of 5,000 rows)"
        while the search filters it."""
        total = model.total_rows()
        if self._search.text():
            return translate("TableViewer", "({visible:,} of {total:,} rows)").format(
                visible=model.rowCount(), total=total,
            )
        return _rows_label(total)

    def _cd_update_count_label(self) -> None:
        model = self._cd_active_model()
        if model is None:
            return
        rows = self._cd_rows_text(model)
        if isinstance(model, _cdv.RecordModel):
            info = self._coredata.entity(model.records.entity)
            rows = translate("TableViewer", "{entity} · table {table} · Z_ENT {ent} {rows}").format(
                entity=model.records.entity, table=model.records.table or "—",
                ent=info.ent if info else "?", rows=rows,
            )
        self._row_count_label.setText(rows)

    def _cd_with_conn(self, fn: Callable[[Any], Any]) -> Callable[[], Any]:
        """*fn(conn)* on a connection the worker thread opens and closes itself."""
        store = self._coredata

        def work() -> Any:
            conn = store.open()
            try:
                return fn(conn)
            finally:
                conn.close()

        return work

    def _cd_entities_note(self) -> str:
        return translate("TableViewer", "Current rows only. Deleted data may be in other views.")

    def _load_cd_entities(self) -> None:
        store = self._coredata
        self._sql_status.setText("")
        # Nothing of the previous view stays in the grid while this one loads.
        self._enter_cd_view()
        if self._cd_counts is None:
            counts, error = self._cd_busy_result(
                translate("TableViewer", "Counting Core Data rows…"),
                self._cd_with_conn(store.row_counts),
            )
            if error is None:
                self._cd_counts = counts
                self._cd_entity_panel.populate(store, counts)
            else:
                # Not cached: counted again the next time the view opens;
                # meanwhile every Rows cell says why it's empty.
                self._cd_entity_panel.populate(
                    store, {}, count_failure=ParseIssue("coredata.count_failed", detail=error),
                )
        name = self._cd_current_entity or self._cd_entity_panel.current()
        if name is None and store.entities:
            first = self._cd_entity_panel.model.item(0, 0)
            name = first.data(_cdv.ENTITY_ROLE) if first is not None else None
        if name is None:
            self._set_source_status([self._cd_entities_note()])
            return
        shown = False
        if self._cd_entity_panel.current() != name:
            # Emits entitySelected -> _show_cd_entity, which takes a pending
            # record (a jump from History or a relationship) with it.
            before = self._cd_entity_shows
            self._cd_entity_panel.select(name)
            shown = self._cd_entity_shows != before
        if not shown:
            # The tree didn't emit (already current): read it here, once --
            # also when that read fails, never a second time.
            pending, self._cd_pending_pk = self._cd_pending_pk, None
            self._show_cd_entity(name, pending)

    def _on_cd_entity_selected(self, name: str) -> None:
        if self._current_table() != self._cd_entities_label:
            return
        pk, self._cd_pending_pk = self._cd_pending_pk, None
        self._show_cd_entity(name, pk)

    def _clear_cd_record_panel(self) -> None:
        self._cd_record_panel.clear()
        self._cd_detail_record = None
        self._cd_detail_row = None

    def _show_cd_entity(self, name: str, select_pk: Any = None) -> None:
        store = self._coredata
        self._cd_entity_shows += 1  # whether a caller's select() already showed it
        records, error = self._cd_busy_result(
            translate("TableViewer", "Reading Core Data records…"),
            self._cd_with_conn(lambda conn: store.load_records(name, conn)),
        )
        # The tree shows *name* selected from here on: the grid, the count
        # and the panel follow it, read or not.
        self._cd_current_entity = name
        self._clear_cd_record_panel()
        if error is not None:
            self._cd_read_failed(
                translate("TableViewer", "Reading the records of {entity} failed: {error}").format(
                    entity=name, error=error,
                )
            )
            return
        # Read: no status of an earlier step (a failed read, a jump) stays
        # above this entity's rows, nor its style.
        self._cd_reset_status()
        model = _cdv.RecordModel(store, records, self)
        self._enter_cd_view(model)
        self._resize_and_cap()
        self._cd_update_count_label()
        statuses: list[Any] = [self._cd_entities_note()]
        entity_status = store.entity_status(name)
        if entity_status is not None:
            statuses.append(entity_status)
        self._set_source_status(statuses)
        if select_pk is not None:
            self._cd_select_pk(select_pk)

    def _cd_reset_status(self) -> None:
        self._sql_status.setText("")
        self._sql_status.setStyleSheet("")

    def _cd_select_pk(self, pk: Any) -> bool:
        model = self._cd_record_model
        # A jump within the same entity: the status is this jump's only.
        self._cd_reset_status()
        if model is None or pk is None:
            # No key to look for: never reported as a missing row.
            return False
        row = model.row_of_pk(pk)
        if row is None and model.has_pk(pk):
            # The record exists but the search filter hides it: never report
            # it as missing -- clear the filter and show it.
            self._search.blockSignals(True)
            self._search.setText("")
            self._search.blockSignals(False)
            self._apply_filter("")
            row = model.row_of_pk(pk)
            self._sql_status.setText(
                translate("TableViewer", "Search cleared to show {entity} Z_PK {pk}.").format(
                    entity=self._cd_current_entity, pk=pk,
                )
            )
        if row is None:
            self._sql_status.setText(
                translate("TableViewer", "{entity} Z_PK {pk}: no such row in the current database state").format(
                    entity=self._cd_current_entity, pk=pk,
                )
            )
            return False
        proxy_index = self._proxy_model.mapFromSource(model.index(row, 1))
        if proxy_index.isValid():
            self._table_view.setCurrentIndex(proxy_index)
            self._table_view.scrollTo(proxy_index)
        return True

    def _cd_current_record(self) -> tuple[Any, tuple[Any, ...], Any, Any] | None:
        """(records, row values, Z_PK, rowid) of the grid's current Entities row."""
        model = self._cd_record_model
        current = self._table_view.currentIndex()
        if model is None or not current.isValid():
            return None
        row = self._proxy_model.mapToSource(current).row()
        if not 0 <= row < model.rowCount():
            return None
        values = model.record_values(row)
        return model.records, values, _cdv.pk_value(model.records.columns, values), model.rowid(row)

    def _update_cd_record_detail(self) -> None:
        record = self._cd_current_record()
        if record is None:
            # No current row (a filter reset cleared it): the panel keeps
            # the record it shows, with that record's own identity.
            return
        records, values, pk, rowid = record
        key = (records.entity, id(records), pk, id(values))
        if self._cd_detail_row == key:
            return
        self._cd_detail_row = key
        store = self._coredata
        try:
            props = store.property_values(records, values)
            rels = store.relationship_values(records, values) if store.model is not None else None
        except Exception as exc:  # noqa: BLE001 -- the grid stays usable
            self._cd_detail_record = None
            self._cd_record_panel.clear()
            self._cd_record_panel.label.setText(str(exc))
            return
        self._cd_detail_record = record
        entity = store.concrete_entity(records, values)
        self._cd_record_panel.show_record(
            entity, pk if pk is not None else f"— (rowid {rowid})", records.table, props, rels,
            note=store.entity_status(entity) if rels is None else None,
        )

    def _on_cd_navigate(self, entity: str, pk: Any) -> None:
        # Back returns to the record the panel shows (its own identity),
        # whatever the grid's current row is now.
        record = self._cd_detail_record
        if record is not None:
            self._cd_back_stack.append((record[0].entity, record[2]))
            self._cd_entity_panel.back_button.setEnabled(True)
        self._cd_go_to(entity, pk)

    def _on_cd_back(self) -> None:
        if not self._cd_back_stack:
            return
        entity, pk = self._cd_back_stack.pop()
        self._cd_entity_panel.back_button.setEnabled(bool(self._cd_back_stack))
        self._cd_go_to(entity, pk)

    def _cd_go_to(self, entity: str, pk: Any) -> None:
        if self._current_table() != self._cd_entities_label:
            self._cd_current_entity = entity
            self._cd_pending_pk = pk
            index = self._table_combo.findData(self._cd_entities_label)
            self._table_combo.setCurrentIndex(index)  # loads the view
            if self._cd_pending_pk is not None and self._cd_record_model is not None:
                pending, self._cd_pending_pk = self._cd_pending_pk, None
                self._cd_select_pk(pending)
            return
        if entity == self._cd_current_entity and self._cd_record_model is not None:
            self._cd_select_pk(pk)
            return
        self._cd_pending_pk = pk
        before = self._cd_entity_shows
        self._cd_entity_panel.select(entity)
        if self._cd_entity_shows == before:  # the tree didn't emit (already current)
            pending, self._cd_pending_pk = self._cd_pending_pk, None
            self._show_cd_entity(entity, pending)

    @staticmethod
    def _cd_row_key(pk: Any, rowid: Any) -> str:
        """How provenance names a row: by Z_PK, by rowid for a table without
        Z_PK (as the External Data view does)."""
        if pk is not None:
            return f"Z_PK {pk}"
        if rowid is not None:
            return f"rowid {rowid}"
        return "no Z_PK, no rowid"  # i18n: keep -- provenance stays English

    def _cd_provenance(
        self, table: str, column: str | None, pk: Any, rowid: Any = None,
        entity: str | None = None, derived: str | None = None,
    ) -> tuple[str, dict[str, str]]:
        """Virtual path and provenance of one stored value. *entity*: the
        row's own entity (a record's concrete entity, a plain row's Z_ENT),
        never the tree's selection. *derived*: the kind of a derived reading
        of the value (a decoded date, a boolean, the entity name) -- its own
        path, so it never shares a tab with the stored value."""
        db_name = _virtual_path_component(self._source_name, "sqlite")
        row_key = self._cd_row_key(pk, rowid)
        path = "/virtual/{db}/{table}/{column}/{row}".format(  # i18n: keep -- path
            db=db_name, table=_virtual_path_component(table, "table"),
            column=_virtual_path_component(column, "column"),
            row=_virtual_path_component(row_key, "row"),
        )
        if derived:
            path += f"/derived-{_virtual_path_component(derived, 'value')}"
        meta = {"Source table": table, "Source column": column or "", "Source row": row_key}
        if entity:
            meta["Core Data entity"] = entity
        if derived:
            meta["Derived reading"] = derived
        return path, meta

    def _on_cd_open_value(self, data: bytes, column: str) -> None:
        """Inspect a value from the record detail: *column* is the SQL column
        it is stored in (provenance names the column, not the property), the
        record the one the panel shows."""
        record = self._cd_detail_record
        if record is None:
            return
        records, values, pk, rowid = record
        path, meta = self._cd_provenance(
            records.table, column, pk, rowid, entity=self._coredata.concrete_entity(records, values),
        )
        meta["Inspected bytes"] = translate("TableViewer", "the cell's bytes")
        BlobInspector(data, self, artifact_path=path, provenance=meta).show()

    def _load_cd_store(self) -> None:
        store = self._coredata
        self._enter_cd_view()
        headers = [
            _cdv.Header(_Gen(QT_TRANSLATE_NOOP("GeneratedView", "Item"))),
            _cdv.Header(_Gen(QT_TRANSLATE_NOOP("GeneratedView", "Value"))),
            _cdv.Header(_Gen(QT_TRANSLATE_NOOP("GeneratedView", "Note"))),
        ]
        rows: list[list[_cdv.Cell]] = []

        def add(item: Any, value: Any, note: Any = None, raw: Any = None) -> None:
            note_cell = _cdv.Cell(render_value(note, localized=True) if note is not None else "")
            if note is not None:
                note_cell.export = render_value(note)
            rows.append([_cdv.Cell(item), _cdv.Cell(value, raw), note_cell])

        add(_Gen(QT_TRANSLATE_NOOP("GeneratedView", "Detected by")),
            ", ".join(store.detection.present))
        for n, meta in enumerate(store.metadata, start=1):
            prefix = f"Z_METADATA[{n}]." if len(store.metadata) > 1 else ""
            add(prefix + "Z_VERSION", _cdv.stored_cell(meta.version).display)
            add(prefix + "Z_UUID", _cdv.stored_cell(meta.store_uuid).display)
            if meta.plist_issue is not None:
                add(prefix + "Z_PLIST", _cdv.stored_cell(meta.plist_raw).display, meta.plist_issue,
                    raw=bytes(meta.plist_raw) if isinstance(meta.plist_raw, (bytes, bytearray, memoryview)) else None)
            else:
                for key, value in store.plist_items(meta.plist):
                    add(f"{prefix}Z_PLIST.{key}", value)
        add(_Gen(QT_TRANSLATE_NOOP("GeneratedView", "Model")),
            render_value(store.model_status, localized=True) if store.model_status else "")
        for issue in store.model_issues:
            add(_Gen(QT_TRANSLATE_NOOP("GeneratedView", "Model")), "", issue)
        add(_Gen(QT_TRANSLATE_NOOP("GeneratedView", "Persistent history")),
            render_value(store.history_status(), localized=True))
        if store.support is not None:
            folder = _cdv.Cell(render_value(store.support.status(), localized=True))
            folder.export = render_value(store.support.status())
            # Found through the folder-name rule .<store>_SUPPORT: a heuristic.
            rows.append([
                _cdv.Cell(_Gen(QT_TRANSLATE_NOOP("GeneratedView", "External data folder"))), folder,
                _cdv.Cell(_cdv.heuristic("folder name"), None, None, _cdv.STATUS_COLOR),
            ])
        for issue in store.issues:
            add(_Gen(QT_TRANSLATE_NOOP("GeneratedView", "Note")), "", issue)
        _cdv.fill_standard_model(self._source_model, headers, rows)
        self._resize_and_cap()
        self._row_count_label.setText(_rows_label(len(rows)))
        self._set_source_status([translate(
            "TableViewer",
            "Some links in these views are heuristic, not stored in the file. Rows marked "
            "\"heuristic\" show where; check the raw values for important findings.",
        )])

    def _load_cd_model(self) -> None:
        store = self._coredata
        self._enter_cd_view()
        self._cd_model_rows = store.model_rows()
        headers, cells = _cdv.model_rows_cells(self._cd_model_rows, with_columns=True)
        _cdv.fill_standard_model(self._source_model, headers, cells)
        self._resize_and_cap()
        self._row_count_label.setText(_rows_label(len(cells)))
        status: list[Any] = [store.model_status] if store.model is None else []
        self._set_source_status(status + list(store.model_issues))

    def _update_cd_object_detail(self, row: int) -> None:
        if not 0 <= row < len(self._cd_model_rows):
            return
        self._cd_object_panel.show_sections(
            _cdv.model_detail_sections(self._coredata, self._cd_model_rows[row])
        )

    def _load_cd_history(self) -> None:
        store = self._coredata
        # Nothing of the previous view stays in the grid while this one loads.
        self._enter_cd_view()
        if self._cd_history_cache is None:
            table, error = self._cd_busy_result(
                translate("TableViewer", "Reading Core Data history…"),
                self._cd_with_conn(lambda conn: _cdv.history_table(store.load_history(conn))),
            )
            if error is not None:
                self._cd_read_failed(translate(
                    "TableViewer", "Reading the Core Data history failed: {error}",
                ).format(error=error))
                return
            self._cd_history_cache = table
        table = self._cd_history_cache
        result = table.result
        self._enter_cd_view(table.model(self))
        self._resize_and_cap()
        self._cd_update_count_label()
        status: list[Any] = [translate("TableViewer", "What the ZCOLUMNS bits stand for is unknown.")]
        if not result.rows:  # empty or unreadable: say so here too
            status.append(store.history_status())
        self._set_source_status(status + list(result.issues))

    def _cd_history_row(self, proxy_index: QModelIndex) -> Any:
        model = self._cd_rows_model
        if model is None or not proxy_index.isValid():
            return None
        return model.row_record(self._proxy_model.mapToSource(proxy_index).row())

    def _on_cd_history_activated(self, proxy_index: QModelIndex, jump: bool) -> None:
        change = self._cd_history_row(proxy_index)
        if change is None or change.entity_name is None:
            return
        info = self._coredata.entity(change.entity_name)
        table = info.table if info else "?"
        if change.target_status is not None or change.target_exists is None:
            # Existence not known (the table couldn't be read): never "gone".
            self._sql_status.setText(render_value(ParseIssue("coredata.history_object_unknown", {
                "entity": change.entity_name, "pk": change.entity_pk,
                "reason": change.target_status or ParseIssue("coredata.no_table", {"tables": table}),
            }), localized=True))
        elif change.target_exists:
            self._sql_status.setText(render_value(ParseIssue("coredata.history_object_exists", {
                "entity": change.entity_name, "pk": change.entity_pk,
            }), localized=True))
            if jump:
                self._cd_back_stack.clear()
                self._cd_entity_panel.back_button.setEnabled(False)
                self._cd_go_to(change.entity_name, change.entity_pk)
        else:
            self._sql_status.setText(render_value(ParseIssue("coredata.history_object_gone", {
                "entity": f"{change.entity_name} ({table})", "pk": change.entity_pk,
            }), localized=True))

    def _load_cd_keys(self) -> None:
        store = self._coredata
        self._enter_cd_view()
        if self._cd_keys_cache is None:
            facts, error = self._cd_busy_result(
                translate("TableViewer", "Reading Core Data keys…"), self._cd_with_conn(store.load_keys),
            )
            if error is not None:
                self._cd_read_failed(translate(
                    "TableViewer", "Reading the Core Data keys failed: {error}",
                ).format(error=error))
                return
            self._cd_keys_cache = facts
        facts = self._cd_keys_cache
        headers = [
            _cdv.Header(_Gen(QT_TRANSLATE_NOOP("GeneratedView", "Entity"))), _cdv.Header("Z_ENT"),
            _cdv.Header(_Gen(QT_TRANSLATE_NOOP("GeneratedView", "Table"))), _cdv.Header("Z_MAX"),
            _cdv.Header(_Gen(QT_TRANSLATE_NOOP("GeneratedView", "Rows"))), _cdv.Header("MIN(Z_PK)"), _cdv.Header("MAX(Z_PK)"),
            _cdv.Header(_Gen(QT_TRANSLATE_NOOP("GeneratedView", "Missing keys below MAX(Z_PK)"))),
            _cdv.Header(_Gen(QT_TRANSLATE_NOOP("GeneratedView", "Missing key values"))),
            _cdv.Header(_Gen(QT_TRANSLATE_NOOP("GeneratedView", "Z_MAX − MAX(Z_PK)"))),
            _cdv.Header(_Gen(QT_TRANSLATE_NOOP("GeneratedView", "Status"))),
        ]
        rows = [[
            _cdv.Cell(f.entity), _cdv.stored_cell(f.ent),
            _cdv.Cell(_cdv.heuristic_value(f.table), None, None, _cdv.STATUS_COLOR) if f.table else _cdv.Cell(""),
            _cdv.stored_cell(f.z_max),
            _cdv.stored_cell(f.rows), _cdv.stored_cell(f.min_pk), _cdv.stored_cell(f.max_pk),
            _cdv.stored_cell(f.missing_count), _cdv.Cell(f.missing_ranges), _cdv.stored_cell(f.max_gap),
            _cdv.status_cell(f.status),
        ] for f in facts]
        _cdv.fill_standard_model(self._source_model, headers, rows)
        self._resize_and_cap()
        self._row_count_label.setText(_rows_label(len(rows)))
        self._set_source_status([translate("TableViewer", "These numbers don't show why keys are missing.")])

    def _load_cd_external(self) -> None:
        store = self._coredata
        self._enter_cd_view()
        if self._cd_external_cache is None:
            def work(conn: Any) -> Any:
                scan = store.scan_external(conn)
                labels = {}
                if store.support is not None and store.support.state == "found":
                    from crush.core.magic import detect_fast_label

                    for row in scan.rows:
                        if row.file is not None and row.file.rel_path not in labels:
                            try:
                                labels[row.file.rel_path] = detect_fast_label(
                                    store.support.head(row.file.rel_path), ""
                                ) or "?"
                            except Exception as exc:  # noqa: BLE001
                                labels[row.file.rel_path] = str(exc)
                return scan, labels

            scanned, error = self._cd_busy_result(
                translate("TableViewer", "Scanning every table for externally stored values…"),
                self._cd_with_conn(work),
            )
            if error is not None:
                self._cd_read_failed(translate(
                    "TableViewer", "Scanning for externally stored values failed: {error}",
                ).format(error=error))
                return
            self._cd_external_cache = scanned
        scan, labels = self._cd_external_cache
        headers = [
            _cdv.Header(_Gen(QT_TRANSLATE_NOOP("GeneratedView", "Kind"))), _cdv.Header(_Gen(QT_TRANSLATE_NOOP("GeneratedView", "Table"))),
            _cdv.Header(_Gen(QT_TRANSLATE_NOOP("GeneratedView", "Column"))), _cdv.Header("rowid"), _cdv.Header("Z_PK"),
            _cdv.Header("Z_ENT"), _cdv.Header(_Gen(QT_TRANSLATE_NOOP("GeneratedView", "UUID / file"))),
            _cdv.Header(_Gen(QT_TRANSLATE_NOOP("GeneratedView", "Model flag"))),
            _cdv.Header(_Gen(QT_TRANSLATE_NOOP("GeneratedView", "Recognised by"))),
            _cdv.Header(_Gen(QT_TRANSLATE_NOOP("GeneratedView", "Raw"))),
            _cdv.Header(_Gen(QT_TRANSLATE_NOOP("GeneratedView", "File status"))),
            _cdv.Header(_Gen(QT_TRANSLATE_NOOP("GeneratedView", "Path"))), _cdv.Header(_Gen(QT_TRANSLATE_NOOP("GeneratedView", "Size"))),
            _cdv.Header(_Gen(QT_TRANSLATE_NOOP("GeneratedView", "Content (by its bytes)"))),
        ]
        location = store.support.location if store.support is not None else ""
        rows = []
        for r in scan.rows:
            status_cell = _cdv.status_cell(r.status)
            if r.status is not None and not (r.file is None or r.kind != "reference"):
                status_cell.color = None  # a found file: no marker
            marks_cell = _cdv.joined_cell([_cdv.heuristic(h).pair() for h in r.heuristics])
            raw_cell = (
                _cdv.Cell(r.raw.hex(" "), r.raw) if r.raw is not None else _cdv.Cell("")
            )  # the cell as stored, complete
            rows.append([
                _cdv.Cell(_cdv.word(r.kind)), _cdv.Cell(r.table or ""), _cdv.Cell(r.column or ""),
                _cdv.stored_cell(r.rowid), _cdv.stored_cell(r.pk), _cdv.stored_cell(r.ent),
                _cdv.Cell(r.name or ""), _cdv.Cell(r.model_flag),
                marks_cell, raw_cell, status_cell,
                _cdv.Cell(f"{location}/{r.file.rel_path}" if r.file is not None else ""),
                _cdv.stored_cell(r.file.size if r.file is not None else None),
                _cdv.Cell(labels.get(r.file.rel_path, "") if r.file is not None else ""),
            ])
        self._cd_external_rows = scan.rows
        _cdv.fill_standard_model(self._source_model, headers, rows)
        self._resize_and_cap()
        self._row_count_label.setText(_rows_label(len(rows)))
        folder: list[Any] = [] if scan.folder_status.code == "coredata.support_found" else [scan.folder_status]
        self._set_source_status(folder + list(scan.issues))

    def _open_cd_external_row(self, proxy_index: QModelIndex) -> None:
        rows = self._cd_external_rows
        source_row = self._proxy_model.mapToSource(proxy_index).row()
        if not 0 <= source_row < len(rows):
            return
        r = rows[source_row]
        meta = {"Core Data store": self._source_name}
        if r.table:
            meta.update({"Source table": r.table, "Source column": r.column or "",
                         "Source row": f"Z_PK {r.pk}" if r.pk is not None else f"rowid {r.rowid}"})
        if r.name:
            meta["External value reference"] = r.name
        if r.heuristics:
            meta["Recognised by"] = "; ".join(  # i18n: keep -- provenance stays English
                _cdv.heuristic(h).pair()[0] for h in r.heuristics
            )
        self._open_cd_file(r.file, meta, r.status)

    def _open_cd_file(self, file: Any, meta: dict[str, str], status: Any) -> None:
        store = self._coredata
        if file is None or store.support is None or store.support.state != "found":
            self._sql_status.setText(render_value(status, localized=True) if status is not None else "")
            return
        path = f"{store.support.location}/{file.rel_path}"
        data = self._cd_busy(translate("TableViewer", "Reading external file…"),
                             lambda: store.support.read(file.rel_path))
        if data is None:
            return
        meta = dict(meta)
        meta["External file"] = path
        request_open_bytes(self, data, path, None, meta)

    def _cd_record_cell(self, index: QModelIndex) -> _CdCell | None:
        """An Entities record's cell: the stored value of the table column
        it shows; for a derived column (a decoded value, the entity name)
        the column it is derived from and the kind of reading."""
        model = self._cd_record_model
        if model is None or not index.isValid() or not self._cd_rows_shown(self._cd_entities_label):
            return None
        source = self._proxy_model.mapToSource(index)
        if not 0 <= source.row() < model.rowCount():
            return None
        grid = model.grid_column(source.column())
        if grid is None:
            return None
        records = model.records
        values = model.record_values(source.row())
        column = model.column_name(source.column())
        if grid.is_entity_name:
            column = next((c for c, _t in records.columns if c.upper() == "Z_ENT"), None)
        return _CdCell(
            records.table, column, model.raw_value(source.row(), source.column()),
            _cdv.pk_value(records.columns, values), model.rowid(source.row()),
            self._coredata.concrete_entity(records, values),
            grid.decode if grid.derived else None,
        )

    def _cd_cell_context(self, index: QModelIndex) -> _CdCell | None:
        """A table cell for the Core Data cell actions: a plain table's cell
        or an Entities record's stored (not derived) cell."""
        if self._coredata is None or not index.isValid() or self._query_results_active:
            return None
        current = self._current_table()
        if current == self._cd_entities_label:
            cell = self._cd_record_cell(index)
            return cell if cell is not None and cell.column is not None and cell.derived is None else None
        if self._is_pseudo_table(current) or current == self._journal_label:
            return None
        table = self._data.get(current) if isinstance(self._data, dict) else None
        if not isinstance(table, dict):
            return None
        columns = table.get("columns") or []
        col = index.column() - 1
        if not 0 <= col < len(columns):
            return None
        raw = _coerce_blob(self._proxy_model.data(index, Qt.ItemDataRole.UserRole))
        upper = [str(c).upper() for c in columns]
        pk = None
        if "Z_PK" in upper:
            pk = self._proxy_model.data(index.siblingAtColumn(upper.index("Z_PK") + 1), Qt.ItemDataRole.DisplayRole)
        # The row's own entity, from its Z_ENT -- never the tree's selection.
        entity = None
        if "Z_ENT" in upper:
            ent = self._proxy_model.data(index.siblingAtColumn(upper.index("Z_ENT") + 1), Qt.ItemDataRole.UserRole)
            info = self._coredata.entity_by_ent(ent)
            entity = info.name if info is not None else None
        row_item = self._source_model.item(self._proxy_model.mapToSource(index).row(), 0)
        rowid = row_item.data(_ROWID_ROLE) if row_item is not None else None
        return _CdCell(current, str(columns[col]), raw, pk, rowid, entity, None)

    def _add_cd_cell_actions(self, menu: QMenu, index: QModelIndex) -> dict[object, Callable[[], None]]:
        """"Open external file" on a reference cell, and "Open without the
        0x01 prefix" on an external-storage column's inline value."""
        cell = self._cd_cell_context(index)
        if cell is None:
            return {}
        table, column, raw, pk = cell.table, cell.column or "", cell.raw, cell.pk
        store = self._coredata
        actions: dict[object, Callable[[], None]] = {}
        name = store.reference_name(raw)
        if name is not None:
            act = menu.addAction(translate("TableViewer", "Open external file (heuristic: byte pattern)"))
            file = store.support.external_file(name) if store.support is not None else None
            meta = {"Core Data store": self._source_name, "Source table": table, "Source column": column,
                    "Source row": self._cd_row_key(pk, cell.rowid), "External value reference": name,
                    "Recognised by": "heuristic: byte pattern; heuristic: folder name"}  # i18n: keep -- provenance
            if cell.entity:
                meta["Core Data entity"] = cell.entity
            status = store.file_status(name, file)
            if file is None:
                act.setToolTip(
                    plain_tooltip(render_value(status, localized=True)) if status is not None else ""
                )
            actions[act] = lambda: self._open_cd_file(file, meta, status)
        if store.is_inline_value(raw):
            offered, note = store.inline_action(table, column)
            if offered:
                label = translate("TableViewer", "Open without the 0x01 prefix (heuristic: byte pattern)")
                if note is not None:
                    label = translate(
                        "TableViewer", "Open without the 0x01 prefix (heuristic: byte pattern; {note})"
                    ).format(note=render_value(note, localized=True))
                act = menu.addAction(label)
                data = bytes(raw)[1:]

                def open_inline() -> None:
                    path, meta = self._cd_provenance(table, column, pk, cell.rowid, cell.entity)
                    meta["Opened bytes"] = render_value(ParseIssue("coredata.inline_provenance"))
                    request_open_bytes(self, data, path + "/without-0x01-prefix", None, meta)

                actions[act] = open_inline
        menu.setToolTipsVisible(True)
        return actions

    def _cd_tooltip_z_ent(self, columns: list[str]) -> None:
        """Plain tables of a store: the stored Z_ENT stays in the cell, its
        entity name is the cell's tooltip."""
        if self._coredata is None:
            return
        upper = [str(c).upper() for c in columns]
        if "Z_ENT" not in upper:
            return
        col = upper.index("Z_ENT") + 1
        for row in range(self._source_model.rowCount()):
            item = self._source_model.item(row, col)
            if item is None:
                continue
            info = self._coredata.entity_by_ent(item.data(Qt.ItemDataRole.UserRole))
            if info is not None:
                item.setToolTip(plain_tooltip(
                    translate("TableViewer", "Core Data entity: {name}").format(name=info.name)
                ))

    def _load_db_info(self) -> None:
        """Show all PRAGMA settings with decoded enum values and descriptions."""
        conn = self._ensure_db()
        if conn is None:
            return
        cursor = conn.cursor()
        self._reset_source_model()
        _set_headers(
            self._source_model,
            _gens(
                QT_TRANSLATE_NOOP("GeneratedView", "Setting (generated)"),
                QT_TRANSLATE_NOOP("GeneratedView", "Value"),
                QT_TRANSLATE_NOOP("GeneratedView", "Description"),
            ),
        )

        # WAL summary block (if present)
        frames = self._get_wal_frames()
        if frames is not None:

            counts = Counter(f["status"] for f in frames)

            def _wal_row(label: str, value: str, desc: str, color: object = None) -> None:
                s = _gen_item(_Gen(label))
                s.setEditable(False)
                v = QStandardItem(value)
                v.setEditable(False)
                d = _gen_item(_Gen(desc))
                d.setForeground(Qt.GlobalColor.gray)
                d.setEditable(False)
                if color is not None:
                    for item in (s, v):
                        item.setForeground(color)
                self._source_model.appendRow([s, v, d])

            wal_path = Path(str(self._db_path) + "-wal")
            wal_size = wal_path.stat().st_size if wal_path.exists() else 0
            _wal_row(
                QT_TRANSLATE_NOOP("GeneratedView", "WAL file size (B)"),
                f"{wal_size:,}",
                QT_TRANSLATE_NOOP("GeneratedView", "Size of the -wal companion file on disk"),
            )
            _wal_row(
                QT_TRANSLATE_NOOP("GeneratedView", "WAL total frames"),
                str(len(frames)),
                QT_TRANSLATE_NOOP("GeneratedView", "Total frames found in WAL file"),
            )
            _wal_row(
                QT_TRANSLATE_NOOP("GeneratedView", "WAL active frames"),
                str(counts.get("Active", 0)),
                QT_TRANSLATE_NOOP(
                    "GeneratedView", "Frames currently read by SQLite (newest per page)"
                ),
            )
            n_sup = counts.get("Superseded", 0)
            _wal_row(
                QT_TRANSLATE_NOOP("GeneratedView", "WAL superseded frames"),
                str(n_sup),
                QT_TRANSLATE_NOOP(
                    "GeneratedView",
                    "Older versions of pages — may contain overwritten or deleted data",
                ),
                QColor("#cc8800") if n_sup else None,
            )
            n_unc = counts.get("Uncommitted", 0)
            _wal_row(
                QT_TRANSLATE_NOOP("GeneratedView", "WAL uncommitted frames"),
                str(n_unc),
                QT_TRANSLATE_NOOP(
                    "GeneratedView",
                    "Frames beyond the last commit marker — captured mid-transaction",
                ),
                QColor("#4488ff") if n_unc else None,
            )
            n_inv = counts.get("Invalid", 0)
            _wal_row(
                QT_TRANSLATE_NOOP("GeneratedView", "WAL invalid frames"),
                str(n_inv),
                QT_TRANSLATE_NOOP(
                    "GeneratedView",
                    "Salt-valid frames outside the log SQLite reads — the frame's own "
                    "checksum or an earlier frame's checksum or salts do not match, or the "
                    "WAL header is not valid (checksum or page size). A transaction still "
                    "open when the file was "
                    "captured also leaves this: SQLite rewrites its frames in place and "
                    "updates the checksums only at commit",
                ),
                QColor("#cc4444") if n_inv else None,
            )
            n_slack = counts.get("WAL slack", 0)
            _wal_row(
                QT_TRANSLATE_NOOP("GeneratedView", "WAL slack frames"),
                str(n_slack),
                QT_TRANSLATE_NOOP(
                    "GeneratedView",
                    "Salt-mismatch frames from a previous WAL cycle — reused WAL space",
                ),
                Qt.GlobalColor.darkGray if n_slack else None,
            )
            wal_data = self._get_wal_data()
            log_end = wal_log_end(wal_data) if wal_data is not None else None
            if log_end is not None:
                _wal_row(
                    QT_TRANSLATE_NOOP("GeneratedView", "WAL log end"),
                    render_value(log_end, localized=True),
                    QT_TRANSLATE_NOOP(
                        "GeneratedView",
                        "Where the log SQLite reads ends; frames from there on are not "
                        "part of the current database state",
                    ),
                )

            # Visual separator
            sep = QStandardItem("─" * 30)
            sep.setForeground(Qt.GlobalColor.gray)
            sep.setEditable(False)
            self._source_model.appendRow([sep, QStandardItem(""), QStandardItem("")])

        # Rollback journal summary block (if a -journal companion was found)
        journal_result = self._get_journal_result()
        if journal_result is not None and self._journal_path is not None:

            def _journal_row(
                label: str, value: str | _Gen, desc: str | _Gen, color: object = None
            ) -> None:
                s = _gen_item(_Gen(label))
                s.setEditable(False)
                v = _gen_item(value) if isinstance(value, _Gen) else QStandardItem(value)
                v.setEditable(False)
                d = _gen_item(desc if isinstance(desc, _Gen) else _Gen(desc))
                d.setForeground(Qt.GlobalColor.gray)
                d.setEditable(False)
                if color is not None:
                    for item in (s, v):
                        item.setForeground(color)
                self._source_model.appendRow([s, v, d])

            journal_size = self._journal_path.stat().st_size if self._journal_path.exists() else 0
            n_records = sum(len(s.records) for s in journal_result.segments)
            n_bad = sum(
                1 for s in journal_result.segments for r in s.records if not r.checksum_valid
            )
            _journal_row(
                QT_TRANSLATE_NOOP("GeneratedView", "Journal file size (B)"),
                f"{journal_size:,}",
                QT_TRANSLATE_NOOP("GeneratedView", "Size of the -journal companion file on disk"),
            )
            _journal_row(
                QT_TRANSLATE_NOOP("GeneratedView", "Journal segments"),
                str(len(journal_result.segments)),
                QT_TRANSLATE_NOOP(
                    "GeneratedView",
                    "Header+records groups (SQLite starts a new one on each mid-transaction sync)",
                ),
            )
            _journal_row(
                QT_TRANSLATE_NOOP("GeneratedView", "Journal page records"),
                str(n_records),
                QT_TRANSLATE_NOOP(
                    "GeneratedView", "Pre-transaction page images captured in this journal"
                ),
            )
            merged_desc: str | _Gen
            if journal_result.mergeable:
                merged_desc = _Gen(
                    QT_TRANSLATE_NOOP(
                        "GeneratedView",
                        "Every segment's header and page checksum validated — the table grid, "
                        "SQL bar, and PRAGMAs above already reflect the post-rollback state",
                    )
                )
            elif journal_result.error:
                # The parser's ParseIssue: shown translated, exported English.
                merged_desc = _Gen(
                    "{error}", error=journal_result.error  # i18n: keep -- layout only
                )
            else:
                merged_desc = _Gen(
                    QT_TRANSLATE_NOOP(
                        "GeneratedView",
                        "One or more page checksums did not validate — "
                        "see the 'Rollback Journal' tab for the raw, unmerged record inventory",
                    )
                )
            _journal_row(
                QT_TRANSLATE_NOOP("GeneratedView", "Journal merged into current view"),
                _Gen(QT_TRANSLATE_NOOP("GeneratedView", "Yes"))
                if journal_result.mergeable
                else _Gen(QT_TRANSLATE_NOOP("GeneratedView", "No")),
                merged_desc,
                QColor("#228833") if journal_result.mergeable else QColor("#cc4444"),
            )
            if n_bad:
                _journal_row(
                    QT_TRANSLATE_NOOP("GeneratedView", "Journal checksum mismatches"),
                    str(n_bad),
                    QT_TRANSLATE_NOOP(
                        "GeneratedView", "Page records that failed checksum validation — not merged"
                    ),
                    QColor("#cc4444"),
                )

            sep2 = QStandardItem("─" * 30)
            sep2.setForeground(Qt.GlobalColor.gray)
            sep2.setEditable(False)
            self._source_model.appendRow([sep2, QStandardItem(""), QStandardItem("")])

        for pragma, label, ptype, enum_map, description in _PRAGMA_CATALOG:
            try:
                row = cursor.execute(f"PRAGMA {pragma}").fetchone()
                raw = row[0] if row else None
            except Exception:
                raw = None

            if raw is None:
                display = "—"
            elif ptype == "bool":
                try:
                    iv = int(raw)
                    display = f"{iv} — {'ON' if iv else 'OFF'}"
                except (ValueError, TypeError):
                    display = str(raw)
            elif ptype == "enum" and enum_map:
                try:
                    iv = int(raw)
                    label_str = enum_map.get(iv, str(iv))
                    display = f"{iv} — {label_str}"
                except (ValueError, TypeError):
                    display = str(raw)
            else:
                display = str(raw)

            setting_item = _gen_item(_Gen(label))
            setting_item.setEditable(False)
            value_item = QStandardItem(display)
            value_item.setEditable(False)
            desc_item = _gen_item(_Gen(description))
            desc_item.setForeground(Qt.GlobalColor.gray)
            desc_item.setEditable(False)
            self._source_model.appendRow([setting_item, value_item, desc_item])

        hint_item = _gen_item(_Gen(QT_TRANSLATE_NOOP("GeneratedView", "Integrity check")))
        hint_item.setEditable(False)
        hint_value = _gen_item(
            _Gen(QT_TRANSLATE_NOOP("GeneratedView", "→ run in SQL bar: PRAGMA integrity_check"))
        )
        hint_value.setForeground(Qt.GlobalColor.gray)
        hint_value.setEditable(False)
        hint_desc = _gen_item(
            _Gen(
                QT_TRANSLATE_NOOP(
                    "GeneratedView", "Scans database for corruption (can be slow on large files)"
                )
            )
        )
        hint_desc.setForeground(Qt.GlobalColor.gray)
        hint_desc.setEditable(False)
        self._source_model.appendRow([hint_item, hint_value, hint_desc])

        self._resize_and_cap()
        self._row_count_label.setText(
            translate("TableViewer", "({_PRAGMA_CATALOG_count} settings)").format(
                _PRAGMA_CATALOG_count=len(_PRAGMA_CATALOG)
            )
        )
        self._sql_input.setPlainText("PRAGMA integrity_check;")  # i18n: keep -- SQL
        self._sql_status.setText("")

    def _on_search_text_changed(self, text: str) -> None:
        if self._strings_active or self._cd_model_active:
            self._strings_filter_timer.start()
            return
        self._apply_filter(text)

    def _apply_filter(self, text: str) -> None:
        # File Structure has no text search of its own -- see _load_file_structure's
        # docstring-equivalent comment for why (would need to either skip
        # not-yet-expanded pages' cell content, silently incomplete, or
        # decode everything to search it, reintroducing the hang this tab's
        # lazy loading exists to avoid). Filter rows by table content: use
        # SQL on the table itself, then "Locate in Hex" / a Hex-pane search
        # to jump to the physical bytes from there.
        if self._current_table() == self._file_structure_label:
            return
        if self._strings_active and self._strings_model is not None:
            # Same matching, done by the model itself (see _StringsModel).
            self._strings_model.set_filter(text)
            visible = self._strings_model.rowCount()
            total = self._strings_model.total_rows()
        elif self._cd_model_active and self._cd_active_model() is not None:
            # Same matching, done by the Core Data view's own model; the
            # count keeps the view's own label (entity, table).
            self._cd_filter(self._cd_active_model(), text)
            self._cd_update_count_label()
            return
        else:
            self._proxy_model.setFilterFixedString(text)
            visible = self._proxy_model.rowCount()
            source = self._proxy_model.sourceModel()
            total = source.rowCount() if source is not None else 0
        if text:
            self._row_count_label.setText(
                translate("TableViewer", "({visible:,} of {total:,} rows)").format(
                    visible=visible, total=total
                )
            )
        else:
            self._row_count_label.setText(_rows_label(total))

    def _ensure_db(self) -> sqlite3.Connection | None:
        # A valid/hot rollback journal's reconstructed "current" image (see
        # SQLiteParser / sqlite_journal.reconstruct_post_rollback_image) is
        # used here instead of the raw base file so the table grid, SQL bar,
        # and DB Info PRAGMAs all consistently reflect the post-rollback
        # state -- the raw-layout tabs (File Structure, Freelist,
        # Freeblocks, Unallocated Space, WAL Frames) read __db_path directly
        # instead of going through this connection for their own page bytes,
        # so they still show the database exactly as it physically sits on
        # disk regardless of this redirect.
        open_path = self._recovered_db_path or self._db_path
        if not open_path or not open_path.exists():
            self._sql_status.setText(translate("TableViewer", "Database file missing"))
            return None
        if self._db_conn is None:
            # The parser's connector opens the same state with the key the
            # database was opened with (SQLCipher); data from elsewhere
            # (e.g. Realm's query copy) brings none.
            connect = self._data.get("__connect") if isinstance(self._data, dict) else None
            if callable(connect):
                try:
                    self._db_conn = connect(lenient=False, named_rows=True)
                except Exception as exc:  # noqa: BLE001 -- said in the status line
                    self._sql_status.setText(str(exc))
                    return None
            else:
                self._db_conn = sqlite3.connect(
                    f"file:{open_path}?mode=ro",
                    uri=True,
                    check_same_thread=False,
                )
                self._db_conn.row_factory = sqlite3.Row
        return self._db_conn

    def _query_db(self) -> Any:
        """The connection the table grid's views, the SQL bar and its
        completions read: the chosen earlier state's copy, else the current
        database (_ensure_db()). Generated and raw views always read the
        current database."""
        if self._state_holder["conn"] is not None:
            return self._state_holder["conn"]
        return self._ensure_db()

    # -- Database states of the WAL ------------------------------------------

    def _ensure_states(self) -> None:
        """Read the database states the WAL gives (once) and show the state
        selector when there is one besides the current state. Only for a
        database the SQLite parser opened (its connector opens a state's
        copy) with the database views shown."""
        if self._states is not None:
            return
        self._states = []
        connect = self._data.get("__connect") if isinstance(self._data, dict) else None
        if not callable(connect) or not self._show_db_tabs or self._db_path is None:
            return
        frames = self._get_wal_frames()
        wal = self._get_wal_data()
        if not frames or not wal or not self._wal_page_size:
            return
        db_path = Path(self._db_path)
        page_size = self._wal_page_size
        checkpoint = self._data.get("__wal_checkpoint")
        encrypted = bool(self._data.get("__encrypted"))
        try:
            states = busy_call(
                self, translate("TableViewer", "Reading the database states of the WAL…"),
                lambda: list_states(db_path, wal, frames, page_size, checkpoint, encrypted),
            )
        except Exception as exc:  # noqa: BLE001 -- said at the selector
            _logger.warning("Database states of %s could not be read: %s", db_path, exc, exc_info=True)
            self._state_combo.blockSignals(True)
            self._state_combo.clear()
            self._state_combo.addItem(translate("TableViewer", "Current"))
            self._state_combo.blockSignals(False)
            self._state_combo.setEnabled(False)
            self._state_combo.setToolTip(
                translate("TableViewer", "Earlier states can't be shown: {error}").format(error=exc)
            )
            self._state_older_btn.setEnabled(False)
            self._state_newer_btn.setEnabled(False)
            self._state_widgets.setVisible(True)
            return
        if len(states) < 2:
            return
        self._states = states
        self._state_index = next(i for i, e in enumerate(states) if e.kind == "current")
        self._state_combo.blockSignals(True)
        self._state_combo.clear()
        for entry in states:
            self._state_combo.addItem(render_value(entry.label(), localized=True))
        model = self._state_combo.model()
        for i, entry in enumerate(states):
            if entry.unavailable is not None:
                item = model.item(i) if isinstance(model, QStandardItemModel) else None
                if item is not None:
                    item.setEnabled(False)
                    item.setToolTip(render_value(entry.unavailable, localized=True))
        self._state_combo.setCurrentIndex(self._state_index)
        self._state_combo.blockSignals(False)
        self._state_widgets.setVisible(True)
        self._update_state_buttons()

    def _changes_by_table(self) -> dict[str, set[int]]:
        """{table: WAL transactions with a frame attributed to it exactly}
        -- a frame whose table is only the one its page has now (a
        checkpoint overwrote its own state) doesn't count. Empty for an
        encrypted database: its pages, and so their tables, can't be read
        here."""
        if self._state_changes is None and self._data.get("__encrypted"):
            self._state_changes = {}
        if self._state_changes is None:
            by_frame = {f["frame"]: f for f in self._get_wal_frames() or []}
            changes: dict[str, set[int]] = {}
            for frame, table in self._wal_frame_tables.items():
                f = by_frame.get(frame)
                if f is None or f["tx"] is None or frame in self._wal_tables_from_current:
                    continue
                changes.setdefault(table, set()).add(f["tx"])
            self._state_changes = changes
        return self._state_changes

    def _mark_state_entries(self, table_name: str) -> None:
        """Mark the states in which *table_name* changed (● before the name)."""
        if not self._states:
            return
        changed = self._changes_by_table().get(table_name, set())
        for i, entry in enumerate(self._states):
            text = render_value(entry.label(), localized=True)
            if entry.kind != "base" and entry.tx in changed:
                text = "● " + text
            self._state_combo.setItemText(i, text)

    def _update_state_buttons(self) -> None:
        self._state_older_btn.setEnabled(self._next_state(1) is not None)
        self._state_newer_btn.setEnabled(self._next_state(-1) is not None)

    def _next_state(self, step: int) -> int | None:
        """The next available state from the chosen one: older (*step* 1,
        down the list) or newer (-1)."""
        states = self._states or []
        i = self._state_index + step
        while 0 <= i < len(states):
            if states[i].unavailable is None:
                return i
            i += step
        return None

    def _step_state(self, step: int) -> None:
        target = self._next_state(step)
        if target is not None:
            self._state_combo.setCurrentIndex(target)

    def _on_state_chosen(self, index: int) -> None:
        states = self._states or []
        if not 0 <= index < len(states) or index == self._state_index:
            return
        if states[index].unavailable is not None or not self._set_state(states[index]):
            self._state_combo.blockSignals(True)
            self._state_combo.setCurrentIndex(self._state_index)
            self._state_combo.blockSignals(False)
            return
        self._state_index = index
        self._update_state_buttons()
        self._fill_object_entries()
        self._refresh_sql_completions()
        rerun = self._last_executed_query if self._query_results_active else ""
        # The open table in the new state first: a result of the previous
        # state never stays on screen, also when the query below is refused.
        self._load_table(self._current_table())
        if rerun:
            # Stepping through states while querying: the same query in the
            # newly chosen state.
            self._run_sql_text(rerun)

    def _set_state(self, entry: StateEntry) -> bool:
        """Make *entry* the state the grid and the SQL bar read: its copy
        written to a folder of its own and opened read-only (the previous
        copy closed and removed first); the current state uses the existing
        connection. False (with the reason in the status line) when the copy
        can't be made."""
        _release_state_copy(self._state_holder)
        self._state_copy = None
        self._state_tables, self._state_views = [], []
        if entry.kind == "current":
            return True
        assert self._db_path is not None
        db_path = Path(self._db_path)
        wal = self._get_wal_data() or b""
        frames = self._get_wal_frames() or []
        page_size = self._wal_page_size
        checkpoint = self._data.get("__wal_checkpoint")
        folder = tempdir.mkdtemp(prefix="crush-wal-state-")
        self._state_holder["dir"] = folder
        path = folder / "state.db"
        try:
            busy_call(
                self, translate("TableViewer", "Rebuilding the database state…"),
                lambda: write_state_copy(db_path, wal, frames, page_size, checkpoint, entry, path),
            )
            conn = self._data["__connect"](str(path), lenient=False, named_rows=True)
        except Exception as exc:  # noqa: BLE001 -- said in the status line
            _release_state_copy(self._state_holder)
            self._sql_status.setStyleSheet("color: red;")
            self._sql_status.setText(
                translate("TableViewer", "This state can't be shown: {error}").format(error=exc)
            )
            return False
        self._state_holder["conn"] = conn
        copy = StateCopy(entry, path, page_size)
        copy.install_guard(conn)
        self._state_copy = copy
        try:
            objects = conn.execute(
                "SELECT type, name FROM sqlite_master WHERE type IN ('table', 'view') ORDER BY name"
            ).fetchall()
        except Exception as exc:  # noqa: BLE001 -- the schema itself is checked by list_states()
            _logger.warning("Schema of a WAL state could not be read: %s", exc)
            objects = []
        self._state_tables = [str(r[1]) for r in objects if r[0] == "table"]
        self._state_views = [str(r[1]) for r in objects if r[0] == "view"]
        return True

    def _fill_object_entries(self) -> None:
        """The table combo's tables and views: the chosen earlier state's,
        else the current database's. The open table stays selected; one the
        chosen state doesn't have stays listed (its grid says so)."""
        combo = self._table_combo
        selected = self._current_table()
        in_state = self._state_copy is not None
        tables = self._state_tables if in_state else [k for k in self._data if not k.startswith("__")]
        views = self._state_views if in_state else self._current_views
        open_object = combo.currentIndex() >= self._generated_count
        if in_state and open_object and selected not in tables and selected not in views:
            tables = tables + [selected]
        combo.blockSignals(True)
        while combo.count() > self._generated_count:
            combo.removeItem(combo.count() - 1)
        for name in tables:
            if in_state:
                combo.addItem(name, name)
            else:
                self._add_table_item(name)
        if views:
            combo.insertSeparator(combo.count())
            combo.addItems(views)
        target = next(
            (i for i in range(combo.count())
             if combo.itemData(i) == selected or (combo.itemData(i) is None and combo.itemText(i) == selected)),
            -1,
        )
        if target >= 0:
            combo.setCurrentIndex(target)
        combo.blockSignals(False)

    def _update_state_banner(self, table_name: str) -> None:
        """Name the chosen earlier state above a table's grid or a query
        result; on a generated or raw view, say that it shows the current
        database."""
        if self._state_copy is None:
            self._state_banner.setVisible(False)
            return
        if self._is_generated_view(table_name) and not self._query_results_active:
            text = translate("TableViewer", "This view shows the current database, not the chosen state.")
        else:
            text = translate("TableViewer", "State: {state}").format(
                state=render_value(self._state_copy.entry.title(), localized=True)
            )
        self._state_banner.setText(text)
        self._state_banner.setVisible(True)

    def _state_table(self, table_name: str) -> tuple[bool, dict[str, Any] | None]:
        """(shown, rows) of *table_name* in the chosen earlier state: a
        table's grid rows read from the copy as the parser reads the current
        database; None rows for a view (read as a view is, through
        _query_db()). Not shown when it can't be in this state -- the grid
        then says why."""
        copy, conn = self._state_copy, self._state_holder["conn"]
        assert copy is not None and conn is not None
        if table_name not in self._state_tables and table_name not in self._state_views:
            self._show_state_notice([translate("TableViewer", "Does not exist in this state.")])
            return False, None
        if copy.complete:
            refusals = []
        elif table_name in self._state_views:
            refusals = copy.query_refusals(conn, f"SELECT * FROM {quote_ident(table_name)}")  # noqa: S608
        else:
            refusals = busy_call(
                self, translate("TableViewer", "Checking the table's pages in this state…"),
                lambda: copy.table_refusals(table_name),
            )
        if refusals:
            self._show_state_notice(refusals)
            return False, None
        if table_name in self._state_views:
            return True, None
        read = self._data["__read_table"]
        return True, read(conn, table_name)

    def _show_state_notice(self, notices: list[Any]) -> None:
        """An empty grid with why the open table isn't shown in this state."""
        self._reset_source_model()
        _set_headers(self._source_model, [])
        self._set_source_status(notices)
        self._row_count_label.setText("")

    def _ensure_raw_db(self) -> sqlite3.Connection | None:
        """Like _ensure_db(), but always against __db_path -- never redirected
        to __recovered_db_path. Physical/raw tabs (File Structure, Freelist,
        Freeblocks, Unallocated Space, WAL Frames, Rollback Journal) use this
        for build_page_table_map(), since that function resolves its own file
        to walk via PRAGMA database_list on whatever connection it's given --
        handing it _ensure_db()'s connection would silently compute the
        page→table map from the reconstructed image instead of the physical
        file these tabs otherwise read directly."""
        if not self._db_path or not self._db_path.exists():
            return None
        if self._raw_db_conn is None:
            self._raw_db_conn = sqlite3.connect(
                f"file:{self._db_path}?mode=ro",
                uri=True,
                check_same_thread=False,
            )
            self._raw_db_conn.row_factory = sqlite3.Row
        return self._raw_db_conn

    def _refresh_sql_completions(self) -> None:
        """Populate the SQL editor autocomplete with the full DB schema (of
        the chosen database state)."""
        conn = self._query_db()
        if conn is None:
            return
        schema: dict[str, list[str]] = {}
        try:
            objects = conn.execute(
                "SELECT name FROM sqlite_master WHERE type IN ('table', 'view') ORDER BY name"
            ).fetchall()
            for row in objects:
                name = row["name"]
                try:
                    col_rows = conn.execute(
                        f"PRAGMA table_info({quote_ident(name)})"
                    ).fetchall()
                    schema[name] = [c["name"] for c in col_rows]
                except Exception:
                    schema[name] = []
        except Exception:
            pass
        self._sql_input.set_schema(schema)

    def _run_sql(self) -> None:
        cursor = self._sql_input.textCursor()
        # selectedText() separates lines with U+2029 (paragraph separator).
        # Kept as an escape: the invisible literal got lost twice in edits.
        selected = cursor.selectedText().replace("\u2029", "\n").strip()
        self._run_sql_text(selected if selected else self._sql_input.toPlainText().strip())

    def _run_sql_text(self, sql: str) -> None:
        """Run *sql* in the chosen database state and show its result."""
        if not sql:
            self._sql_status.setStyleSheet("color: red;")
            self._sql_status.setText(translate("TableViewer", "Enter a SELECT or PRAGMA query"))
            self._sql_status.setToolTip("")
            return
        lowered = sql.lstrip().lower()
        if not (lowered.startswith("select") or lowered.startswith("with") or lowered.startswith("pragma")):
            self._sql_status.setStyleSheet("color: red;")
            self._sql_status.setText(
                translate("TableViewer", "Only SELECT and PRAGMA queries are allowed")
            )
            self._sql_status.setToolTip("")
            return
        self._ensure_states()
        conn = self._query_db()
        if conn is None:
            return
        if self._state_copy is not None:
            refusals = self._state_copy.query_refusals(conn, sql)
            if refusals:
                self._sql_status.setStyleSheet("color: red;")
                self._sql_status.setText("\n".join(
                    [translate("TableViewer", "Query not run in this state:")]
                    + [render_value(r, localized=True) for r in refusals]
                ))
                self._sql_status.setToolTip("")
                return
        started = time.perf_counter()
        try:
            with foreground_io():
                priority_wait_elapsed = time.perf_counter() - started
                execute_started = time.perf_counter()
                cur = conn.cursor()
                cur.execute(sql)
                execute_elapsed = time.perf_counter() - execute_started
                columns = [desc[0] for desc in cur.description or []]
                fetch_started = time.perf_counter()
                fetch_cpu_started = time.process_time()
                if self._auto_limit.isChecked():
                    rows = cur.fetchmany(_QUERY_ROW_LIMIT + 1)
                else:
                    rows = cur.fetchall()
                fetch_cpu_elapsed = time.process_time() - fetch_cpu_started
                fetch_elapsed = time.perf_counter() - fetch_started
        except sqlite3.Error as exc:
            elapsed = time.perf_counter() - started
            self._sql_status.setStyleSheet("color: red;")
            self._sql_status.setText(
                translate("TableViewer", "{exc} (failed after {elapsed:.2f} s)").format(
                    exc=exc, elapsed=elapsed
                )
            )
            self._sql_status.setToolTip("")
            return

        was_truncated = self._auto_limit.isChecked() and len(rows) > _QUERY_ROW_LIMIT
        if was_truncated:
            rows = rows[:_QUERY_ROW_LIMIT]
        prepare_started = time.perf_counter()
        data = {
            "columns": columns,
            "rows": [list(row) for row in rows],
            "truncated": was_truncated,
        }
        prepare_elapsed = time.perf_counter() - prepare_started
        self._last_executed_query = sql
        model_elapsed, resize_elapsed = self._load_table_from_query(data)
        self._update_state_banner(self._current_table())
        elapsed = time.perf_counter() - started

        self._sql_status.setStyleSheet("")
        if was_truncated:
            status = (
                translate("TableViewer", "First {count:,} row returned in {elapsed:.2f} s")
                if len(rows) == 1
                else translate("TableViewer", "First {count:,} rows returned in {elapsed:.2f} s")
            ).format(count=len(rows), elapsed=elapsed)
        else:
            status = (
                translate("TableViewer", "{count:,} row returned in {elapsed:.2f} s")
                if len(rows) == 1
                else translate("TableViewer", "{count:,} rows returned in {elapsed:.2f} s")
            ).format(count=len(rows), elapsed=elapsed)
        timing_details = translate(
            "TableViewer",
            "Index wait: {wait:.2f} s\n"
            "Execute: {execute:.2f} s\n"
            "Fetch: {fetch:.2f} s wall / {fetch_cpu:.2f} s CPU\n"
            "Rows: {prepare:.2f} s\n"
            "Model: {model:.2f} s\n"
            "Column sizing: {resize:.2f} s\n"
            "Total: {total:.2f} s",
        ).format(
            wait=priority_wait_elapsed,
            execute=execute_elapsed,
            fetch=fetch_elapsed,
            fetch_cpu=fetch_cpu_elapsed,
            prepare=prepare_elapsed,
            model=model_elapsed,
            resize=resize_elapsed,
            total=elapsed,
        )
        if was_truncated:
            timing_details += "\n\n" + translate(
                "TableViewer",
                "Auto limit capped the result at {limit:,} rows. "
                "Add filters or turn off Auto limit to fetch more.",
            ).format(limit=_QUERY_ROW_LIMIT)
        self._sql_status.setText(status)
        self._sql_status.setToolTip(timing_details)

    def _load_table_from_query(self, table: dict[str, Any]) -> tuple[float, float]:
        self._cell_detail_label.setText(translate("TableViewer", "—  No cell selected"))
        self._cell_detail_view.setPlainText("")
        self._col_ts_formats.clear()
        columns: list[str] = table["columns"]
        rows: list[list[Any]] = table["rows"]

        model_started = time.perf_counter()
        self._drop_strings_model()
        self._drop_cd_model()
        old_query_model = self._query_model
        self._query_model = _QueryResultModel(columns, rows, self)
        self._query_results_active = True
        self._proxy_model.setDynamicSortFilter(False)
        self._proxy_model.sort(-1, Qt.SortOrder.AscendingOrder)
        self._proxy_model.setSourceModel(self._query_model)
        if old_query_model is not None:
            old_query_model.deleteLater()
        model_elapsed = time.perf_counter() - model_started

        resize_started = time.perf_counter()
        self._resize_and_cap()
        resize_elapsed = time.perf_counter() - resize_started
        self._full_export = None
        if table.get("truncated", False):
            self._full_export = _FullExport(
                table="", query=self._last_executed_query, base_rows=len(rows),
                source_column=False,
            )
            label = (
                translate("TableViewer", "(first {total:,} row)")
                if len(rows) == 1
                else translate("TableViewer", "(first {total:,} rows)")
            ).format(total=len(rows))
        else:
            label = _rows_label(len(rows))
        self._row_count_label.setText(label)
        return model_elapsed, resize_elapsed

    def _export_state(self) -> StateEntry | None:
        """The earlier database state the grid's rows are of (a table's
        rows or a query result while one is chosen), else None."""
        if self._state_copy is None:
            return None
        if self._is_generated_view(self._current_table()) and not self._query_results_active:
            return None
        return self._state_copy.entry

    def _export_csv(self) -> None:
        state = self._export_state()
        suggested = ""
        if state is not None:
            # The state in the file name, too: a file of an earlier state
            # must not pass for the current one.
            name = "query" if self._query_results_active else self._current_table()
            suggested = f"{_FILE_NAME_BAD_CHARS.sub('_', name)}_{state.file_tag()}.csv"
        path, _ = QFileDialog.getSaveFileName(
            self,
            translate("TableViewer", "Export CSV"),
            suggested,
            "CSV (*.csv)",  # i18n: keep -- file filter
        )
        if not path:
            return
        preamble = (
            [f"Database state: {render_value(state.title())}"]  # i18n: keep -- CSV is English
            if state is not None else []
        )
        width = self._proxy_model.columnCount()
        full = self._full_export
        work: Callable[[], ExportResult]
        if full is None:
            # Everything the grid shows, in its order and with its filter.
            rows = [self._grid_export_cells(r) for r in range(self._proxy_model.rowCount())]
            headers = [_export_header_text(self._proxy_model, c) for c in range(width)]

            def header(base64_cols: list[bool], _ts: list[tuple[int, int]]) -> list[str]:
                return [h + (BASE64_SUFFIX if b else "") for h, b in zip(headers, base64_cols)]

            def work() -> ExportResult:
                return write_csv(path, rows, header, width, preamble=preamble)
        else:
            all_rows = self._all_rows_source(full)
            if all_rows is None:
                PlainMessageBox.warning(
                    self, translate("TableViewer", "Export CSV"),
                    translate(
                        "TableViewer",
                        "The rows beyond the ones shown can't be read for this table, so it "
                        "can't be exported completely. Nothing was exported.",
                    ),
                )
                return
            work = self._full_export_work(path, full, all_rows, width, preamble)
        try:
            result = busy_call(
                self, translate("TableViewer", "Exporting CSV…"), work, cancellable=True,
            )
        except LoadCancelled:
            self._sql_status.setText(translate("TableViewer", "Export cancelled: nothing saved"))
            return
        except Exception as exc:  # noqa: BLE001 -- e.g. the file can't be written
            self._sql_status.setText(str(exc))
            return
        if result.error is not None:
            message = translate(
                "TableViewer",
                "Reading the rows failed after {read:,} rows: {error}\n\n"
                "{written:,} rows were written. The file is incomplete; its last line says so.",
            ).format(read=result.rows_read, error=result.error, written=result.rows_written)
            self._sql_status.setText(
                translate("TableViewer", "Exported incomplete: {path}").format(path=path)
            )
            PlainMessageBox.warning(self, translate("TableViewer", "Export CSV"), message)
            return
        self._sql_status.setText(
            translate("TableViewer", "Exported {count:,} rows: {path}").format(
                count=result.rows_written, path=path
            )
        )
        # Sorted by "Row" (column 0, the grid's default) the order is the
        # database's, its numbers in the file; by another column it isn't.
        if full is not None and self._proxy_model.sortColumn() > 0:
            PlainMessageBox.information(
                self, translate("TableViewer", "Export CSV"),
                translate(
                    "TableViewer",
                    "All {count:,} rows were exported in the database's order: the grid's "
                    "sorting applies only to the rows it shows.",
                ).format(count=result.rows_written),
            )

    def _grid_export_cells(self, row: int) -> list[_ExportCell]:
        """Row *row* of the grid as export cells: the text it shows (and
        exports), and the stored bytes of a cell whose bytes are the value
        -- as Copy cell takes them -- unless a timestamp format decoded it."""
        proxy = self._proxy_model
        cells: list[_ExportCell] = []
        for col in range(proxy.columnCount()):
            idx = proxy.index(row, col)
            shown = proxy.data(idx)
            blob = _coerce_blob(proxy.data(idx, Qt.ItemDataRole.UserRole))
            if blob is not None:
                fmt = self._col_ts_formats.get(col)
                if proxy.data(idx, _COPY_AS_TEXT_ROLE) or (
                    fmt is not None and _decode_cell(blob, fmt)[0] is not None
                ):
                    blob = None
            cells.append(_ExportCell(
                "" if shown is None else str(shown), _export_cell_text(proxy, idx), blob,
            ))
        return cells

    def _all_rows_source(self, full: _FullExport) -> Callable[[], Any] | None:
        """A function giving every row of what *full* names, or None when
        the rows beyond the shown ones can't be read."""
        if self._state_copy is not None:
            # An earlier state's rows come from its copy, never from the
            # current database; its own connection carries the same guard.
            copy = self._state_copy
            connect = self._data["__connect"]

            # Text decoding as the rows shown were read: a table's as the
            # parser reads it, a query's as the SQL bar runs it.
            def state_connect(lenient: bool = True) -> Any:
                conn = connect(str(copy.path), lenient=lenient)
                copy.install_guard(conn)
                return conn

            if full.query:
                sql = full.query

                def state_query_rows() -> Any:
                    conn = state_connect(lenient=False)
                    try:
                        cursor = conn.execute(sql)
                        while batch := cursor.fetchmany(1000):
                            for row in batch:
                                yield list(row)
                    finally:
                        conn.close()

                return state_query_rows
            table = full.table
            return lambda: all_rows_reader(state_connect)(table)
        if full.query:
            open_path = self._recovered_db_path or self._db_path
            if not open_path or not open_path.exists():
                return None
            sql = full.query

            connect = self._data.get("__connect") if isinstance(self._data, dict) else None

            def query_rows() -> Any:
                # As _ensure_db() opens it (with the key, if any), a
                # connection of this thread's own.
                conn = (
                    connect(lenient=False) if callable(connect)
                    else sqlite3.connect(f"file:{open_path}?mode=ro", uri=True)
                )
                try:
                    cursor = conn.execute(sql)
                    while batch := cursor.fetchmany(1000):
                        for row in batch:
                            yield list(row)
                finally:
                    conn.close()

            return query_rows
        reader = self._data.get("__all_rows") if isinstance(self._data, dict) else None
        if not callable(reader):
            return None
        table = full.table
        return lambda: reader(table)

    def _full_export_work(
        self, path: str, full: _FullExport, all_rows: Callable[[], Any], width: int,
        preamble: list[str] | None = None,
    ) -> Callable[[], ExportResult]:
        """The export of every row (off the UI thread): the database's rows
        made into cells as the grid makes them, the rows the grid adds after
        them (WAL, pre-rollback state) as shown, the grid's filter applied
        to the cells' grid texts, and the header with each timestamp
        column's counts over the exported rows."""
        ts_formats = dict(self._col_ts_formats)
        added = [
            self._grid_export_cells(self._proxy_model.mapFromSource(
                self._source_model.index(r, 0)
            ).row())
            for r in range(full.base_rows, self._source_model.rowCount())
            if self._proxy_model.mapFromSource(self._source_model.index(r, 0)).isValid()
        ] if not full.query else []
        bases = [self._export_base_header(c) for c in range(width)]
        regex = QRegularExpression(self._proxy_model.filterRegularExpression())
        matches = None
        if regex.pattern():
            def matches(shown: list[str]) -> bool:
                return any(regex.match(text).hasMatch() for text in shown)

        def header(base64_cols: list[bool], ts_counts: list[tuple[int, int]]) -> list[str]:
            out: list[str] = []
            for col, base in enumerate(bases):
                fmt = ts_formats.get(col)
                text = _ts_header_pair(base, base, fmt, *ts_counts[col])[0] if fmt else base
                out.append(text + (BASE64_SUFFIX if base64_cols[col] else ""))
            return out

        def work() -> ExportResult:
            rows = iter_value_rows(
                all_rows(), ts_formats, source_column=full.source_column, then=added,
            )
            return write_csv(path, rows, header, width, matches, preamble or [])

        return work

    def _export_base_header(self, col: int) -> str:
        """Column *col*'s header in English without a timestamp format's
        suffix (the export adds it with its own counts)."""
        if self._query_results_active and self._query_model is not None:
            return self._query_model.column_name(col)
        if col in self._col_ts_formats:
            item = self._source_model.horizontalHeaderItem(col)
            original = item.data(_TS_ORIGINAL_TEXT_ROLE) if item is not None else None
            if original:
                return str(original)
        return _export_header_text(self._proxy_model, col)

    def _on_context_menu(self, pos: object) -> None:
        index = self._table_view.indexAt(pos)
        if not index.isValid():
            return
        try:
            blob = self._table_view.model().data(index, Qt.ItemDataRole.UserRole)
        except OverflowError:
            blob = None
        menu = QMenu(self)
        copy_cell = menu.addAction(translate("TableViewer", "Copy cell"))
        copy_row = menu.addAction(translate("TableViewer", "Copy row (TSV)"))
        copy_sel = menu.addAction(translate("TableViewer", "Copy selection (TSV)"))
        blob_preview = menu.addAction(translate("TableViewer", "Inspect Cell…"))
        blob_hex = menu.addAction(translate("TableViewer", "Open in Hex"))
        blob_export = menu.addAction(translate("TableViewer", "Export…"))
        open_tab_menu = menu.addMenu(translate("TableViewer", "Open as new tab"))
        open_tab_auto = open_tab_menu.addAction(translate("TableViewer", "Auto-detect"))
        open_tab_hex = open_tab_menu.addAction(translate("TableViewer", "Hex"))
        open_tab_text = open_tab_menu.addAction(translate("TableViewer", "Text"))
        open_tab_proto = open_tab_menu.addAction(translate("TableViewer", "Protobuf"))
        open_tab_flatbuffers = open_tab_menu.addAction(translate("TableViewer", "FlatBuffers"))
        cd_actions = self._add_cd_cell_actions(menu, index)
        blob_bytes = _coerce_blob(blob)
        display_val = self._table_view.model().data(index, Qt.ItemDataRole.DisplayRole)
        display_str = str(display_val) if display_val is not None else ""
        has_display = bool(display_str)
        is_blob_placeholder = display_str.startswith("<BLOB ") and display_str.endswith(" B>")
        if blob_bytes is None and not has_display:
            open_tab_menu.setEnabled(False)
            blob_preview.setEnabled(False)
            blob_hex.setEnabled(False)
            blob_export.setEnabled(False)
        if blob_bytes is None and has_display:
            blob_preview.setEnabled(True)
            blob_hex.setEnabled(True)
            blob_export.setEnabled(True)
        action = menu.exec(self._table_view.viewport().mapToGlobal(pos))
        if action in cd_actions:
            cd_actions[action]()
            return
        if action == copy_cell:
            QApplication.clipboard().setText(self._copy_cell_text(index))
        elif action == copy_row:
            self._copy_rows([index.row()])
        elif action == copy_sel:
            rows = sorted({i.row() for i in self._table_view.selectedIndexes()})
            self._copy_rows(rows)
        elif action == blob_preview:
            decoded = display_str if (blob_bytes is not None and not is_blob_placeholder and display_str) else None
            if blob_bytes is not None:
                self._preview_blob(blob_bytes, display_text=decoded, index=index)
            elif has_display:
                self._preview_blob(
                    display_str.encode("utf-8", errors="replace"), index=index, from_text=True
                )
        elif action == blob_hex:
            if blob_bytes is not None:
                self._open_blob_hex(blob_bytes)
            elif has_display:
                self._open_blob_hex(str(display_val).encode("utf-8", errors="replace"))
        elif action == blob_export:
            if blob_bytes is not None:
                self._export_blob(blob_bytes)
            elif has_display:
                self._export_blob(str(display_val).encode("utf-8", errors="replace"))
        elif action in {open_tab_auto, open_tab_hex, open_tab_text, open_tab_proto, open_tab_flatbuffers}:
            data_to_open = blob_bytes
            if data_to_open is None and has_display:
                data_to_open = str(display_val).encode("utf-8", errors="replace")
            if data_to_open is not None:
                col_header = self._table_view.model().headerData(
                    index.column(), Qt.Orientation.Horizontal
                ) or "blob"
                artifact_path, artifact_meta = self._virtual_cell_path_and_metadata(index, col_header)
                if action == open_tab_auto:
                    request_open_bytes(
                        self, data_to_open, artifact_path, None, artifact_meta
                    )
                elif action == open_tab_hex:
                    request_open_bytes(
                        self, data_to_open, artifact_path, "__hex__", artifact_meta
                    )
                elif action == open_tab_text:
                    request_open_bytes(
                        self, data_to_open, artifact_path, "__text__", artifact_meta
                    )
                elif action == open_tab_proto:
                    request_open_bytes(
                        self, data_to_open, artifact_path, "Protobuf (schema-less)", artifact_meta
                    )
                elif action == open_tab_flatbuffers:
                    request_open_bytes(
                        self, data_to_open, artifact_path, "FlatBuffers (schema-less)", artifact_meta
                    )

    def _virtual_cell_path_and_metadata(
        self, index: QModelIndex, col_header: object
    ) -> tuple[str, dict[str, str]]:
        """Build the tab-dedup path (kept short and technical — it's shown
        verbatim in the tab tooltip) plus a separate, fully readable
        provenance dict for the Properties panel (table/query, column, row).
        Query text especially is never truncated here or in the path, since
        it can be arbitrarily long — see the Properties panel, not the path
        or the tooltip, for that."""
        cd_cell = self._cd_record_cell(index)
        if cd_cell is not None:
            # A record's cell, stored or derived: its table, column and row,
            # and a path of its own for each derived reading.
            path, meta = self._cd_provenance(
                cd_cell.table, cd_cell.column, cd_cell.pk, cd_cell.rowid, cd_cell.entity, cd_cell.derived,
            )
            meta["Grid column"] = str(col_header)
            return path, meta
        db_name = _virtual_path_component(self._source_name, "sqlite")
        query_text = self._last_executed_query if self._query_results_active else ""
        if query_text:
            table_name = f"query-{zlib.crc32(query_text.encode('utf-8')):08x}"
        elif self._query_results_active:
            table_name = "query"
        else:
            table_name = self._current_table()
        table = _virtual_path_component(table_name, "table")
        column_text = str(col_header)
        column = _virtual_path_component(column_text, "column")
        row_index = self._table_view.model().index(index.row(), 0)
        row_value = self._table_view.model().data(row_index, Qt.ItemDataRole.DisplayRole)
        row = _virtual_path_component(row_value, str(index.row() + 1))
        path = f"/virtual/{db_name}/{table}/{column}/{row}"

        metadata: dict[str, str] = {
            "Source column": column_text,
            "Source row": str(row_value) if row_value is not None else str(index.row() + 1),
        }
        if query_text:
            metadata["Source query"] = query_text
        else:
            metadata["Source table"] = self._current_table()
        return path, metadata

    def _on_header_context_menu(self, pos: object) -> None:
        header = self._table_view.horizontalHeader()
        col = header.logicalIndexAt(pos)
        if col <= 0:  # column 0 is "Row" — skip
            return
        if self._strings_active:  # offsets, lengths and text -- no timestamps
            return
        if self._cd_model_active:  # Core Data views decode their dates themselves
            return

        menu = QMenu(self)
        ts_submenu = menu.addMenu(translate("TableViewer", "Decode column as timestamp"))
        fmt_actions: dict[object, str] = {}
        active = self._col_ts_formats.get(col)
        group_menus: dict[str, QMenu] = {}
        for key, label, _, group in _TS_FORMATS:
            group_menu = group_menus.get(group)
            if group_menu is None:
                group_menu = ts_submenu.addMenu(
                    translate("TimestampFormat", group)  # i18n: keep -- marked in ts_decode
                )
                group_menus[group] = group_menu
            act = group_menu.addAction(
                translate("TimestampFormat", label)  # i18n: keep -- marked in ts_decode
            )
            act.setCheckable(True)
            act.setChecked(active == key)
            fmt_actions[act] = key

        sql_act = menu.addAction(translate("TableViewer", "Copy as SQL expression"))
        menu.setToolTipsVisible(True)
        if active is None:
            sql_act.setEnabled(False)
            sql_act.setToolTip(translate("TableViewer", "Decode the column as a timestamp first."))
        elif not _ts_sql_supported(active):
            sql_act.setEnabled(False)
            sql_act.setToolTip(
                translate("TableViewer", "No plain-SQLite expression for {format}: {reason}.").format(
                    format=_ts_suffix(active),
                    reason=render_value(_TS_SQL_UNSUPPORTED[active], localized=True),
                )
            )
        else:
            sql_act.setToolTip(
                translate(
                    "TableViewer",
                    "Copies the plain-SQLite conversion of this column ({format}) for your own "
                    "SELECT, here or in any other SQLite tool. It gives date and time without a "
                    "time zone and has no checks: it is exact for INTEGER values (not negative, "
                    "for formats with sub-second units). When copying, Crush says how many values "
                    "of the column it doesn't convert exactly.",
                ).format(format=_ts_suffix(active))
            )

        menu.addSeparator()
        clear_act = menu.addAction(translate("TableViewer", "Clear timestamp format"))
        clear_act.setEnabled(col in self._col_ts_formats)

        chosen = menu.exec(header.mapToGlobal(pos))
        if chosen in fmt_actions:
            self._col_ts_formats[col] = fmt_actions[chosen]
            self._apply_col_ts_format(col)
        elif chosen == clear_act:
            self._col_ts_formats.pop(col, None)
            self._revert_col_ts_format(col)
        elif chosen == sql_act and active is not None:
            QApplication.clipboard().setText(self._ts_sql_expression(col, active))
            values = [
                v for v in self._ts_stored_values(col)
                if v is not None and not (isinstance(v, str) and not v.strip())
            ]
            uncovered = sum(1 for v in values if not _ts_sql_covers(v, active))
            if uncovered:
                PlainMessageBox.information(
                    self,
                    translate("TableViewer", "SQL expression copied"),
                    translate(
                        "TableViewer",
                        "{uncovered:,} of {total:,} values in this column are not converted "
                        "exactly by the copied expression: REAL values, negative values of a "
                        "format with sub-second units, text other than plain digits, values "
                        "out of range or with invalid date fields, and for BCD anything but a "
                        "7-byte BLOB. For them it gives a wrong date or NULL.",
                    ).format(uncovered=uncovered, total=len(values)),
                )

    def _ts_sql_expression(self, col: int, fmt: str) -> str:
        """The plain-SQLite decode of column *col* as *fmt*, under the column's
        own name (as the database or the query returned it)."""
        if self._query_results_active and self._query_model is not None:
            name = self._query_model.column_name(col)
        else:
            h_item = self._source_model.horizontalHeaderItem(col)
            name = str(
                (h_item.data(_TS_ORIGINAL_TEXT_ROLE) or h_item.data(Qt.ItemDataRole.UserRole))
                if h_item is not None else ""
            )
        return _ts_sql_expression(name, fmt)

    def _ts_stored_values(self, col: int) -> list[object]:
        """Column *col*'s values as stored (not as currently decoded)."""
        if self._query_results_active and self._query_model is not None:
            return self._query_model.column_values(col)
        values: list[object] = []
        for row in range(self._source_model.rowCount()):
            item = self._source_model.item(row, col)
            if item is None:
                continue
            raw = item.data(Qt.ItemDataRole.UserRole)
            if raw is None:
                # A text cell: its stored text, from before a decode replaced it.
                raw = item.data(_TS_ORIGINAL_TEXT_ROLE) or item.text()
            values.append(raw)
        return values

    def _apply_col_ts_format(self, col: int) -> None:
        fmt = self._col_ts_formats.get(col)
        if fmt is None:
            return
        if self._query_results_active and self._query_model is not None:
            self._query_model.set_timestamp_format(col, fmt)
            return
        decoded_count = failed_count = 0
        for row in range(self._source_model.rowCount()):
            item = self._source_model.item(row, col)
            if item is None:
                continue
            self._reset_ts_cell(item)  # a re-apply starts from the as-stored cell
            raw = item.data(Qt.ItemDataRole.UserRole)
            if isinstance(raw, (int, float, bytes)):
                value: object = raw  # a BLOB counts for the byte formats (SYSTEMTIME, BCD, UUID)
            elif raw is None:
                # A plain text (or NULL) cell: no UserRole, the displayed text is the value.
                value = item.text()
            else:
                continue  # list / dict cell -- not something a timestamp applies to
            decoded, problem = _decode_cell(value, fmt)
            if decoded is not None:
                item.setData(item.text(), _TS_ORIGINAL_TEXT_ROLE)
                item.setText(decoded)
                decoded_count += 1
            elif problem is not None:
                original_fg = item.data(Qt.ItemDataRole.ForegroundRole)
                item.setData(original_fg if original_fg is not None else False, _TS_ORIGINAL_FG_ROLE)
                item.setForeground(_TS_UNDECODED_COLOR)
                item.setToolTip(_ts_cell_tooltip(fmt, problem))
                failed_count += 1
        h_item = self._source_model.horizontalHeaderItem(col)
        if h_item is not None:
            # The undecorated label is kept (display in UserRole, its English
            # original in _TS_ORIGINAL_TEXT_ROLE) so a re-decode or "Clear"
            # restores it exactly.
            base = h_item.data(Qt.ItemDataRole.UserRole) or h_item.text()
            base_english = (
                h_item.data(_TS_ORIGINAL_TEXT_ROLE) or h_item.data(_EXPORT_TEXT_ROLE) or base
            )
            h_item.setData(base, Qt.ItemDataRole.UserRole)
            h_item.setData(base_english, _TS_ORIGINAL_TEXT_ROLE)
            english, display = _ts_header_pair(
                str(base_english), str(base), fmt, decoded_count, failed_count
            )
            h_item.setText(display)
            h_item.setData(english if english != display else None, _EXPORT_TEXT_ROLE)
            h_item.setData(
                _ts_header_tooltip(fmt, decoded_count, failed_count)
                or h_item.data(_HEADER_BASE_TIP_ROLE),
                Qt.ItemDataRole.ToolTipRole,
            )

    @staticmethod
    def _reset_ts_cell(item: QStandardItem) -> None:
        """Undo a timestamp decode / undecodable-cell marking on one cell,
        restoring exactly what was there before. A cell never touched has
        neither role set, so this is a no-op for it."""
        original_text = item.data(_TS_ORIGINAL_TEXT_ROLE)
        if original_text is not None:
            item.setText(original_text)
            item.setData(None, _TS_ORIGINAL_TEXT_ROLE)
        original_fg = item.data(_TS_ORIGINAL_FG_ROLE)
        if original_fg is not None:
            item.setData(None if original_fg is False else original_fg, Qt.ItemDataRole.ForegroundRole)
            item.setData(None, _TS_ORIGINAL_FG_ROLE)
            item.setData(None, Qt.ItemDataRole.ToolTipRole)

    def _revert_col_ts_format(self, col: int) -> None:
        if self._query_results_active and self._query_model is not None:
            self._query_model.set_timestamp_format(col, None)
            return
        for row in range(self._source_model.rowCount()):
            item = self._source_model.item(row, col)
            if item is not None:
                self._reset_ts_cell(item)
        h_item = self._source_model.horizontalHeaderItem(col)
        if h_item is not None:
            base = h_item.data(Qt.ItemDataRole.UserRole)
            base_english = h_item.data(_TS_ORIGINAL_TEXT_ROLE)
            if base:
                h_item.setText(str(base))
                h_item.setData(
                    base_english if base_english and base_english != base else None,
                    _EXPORT_TEXT_ROLE,
                )
            h_item.setData(h_item.data(_HEADER_BASE_TIP_ROLE), Qt.ItemDataRole.ToolTipRole)

    def _copy_cell_text(self, index: QModelIndex) -> str:
        """What Copy cell puts on the clipboard: stored bytes as hex, or the
        text shown when that text is the value (a decoded value, whose
        stored bytes stay reachable through Inspect Cell / Open in Hex)."""
        model = self._table_view.model()
        blob_bytes = _coerce_blob(model.data(index, Qt.ItemDataRole.UserRole))
        if blob_bytes is not None and not model.data(index, _COPY_AS_TEXT_ROLE):
            return blob_bytes.hex()
        return _export_cell_text(model, index)

    def _copy_rows(self, rows: list[int]) -> None:
        lines: list[str] = []
        for row in rows:
            values = []
            for col in range(self._proxy_model.columnCount()):
                idx = self._proxy_model.index(row, col)
                values.append(_export_cell_text(self._proxy_model, idx))
            lines.append("\t".join(values))
        QApplication.clipboard().setText("\n".join(lines))

    def _open_blob_hex(self, blob: bytes) -> None:
        from crush.viewers.hex_viewer import HexViewer
        dialog = QDialog(self)
        dialog.setWindowTitle(
            translate("TableViewer", "BLOB Hex ({blob_count:,} B)").format(blob_count=len(blob))
        )
        layout = QVBoxLayout(dialog)
        layout.setContentsMargins(8, 8, 8, 8)
        viewer = HexViewer(blob, dialog)
        layout.addWidget(viewer)
        dialog.resize(900, 600)
        dialog.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
        dialog.show()

    def _export_blob(self, blob: bytes) -> None:
        path, _ = QFileDialog.getSaveFileName(self, translate("TableViewer", "Export BLOB"), "",
            translate("TableViewer", "All files") + " (*)",  # i18n: keep -- file filter pattern
        )
        if not path:
            return
        try:
            with open(path, "wb") as f:
                f.write(blob)
            self._sql_status.setText(
                translate("TableViewer", "BLOB exported: {path}").format(path=path)
            )
        except Exception as exc:
            self._sql_status.setText(str(exc))

    def _preview_blob(
        self,
        blob: bytes,
        *,
        display_text: str | None = None,
        index: QModelIndex | None = None,
        from_text: bool = False,
    ) -> None:
        """Open the BLOB Inspector on a cell's bytes -- or, for a cell
        without bytes (*from_text*), on its text encoded as UTF-8 -- with the
        cell's table/query, column and row as provenance."""
        path, meta = "", {}
        if index is not None and index.isValid():
            col_header = self._table_view.model().headerData(
                index.column(), Qt.Orientation.Horizontal
            ) or "blob"
            path, meta = self._virtual_cell_path_and_metadata(index, col_header)
        meta["Inspected bytes"] = (
            translate("TableViewer", "the cell's text, UTF-8 encoded (the cell holds no bytes)")
            if from_text else translate("TableViewer", "the cell's bytes")
        )
        BlobInspector(
            blob, self, display_text=display_text, artifact_path=path, provenance=meta
        ).show()

    def _resize_and_cap(self) -> None:
        model = self._table_view.model()
        if model.rowCount() <= _COLUMN_SIZE_SAMPLE:
            self._table_view.resizeColumnsToContents()
            _cap_columns(self._table_view)
            return

        metrics = self._table_view.fontMetrics()
        for col in range(model.columnCount()):
            header = model.headerData(col, Qt.Orientation.Horizontal) or ""
            width = metrics.horizontalAdvance(str(header)) + 28
            for row in range(_COLUMN_SIZE_SAMPLE):
                value = model.data(model.index(row, col), Qt.ItemDataRole.DisplayRole)
                width = max(width, metrics.horizontalAdvance(str(value or "")) + 20)
            self._table_view.setColumnWidth(col, min(width, _MAX_COL_WIDTH))

    def _build_page_table_map(
        self, conn: sqlite3.Connection, wal_data: bytes | None, page_size: int,
    ) -> dict[int, str]:
        """build_page_table_map(), keeping why attribution may be missing."""
        self._page_table_problems = []
        return build_page_table_map(conn, wal_data, page_size, self._page_table_problems)

    def _set_source_status(self, problems: list[Any]) -> None:
        """Show what a scan reported (unreadable file, stopped chains,
        skipped cells ...) above the table; hidden when there is nothing."""
        self._source_status.setText("\n".join(render_value(p, localized=True) for p in problems))
        self._source_status.setVisible(bool(problems))

    def _reset_source_model(self) -> None:
        """Replace self._source_model with a fresh, empty QStandardItemModel
        instead of calling .clear() on the existing one.

        A tab that carved a wide/heavily-populated result (e.g. Freelist
        Recovery on a table with many columns) can leave _source_model
        holding hundreds of thousands of QStandardItem cells --
        QStandardItemModel.clear() on a model that size is drastically
        slow (tens of seconds), since it has to synchronously tear down
        every cell before the caller can start repopulating it. Swapping
        in a fresh model and deferring destruction of the old one via
        deleteLater() avoids that synchronous cost entirely -- the same
        pattern _load_table_from_query() already uses for _query_model.
        """
        self._set_source_status([])
        old_model = self._source_model
        self._source_model = QStandardItemModel(self)
        self._proxy_model.setSourceModel(self._source_model)
        old_model.deleteLater()

    @contextmanager
    def _dynamic_sort_suspended(self):
        """Disable the proxy model's incremental re-sort for a bulk
        appendRow() loop, re-enabling it (and sorting once) afterward.

        _load_table()'s own wrapper does this too, but only around the
        *synchronous* portion of a tab load -- a tab whose data comes back
        via run_with_busy_dialog() populates its rows later, after that
        wrapper has already re-enabled dynamic sorting. Any appendRow loop
        that might run asynchronously needs its own copy of this guard
        rather than relying on the wrapper's timing.
        """
        self._proxy_model.setDynamicSortFilter(False)
        try:
            yield
        finally:
            self._proxy_model.setDynamicSortFilter(True)
            self._proxy_model.sort(
                self._proxy_model.sortColumn(), self._proxy_model.sortOrder()
            )

    def _activate_standard_model(self) -> None:
        self._drop_strings_model()
        self._drop_cd_model()
        self._leave_query_results()

    def _leave_query_results(self) -> bool:
        """Leave query-results mode (back to the standard model); whether
        it was active."""
        if not self._query_results_active:
            return False
        old_query_model = self._query_model
        self._proxy_model.setSourceModel(self._source_model)
        self._proxy_model.setDynamicSortFilter(True)
        self._query_model = None
        self._query_results_active = False
        self._last_executed_query = ""
        if old_query_model is not None:
            old_query_model.deleteLater()
        return True

    def _on_current_cell_changed(self, current: QModelIndex, _previous: QModelIndex) -> None:
        if not current.isValid():
            self._cell_detail_label.setText(translate("TableViewer", "—  No cell selected"))
            self._cell_detail_view.setPlainText("")
            if not self._syncing_hex_selection:
                self._sync_hex_pane(None)
            return

        col = current.column()
        col_name = self._proxy_model.headerData(col, Qt.Orientation.Horizontal) or ""
        row_num = current.row() + 1
        self._cell_detail_label.setText(
            translate("TableViewer", "Row {row_num}  ·  {col_name}").format(
                row_num=row_num, col_name=col_name
            )
        )

        display_val = self._proxy_model.data(current, Qt.ItemDataRole.DisplayRole)
        blob = self._proxy_model.data(current, Qt.ItemDataRole.UserRole)
        blob_bytes = _coerce_blob(blob)

        display_str = str(display_val) if display_val is not None else ""
        is_blob_placeholder = display_str.startswith("<BLOB ") and display_str.endswith(" B>")
        if not is_blob_placeholder and display_str:
            self._cell_detail_view.setPlainText(display_str)
        elif blob_bytes is not None:
            try:
                self._cell_detail_view.setPlainText(blob_bytes.decode("utf-8"))
            except UnicodeDecodeError:
                preview = blob_bytes[:256].hex(" ", 1)
                if len(blob_bytes) > 256:
                    preview += f"\n… ({len(blob_bytes):,} B total — use Inspect Cell for full view)"
                self._cell_detail_view.setPlainText(preview)
        else:
            self._cell_detail_view.setPlainText(display_str)

        if not self._syncing_hex_selection:
            self._sync_hex_pane(current)
        self._update_row_detail(current)
        if self._cd_rows_shown(self._cd_entities_label):
            self._update_cd_record_detail()
        elif self._cd_rows_shown(self._cd_history_label):
            self._on_cd_history_activated(current, jump=False)
        elif self._cd_rows_shown(self._cd_model_label):
            self._update_cd_object_detail(self._proxy_model.mapToSource(current).row())

    def _update_row_detail(self, current: QModelIndex) -> None:
        """Show the caller's detail for the selected row under the table
        (see "__row_detail"); built again only when the row changes."""
        if self._row_detail is None:
            return
        rowid = None
        if (
            current.isValid() and not self._query_results_active
            and not self._is_pseudo_table(self._current_table())
        ):
            source_index = self._proxy_model.mapToSource(current)
            row_item = self._source_model.item(source_index.row(), 0)
            rowid = row_item.data(_ROWID_ROLE) if row_item is not None else None
        if rowid is not None and rowid == self._row_detail_rowid:
            return
        self._row_detail_rowid = rowid
        hex_visible = False
        if self._row_detail_widget is not None:
            mapped = getattr(self._row_detail_widget, "_mapped_view", None)
            hex_visible = bool(mapped is not None and mapped.is_hex_visible())
            self._row_detail_widget.deleteLater()
            self._row_detail_widget = None
        detail = self._row_detail.detail(rowid) if rowid is not None else None
        if detail is None:
            self._row_detail_label.setText(translate(
                "TableViewer", "Select a row to show its payload with every candidate reading."
            ))
            return
        from crush.viewers.protobuf_viewer import ProtobufTreeWidget

        raw = detail["raw"]
        offset = detail.get("offset")
        head = (
            translate(
                "TableViewer",
                "Payload of row {row}: {size:,} B at file offset {offset:,}, every candidate "
                "reading of each field (offsets below are in the payload)",
            ).format(row=current.row() + 1, size=len(raw), offset=offset)
            if offset is not None
            else translate("TableViewer", "Payload of row {row}").format(row=current.row() + 1)
        )
        notes = [render_value(n, localized=True) for n in detail.get("notes") or []]
        self._row_detail_label.setText("\n".join([head, *notes]))
        widget = ProtobufTreeWidget(detail["decoded"], raw=raw, hex_visible=hex_visible, parent=self)
        self._row_detail_host.addWidget(widget)
        self._row_detail_widget = widget

    def _is_pseudo_table(self, table_name: str) -> bool:
        return table_name in (
            self._summary_label, self._db_structure_label, self._file_structure_label,
            self._db_info_label,
            self._wal_label, self._freelist_label, self._freeblocks_label,
            self._unallocated_label, self._strings_label,
        ) or table_name in self._cd_labels() or table_name in self._idb_factories

    def _cd_labels(self) -> tuple[str, ...]:
        return (
            self._cd_entities_label, self._cd_store_label, self._cd_model_label,
            self._cd_history_label, self._cd_keys_label, self._cd_external_label,
        )

    def _is_generated_view(self, table_name: str) -> bool:
        """Any generated view (not a table of the file): the WAL /
        pre-rollback / prev-ref toggles don't reload these."""
        return self._is_pseudo_table(table_name) or table_name == self._journal_label

    def _toggle_hex_pane(self) -> None:
        visible = not self._hex_panel.isVisible()
        self._hex_panel.setVisible(visible)
        self._hex_toggle_btn.setText(
            translate("TableViewer", "Hide Hex")
            if visible
            else translate("TableViewer", "Show Hex")
        )
        if visible:
            self._ensure_hex_pane_loaded()
            if self._current_table() == self._file_structure_label:
                self._sync_structure_hex_pane(self._structure_tree.currentIndex())
            else:
                self._sync_hex_pane(self._table_view.currentIndex())

    def _ensure_hex_pane_loaded(self) -> None:
        if self._hex_pane_loaded:
            return
        if self._cell_locator is None and self._strings_source is not None:
            file_kind = self._strings_source.default_file_kind
            if self._show_source_file(file_kind):
                self._hex_pane_loaded = True
            return
        if self._cell_locator is None:
            return
        file_kind = self._cell_locator.default_file_kind()
        data = self._cell_locator.read_file(file_kind)
        if data is None:
            return
        self._hex_viewer.set_data(data)
        self._hex_file_kind = file_kind
        self._hex_file_label.setText(
            f"{self._source_name}  ·  {self._cell_locator.label_for(file_kind)}"  # i18n: keep -- layout
        )
        self._hex_pane_loaded = True

    def _sync_hex_pane(self, current: QModelIndex | None) -> None:
        """Table → Hex: highlight the current cell's row (and, when a
        specific column is selected, that column too, drawn on top) in the
        embedded Hex pane via HexViewer.highlight_byte_range_groups(): the
        row's ranges are one group, the column's another, painted on top."""
        if not self._hex_panel.isVisible():
            return

        table_name = self._current_table()
        if table_name in (self._wal_label, self._journal_label, self._strings_label):
            self._sync_wal_hex_pane(current)
            return
        if table_name in self._cd_labels():
            # Only an Entities record has a byte location (its table's row);
            # every other Core Data view's row has none: nothing highlighted.
            model = self._cd_record_model
            if (
                model is None or not self._cd_rows_shown(self._cd_entities_label)
                or current is None or not current.isValid() or self._cell_locator is None
            ):
                self._hex_viewer.clear_byte_range_highlight()
                return
            source = self._proxy_model.mapToSource(current)
            rowid = model.rowid(source.row())
            col_idx = model.source_column(source.column())
            if rowid is None or col_idx is None:
                self._hex_viewer.clear_byte_range_highlight()
                return
            self._highlight_located_cell(model.records.table, rowid, col_idx)
            return
        if self._state_copy is not None and (
            self._query_results_active or not self._is_generated_view(table_name)
        ):
            # A row of an earlier state: the current file's bytes are not it.
            self._hex_viewer.clear_byte_range_highlight()
            self._hex_file_label.setText(
                translate("TableViewer", "Not linked to the file bytes in an earlier state")
            )
            return

        row_item = None
        rowid = None
        col_idx = None
        if current is not None and current.isValid():
            source_index = self._proxy_model.mapToSource(current)
            row_item = self._source_model.item(source_index.row(), 0)
            rowid = row_item.data(_ROWID_ROLE) if row_item is not None else None
            col_idx = current.column() - 1  # column 0 is "Row"

        if rowid is None and row_item is not None:
            # A row with no rowid a CellLocator could resolve is either a
            # normal table with nothing selected, or a row that carries its
            # own exact byte range directly instead: a WAL-history row
            # injected by _inject_wal_rows() (Show WAL history toggle), or a
            # Freeblocks/Unallocated Space row (see _populate_freeblocks_table()/
            # _populate_unallocated_table()). Try that before giving up.
            stashed_file_kind = row_item.data(_STRUCTURE_FILE_KIND_ROLE)
            stashed_byte_range = row_item.data(_STRUCTURE_BYTE_RANGE_ROLE)
            if stashed_file_kind and _valid_structure_range(stashed_byte_range):
                self._ensure_hex_pane_loaded()
                stashed_row_ranges = row_item.data(_WAL_ROW_RANGES_ROLE)
                if isinstance(stashed_row_ranges, list) and stashed_row_ranges:
                    # A WAL-history row has its own precise (row, column)
                    # ranges available, same shape as a real row's
                    # CellLocation -- prefer those over the coarse whole-frame
                    # range so selecting one column highlights just its bytes.
                    groups = [list(stashed_row_ranges)]
                    stashed_col_ranges = row_item.data(_WAL_COLUMN_RANGES_ROLE)
                    if (
                        isinstance(stashed_col_ranges, list) and col_idx is not None
                        and 0 <= col_idx < len(stashed_col_ranges)
                        and stashed_col_ranges[col_idx]
                    ):
                        groups.append(list(stashed_col_ranges[col_idx]))
                    self._highlight_stashed_byte_ranges(stashed_file_kind, groups)
                else:
                    self._highlight_stashed_byte_ranges(stashed_file_kind, [[stashed_byte_range]])
                return

        if (
            rowid is None or col_idx is None or col_idx < 0
            or self._is_pseudo_table(table_name)
            or self._query_results_active
            or self._cell_locator is None
        ):
            self._hex_viewer.clear_byte_range_highlight()
            return
        self._highlight_located_cell(table_name, rowid, col_idx)

    def _highlight_located_cell(self, table_name: str, rowid: Any, col_idx: int) -> None:
        """Highlight one table cell's row and column bytes in the Hex pane
        (CellLocator), or say why it can't be located."""
        if self._cell_locator is None:
            self._hex_viewer.clear_byte_range_highlight()
            return
        self._ensure_hex_pane_loaded()
        location = self._cell_locator.locate_cell(table_name, rowid, col_idx)
        file_label = f"{self._source_name}  ·  {self._cell_locator.label_for(self._hex_file_kind)}"
        if location is None:
            self._hex_viewer.clear_byte_range_highlight()
            # Say so rather than just leaving nothing highlighted.
            why = getattr(self._cell_locator, "why_not_located", None)
            reason = why(table_name, rowid) if why is not None else None
            note = ParseIssue("locate.no_range", {
                "reason": reason or ParseIssue("locate.not_recorded"),
            })
            self._hex_file_label.setText(
                translate("TableViewer", "{file_label}  —  {note}").format(
                    file_label=file_label, note=note
                )
            )
            return

        if location.file_kind != self._hex_file_kind:
            data = self._cell_locator.read_file(location.file_kind)
            if data is None:
                self._hex_viewer.clear_byte_range_highlight()
                return
            self._hex_viewer.set_data(data)
            self._hex_file_kind = location.file_kind
            file_label = f"{self._source_name}  ·  {self._cell_locator.label_for(location.file_kind)}"
        self._hex_file_label.setText(file_label)

        # One color for every piece of the row, one on top of it for every
        # piece of the column, however many pages each spans.
        self._hex_viewer.highlight_byte_range_groups(
            [list(location.row_ranges), list(location.column_ranges or [])]
        )

    def _sync_wal_hex_pane(self, current: QModelIndex | None) -> None:
        """WAL Frames / Rollback Journal / Strings tab -> Hex: highlight the
        selected row's own bytes directly in its file (db file, -wal or the
        staged -journal copy). Neither a WAL frame nor a journal record nor
        a string has a rowid/table-name identity a CellLocator could resolve
        (several frames/records on the same page can share one), so this
        uses the (file_kind, byte_range) _load_wal_frames()/
        _load_journal_records()/_StringsModel already put on the row's first
        cell instead -- same _STRUCTURE_*_ROLE roles the File Structure tab
        uses, since the need (know which bytes a row means, in which file)
        is identical. A WAL Frames row for one decoded record also carries
        that record's own cell (+ overflow) ranges (_WAL_ROW_RANGES_ROLE),
        which are highlighted instead of the whole frame. Read through the
        proxy, so it works for whichever model is showing."""
        file_kind = byte_range = row_ranges = None
        if current is not None and current.isValid():
            anchor = current.sibling(current.row(), 0)
            file_kind = anchor.data(_STRUCTURE_FILE_KIND_ROLE)
            byte_range = anchor.data(_STRUCTURE_BYTE_RANGE_ROLE)
            row_ranges = anchor.data(_WAL_ROW_RANGES_ROLE)
        if not file_kind or not _valid_structure_range(byte_range):
            self._hex_viewer.clear_byte_range_highlight()
            return

        self._ensure_hex_pane_loaded()
        if isinstance(row_ranges, list) and row_ranges:
            self._highlight_stashed_byte_ranges(file_kind, [list(row_ranges)])
        else:
            self._highlight_stashed_byte_ranges(file_kind, [[byte_range]])

    def _resolve_hex_file_kind(self, file_kind: str) -> tuple[Path | None, str]:
        """Return (path, human label) for a _STRUCTURE_FILE_KIND_ROLE value
        ("base" / "wal" / "journal") -- shared by _highlight_stashed_byte_ranges()
        and _sync_structure_hex_pane() so a new file kind only needs adding here.
        """
        if file_kind == "wal":
            path = Path(str(self._db_path) + "-wal") if self._db_path is not None else None
            return path, "-wal file"
        if file_kind == "journal":
            return self._journal_path, "-journal file"
        return self._db_path, "db file"

    def _highlight_stashed_byte_ranges(
        self, file_kind: str, groups: list[list[tuple[int, int]]]
    ) -> None:
        """Switch the embedded Hex pane to *file_kind* if it isn't already
        showing it, then highlight *groups* (one color each) -- shared by
        the WAL Frames / Rollback Journal tabs (_sync_wal_hex_pane, always
        one whole-frame/whole-record range) and any row with no rowid a
        CellLocator could resolve, which carries its own byte range(s)
        directly instead
        (_sync_hex_pane's fallback: a WAL-history or pre-rollback-state
        row's precise row/column ranges when available, else its one
        whole-page range; Freeblocks/Unallocated Space's one range)."""
        if file_kind != self._hex_file_kind:
            if self._strings_source is not None and file_kind in self._strings_source.file_labels:
                if not self._show_source_file(file_kind):
                    self._hex_viewer.clear_byte_range_highlight()
                    return
                self._hex_viewer.highlight_byte_range_groups(groups)
                return
            target_path, suffix = self._resolve_hex_file_kind(file_kind)
            if target_path is None:
                self._hex_viewer.clear_byte_range_highlight()
                return
            try:
                data = target_path.read_bytes()
            except OSError:
                self._hex_viewer.clear_byte_range_highlight()
                return
            self._hex_viewer.set_data(data)
            self._hex_file_kind = str(file_kind)
            self._hex_file_label.setText(
                translate("TableViewer", "{source_name}  ·  {suffix}").format(
                    source_name=self._source_name, suffix=suffix
                )
            )
        self._hex_viewer.highlight_byte_range_groups(groups)

    def _show_source_file(self, file_kind: str) -> bool:
        """Put the Strings source's *file_kind* bytes into the Hex pane;
        False when the source has none."""
        source = self._strings_source
        data = source.read_file(file_kind)
        if data is None:
            return False
        self._hex_viewer.set_data(data)
        self._hex_file_kind = file_kind
        self._hex_file_label.setText(
            translate("TableViewer", "{source_name}  ·  {suffix}").format(
                source_name=self._source_name,
                suffix=_Gen(source.file_labels[file_kind]).pair()[1],
            )
        )
        return True

    def _structure_item_from_index(self, index: QModelIndex) -> QStandardItem | None:
        if not index.isValid():
            return None
        return self._structure_model.itemFromIndex(
            self._structure_model.index(index.row(), 0, index.parent())
        )

    def _on_structure_current_changed(
        self, current: QModelIndex, _previous: QModelIndex
    ) -> None:
        if self._current_table() != self._file_structure_label:
            return
        self._sync_structure_hex_pane(current)

    def _sync_structure_hex_pane(self, current: QModelIndex | None) -> None:
        if not self._hex_panel.isVisible():
            return
        item = self._structure_item_from_index(current) if current is not None else None
        if item is None:
            self._hex_viewer.clear_byte_range_highlight()
            return
        file_kind = item.data(_STRUCTURE_FILE_KIND_ROLE) or "base"
        ranges = item.data(_STRUCTURE_HIGHLIGHT_RANGES_ROLE)
        if not isinstance(ranges, list):
            rng = item.data(_STRUCTURE_BYTE_RANGE_ROLE)
            ranges = [rng] if _valid_structure_range(rng) else []
        else:
            ranges = [rng for rng in ranges if _valid_structure_range(rng)]
        if not ranges:
            self._hex_viewer.clear_byte_range_highlight()
            return
        if file_kind != self._hex_file_kind:
            target_path, suffix = self._resolve_hex_file_kind(file_kind)
            if target_path is None:
                self._hex_viewer.clear_byte_range_highlight()
                return
            try:
                data = target_path.read_bytes()
            except OSError:
                self._hex_viewer.clear_byte_range_highlight()
                return
            self._hex_viewer.set_data(data)
            self._hex_file_kind = str(file_kind)
            self._hex_file_label.setText(
                translate("TableViewer", "{source_name}  ·  {suffix}").format(
                    source_name=self._source_name, suffix=suffix
                )
            )
        # The ranges are the pieces of one item (a column's value spread
        # over overflow pages): one color for all of them.
        self._hex_viewer.highlight_byte_range_groups([ranges])

    def _on_hex_offset_focused(self, offset: int) -> None:
        """Hex → Table: clicking a byte in the pane selects the matching
        table cell, when resolvable (see CellLocator.locate_offset()'s
        docstring for the cases it can't -- e.g. a click landing on a
        SQLite overflow-only page -- where this is simply a no-op, never a
        wrong selection)."""
        if self._hex_file_kind is None:
            return
        if self._cell_locator is None:
            if self._strings_active:
                self._select_row_for_byte_offset(offset)
            return
        table_name = self._current_table()
        if table_name == self._file_structure_label:
            self._select_structure_item_for_offset(offset)
            return
        if table_name == self._cd_entities_label:
            model = self._cd_record_model
            if model is None or not self._cd_rows_shown(self._cd_entities_label):
                return  # no record rows in the grid (query results, a failed read)
            found = self._cell_locator.locate_offset(model.records.table, self._hex_file_kind, offset)
            row = model.row_of_rowid(found[0]) if found is not None else None
            if row is None:
                return
            col_idx = found[1]  # type: ignore[index]
            target_col = next(
                (c for c in range(1, model.columnCount())
                 if model.source_column(c) == col_idx and not model.grid_column(c).derived),
                1,
            )
            proxy_index = self._proxy_model.mapFromSource(model.index(row, target_col))
            if proxy_index.isValid():
                self._syncing_hex_selection = True
                self._table_view.setCurrentIndex(proxy_index)
                self._table_view.scrollTo(proxy_index)
                self._syncing_hex_selection = False
            return
        if self._is_pseudo_table(table_name):
            # WAL Frames, Freeblocks, Unallocated Space: rows here have no
            # rowid a CellLocator could resolve, only their own stashed byte
            # range (see _select_row_for_byte_offset()).
            self._select_row_for_byte_offset(offset)
            return
        if self._query_results_active or self._state_copy is not None:
            # A query's rows, or an earlier state's: no bytes of the file are theirs.
            return

        result = self._cell_locator.locate_offset(table_name, self._hex_file_kind, offset)
        if result is None:
            # Not attributable to any real row -- could still be a
            # WAL-history row _inject_wal_rows() injected into this same
            # table view, which carries its own frame byte range rather
            # than a rowid a CellLocator could resolve.
            self._select_row_for_byte_offset(offset)
            return
        rowid, col_idx = result

        for row in range(self._source_model.rowCount()):
            row_item = self._source_model.item(row, 0)
            if row_item is None or row_item.data(_ROWID_ROLE) != rowid:
                continue
            target_col = (col_idx + 1) if col_idx is not None else 0
            source_index = self._source_model.index(row, target_col)
            proxy_index = self._proxy_model.mapFromSource(source_index)
            if proxy_index.isValid():
                self._syncing_hex_selection = True
                self._table_view.setCurrentIndex(proxy_index)
                self._table_view.scrollTo(proxy_index)
                self._syncing_hex_selection = False
            break

    def _select_row_for_byte_offset(self, offset: int) -> None:
        """Hex → Table: select the row whose own stashed (file_kind,
        byte_range) -- WAL Frames, a WAL-history row injected into a normal
        table, or a Freeblocks/Unallocated Space row -- covers *offset* in
        whichever file the Hex pane is currently showing. None of these have
        a rowid a CellLocator could resolve, only their own exact bytes.

        Several rows can share one frame (one per decoded record), so a row
        whose own record ranges (_WAL_ROW_RANGES_ROLE) cover *offset* wins
        over one that only matches by its whole-frame range; among those,
        the narrowest match wins."""
        if self._strings_active and self._strings_model is not None:
            if self._hex_file_kind is None:
                return
            found = self._strings_model.row_for_offset(self._hex_file_kind, offset)
            if found is None:
                return
            proxy_index = self._proxy_model.mapFromSource(self._strings_model.index(found, 0))
            if proxy_index.isValid():
                self._syncing_hex_selection = True
                self._table_view.setCurrentIndex(proxy_index)
                self._table_view.scrollTo(proxy_index)
                self._syncing_hex_selection = False
            return
        best_row: int | None = None
        best_key: tuple[int, int] | None = None  # (0 = record range, 1 = frame range; span)
        for row in range(self._source_model.rowCount()):
            row_item = self._source_model.item(row, 0)
            if row_item is None:
                continue
            file_kind = row_item.data(_STRUCTURE_FILE_KIND_ROLE)
            byte_range = row_item.data(_STRUCTURE_BYTE_RANGE_ROLE)
            if file_kind != self._hex_file_kind or not _valid_structure_range(byte_range):
                continue
            start, end = byte_range
            if not (start <= offset < end):
                continue
            key = (1, end - start)
            row_ranges = row_item.data(_WAL_ROW_RANGES_ROLE)
            if isinstance(row_ranges, list):
                spans = [e - s for s, e in row_ranges if s <= offset < e]
                if spans:
                    key = (0, min(spans))
            if best_key is None or key < best_key:
                best_row, best_key = row, key
        if best_row is None:
            return
        proxy_index = self._proxy_model.mapFromSource(self._source_model.index(best_row, 0))
        if proxy_index.isValid():
            self._syncing_hex_selection = True
            self._table_view.setCurrentIndex(proxy_index)
            self._table_view.scrollTo(proxy_index)
            self._syncing_hex_selection = False

    def _select_structure_item_for_offset(self, offset: int) -> None:
        if self._hex_file_kind is None:
            return
        item = self._find_structure_item_for_offset(
            self._structure_model.invisibleRootItem(),
            offset,
            self._hex_file_kind,
        )
        if item is None:
            return
        # A match that landed on a not-yet-expanded "Page N" item is only
        # as specific as that coarse page-level range -- populate it and
        # look again, so jumping from a hex click still resolves to the
        # actual field/cell/column instead of stopping at the page.
        if self._populate_structure_page_if_needed(item):
            self._structure_tree.expand(self._structure_model.indexFromItem(item))
            refined = self._find_structure_item_for_offset(item, offset, self._hex_file_kind)
            if refined is not None:
                item = refined
        index = self._structure_model.indexFromItem(item)
        if not index.isValid():
            return
        self._syncing_hex_selection = True
        self._structure_tree.setCurrentIndex(index)
        self._structure_tree.scrollTo(index)
        self._syncing_hex_selection = False
        self._sync_structure_hex_pane(index)

    def _find_structure_item_for_offset(
        self,
        parent: QStandardItem,
        offset: int,
        file_kind: str,
    ) -> QStandardItem | None:
        item, _span = self._find_structure_item_for_offset_ex(parent, offset, file_kind)
        return item

    def _find_structure_item_for_offset_ex(
        self,
        parent: QStandardItem,
        offset: int,
        file_kind: str,
    ) -> tuple[QStandardItem | None, int]:
        """Return the narrowest-range match for *offset*, depth-first.

        Sibling subtrees can legitimately have overlapping ranges (e.g. the
        dedicated database-header breakdown and the generic Page 1 area both
        cover the same header bytes), so ties aren't resolved by iteration
        order -- the match with the smallest covering byte range wins,
        recursively, since a more specific entry always describes fewer
        bytes than the coarse one that contains it.
        """
        best: QStandardItem | None = None
        best_span = -1
        for row in range(parent.rowCount()):
            item = parent.child(row, 0)
            if item is None:
                continue
            child_match, child_span = self._find_structure_item_for_offset_ex(
                item, offset, file_kind
            )
            if child_match is not None and (best is None or child_span < best_span):
                best, best_span = child_match, child_span
            item_file_kind = item.data(_STRUCTURE_FILE_KIND_ROLE) or "base"
            if item_file_kind != file_kind:
                continue
            ranges = item.data(_STRUCTURE_HIGHLIGHT_RANGES_ROLE)
            if not isinstance(ranges, list):
                rng = item.data(_STRUCTURE_BYTE_RANGE_ROLE)
                ranges = [rng] if _valid_structure_range(rng) else []
            matching_spans = [end - start for start, end in ranges if start <= offset < end]
            if matching_spans:
                span = min(matching_spans)
                if best is None or span < best_span:
                    best, best_span = item, span
        return best, best_span

    def _on_table_scroll_activity(self, _value: int = 0) -> None:
        if not self._table_interaction_claim[0]:
            acquire_foreground_io()
            self._table_interaction_claim[0] = True
        self._table_interaction_timer.start()

    def _end_table_interaction(self) -> None:
        if not self._table_interaction_claim[0]:
            return
        self._table_interaction_claim[0] = False
        release_foreground_io()

    def keyPressEvent(self, event: object) -> None:  # type: ignore[override]
        if hasattr(event, "matches") and event.matches(QKeySequence.StandardKey.Copy):
            rows = sorted({i.row() for i in self._table_view.selectedIndexes()})
            if not rows and self._table_view.currentIndex().isValid():
                rows = [self._table_view.currentIndex().row()]
            if rows:
                self._copy_rows(rows)
            return
        super().keyPressEvent(event)  # type: ignore[arg-type]

    def showEvent(self, event: object) -> None:  # type: ignore[override]
        super().showEvent(event)  # type: ignore[arg-type]
        if self._strings_scan_pending:
            self._strings_scan_pending = False
            self._load_table(self._strings_label)

    def closeEvent(self, event: object) -> None:  # type: ignore[override]
        self._table_interaction_timer.stop()
        self._end_table_interaction()
        if self._coredata is not None:
            self._coredata.close()
        _release_state_copy(self._state_holder)
        self._state_copy = None
        if self._db_conn is not None:
            self._db_conn.close()
            self._db_conn = None
        if self._raw_db_conn is not None:
            self._raw_db_conn.close()
            self._raw_db_conn = None
        if self._temp_dir is not None:
            tempdir.remove(self._temp_dir)  # logs what it can't remove
            self._temp_dir = None
        super().closeEvent(event)  # type: ignore[arg-type]


class _NumericSortProxy(QSortFilterProxyModel):
    def sort(  # type: ignore[override]
        self, column: int, order: Qt.SortOrder = Qt.SortOrder.AscendingOrder
    ) -> None:
        # A source that sorts itself (_StringsModel) keeps its own order;
        # the proxy just passes it through (-1 with Descending would
        # reverse the source order on top).
        source = self.sourceModel()
        if getattr(source, "sorts_itself", False):
            super().sort(-1, Qt.SortOrder.AscendingOrder)
            if column >= 0:
                source.sort(column, order)
            return
        super().sort(column, order)

    def lessThan(self, left, right) -> bool:  # type: ignore[override]
        try:
            left_data = self.sourceModel().data(left, Qt.ItemDataRole.UserRole)
            right_data = self.sourceModel().data(right, Qt.ItemDataRole.UserRole)
        except OverflowError:
            left_data = None
            right_data = None
        if isinstance(left_data, (int, float)) and isinstance(right_data, (int, float)):
            return left_data < right_data
        # Also handle TEXT columns that store numeric-looking strings (SQLite TEXT
        # affinity returns Python str, so no UserRole is set for those values).
        left_str = self.sourceModel().data(left, Qt.ItemDataRole.DisplayRole) or ""
        right_str = self.sourceModel().data(right, Qt.ItemDataRole.DisplayRole) or ""
        try:
            return float(left_str) < float(right_str)
        except (ValueError, TypeError):
            pass
        return super().lessThan(left, right)


def _coerce_blob(value: object) -> bytes | None:
    if isinstance(value, bytes):
        return value
    if isinstance(value, bytearray):
        return bytes(value)
    if isinstance(value, memoryview):
        return value.tobytes()
    return None
