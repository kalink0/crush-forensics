# SPDX-License-Identifier: Apache-2.0
"""Two-part table cells (crush/core/cell_values.py) in the Table Viewer.

A DecodedValue's text is its value: shown and copied as text, its stored
bytes kept for Inspect Cell / Open in Hex. A RenderedBytes' bytes are its
value: shown as its rendering, copied as hex. ESE uses the first, SEGB the
second; the viewer tells them apart by type alone.
"""
from __future__ import annotations

from typing import Any

from PySide6.QtCore import Qt

from crush.core.cell_values import DecodedValue, RenderedBytes
from crush.tests.test_ese_parser import FIXTURES, _load, _parse
from crush.viewers.table_viewer import TableViewer

_TEXT_RAW = "Grüße".encode("utf-16-le")
_PAYLOAD = b"\x08\x96\x01\x12\x02hi"


def _viewer(widgets: Any, rows: list[list[Any]]) -> TableViewer:
    return widgets(TableViewer({"t": {"columns": ["v"], "rows": rows}}))


def _index(tv: TableViewer, row: int, column: str) -> Any:
    headers = [
        tv._source_model.horizontalHeaderItem(c).text()
        for c in range(tv._source_model.columnCount())
    ]
    return tv._proxy_model.mapFromSource(tv._source_model.index(row, headers.index(column)))


def test_decoded_value_shows_and_copies_its_text(qapp: Any, widgets: Any) -> None:  # noqa: ARG001
    tv = _viewer(widgets, [[DecodedValue("Grüße", _TEXT_RAW)]])
    index = _index(tv, 0, "v")
    assert index.data() == "Grüße"
    assert tv._copy_cell_text(index) == "Grüße"
    # The stored bytes stay with the cell (Inspect Cell, Open in Hex, Export).
    assert index.data(Qt.ItemDataRole.UserRole) == _TEXT_RAW


def test_rendered_bytes_copy_as_hex(qapp: Any, widgets: Any) -> None:  # noqa: ARG001
    tv = _viewer(widgets, [[RenderedBytes("1: 150, 2: hi", _PAYLOAD)]])
    index = _index(tv, 0, "v")
    assert index.data() == "1: 150, 2: hi"
    assert tv._copy_cell_text(index) == _PAYLOAD.hex()
    assert index.data(Qt.ItemDataRole.UserRole) == _PAYLOAD


def test_plain_blob_still_copies_as_hex(qapp: Any, widgets: Any) -> None:  # noqa: ARG001
    tv = _viewer(widgets, [[_PAYLOAD]])
    assert tv._copy_cell_text(_index(tv, 0, "v")) == _PAYLOAD.hex()


def test_list_of_decoded_values_shows_their_texts(qapp: Any, widgets: Any) -> None:  # noqa: ARG001
    values = [DecodedValue("one", b"o\x00n\x00e\x00"), DecodedValue("two", b"t\x00w\x00o\x00")]
    tv = _viewer(widgets, [[values]])
    index = _index(tv, 0, "v")
    assert index.data() == "['one', 'two']"
    assert index.data(Qt.ItemDataRole.UserRole) == values


def test_bare_tuple_is_no_two_part_cell(qapp: Any, widgets: Any) -> None:  # noqa: ARG001
    # Without a type nothing says which part is the value: no bytes are
    # attached as if they were the cell's stored value.
    tv = _viewer(widgets, [[("Grüße", _TEXT_RAW)]])
    assert tv._copy_cell_text(_index(tv, 0, "v")) == str(("Grüße", _TEXT_RAW))


def test_ese_cells_show_and_copy_their_decoded_text(qapp: Any, widgets: Any) -> None:  # noqa: ARG001
    result = _parse(_load(FIXTURES[0]))
    tv = widgets(TableViewer(result.data, source_name="test.edb", **result.viewer_hints))
    tv._table_combo.setCurrentText("AllTypes")
    text = _index(tv, 0, "TextUnicodeCol")
    assert tv._copy_cell_text(text) == text.data() == "Grüße, 世界"
    assert text.data(Qt.ItemDataRole.UserRole) == "Grüße, 世界".encode("utf-16-le")
    multi = _index(tv, 1, "MultiTextCol")
    assert multi.data() == "['one', 'two', 'three']"
