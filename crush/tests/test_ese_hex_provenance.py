# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Byte provenance of the ESE parser's tables for the Table Viewer's
embedded Hex pane (crush/core/ese_offsets.py, EseDatabase.record_spans).

Every check reads the located bytes back out of the fixture file and
compares them with what the table shows, so a highlight that merely looks
plausible fails. The fixtures are the esent.dll-written ones of
test_ese_parser.py.
"""
from __future__ import annotations

import hashlib
import io
import struct
from typing import Any

import pytest

from crush.core.ese_offsets import EseCellLocator
from crush.core.vfs import BytesVFS
from crush.parsers import ese_reader
from crush.parsers.ese_parser import EseParser
from crush.tests.test_ese_parser import EXPECTED, FIXTURES, PAGE_SIZES, _load
from crush.viewers.table_viewer import TableViewer

# Display columns 0 and 1 are the parser's "Record state" and "Page".
_STATE, _PAGE, _FIRST = 0, 1, 2


def _parse(raw: bytes) -> Any:
    vfs = BytesVFS(raw, name="test.edb")
    return EseParser().parse(vfs.root(), vfs)


def _columns(raw: bytes, table_name: str) -> list[ese_reader.Column]:
    db = ese_reader.EseDatabase(io.BytesIO(raw), len(raw))
    table = next(t for t in db.tables if t.name == table_name)
    return db.table_columns(table)


def _bytes(raw: bytes, ranges: list[tuple[int, int]]) -> bytes:
    return b"".join(raw[s:e] for s, e in ranges)


def _col(table: dict[str, Any], name: str) -> int:
    return table["columns"].index(name)


@pytest.mark.parametrize("fixture", FIXTURES)
def test_parser_supplies_a_locator_over_the_file_itself(fixture: str) -> None:
    raw = _load(fixture)
    data = _parse(raw).data
    locator = data["__cell_locator"]
    assert isinstance(locator, EseCellLocator)
    # The ESE file, not the temporary SQLite copy behind __db_path.
    assert locator.read_file(locator.default_file_kind()) == raw
    assert data["AllTypes"]["rowids"] == list(range(len(data["AllTypes"]["rows"])))
    assert "rowids" not in data["[Schema]"]  # generated, not stored: nothing to locate


@pytest.mark.parametrize("fixture", FIXTURES)
def test_fixed_and_variable_values_are_their_own_bytes(fixture: str) -> None:
    raw = _load(fixture)
    data = _parse(raw).data
    locator = data["__cell_locator"]
    table = data["AllTypes"]
    checked = 0
    for col_idx, col in enumerate(_columns(raw, "AllTypes"), start=_FIRST):
        if col.id >= 256:
            continue  # tagged: see the next test
        for row_idx, row in enumerate(table["rows"]):
            location = locator.locate_cell("AllTypes", row_idx, col_idx)
            assert location is not None
            value = row[col_idx]
            if value is None or ese_reader.text_of(value) in (b"", ""):
                # NULL or empty: the byte of its null bit (fixed) or its
                # offset entry (variable), when the record stores the
                # column at all.
                assert location.column_ranges is None or sum(
                    e - s for s, e in location.column_ranges
                ) in (1, 2)
                continue
            assert location.column_ranges is not None and len(location.column_ranges) == 1
            stored = _bytes(raw, location.column_ranges)
            assert ese_reader._decode_typed(col, stored) == value, (col.name, row_idx)
            checked += 1
    assert checked >= 20


@pytest.mark.parametrize("fixture", FIXTURES)
def test_tagged_and_multi_values_are_their_own_bytes(fixture: str) -> None:
    raw = _load(fixture)
    data = _parse(raw).data
    locator = data["__cell_locator"]
    table = data["AllTypes"]

    tagged = locator.locate_cell("AllTypes", 0, _col(table, "TaggedLongCol"))
    assert tagged is not None and tagged.column_ranges is not None
    # Large pages keep a header byte in front of every tagged value.
    assert _bytes(raw, tagged.column_ranges)[-4:] == struct.pack("<i", 42)

    multi = locator.locate_cell("AllTypes", 0, _col(table, "MultiLongCol"))
    assert multi is not None and multi.column_ranges is not None
    stored = _bytes(raw, multi.column_ranges)
    assert all(struct.pack("<i", v) in stored for v in (10, 20, 30))

    text = locator.locate_cell("AllTypes", 1, _col(table, "MultiTextCol"))
    assert text is not None and text.column_ranges is not None
    stored = _bytes(raw, text.column_ranges)
    for word in ("one", "two", "three"):
        assert word.encode("utf-16-le") in stored or word.encode("ascii") in stored


@pytest.mark.parametrize("fixture", FIXTURES)
def test_long_value_includes_its_chunks_in_the_long_value_tree(fixture: str) -> None:
    raw = _load(fixture)
    data = _parse(raw).data
    locator = data["__cell_locator"]
    location = locator.locate_cell("AllTypes", 0, _col(data["AllTypes"], "LongBinCol"))
    assert location is not None and location.column_ranges is not None
    ref, root, *chunks = location.column_ranges
    node_start, node_end = location.row_ranges[0]
    assert node_start <= ref[0] < ref[1] <= node_end  # the reference, in the record
    assert ref[1] - ref[0] in (4, 5, 8, 9)  # a 4- or 8-byte LID, maybe after a header byte
    assert not node_start <= root[0] < node_end  # the LVROOT, elsewhere
    # 20,000 stored bytes, uncompressed: the chunks joined are the value.
    expected = EXPECTED["AllTypes"]["rows"][0]["LongBinCol"]
    assert hashlib.sha256(_bytes(raw, chunks)).hexdigest() == expected["sha256"]


@pytest.mark.parametrize("fixture", FIXTURES)
def test_row_and_page_columns(fixture: str) -> None:
    raw = _load(fixture)
    page_size = PAGE_SIZES[fixture]
    data = _parse(raw).data
    locator = data["__cell_locator"]
    table = data["ManyRows"]
    id_idx = _col(table, "Id")
    id_col = _columns(raw, "ManyRows")[id_idx - _FIRST]
    for row_idx, row in enumerate(table["rows"]):
        location = locator.locate_cell("ManyRows", row_idx, _PAGE)
        assert location is not None
        assert location.column_ranges is None  # the page is where it is, not a stored value
        page = row[_PAGE]
        for start, end in location.row_ranges:  # the node and its tag, on that page
            assert (page + 1) * page_size <= start < end <= (page + 2) * page_size
        id_loc = locator.locate_cell("ManyRows", row_idx, id_idx)
        assert id_loc is not None and id_loc.column_ranges is not None
        assert ese_reader._decode_typed(id_col, _bytes(raw, id_loc.column_ranges)) == row[id_idx]


@pytest.mark.parametrize("fixture", FIXTURES)
def test_record_state_bytes_hold_the_deleted_flag(fixture: str) -> None:
    raw = _load(fixture)
    locator = _parse(raw).data["__cell_locator"]
    location = locator.locate_cell("AllTypes", 1, _STATE)
    assert location is not None and location.column_ranges is not None
    (start, end), = location.column_ranges
    assert end - start == 2
    word = struct.unpack_from("<H", raw, start)[0]
    assert not (word >> 13) & ese_reader.NODE_DELETED
    patched = bytearray(raw)
    struct.pack_into("<H", patched, start, word | (ese_reader.NODE_DELETED << 13))
    rows = _parse(bytes(patched)).data["AllTypes"]["rows"]
    assert [r[_STATE] for r in rows] == ["Live", "Deleted", "Live"]


@pytest.mark.parametrize("fixture", FIXTURES)
def test_hex_offset_selects_the_cell_back(fixture: str) -> None:
    raw = _load(fixture)
    data = _parse(raw).data
    locator = data["__cell_locator"]
    table = data["AllTypes"]
    for col_idx in range(len(table["columns"])):
        location = locator.locate_cell("AllTypes", 0, col_idx)
        assert location is not None
        if not location.column_ranges:
            # The Page column: an offset in the record finds the row.
            found = locator.locate_offset("AllTypes", "main", location.row_ranges[0][0])
            assert found is not None and found[0] == 0
            continue
        start = location.column_ranges[0][0]
        assert locator.locate_offset("AllTypes", "main", start) == (0, col_idx), table["columns"][col_idx]
    assert locator.locate_offset("AllTypes", "main", 0) is None  # the file header


@pytest.mark.parametrize("fixture", FIXTURES)
def test_long_value_bytes_select_their_cell(fixture: str) -> None:
    raw = _load(fixture)
    data = _parse(raw).data
    locator = data["__cell_locator"]
    table = data["AllTypes"]
    for name in ("LongBinCol", "CompressedTextCol"):
        col_idx = _col(table, name)
        location = locator.locate_cell("AllTypes", 0, col_idx)
        assert location is not None and location.column_ranges is not None
        _ref, *in_tree = location.column_ranges  # the root, then every chunk
        assert len(in_tree) >= 2
        for start, end in in_tree:
            for offset in (start, end - 1):
                assert locator.locate_offset("AllTypes", "main", offset) == (0, col_idx), (name, offset)


@pytest.mark.parametrize("fixture", FIXTURES)
def test_long_value_tree_bytes_that_are_no_value(fixture: str) -> None:
    raw = _load(fixture)
    page_size = PAGE_SIZES[fixture]
    data = _parse(raw).data
    locator = data["__cell_locator"]
    db = ese_reader.EseDatabase(io.BytesIO(raw), len(raw))
    lv_fdp = next(t.lv_fdp for t in db.tables if t.name == "AllTypes")
    # The tree's root page: its header, and (8k) the branch nodes.
    assert locator.locate_offset("AllTypes", "main", (lv_fdp + 1) * page_size) is None
    if fixture == FIXTURES[0]:
        branch = db.file.read_page(lv_fdp).nodes[-1]
        assert locator.locate_offset("AllTypes", "main", branch.offset) is None
    # Another table's long values are not this one's.
    assert locator.locate_offset("ManyRows", "main", locator.locate_cell(
        "AllTypes", 0, _col(data["AllTypes"], "LongBinCol"),
    ).column_ranges[-1][0]) is None


@pytest.mark.parametrize("fixture", FIXTURES)
def test_record_long_value_refs(fixture: str) -> None:
    raw = _load(fixture)
    db = ese_reader.EseDatabase(io.BytesIO(raw), len(raw))
    table = next(t for t in db.tables if t.name == "AllTypes")
    names = {c.id: c.name for c in db.table_columns(table)}
    records = list(db.iter_records(table, []))
    refs = db.long_value_refs(table, records[0].page, records[0].tag)
    assert sorted(names[k] for k, _ in refs) == ["CompressedTextCol", "LongBinCol"]
    lv_keys = {n.key for n in db.file.iter_leaf_nodes(table.lv_fdp, []) if len(n.key) == 8}
    assert {ref for _, ref in refs} == lv_keys
    for rec in records[1:]:  # their long-value columns are short or empty
        assert db.long_value_refs(table, rec.page, rec.tag) == []
    assert db.long_value_refs(table, records[0].page, 0xFFF) == []  # no such node


def test_unreadable_node_says_so() -> None:
    raw = _load(FIXTURES[0])
    data = _parse(raw).data
    locator = data["__cell_locator"]
    page = data["AllTypes"]["rows"][0][_PAGE]
    damaged = bytearray(raw)
    page_size = PAGE_SIZES[FIXTURES[0]]
    damaged[(page + 1) * page_size:(page + 2) * page_size] = bytes(page_size)  # no tags left
    fresh = EseCellLocator(lambda: bytes(damaged))
    fresh.add_table("AllTypes", locator._tables["AllTypes"].table, locator._tables["AllTypes"].columns)
    fresh.add_row("AllTypes", *locator._tables["AllTypes"].rows[0])
    assert fresh.locate_cell("AllTypes", 0, _FIRST) is None
    reason = fresh.why_not_located("AllTypes", 0)
    assert reason is not None and reason.code == "locate.ese_node_unreadable"
    assert f"page {page}" in str(reason)


# -- Through the Table Viewer -------------------------------------------------

def _open_viewer(qapp: Any, raw: bytes) -> TableViewer:  # noqa: ARG001 -- qapp starts the QApplication
    result = _parse(raw)
    tv = TableViewer(result.data, source_name="test.edb", **result.viewer_hints)
    tv.show()
    return tv


def _select(tv: TableViewer, table: str, row: int, column: str) -> None:
    tv._table_combo.setCurrentText(table)
    headers = [
        tv._source_model.horizontalHeaderItem(c).text()
        for c in range(tv._source_model.columnCount())
    ]
    index = tv._proxy_model.mapFromSource(tv._source_model.index(row, headers.index(column)))
    tv._table_view.setCurrentIndex(index)


def test_table_viewer_highlights_the_cells_own_bytes(qapp: Any) -> None:
    raw = _load(FIXTURES[0])
    tv = _open_viewer(qapp, raw)
    assert isinstance(tv._cell_locator, EseCellLocator)
    tv._toggle_hex_pane()
    _select(tv, "AllTypes", 0, "ShortCol")
    hv = tv._hex_viewer
    assert hv._data == raw
    column = [r for r, c in zip(hv._focus_ranges, hv._focus_color_idx) if c == 1]
    assert _bytes(raw, column) == struct.pack("<h", -1234)

    tv._on_hex_offset_focused(column[0][0] + 1)
    current = tv._table_view.currentIndex()
    assert tv._source_model.horizontalHeaderItem(current.column()).text() == "ShortCol"
