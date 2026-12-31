# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""The SQLite decoder package (crush/formats/sqlite) on its own, without
Crush: records, pages, WAL frames, the WAL-index, the page -> table map,
plain byte ranges of a row, and its status codes. Fixtures: minimal.sqlite,
sqlite_spill_states.tar.gz, sqlite_wal_checkpoint.tar.gz,
sqlite_without_rowid.tar.gz (see their READMEs)."""
from __future__ import annotations

import shutil
import sqlite3
import tarfile
from contextlib import closing
from pathlib import Path

import pytest

from crush.formats import sqlite as sq
from crush.formats.sqlite.record import _decode_record, _read_varint

FIXTURES = Path(__file__).parent / "fixtures"


def _extract(archive: str, dest: Path) -> Path:
    with tarfile.open(FIXTURES / archive) as tar:
        tar.extractall(dest, filter="data")
    return dest


def _connect(path: Path) -> sqlite3.Connection:
    """A read-only connection on a copy, as the caller of the package opens
    it (the package itself never opens a database through sqlite3)."""
    return sqlite3.connect(f"file:{path}?mode=ro", uri=True)


@pytest.fixture
def without_rowid(tmp_path: Path) -> Path:
    return _extract("sqlite_without_rowid.tar.gz", tmp_path) / "sqlite_without_rowid_wal.db"


def test_varint_and_record_decode() -> None:
    assert _read_varint(b"\x81\x00", 0) == (128, 2)
    # header 3 bytes: int8, TEXT of 1 byte; body 0x05, "a"
    assert _decode_record(b"\x03\x01\x0f\x05a") == [5, "a"]
    # TEXT that isn't UTF-8 stays its stored bytes
    assert _decode_record(b"\x02\x0f\xff") == [b"\xff"]


def test_table_leaf_page_decode() -> None:
    data = (FIXTURES / "minimal.sqlite").read_bytes()
    page_size = int.from_bytes(data[16:18], "big")
    page1 = data[:page_size]
    assert sq.get_btree_page_type(page1, 1) == sq.PAGE_TYPE_TABLE_LEAF
    rows = sq.parse_table_leaf_page(page1, page_size=page_size, btree_offset=100, want_ranges=True)
    assert rows
    rowid, values, layout = rows[0]
    assert rowid == 1 and values[0] == "table" and isinstance(values[4], str)
    start, end = layout.page_local_range
    assert values[4].encode() in page1[start:end]


def test_frames_classified_with_checksum_mismatch(tmp_path: Path) -> None:
    wal = (_extract("sqlite_spill_states.tar.gz", tmp_path) / "wal_uncommitted" / "live.db-wal").read_bytes()
    problems: list[sq.Status] = []
    classified = sq.classify_wal_frames(wal, problems)
    assert classified is not None and problems == []
    _page_size, frames = classified
    invalid = [f for f in frames if f["status"] == "Invalid"]
    assert invalid[0]["reason"] == sq.Status("wal.frame_checksum_mismatch")
    assert invalid[1]["reason"] == sq.Status("wal.frame_after_checksum_mismatch", {"frame": invalid[0]["frame"]})
    assert sq.wal_log_end(wal) == sq.Status("wal.log_end_checksum", {"frame": invalid[0]["frame"]})


def test_wal_index_checkpoint_status(tmp_path: Path) -> None:
    folder = _extract("sqlite_wal_checkpoint.tar.gz", tmp_path)
    wal = (folder / "ckpt_partial.db-wal").read_bytes()
    partial = sq.read_wal_index((folder / "ckpt_partial.db-shm").read_bytes(), wal)
    assert partial.usable and partial.backfilled == 37
    assert partial.status() == sq.Status("wal.checkpoint_frames", {"frames": 37})

    full_wal = (folder / "ckpt_full.db-wal").read_bytes()
    other = sq.read_wal_index((folder / "ckpt_full.db-shm.gen1").read_bytes(), full_wal)
    assert not other.usable and other.reason == sq.Status("wal.shm_other_generation")
    assert other.status() == sq.Status("wal.checkpoint_unknown", {"reason": other.reason})
    assert sq.read_wal_index(None, full_wal).reason == sq.Status("wal.shm_missing")


def test_page_table_map_with_without_rowid_table(without_rowid: Path) -> None:
    wal = Path(f"{without_rowid}-wal").read_bytes()
    problems: list[sq.Status] = []
    with closing(_connect(without_rowid)) as conn:
        page_map = sq.build_page_table_map(conn, wal, 4096, problems)
        layouts = sq.read_table_layouts(conn, problems)
    assert problems == []
    assert {"wr", "plain", "wr_gen", "gen_rowid", "reuse"} <= set(page_map.values())
    assert "plain_note" not in page_map.values()  # ordinary indexes aren't tables
    wr = layouts["wr"]
    assert wr.without_rowid and sq.record_field_names(wr)[:2] == ["grp", "seq"]
    overlay = sq.build_wal_page_overlay(wal, 4096)
    wr_page = next(p for p, t in page_map.items() if t == "wr")
    page = overlay.get(wr_page) or without_rowid.read_bytes()[(wr_page - 1) * 4096:wr_page * 4096]
    assert sq.get_btree_page_type(page, wr_page) in (sq.PAGE_TYPE_INDEX_LEAF, sq.PAGE_TYPE_INDEX_INTERIOR)


def test_locate_gives_plain_ranges(without_rowid: Path) -> None:
    wal = Path(f"{without_rowid}-wal").read_bytes()
    with closing(_connect(without_rowid)) as conn:
        page_map = sq.build_page_table_map(conn, wal, 4096)
        layouts = sq.read_table_layouts(conn)
    files = {"base": without_rowid.read_bytes(), "wal": wal}

    found = sq.locate_cell(without_rowid, "plain", 5, 1, 4096, page_map, wal, layouts["plain"])
    assert isinstance(found, sq.CellRanges) and found.column_ranges is not None
    (start, end), = found.column_ranges
    assert files[found.file_kind][start:end].startswith(b"plain-0005-v")
    row_start = found.row_ranges[0][0]
    assert sq.locate_offset(without_rowid, "plain", row_start, found.file_kind, 4096, page_map, wal,
                            layouts["plain"]) == (5, None)
    assert sq.locate_offset(without_rowid, "plain", start, found.file_kind, 4096, page_map, wal,
                            layouts["plain"]) == (5, 1)

    wr = layouts["wr"]
    note = wr.columns.index("note")
    found = sq.locate_cell(without_rowid, "wr", ("alpha", 30), note, 4096, page_map, wal, wr)
    assert found is not None and found.column_ranges is not None
    (start, end), = found.column_ranges
    assert files[found.file_kind][start:end].startswith(b"alpha-0030-v1-")
    assert sq.locate_offset(without_rowid, "wr", start, found.file_kind, 4096, page_map, wal, wr) \
        == (("alpha", 30), note)
    # a row that isn't there: None, never a nearby row
    assert sq.locate_cell(without_rowid, "plain", 10**9, None, 4096, page_map, wal, layouts["plain"]) is None


def test_rows_not_mapped_carries_its_reason(without_rowid: Path) -> None:
    wal = Path(f"{without_rowid}-wal").read_bytes()
    with closing(_connect(without_rowid)) as conn:
        page_map = sq.build_page_table_map(conn, wal, 4096)
        layouts = sq.read_table_layouts(conn)
    table = layouts["wr_gen"]
    assert table.record_columns is None
    assert table.issue == sq.Status("btree.layout_generated_columns", {"table": "wr_gen"})
    _locate, read_page = sq.page_accessors(without_rowid, 4096, sq.build_wal_page_index(wal, 4096))
    page_num = next(p for p, t in page_map.items() if t == "wr_gen")
    page = read_page(page_num)
    assert page is not None
    problems: list[sq.Status] = []
    rows = sq.decode_table_page(page, table, page_size=4096, problems=problems, page_num=page_num)
    assert rows and all(r.issue == table.issue for r in rows)
    assert problems == [sq.Status("btree.rows_not_mapped", {
        "page": page_num, "count": len(rows), "table": "wr_gen", "reason": table.issue,
    })]
    assert problems[0].to_json()["params"]["reason"] == {
        "code": "btree.layout_generated_columns", "params": {"table": "wr_gen"},
    }


def test_package_reads_copies_only(without_rowid: Path, tmp_path: Path) -> None:
    """Reading leaves the database, its -wal and its -shm unchanged."""
    copy = tmp_path / "copy"
    copy.mkdir()
    for suffix in ("", "-wal"):
        shutil.copy(f"{without_rowid}{suffix}", copy / f"db{suffix}")
    before = {p.name: p.read_bytes() for p in copy.iterdir()}
    wal = (copy / "db-wal").read_bytes()
    classified = sq.classify_wal_frames(wal)
    assert classified is not None
    sq.wal_frame_tables(copy / "db", wal, classified[1], 4096, {})
    sq.page_tables_of_state(copy / "db", 4096, {})
    assert {p.name: p.read_bytes() for p in copy.iterdir()} == before
