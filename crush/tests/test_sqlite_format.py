# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""The SQLite decoder package (crush/formats/sqlite) on its own, without
Crush: records, pages, WAL frames, the WAL-index, the page -> table map,
plain byte ranges of a row, state copies, the rollback journal, the
freelist, freeblocks, unallocated space, its status codes and its command
line. Fixtures: minimal.sqlite, sqlite_spill_states.tar.gz,
sqlite_wal_checkpoint.tar.gz, sqlite_without_rowid.tar.gz,
sqlite_page1_freespace.tar.gz, sqlite_wal_sqlcipher.tar.gz (see their
READMEs), sqlite_pages/ (see generate_sqlite_pages.py and
generate_sqlite_freeblock_overrun.py)."""
from __future__ import annotations

import json
import shutil
import sqlite3
import tarfile
from contextlib import closing
from pathlib import Path

import pytest

from crush.formats import sqlite as sq
from crush.formats.sqlite.__main__ import main as cli
from crush.formats.sqlite.record import _decode_record, _read_varint

FIXTURES = Path(__file__).parent / "fixtures"
PAGES = FIXTURES / "sqlite_pages"
DROPPED_MIDDLE = b"CREATE TABLE dropped_middle"
DROPPED_TAIL = b"CREATE TABLE dropped_tail"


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
    sq.scan_database_freeblocks(copy / "db", 4096, sq.build_wal_page_overlay(wal, 4096))
    sq.scan_database_unallocated(copy / "db", 4096)
    assert {p.name: p.read_bytes() for p in copy.iterdir()} == before


def test_state_list_and_copy_refuse_a_table_with_a_lost_page(tmp_path: Path) -> None:
    """ckpt_full.db: a full checkpoint copied every frame into the database
    file; table a's page 2 was rewritten after transaction 3 (README)."""
    folder = _extract("sqlite_wal_checkpoint.tar.gz", tmp_path)
    db = folder / "ckpt_full.db"
    wal = Path(f"{db}-wal").read_bytes()
    checkpoint = sq.read_wal_index(Path(f"{db}-shm").read_bytes(), wal)
    classified = sq.classify_wal_frames(wal)
    assert classified is not None
    page_size, frames = classified
    states = sq.list_states(db, wal, frames, page_size, checkpoint, False)
    assert [e.kind for e in states] == ["current", "tx", "tx", "tx", "tx", "tx", "base"]
    base = states[-1]
    assert base.unavailable == sq.Status("state.unavailable_checkpoint")
    assert base.label() == sq.Status("state.label_base")
    tx3 = next(e for e in states if e.tx == 3)
    assert tx3.unavailable is None and 2 in tx3.lost
    assert tx3.title() == sq.Status("state.title_tx", {"tx": 3, "frame": tx3.end_frame})

    copy_path = tmp_path / "state.db"
    sq.write_state_copy(db, wal, frames, page_size, checkpoint, tx3, copy_path)
    assert copy_path.stat().st_size == tx3.page_count * page_size
    copy = sq.StateCopy(tx3, copy_path, page_size)
    assert not copy.complete
    refusals = copy.table_refusals("a")
    assert refusals == [sq.Status("state.table_lost", {"table": "a", "pages": "2"})]
    assert copy.table_refusals("A") is refusals  # asked again: the same list
    assert copy.table_refusals("b") == []
    with closing(_connect(copy_path)) as conn:
        assert copy.query_refusals(conn, "PRAGMA integrity_check") == [
            sq.Status("state.pragma_refused", {"pragma": "integrity_check"})]


def test_journal_segments_freeblocks_and_unallocated_space(tmp_path: Path) -> None:
    """journal_freeblock: the hot journal holds the leaf page (page 2) as
    committed: row 2 live, row 1's bytes in a freeblock (README)."""
    journal = (_extract("sqlite_spill_states.tar.gz", tmp_path) / "journal_freeblock" / "crash.db-journal").read_bytes()
    result = sq.parse_rollback_journal(journal)
    assert result.error is None and result.mergeable and result.page_size == 4096
    (segment,) = result.segments
    assert segment.header.offset == 0 and segment.header.n_rec == len(segment.records) == 2
    assert all(r.checksum_valid for r in segment.records)
    assert set(sq.build_journal_page_overlay(result)) == {r.page_num for r in segment.records}
    leaf = next(r for r in segment.records if r.page_num == 2)
    page = leaf.data
    assert page[0] == sq.PAGE_TYPE_TABLE_LEAF

    # The freeblock chain starts at header offset 1; each freeblock's size
    # is at its offset + 2 (file format 1.6).
    first_freeblock = int.from_bytes(page[1:3], "big")
    problems: list[sq.Status] = []
    (fb,) = sq.extract_freeblocks(page, problems, 2)
    assert problems == []
    assert fb["offset"] == first_freeblock and fb["size"] == int.from_bytes(page[first_freeblock + 2:first_freeblock + 4], "big")
    assert b"will-be-deleted-then-crash" in fb["data"]

    # Unallocated space: from the end of the cell pointer array (8-byte
    # header + 2 bytes per cell) to the cell content area's start (offset 5).
    cells = int.from_bytes(page[3:5], "big")
    content_start = int.from_bytes(page[5:7], "big")
    gap = sq.extract_unallocated_space(page, problems, 2)
    assert gap is not None and problems == []
    assert (gap["offset"], gap["size"]) == (8 + 2 * cells, content_start - 8 - 2 * cells)
    assert gap["data"] == page[gap["offset"]:content_start]

    rows = sq.extract_journal_rows(result)
    assert {r.kind for r in rows} == {"Live cell", "Freeblock (deleted)", "Unallocated slack"}


def test_journal_without_header_and_short_page_statuses(tmp_path: Path) -> None:
    result = sq.parse_rollback_journal((PAGES / "zero_page.bin").read_bytes())
    assert result.segments == [] and not result.mergeable
    assert result.error == sq.Status("journal.no_valid_header")
    assert sq.build_journal_page_overlay(result) == {}

    # A 16-byte file read with 512-byte pages: no full page, one short one.
    problems: list[sq.Status] = []
    assert sq.scan_database_freeblocks(PAGES / "table_leaf_bad_pointer.bin", 512, None, problems) == []
    assert problems == [sq.Status("scan.page_short", {"page": 1, "size": 16, "page_size": 512})]
    problems = []
    assert sq.scan_database_unallocated(tmp_path / "missing.db", 512, None, problems) == []
    assert [p.code for p in problems] == ["scan.file_unreadable"] and problems[0].detail


# -- Freelist -----------------------------------------------------------------

def test_freelist_walk_carve_and_heuristic_candidates(without_rowid: Path) -> None:
    """sqlite_without_rowid_wal.db: deleted rows of the WITHOUT ROWID table
    wr ('beta', 40..120) sit on freed index b-tree pages (README)."""
    wal = Path(f"{without_rowid}-wal").read_bytes()
    overlay = sq.build_wal_page_overlay(wal, 4096)
    problems: list[sq.Status] = []
    entries = sq.walk_freelist_pages(without_rowid, 4096, overlay, problems)
    assert entries[0]["kind"] == "trunk" and {e["kind"] for e in entries[1:]} == {"leaf"}
    carved = sq.carve_freelist_rows(without_rowid, 4096, entries, overlay, problems)
    (summary,) = [p for p in problems if p.code == "freelist.summary"]
    assert summary.params["pages"] == len(entries) and summary.params["carved"] == len(carved)

    with closing(_connect(without_rowid)) as conn:
        targets = sq.carve_targets(conn)
    assert targets["wr_gen"].issue == sq.Status("btree.layout_generated_columns", {"table": "wr_gen"})
    assert sq.unmatched_targets(targets) == sq.Status("freelist.tables_not_matched", {"tables": "gen_rowid, wr_gen"})
    deleted = [
        values for c in carved if c["btree"] == "index" for _rowid, values in c["rows"]
        if values[0] == "beta" and isinstance(values[1], int) and 40 <= values[1] <= 120
    ]
    assert deleted
    full, _count_only = sq.candidate_tiers(deleted[0], "index", targets)
    assert "wr" in full
    # The record order (PRIMARY KEY first) placed into the declared columns.
    wr = targets["wr"]
    placed = sq.cell_as_target(wr, deleted[0])
    assert sq.target_columns(wr) == wr.table.columns  # type: ignore[union-attr]
    assert placed[wr.table.columns.index("grp")] == "beta"  # type: ignore[union-attr]


def test_freelist_statuses() -> None:
    problems: list[sq.Status] = []
    # 512 zero bytes read with 512-byte pages: a header with no freelist.
    assert sq.walk_freelist_pages(PAGES / "zero_page.bin", 512, None, problems) == []
    assert problems == [sq.Status("freelist.none")]
    problems = []
    # 16 bytes: no full page 1, no header.
    assert sq.walk_freelist_pages(PAGES / "table_leaf_bad_pointer.bin", 512, None, problems) == []
    assert problems == [sq.Status("freelist.header_unreadable")]
    problems = []
    assert sq.walk_freelist_pages(PAGES / "missing.bin", 512, None, problems) == []
    assert [p.code for p in problems] == ["scan.file_unreadable"] and problems[0].detail


# -- Page 1: the b-tree header at byte 100 ---------------------------------------

@pytest.fixture
def page1_freespace(tmp_path: Path) -> Path:
    return _extract("sqlite_page1_freespace.tar.gz", tmp_path)


def test_page1_freeblock_and_unallocated_space(page1_freespace: Path) -> None:
    """schema/dropped.db: page 1 (sqlite_master, a leaf) holds dropped_middle's
    row in a freeblock and dropped_tail's in the unallocated space (README)."""
    db = page1_freespace / "schema" / "dropped.db"
    data = db.read_bytes()
    problems: list[sq.Status] = []
    blocks = [fb for fb in sq.scan_database_freeblocks(db, 4096, None, problems) if fb["page"] == 1]
    gaps = [ua for ua in sq.scan_database_unallocated(db, 4096, None, problems) if ua["page"] == 1]
    assert problems == []

    (fb,) = blocks
    assert fb["page_type"] == sq.PAGE_TYPE_TABLE_LEAF and DROPPED_MIDDLE in fb["data"]
    # Offsets are from the start of the page, on page 1 too; the first
    # freeblock pointer is at the b-tree header's offset 1, i.e. byte 101.
    assert fb["offset"] == int.from_bytes(data[101:103], "big")
    assert data[fb["offset"] + 4:fb["offset"] + fb["size"]] == fb["data"]

    (gap,) = gaps
    cells = int.from_bytes(data[103:105], "big")
    content_start = int.from_bytes(data[105:107], "big")
    assert (gap["offset"], gap["size"]) == (100 + 8 + 2 * cells, content_start - 108 - 2 * cells)
    assert gap["data"] == data[gap["offset"]:content_start] and DROPPED_TAIL in gap["data"]

    # The b-tree offset comes from the page number: the same bytes read as
    # another page have no b-tree header at byte 0 ('S' of the database header).
    page1 = data[:4096]
    assert sq.extract_freeblocks(page1, None, 1) == [{k: v for k, v in fb.items() if k != "page"}]
    assert sq.extract_freeblocks(page1, None, 2) == []
    assert sq.extract_unallocated_space(page1, None, 2) is None


def test_journal_page1_freeblock_and_unallocated_space(page1_freespace: Path) -> None:
    """journal/crash.db-journal: its record of page 1 is page 1 as committed
    after the drops (README)."""
    journal = (page1_freespace / "journal" / "crash.db-journal").read_bytes()
    result = sq.parse_rollback_journal(journal)
    assert result.mergeable
    problems: list[sq.Status] = []
    rows = [r for r in sq.extract_journal_rows(result, problems) if r.page_num == 1]
    assert problems == []
    kinds = [r.kind for r in rows]
    assert kinds.count("Live cell") == 2
    (fb,) = [r for r in rows if r.kind == "Freeblock (deleted)"]
    (gap,) = [r for r in rows if r.kind == "Unallocated slack"]
    assert fb.raw is not None and DROPPED_MIDDLE in fb.raw
    assert gap.raw is not None and DROPPED_TAIL in gap.raw
    for row in (fb, gap):
        assert journal[row.file_offset:row.file_offset + row.byte_length] == row.raw


def test_journal_freeblock_past_its_page_end() -> None:
    """sqlite_pages/freeblock_overrun.journal (generate_sqlite_freeblock_overrun.py):
    one record of page 2, whose freeblock declares 100 bytes more than the
    page has left. The row's range is the content on the page: from 4 bytes
    after the freeblock's offset to the page end."""
    journal = (PAGES / "freeblock_overrun.journal").read_bytes()
    result = sq.parse_rollback_journal(journal)
    assert result.mergeable
    (rec,) = result.segments[0].records
    problems: list[sq.Status] = []
    (fb,) = [r for r in sq.extract_journal_rows(result, problems) if r.kind == "Freeblock (deleted)"]
    offset = int.from_bytes(rec.data[1:3], "big")
    assert [p.code for p in problems] == ["freeblock.overruns_page"]
    assert fb.file_offset == rec.page_offset + offset + 4
    assert fb.file_offset + fb.byte_length == rec.page_offset + rec.page_size
    assert journal[fb.file_offset:fb.file_offset + fb.byte_length] == fb.raw
    assert fb.raw is not None and b"row-2-" in fb.raw


# -- Command line ------------------------------------------------------------------

def _cli_json(capsys: pytest.CaptureFixture[str], *argv: str) -> dict[str, object]:
    assert cli([*argv, "--json"]) == 0
    result: dict[str, object] = json.loads(capsys.readouterr().out)
    return result


def test_cli_frames_json(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    folder = _extract("sqlite_wal_checkpoint.tar.gz", tmp_path)
    out = _cli_json(capsys, str(folder / "ckpt_partial.db"), "frames")
    wal = (folder / "ckpt_partial.db-wal").read_bytes()
    _page_size, frames = sq.classify_wal_frames(wal) or (0, [])
    assert out["page_size"] == 1024 and len(out["frames"]) == len(frames)  # type: ignore[arg-type]
    assert out["checkpoint"]["status"] == {"code": "wal.checkpoint_frames", "params": {"frames": 37}}  # type: ignore[index]
    assert out["log_end"] == sq.wal_log_end(wal).to_json()  # type: ignore[union-attr]


def test_cli_state_copy_writes_out_and_never_overwrites(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    folder = _extract("sqlite_wal_checkpoint.tar.gz", tmp_path / "in")
    db = str(folder / "ckpt_full.db")
    copy = tmp_path / "tx3.db"
    out = _cli_json(capsys, db, "state-copy", "--state", "wal-tx3", "--out", str(copy))
    assert out["complete"] is False and out["state"]["lost"] == [2]  # type: ignore[index]
    assert copy.stat().st_size == out["state"]["page_count"] * 1024  # type: ignore[index]
    before = copy.read_bytes()
    assert cli([db, "state-copy", "--state", "wal-tx4", "--out", str(copy)]) == 2
    assert "exists" in capsys.readouterr().err and copy.read_bytes() == before
    # an unavailable state: its status
    assert cli([db, "state-copy", "--state", "wal-base", "--out", str(tmp_path / "b.db")]) == 2
    assert "state.unavailable_checkpoint" in capsys.readouterr().err
    assert not (tmp_path / "b.db").exists()
    # a state that isn't there
    assert cli([db, "state-copy", "--state", "wal-tx99", "--out", str(tmp_path / "c.db")]) == 2


def test_cli_refuses_an_encrypted_database(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    folder = _extract("sqlite_wal_sqlcipher.tar.gz", tmp_path)
    (db,) = [p for p in folder.iterdir() if not p.name.endswith(("-wal", "-shm"))]
    for command in ("frames", "freeblocks"):
        assert cli([str(db), command]) == 2
        assert "SQLCipher" in capsys.readouterr().err


def test_cli_exit_codes(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert cli([str(tmp_path / "missing.db"), "freeblocks"]) == 1
    db = str(FIXTURES / "minimal.sqlite")
    assert cli([db, "frames"]) == 1  # no -wal next to it
    assert cli([db, "journal"]) == 1  # no -journal next to it
    assert "-journal" in capsys.readouterr().err
    with pytest.raises(SystemExit) as stop:
        cli([db, "no-such-command"])
    assert stop.value.code == 2
    assert cli([str(PAGES / "zero_page.bin"), "freelist"]) == 2  # no SQLite header
    # read: 0, also with a status (minimal.sqlite has no freelist)
    assert cli([db, "freelist"]) == 0
    assert "freelist.none" in capsys.readouterr().err


def test_cli_leaves_the_files_next_to_db_unchanged(
    page1_freespace: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str],
) -> None:
    """Every command, on a database with a -wal and -shm and one with a hot
    rollback journal: no file next to DB is changed, added or removed."""
    wal_folder = _extract("sqlite_wal_checkpoint.tar.gz", tmp_path / "wal")
    folders = (wal_folder, page1_freespace / "journal", page1_freespace / "schema")

    def snapshot() -> dict[Path, bytes]:
        return {p: p.read_bytes() for f in folders for p in sorted(f.iterdir())}

    before = snapshot()
    for command in ("frames", "states", "freelist", "freeblocks", "unallocated"):
        for json_flag in ([], ["--json"]):
            assert cli([str(wal_folder / "ckpt_partial.db"), command, *json_flag]) == 0
    assert cli([str(wal_folder / "ckpt_full.db"), "state-copy", "--state", "wal-tx4",
                "--out", str(tmp_path / "tx4.db")]) == 0
    for command in ("journal", "freelist", "freeblocks", "unallocated"):
        assert cli([str(page1_freespace / "journal" / "crash.db"), command]) == 0
    assert cli([str(page1_freespace / "schema" / "dropped.db"), "freelist", "--json"]) == 0
    capsys.readouterr()
    assert snapshot() == before
