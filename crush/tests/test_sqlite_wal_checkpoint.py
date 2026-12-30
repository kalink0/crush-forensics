# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Earlier database states of a WAL after a checkpoint: the -shm's WAL-index
header says which frames are already in the database file, and the table a
frame belongs to never comes from pages written later. Fixture:
sqlite_wal_checkpoint.tar.gz (see sqlite_wal_checkpoint_README.md: the
statements, the frames of each transaction, when each checkpoint ran)."""
from __future__ import annotations

import shutil
import sqlite3
import tarfile
from pathlib import Path
from typing import Any

import pytest
from PySide6.QtCore import Qt

from crush.core.issues import ParseIssue
from crush.core.sqlite_wal import (
    WalCheckpoint,
    WalStates,
    build_page_table_map,
    classify_wal_frames,
    parse_table_leaf_page,
    read_wal_index,
    wal_frame_tables,
)
from crush.core.vfs import DirectoryVFS
from crush.parsers.sqlite_parser import SQLiteParser

FIXTURE = Path(__file__).parent / "fixtures" / "sqlite_wal_checkpoint.tar.gz"
A_FRAMES = range(3, 37)  # tx 2, UPDATE a: every leaf page of a (README)
B_ROOT_FRAME = 37  # tx 3, UPDATE b: b's root leaf page


@pytest.fixture(scope="module")
def unpacked(tmp_path_factory: pytest.TempPathFactory) -> Path:
    out = tmp_path_factory.mktemp("ckpt")
    with tarfile.open(FIXTURE) as tar:
        tar.extractall(out, filter="data")
    return out


def _folder(unpacked: Path, tmp_path: Path, db: str, shm: str | None) -> Path:
    """*db* with its -wal and the -shm file *shm* (None: no -shm), in a folder of their own."""
    folder = tmp_path / db.replace(".", "_")
    folder.mkdir()
    shutil.copy(unpacked / db, folder / db)
    shutil.copy(unpacked / f"{db}-wal", folder / f"{db}-wal")
    if shm is not None:
        shutil.copy(unpacked / shm, folder / f"{db}-shm")
    return folder


def _checkpoint(unpacked: Path, db: str, shm: str | None) -> WalCheckpoint:
    return read_wal_index((unpacked / shm).read_bytes() if shm else None, (unpacked / f"{db}-wal").read_bytes())


# -- the WAL-index header (values: sqlite3's own PRAGMA wal_checkpoint output, README) --


def test_header_of_each_checkpoint_state(unpacked: Path) -> None:
    none = _checkpoint(unpacked, "ckpt_none.db", "ckpt_none.db-shm")
    full = _checkpoint(unpacked, "ckpt_full.db", "ckpt_full.db-shm")
    partial = _checkpoint(unpacked, "ckpt_partial.db", "ckpt_partial.db-shm")
    assert (none.usable, none.mx_frame, none.n_backfill) == (True, 100, 0)
    assert (full.usable, full.mx_frame, full.n_backfill) == (True, 100, 100)
    assert (partial.usable, partial.mx_frame, partial.n_backfill) == (True, 100, 37)
    assert full.big_endian is False
    assert none.status() == ParseIssue("sqlite_wal.checkpoint_none")
    assert full.status() == ParseIssue("sqlite_wal.checkpoint_frames", {"frames": 100})
    assert partial.status() == ParseIssue("sqlite_wal.checkpoint_frames", {"frames": 37})


@pytest.mark.parametrize(("shm", "reason"), [
    (None, ParseIssue("sqlite_wal.shm_missing")),
    ("ckpt_full.db-shm.badsum", ParseIssue("sqlite_wal.shm_checksum")),
    ("ckpt_full.db-shm.gen1", ParseIssue("sqlite_wal.shm_other_generation")),
    ("ckpt_full.db-shm.tx5", ParseIssue("sqlite_wal.shm_mx_frame_mismatch", {"mx_frame": 72, "last_commit": 100})),
])
def test_header_not_usable_says_why(unpacked: Path, shm: str | None, reason: ParseIssue) -> None:
    checkpoint = _checkpoint(unpacked, "ckpt_full.db", shm)
    assert not checkpoint.usable
    assert checkpoint.reason == reason
    assert checkpoint.backfilled == 0
    assert checkpoint.status() == ParseIssue("sqlite_wal.checkpoint_unknown", {"reason": reason})


def test_header_of_another_generation_keeps_its_values(unpacked: Path) -> None:
    """The header's values are bytes of the artifact, shown also when they
    describe another WAL generation."""
    checkpoint = _checkpoint(unpacked, "ckpt_full.db", "ckpt_full.db-shm.gen1")
    assert checkpoint.header_values() is not None
    assert checkpoint.n_backfill == 0


# -- attribution ---------------------------------------------------------------


def _first_text(page: bytes, page_size: int) -> str:
    rows = parse_table_leaf_page(page, page_size=page_size) or []
    return str(rows[0][1][1]) if rows and len(rows[0][1]) > 1 else ""


def _attribute(folder: Path, db: str, checkpoint: WalCheckpoint | None) -> dict[str, Any]:
    path = folder / db
    wal = Path(f"{path}-wal").read_bytes()
    classified = classify_wal_frames(wal)
    assert classified is not None
    page_size, frames = classified
    conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        current = build_page_table_map(conn, wal, page_size)
    finally:
        conn.close()
    problems: list[ParseIssue] = []
    marked: set[int] = set()
    tables = wal_frame_tables(path, wal, frames, page_size, current, problems, checkpoint, marked)
    texts = {f["frame"]: _first_text(wal[f["offset"] + 24:f["offset"] + 24 + page_size], page_size)
             for f in frames if f["page"] != 1}
    return {"tables": tables, "marked": marked, "problems": problems, "current": current,
            "frames": {f["frame"]: f for f in frames}, "texts": texts}


@pytest.mark.forensic(
    category="Known-output Verification",
    subject="SQLite database",
    desc="After a checkpoint of every WAL frame, an earlier transaction's frame on a page another table "
         "holds now never carries that table unmarked: it keeps its own table, or the current one marked "
         "as taken from the current state",
)
def test_full_checkpoint_never_gives_a_later_table_unmarked(unpacked: Path, tmp_path: Path) -> None:
    folder = _folder(unpacked, tmp_path, "ckpt_full.db", "ckpt_full.db-shm")
    result = _attribute(folder, "ckpt_full.db", _checkpoint(unpacked, "ckpt_full.db", "ckpt_full.db-shm"))
    tables, marked = result["tables"], result["marked"]
    # tx 2's rows are a's (their text says so)
    assert all(result["texts"][n].startswith("A-row") for n in A_FRAMES)
    for n in A_FRAMES:
        assert tables.get(n) in (None, "a") or n in marked
    # Pages 2 and 3 (the roots of a and b) as tx 2 left them are in neither
    # file: frames on pages b holds now carry b, marked.
    on_b_now = [n for n in A_FRAMES if result["current"].get(result["frames"][n]["page"]) == "b"]
    assert on_b_now and all(tables[n] == "b" and n in marked for n in on_b_now)
    # tx 3's frame (b's root leaf) is reached through known pages: exact, unmarked
    assert result["texts"][B_ROOT_FRAME].startswith("b-row-001-v3")
    assert tables[B_ROOT_FRAME] == "b" and B_ROOT_FRAME not in marked
    codes = [p.code for p in result["problems"]]
    assert "sqlite_btree.pages_lost_checkpoint_state" in codes
    assert "sqlite_wal.states_unverified" not in codes
    base_labels = [label for p in result["problems"] for label in p.params.get("states", [])
                   if label.code.startswith("sqlite_btree.state_wal_base")]
    assert base_labels and {label.code for label in base_labels} == {"sqlite_btree.state_wal_base_checkpointed"}


def test_partial_checkpoint_keeps_the_exact_table(unpacked: Path, tmp_path: Path) -> None:
    """Frames 1-37 are in the database file. The state after tx 2 loses
    only page 3 (b's root, first written by frame 37); a's root is the
    file's version from before the WAL: tx 2's frames keep table a, exact."""
    folder = _folder(unpacked, tmp_path, "ckpt_partial.db", "ckpt_partial.db-shm")
    result = _attribute(folder, "ckpt_partial.db",
                        _checkpoint(unpacked, "ckpt_partial.db", "ckpt_partial.db-shm"))
    superseded = [n for n in A_FRAMES if result["frames"][n]["status"] == "Superseded"]
    assert superseded
    assert {result["tables"][n] for n in superseded} == {"a"}
    assert not result["marked"]


def test_no_checkpoint_gives_the_same_result_as_before(unpacked: Path, tmp_path: Path) -> None:
    """nBackfill 0: the states are the database file plus the frames up to
    each commit, as without a -shm, and no frame is marked."""
    folder = _folder(unpacked, tmp_path, "ckpt_none.db", "ckpt_none.db-shm")
    with_shm = _attribute(folder, "ckpt_none.db", _checkpoint(unpacked, "ckpt_none.db", "ckpt_none.db-shm"))
    without = _attribute(folder, "ckpt_none.db", None)
    assert with_shm["tables"] == without["tables"]
    assert not with_shm["marked"] and not with_shm["problems"]
    superseded = [n for n in A_FRAMES if with_shm["frames"][n]["status"] == "Superseded"]
    assert {with_shm["tables"][n] for n in superseded} == {"a"}


@pytest.mark.parametrize(("shm", "reason_code"), [
    (None, "sqlite_wal.shm_missing"),
    ("ckpt_full.db-shm.badsum", "sqlite_wal.shm_checksum"),
    ("ckpt_full.db-shm.gen1", "sqlite_wal.shm_other_generation"),
    ("ckpt_full.db-shm.tx5", "sqlite_wal.shm_mx_frame_mismatch"),
])
def test_unusable_header_rebuilds_as_without_checkpoint_with_notice(
    unpacked: Path, tmp_path: Path, shm: str | None, reason_code: str,
) -> None:
    folder = _folder(unpacked, tmp_path, "ckpt_full.db", None)
    result = _attribute(folder, "ckpt_full.db", _checkpoint(unpacked, "ckpt_full.db", shm))
    baseline = _attribute(folder, "ckpt_full.db", WalCheckpoint(True, n_backfill=0, mx_frame=100))
    assert result["tables"] == baseline["tables"]
    assert not result["marked"]
    notices = [p for p in result["problems"] if p.code == "sqlite_wal.states_unverified"]
    assert [p.params["reason"].code for p in notices] == [reason_code]


def test_state_function_page_rule(unpacked: Path) -> None:
    """WalStates on ckpt_partial (nBackfill 37): a page written by a frame
    up to the state's end is that frame's; a page first written after the
    end and within nBackfill is lost; any other page is the file's."""
    db = unpacked / "ckpt_partial.db"
    wal = Path(f"{db}-wal").read_bytes()
    classified = classify_wal_frames(wal)
    assert classified is not None
    page_size, frames = classified
    states = WalStates(db, wal, frames, page_size, 37)
    try:
        after_tx1 = states.state(2)
        # pages 4-37 (tx 2, frames 3-36) and 3 (tx 3, frame 37): first
        # written after frame 2, within nBackfill
        assert after_tx1.lost == frozenset(range(3, 38))
        assert after_tx1.read(3) is None and after_tx1.page_type(3) is None
        after_tx2 = states.state(36)
        assert after_tx2.lost == frozenset({3})
        page4 = after_tx2.read(4)
        assert page4 is not None and _first_text(page4, page_size).startswith("A-row-001")
        assert states.state(37).lost == frozenset()
        # page 2 (a's root): never written up to nBackfill, the file's page
        assert after_tx1.read(2) is not None
        base = states.state(0)
        assert 1 in base.lost and 3 in base.lost
        # nothing checkpointed: nothing lost
        assert WalStates(db, wal, frames, page_size, 0).state(0).lost == frozenset()
    finally:
        states.close()


# -- parser and viewer ---------------------------------------------------------


@pytest.mark.forensic(
    category="Known-output Verification",
    subject="SQLite database",
    desc="SQLiteParser reports the -shm's WAL-index header as acquired (frames already checkpointed into "
         "the database file), not as SQLite rewrites it when it opens the working copy",
)
def test_parser_reads_the_shm_as_acquired(unpacked: Path, tmp_path: Path) -> None:
    folder = _folder(unpacked, tmp_path, "ckpt_full.db", "ckpt_full.db-shm")
    vfs = DirectoryVFS(folder)
    node = next(c for c in vfs.root().children if c.name == "ckpt_full.db")
    result = SQLiteParser().parse(node, vfs)
    checkpoint = result.data["__wal_checkpoint"]
    assert (checkpoint.usable, checkpoint.n_backfill, checkpoint.mx_frame) == (True, 100, 100)
    assert result.metadata["WAL checkpoint"] == ParseIssue("sqlite_wal.checkpoint_frames", {"frames": 100})
    assert ParseIssue("sqlite_wal.checkpoint_frames", {"frames": 100}) in result.data["__wal_diag"]


def test_parser_without_shm_says_so(unpacked: Path, tmp_path: Path) -> None:
    folder = _folder(unpacked, tmp_path, "ckpt_full.db", None)
    vfs = DirectoryVFS(folder)
    node = next(c for c in vfs.root().children if c.name == "ckpt_full.db")
    result = SQLiteParser().parse(node, vfs)
    assert result.metadata["WAL checkpoint"] == ParseIssue(
        "sqlite_wal.checkpoint_unknown", {"reason": ParseIssue("sqlite_wal.shm_missing")})


def _column(model: Any, title: str) -> int:
    return next(c for c in range(model.columnCount()) if model.headerData(c, Qt.Orientation.Horizontal) == title)


def test_viewer_marks_tables_from_the_current_state_on_the_row(  # noqa: ANN001
    qapp, widgets, unpacked: Path, tmp_path: Path,
) -> None:
    from crush.viewers.table_viewer import TableViewer

    folder = _folder(unpacked, tmp_path, "ckpt_full.db", "ckpt_full.db-shm")
    vfs = DirectoryVFS(folder)
    node = next(c for c in vfs.root().children if c.name == "ckpt_full.db")
    result = SQLiteParser().parse(node, vfs)
    viewer = widgets(TableViewer(result.data))

    viewer._load_table("WAL Frames (generated)")
    model = viewer._source_model
    table_col, content_col = _column(model, "Table"), _column(model, "Content")
    a_row_tables = {model.item(r, table_col).text() for r in range(model.rowCount())
                    if "A-row" in model.item(r, content_col).text()}
    # a's rows: a (reached through known pages) or a table marked as the current state's
    assert "b" not in a_row_tables
    assert "b (from the current state)" in a_row_tables

    rows = viewer._wal_history_rows("b", result.data["b"]["columns"])
    a_rows_in_b = [r for r in rows if str(r["row_data"][1]).startswith("A-row")]
    assert a_rows_in_b
    assert all("table from the current state" in r["source_label"].pair()[0] for r in a_rows_in_b)


def test_viewer_marks_every_earlier_frame_when_states_cant_be_rebuilt(  # noqa: ANN001
    qapp, widgets, unpacked: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """If rebuilding the earlier states fails, Superseded and Uncommitted
    frames get the current table marked as such, and the status says why."""
    from crush.viewers import table_viewer

    def fail(*_args: Any, **_kwargs: Any) -> dict[int, str]:
        raise ValueError("rebuild failed")

    monkeypatch.setattr(table_viewer, "wal_frame_tables", fail)
    folder = _folder(unpacked, tmp_path, "ckpt_none.db", "ckpt_none.db-shm")
    vfs = DirectoryVFS(folder)
    node = next(c for c in vfs.root().children if c.name == "ckpt_none.db")
    viewer = widgets(table_viewer.TableViewer(SQLiteParser().parse(node, vfs).data))
    frames = viewer._get_wal_frames()
    assert frames
    earlier = {f["frame"] for f in frames if f["status"] in ("Superseded", "Uncommitted")
               and f["frame"] in viewer._wal_frame_tables}
    assert earlier and viewer._wal_tables_from_current == earlier
    assert [(p.code, p.detail) for p in viewer._wal_state_problems] == [
        ("sqlite_wal.states_failed", "rebuild failed")]
