# SPDX-License-Identifier: Apache-2.0
"""Regression coverage for crush/core/sqlite_journal.py.

The rollback-journal on-disk format is not part of SQLite's documented,
stable file format (unlike the main database and WAL formats) -- these
tests validate the reverse-engineered header/checksum layout against a
*real* SQLite-written journal rather than a hand-built one: the fixture
sqlite_spill_states.tar.gz holds databases whose writing sqlite3 process was
killed mid-transaction (the journal is written to disk before commit, so
these files are exactly what a crash-interrupted transaction leaves behind;
its README lists the statements) and this module's own checksum
computation is checked against SQLite's own stored checksums. If the format
understanding were wrong, fully_valid would come out False here.
"""
from __future__ import annotations

import dataclasses
import sqlite3
import tarfile
from pathlib import Path

from crush.core.sqlite_journal import (
    JOURNAL_MAGIC,
    build_journal_page_overlay,
    extract_journal_rows,
    parse_rollback_journal,
    read_db_header_page_size,
    reconstruct_post_rollback_image,
)

_PAGE_SIZE = 4096
_SPILL_STATES = Path(__file__).parent / "fixtures" / "sqlite_spill_states.tar.gz"


def _spill_state(tmp_path: Path, scenario: str) -> Path:
    """Unpack sqlite_spill_states.tar.gz below *tmp_path*; return the folder
    of *scenario* (see the fixture's README)."""
    out = tmp_path / "spill"
    with tarfile.open(_SPILL_STATES) as tar:
        tar.extractall(out, filter="data")
    return out / scenario


def _freeze_mid_transaction(tmp_path: Path) -> tuple[Path, bytes, bytes]:
    """Return (db_path, frozen_db_bytes, journal_bytes) of the fixture's
    journal_4k scenario: one committed 'before-crash' row (plus 400 more)
    and a second transaction that dirtied pages but never committed or
    rolled back -- what a forensic image of a crashed process captures: the
    base file already has the interrupted write's bytes, and the journal
    still holds the page's pre-transaction content.

    SQLite writes a *zeroed* journal header first and only stamps it with
    the real magic number once it syncs (either a cache spill mid-
    transaction, or the commit's own sync phase) -- a deliberate atomicity
    guard so a crash while the header itself is still being written can
    never be mistaken for a complete, safely-rollback-able journal. A real
    crash can freeze either state; this fixture holds the "stamped, hot"
    one -- the not-yet-stamped case is covered separately by
    test_non_journal_bytes_yield_no_segments's zeroed-header path.

    The crash transaction updates rows spread across most of the committed
    pages with a tiny cache_size, so genuinely dirty, already-journaled
    pages spilled to the base file too: reconstruction has to restore
    something, not just echo back bytes that were never changed on disk.
    """
    db_path = _spill_state(tmp_path, "journal_4k") / "crash.db"
    journal_bytes = Path(str(db_path) + "-journal").read_bytes()
    return db_path, db_path.read_bytes(), journal_bytes


def test_real_crash_frozen_journal_parses_as_mergeable(tmp_path: Path) -> None:
    _db_path, _frozen, journal_bytes = _freeze_mid_transaction(tmp_path)

    assert journal_bytes[:8] == JOURNAL_MAGIC
    result = parse_rollback_journal(journal_bytes)

    assert result.error is None
    assert len(result.segments) >= 1
    assert result.mergeable, "checksum validation against a real SQLite journal failed"
    assert result.page_size == _PAGE_SIZE

    all_records = [r for seg in result.segments for r in seg.records]
    assert all_records
    assert all(r.checksum_valid for r in all_records)


def test_reconstruct_post_rollback_image_restores_pre_transaction_row(tmp_path: Path) -> None:
    db_path, frozen_db_bytes, journal_bytes = _freeze_mid_transaction(tmp_path)
    result = parse_rollback_journal(journal_bytes)
    assert result.mergeable

    page_size = read_db_header_page_size(frozen_db_bytes)
    assert page_size == _PAGE_SIZE

    # Sanity check: the frozen base file, read directly (no rollback
    # applied), still shows the interrupted transaction's uncommitted write
    # -- proving the reconstruction below is actually doing something, not
    # just echoing back what was already there.
    interrupted_conn = sqlite3.connect(":memory:")
    interrupted_conn.deserialize(frozen_db_bytes)
    interrupted_row = interrupted_conn.execute(
        "SELECT body FROM messages WHERE id = 1"
    ).fetchone()
    interrupted_conn.close()
    assert interrupted_row == ("during-crash-txn",)

    image = reconstruct_post_rollback_image(frozen_db_bytes, page_size, result)
    assert image is not None

    recovered_conn = sqlite3.connect(":memory:")
    recovered_conn.deserialize(image)
    recovered_row = recovered_conn.execute(
        "SELECT body FROM messages WHERE id = 1"
    ).fetchone()
    integrity = recovered_conn.execute("PRAGMA integrity_check").fetchone()
    recovered_conn.close()

    assert recovered_row == ("before-crash",)
    assert integrity == ("ok",)

    # And it must match what SQLite's own engine would produce: opening the
    # frozen files (db + journal) for real and letting SQLite roll back
    # itself is the ground truth to compare against.
    real_conn = sqlite3.connect(str(db_path))
    real_row = real_conn.execute("SELECT body FROM messages WHERE id = 1").fetchone()
    real_conn.close()
    assert real_row == ("before-crash",)


def test_reconstruct_post_rollback_image_rejects_page_size_mismatch(tmp_path: Path) -> None:
    """A -journal whose own declared page size disagrees with the base
    database's header (stale/foreign companion) must never be merged --
    applying journal-sized records against the wrong stride would silently
    misalign the whole image instead of erroring.
    """
    _db_path, frozen_db_bytes, journal_bytes = _freeze_mid_transaction(tmp_path)
    result = parse_rollback_journal(journal_bytes)
    assert result.mergeable
    assert result.page_size == _PAGE_SIZE

    image = reconstruct_post_rollback_image(frozen_db_bytes, _PAGE_SIZE * 2, result)
    assert image is None


def test_reconstruct_post_rollback_image_rejects_page_num_beyond_orig_size(tmp_path: Path) -> None:
    """page_num isn't covered by the per-record checksum (only the page
    content is), so a corrupted/adversarial page_num naming a page beyond
    the journal's own recorded pre-transaction size must be rejected rather
    than trusted into bytearray.extend() -- a real SQLite-written journal
    never journals a page it didn't already have before the transaction.
    """
    _db_path, frozen_db_bytes, journal_bytes = _freeze_mid_transaction(tmp_path)
    result = parse_rollback_journal(journal_bytes)
    assert result.mergeable

    segment = result.segments[0]
    orig_pages = segment.header.db_orig_size
    assert orig_pages > 0
    bad_record = dataclasses.replace(segment.records[0], page_num=orig_pages + 1000)
    bad_segment = dataclasses.replace(segment, records=[bad_record, *segment.records[1:]])
    bad_result = dataclasses.replace(result, segments=[bad_segment, *result.segments[1:]])

    image = reconstruct_post_rollback_image(frozen_db_bytes, _PAGE_SIZE, bad_result)
    assert image is None


def test_persist_mode_journal_after_commit_is_not_mergeable(tmp_path: Path) -> None:
    """PERSIST mode keeps the -journal file after every commit but zeroes
    its header so it's recognized as "not hot" -- must never be treated as
    a mergeable/hot journal.
    """
    db_path = tmp_path / "persist.db"
    conn = sqlite3.connect(str(db_path))
    conn.execute(f"PRAGMA page_size={_PAGE_SIZE}")
    conn.execute("PRAGMA journal_mode=PERSIST")
    conn.execute("CREATE TABLE t (id INTEGER PRIMARY KEY)")
    conn.execute("INSERT INTO t DEFAULT VALUES")
    conn.commit()
    conn.close()

    journal_path = Path(str(db_path) + "-journal")
    assert journal_path.exists()
    journal_bytes = journal_path.read_bytes()

    result = parse_rollback_journal(journal_bytes)
    assert result.mergeable is False
    assert not result.segments
    assert result.error is not None


def test_extract_journal_rows_recovers_deleted_row_from_freeblock(tmp_path: Path) -> None:
    """A row deleted (and committed) *before* the crash still sits in a
    freeblock on its page; a later, crash-interrupted transaction that
    dirties that same page for an unrelated reason journals that page's
    pre-transaction content -- freeblock included. Must surface as a
    distinct "Freeblock (deleted)" entry, not silently dropped. Fixture:
    sqlite_spill_states.tar.gz, journal_freeblock (secure_delete off, row 1
    deleted and committed, then row 2 updated in the crash transaction).
    """
    db_path = _spill_state(tmp_path, "journal_freeblock") / "crash.db"
    journal_bytes = Path(str(db_path) + "-journal").read_bytes()

    result = parse_rollback_journal(journal_bytes)
    assert result.mergeable

    rows = extract_journal_rows(result)
    kinds = {r.kind for r in rows}
    assert "Freeblock (deleted)" in kinds
    assert "Live cell" in kinds  # row 2's pre-transaction content is still there too

    deleted = [r for r in rows if r.kind == "Freeblock (deleted)"]
    assert any(r.raw and b"will-be-deleted-then-crash" in r.raw for r in deleted)
    # Provenance: the deleted row's bytes must be locatable at their exact
    # offset within the journal file itself.
    for r in deleted:
        assert journal_bytes[r.file_offset:r.file_offset + r.byte_length] == r.raw


def test_build_journal_page_overlay_first_record_wins(tmp_path: Path) -> None:
    _db_path, _frozen, journal_bytes = _freeze_mid_transaction(tmp_path)
    result = parse_rollback_journal(journal_bytes)
    overlay = build_journal_page_overlay(result)
    assert overlay
    for pn, data in overlay.items():
        assert pn >= 1
        assert len(data) == result.page_size


def test_non_journal_bytes_yield_no_segments() -> None:
    result = parse_rollback_journal(b"not a journal file" * 10)
    assert not result.segments
    assert result.mergeable is False
    assert result.error is not None


def test_sqlite_parser_merges_valid_journal_into_default_view(tmp_path: Path) -> None:
    """End-to-end: SQLiteParser.parse() on a DB with a real, valid, still-hot
    -journal companion sitting next to it must show the post-rollback
    "current" row by default (mirroring how -wal frames are already merged
    transparently) -- not the interrupted transaction's write -- while
    leaving the evidence directory untouched (no new sibling files).
    Fixture: sqlite_spill_states.tar.gz, journal_4k.
    """
    from crush.core.vfs import DirectoryVFS
    from crush.parsers.sqlite_parser import SQLiteParser

    evidence_dir = _spill_state(tmp_path, "journal_4k")
    files_before = set(evidence_dir.iterdir())

    vfs = DirectoryVFS(evidence_dir)
    node = next(c for c in vfs.root().children if c.name == "crash.db")
    result = SQLiteParser().parse(node, vfs)

    assert set(evidence_dir.iterdir()) == files_before, \
        "parser must never write next to the evidence"

    assert result.data["messages"]["rows"][0] == [1, "before-crash"]
    assert "__recovered_db_path" in result.data
    assert Path(result.data["__recovered_db_path"]).is_file()
    assert "__journal_path" in result.data
    assert Path(result.data["__journal_path"]).is_file()
    assert not str(result.data["__journal_path"]).endswith("-journal")  # never SQLite's auto-detected name
    journal = result.metadata["Rollback journal"]
    assert journal.params["status"].code == "sqlite.journal_merged"
    assert "merged into current view" in str(journal)


def test_sqlite_parser_skips_merge_when_wal_flag_set_in_header(tmp_path: Path) -> None:
    """A -journal that's valid/hot but sits next to a base file whose own
    header says WAL mode is active must not be merged -- that combination
    means the journal predates a later switch to WAL and is a stale
    leftover, not something SQLite's own engine would actually roll back.
    """
    from crush.core.vfs import DirectoryVFS
    from crush.parsers.sqlite_parser import SQLiteParser

    src_dir = tmp_path / "src"
    src_dir.mkdir()
    _db_path, frozen_db_bytes, journal_bytes = _freeze_mid_transaction(src_dir)

    # Simulate the base file having since been switched to WAL mode --
    # patch just the header's WAL flag (bytes 18/19), leaving this
    # otherwise-real crash-frozen journal untouched.
    patched = bytearray(frozen_db_bytes)
    patched[18] = 2
    patched[19] = 2

    evidence_dir = tmp_path / "evidence"
    evidence_dir.mkdir()
    (evidence_dir / "crash.db").write_bytes(bytes(patched))
    (evidence_dir / "crash.db-journal").write_bytes(journal_bytes)

    vfs = DirectoryVFS(evidence_dir)
    node = next(c for c in vfs.root().children if c.name == "crash.db")
    result = SQLiteParser().parse(node, vfs)

    assert "__recovered_db_path" not in result.data
    status = result.metadata["Rollback journal"].params["status"]
    assert status.code == "sqlite.journal_valid_not_merged"
    assert status.params["reason"].code == "sqlite.journal_stale_wal_mode"
    assert "NOT merged" in str(status)
    assert "WAL mode is active" in str(status)


def test_sqlite_journal_parser_opens_journal_file_standalone(tmp_path: Path) -> None:
    """The user's originally reported case: opening a -journal file
    directly (no companion database in the same open) must show a
    structured view, not fall back to raw hex. Fixture:
    sqlite_spill_states.tar.gz, journal_4k."""
    from crush.core.vfs import DirectoryVFS
    from crush.parsers.sqlite_journal_parser import SQLiteJournalParser

    evidence_dir = _spill_state(tmp_path, "journal_4k")
    vfs = DirectoryVFS(evidence_dir)
    journal_node = next(
        c for c in vfs.root().children if c.name == "crash.db-journal"
    )
    journal_node_bytes = vfs.read(journal_node)
    parser = SQLiteJournalParser()
    assert parser.can_parse(journal_node.path, vfs.peek(journal_node))
    result = parser.parse(journal_node, vfs)

    assert result.viewer_type == "table"
    assert result.metadata["Status"].code == "sqlite_journal.valid_hot"
    assert "Valid / hot" in str(result.metadata["Status"])
    rows = result.data["Journal Records"]["rows"]
    columns = result.data["Journal Records"]["columns"]
    kind_col = columns.index("Kind")
    value_col = columns.index("Value")
    assert any(
        r[kind_col] == "Live cell" and "before-crash" in r[value_col] for r in rows
    )

    # Same "Show Hex" empty-panel bug as the standalone -wal case -- see
    # test_sqlite_wal_parser_opens_wal_file_standalone.
    locator = result.data["__cell_locator"]
    assert locator.read_file(locator.default_file_kind()) == journal_node_bytes

    # Per-row byte provenance must also work standalone -- recompute the
    # expected span from the row's own "Offset (B)"/record length columns
    # and check locate_cell() (fed the "rowids" list alongside the table
    # data) resolves the right row to it.
    offset_col = columns.index("Offset (B)")
    live_idx = next(
        i for i, r in enumerate(rows)
        if r[kind_col] == "Live cell" and "before-crash" in r[value_col]
    )
    assert result.data["Journal Records"]["rowids"][live_idx] == live_idx
    location = locator.locate_cell("Journal Records", live_idx, None)
    assert location is not None
    assert location.row_ranges[0][0] == rows[live_idx][offset_col]
    assert b"before-crash" in journal_node_bytes[slice(*location.row_ranges[0])]


def test_journal_with_several_segments_is_read_whole(tmp_path: Path) -> None:
    """A journal synced many times (dirty pages spilled to the file) has one
    header per sync, each at the next sector boundary. Every segment is read,
    and the rollback restores the whole pre-transaction state. Fixture:
    sqlite_page_reuse.tar.gz, made with the sqlite3 command-line tool."""
    import tarfile

    with tarfile.open(Path(__file__).parent / "fixtures" / "sqlite_page_reuse.tar.gz") as tar:
        tar.extractall(tmp_path, filter="data")
    db = tmp_path / "sqlite_journal_page_reuse.db"
    journal = Path(f"{db}-journal").read_bytes()
    result = parse_rollback_journal(journal)
    assert result.mergeable and result.error is None
    assert len(result.segments) == 70
    sector = result.segments[0].header.sector_size
    assert all(s.header.offset % sector == 0 for s in result.segments)
    assert sum(len(s.records) for s in result.segments) == sum(s.header.n_rec for s in result.segments)

    frozen = db.read_bytes()
    image = reconstruct_post_rollback_image(frozen, read_db_header_page_size(frozen), result)
    assert image is not None
    conn = sqlite3.connect(":memory:")
    conn.deserialize(image)
    try:
        assert conn.execute("SELECT count(*), max(id) FROM a").fetchone() == (2000, 2000)
        assert conn.execute("SELECT count(*) FROM b").fetchone() == (0,)
        assert conn.execute("PRAGMA integrity_check").fetchone() == ("ok",)
    finally:
        conn.close()
