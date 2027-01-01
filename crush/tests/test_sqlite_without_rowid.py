# SPDX-License-Identifier: Apache-2.0
"""WITHOUT ROWID tables in the SQLite history features (WAL history, WAL
Frames, Freelist Recovery, Freeblocks, journal rows, Locate in Hex, File
Structure), next to a rowid table and an ordinary index.

Fixture: sqlite_without_rowid.tar.gz (see sqlite_without_rowid_README.md).
Expected values come from what generate_sqlite_without_rowid.py wrote:
``wr(note, seq, payload, grp, PRIMARY KEY(grp, seq)) WITHOUT ROWID`` with
notes ``<grp>-<seq:04d>-v1-…``; alpha 1-10 updated to v2; alpha 20-22
deleted; beta 40-120 deleted; beta updated to v9 in the uncommitted tail;
every 25th row's payload is a 3000-byte blob (overflow pages).
"""
from __future__ import annotations

import sqlite3
import tarfile
from pathlib import Path
from typing import Any

import pytest

from crush.core.sqlite_freeblocks import scan_database_freeblocks
from crush.core.sqlite_freelist import (
    candidate_tiers,
    carve_freelist_rows,
    carve_targets,
    unmatched_targets,
)
from crush.core.sqlite_journal import extract_journal_rows, parse_rollback_journal
from crush.core.sqlite_structure import build_page_detail_nodes
from crush.core.sqlite_wal import (
    SqliteCellLocator,
    build_page_table_map,
    build_wal_page_overlay,
    classify_wal_frames,
    list_page_cells,
    page_tables_of_state,
    parse_index_page,
    read_table_layouts,
    record_field_names,
    wal_frame_tables,
)
from crush.core.vfs import DirectoryVFS
from crush.parsers.sqlite_parser import SQLiteParser
from crush.parsers.sqlite_wal_parser import SQLiteWALParser
from crush.viewers.table_viewer import TableViewer

FIXTURE = Path(__file__).parent / "fixtures" / "sqlite_without_rowid.tar.gz"
WAL_DB = "sqlite_without_rowid_wal.db"
JOURNAL_DB = "sqlite_without_rowid_journal.db"
PAGE_SIZE = 4096


@pytest.fixture(autouse=True)
def _app(qapp: Any) -> None:
    """Every viewer test here needs the QApplication."""


@pytest.fixture
def evidence(tmp_path: Path) -> Path:
    with tarfile.open(FIXTURE) as tar:
        tar.extractall(tmp_path, filter="data")
    return tmp_path


def _ro(path: Path) -> sqlite3.Connection:
    return sqlite3.connect(f"file:{path}?mode=ro", uri=True)


def _parse(evidence: Path, name: str) -> dict[str, Any]:
    vfs = DirectoryVFS(evidence)
    node = next(c for c in vfs.root().children if c.name == name)
    return SQLiteParser().parse(node, vfs).data


def _column(model: Any, name: str) -> int:
    for col in range(model.columnCount()):
        item = model.horizontalHeaderItem(col)
        if item is not None and item.text() == name:
            return col
    raise AssertionError(f"no column {name!r}")


def _rows(model: Any) -> list[list[str]]:
    return [
        [model.item(r, c).text() if model.item(r, c) is not None else "" for c in range(model.columnCount())]
        for r in range(model.rowCount())
    ]


# -- schema → record layout ---------------------------------------------------

def test_record_layout_puts_primary_key_first(evidence: Path) -> None:
    layouts = read_table_layouts(_ro(evidence / WAL_DB))
    wr = layouts["wr"]
    assert wr.without_rowid
    assert record_field_names(wr) == ["grp", "seq", "note", "payload"]
    assert [wr.columns[i] for i in wr.pk_columns] == ["grp", "seq"]
    assert not layouts["plain"].without_rowid
    assert record_field_names(layouts["plain"]) == ["id", "note", "payload"]
    # Generated columns: the file format doesn't say where they are stored.
    assert layouts["wr_gen"].record_columns is None
    assert layouts["wr_gen"].issue is not None
    assert layouts["wr_gen"].issue.code == "sqlite_btree.layout_generated_columns"


# -- WAL history (Show WAL history toggle) -------------------------------------

def test_wal_history_lists_old_versions_of_without_rowid_rows(evidence: Path, widgets: Any) -> None:
    tv = widgets(TableViewer(_parse(evidence, WAL_DB), source_name=WAL_DB))
    tv._table_combo.setCurrentText("wr")
    tv._load_table("wr")
    assert tv._wal_toggle.isVisibleTo(tv)
    tv._wal_toggle.setChecked(True)

    model = tv._source_model
    note, seq, grp, source = (_column(model, n) for n in ("note", "seq", "grp", "WAL Source"))
    history = [r for r in _rows(model) if r[source]]
    by_state: dict[str, list[list[str]]] = {}
    for row in history:
        state = row[source].split(" (frame")[0]
        by_state.setdefault(state, []).append(row)

    # alpha 1-10 before their update: v1 in superseded frames, values in
    # their own columns (record order grp, seq, note, payload reordered).
    superseded = by_state["WAL Superseded"]
    old = [r for r in superseded if r[grp] == "alpha" and r[seq] == "5"]
    assert any(r[note].startswith("alpha-0005-v1-") for r in old)
    # Rows deleted one by one (alpha 20-22) are still in the page's older
    # frames. (beta 40-120 freed whole pages: Freelist Recovery's case.)
    assert any(r[grp] == "alpha" and r[seq] == "21" and r[note].startswith("alpha-0021-v1-") for r in superseded)
    # The uncommitted tail: beta rows updated to v9.
    uncommitted = by_state["WAL Uncommitted"]
    assert uncommitted and all(r[grp] == "beta" for r in uncommitted)
    assert any(r[note].startswith("beta-0001-v9-") for r in uncommitted)


def test_wal_history_rowid_table_alongside(evidence: Path, widgets: Any) -> None:
    tv = widgets(TableViewer(_parse(evidence, WAL_DB), source_name=WAL_DB))
    tv._table_combo.setCurrentText("plain")
    tv._load_table("plain")
    tv._wal_toggle.setChecked(True)
    model = tv._source_model
    note, source = _column(model, "note"), _column(model, "WAL Source")
    assert any(
        r[source].startswith("WAL Superseded") and r[note].startswith("plain-0005-v1-")
        for r in _rows(model)
    )


def test_wal_history_without_rowid_overflow_value_complete(evidence: Path, widgets: Any) -> None:
    tv = widgets(TableViewer(_parse(evidence, WAL_DB), source_name=WAL_DB))
    tv._table_combo.setCurrentText("wr")
    tv._load_table("wr")
    tv._wal_toggle.setChecked(True)
    model = tv._source_model
    seq, grp, source, payload = (_column(model, n) for n in ("seq", "grp", "WAL Source", "payload"))
    for r in range(model.rowCount()):
        if model.item(r, source).text() and model.item(r, grp).text() == "alpha" and model.item(r, seq).text() == "25":
            blob = model.item(r, payload).data(256)  # Qt.UserRole: the stored bytes
            assert blob == b"big-alpha-0025:" + b"BB" * 1490
            return
    raise AssertionError("alpha 25 (overflow payload) not in the WAL history")


def test_generated_column_table_listed_in_record_order_with_status(evidence: Path) -> None:
    db = evidence / WAL_DB
    wal = Path(f"{db}-wal").read_bytes()
    conn = _ro(db)
    layouts = read_table_layouts(conn)
    page_map = build_page_table_map(conn, wal, PAGE_SIZE)
    (page,) = [p for p, t in page_map.items() if t == "wr_gen"]
    problems: list[Any] = []
    cells, state = list_page_cells(
        build_wal_page_overlay(wal, PAGE_SIZE)[page], layouts["wr_gen"],
        page_size=PAGE_SIZE, problems=problems, page_num=page,
    )
    assert state == "rows"
    assert [(c.values, c.names) for c in cells] == [(["gen-key", 21, 42], None)]
    assert [p.code for p in problems] == ["sqlite_btree.rows_not_mapped"]
    assert problems[0].params["reason"].code == "sqlite_btree.layout_generated_columns"


# -- Records that don't fit the attributed table's columns ---------------------------
# reuse(id, x) took pages plain freed; the current b-trees attribute those
# pages' older WAL frames (plain's 3-field records) to reuse. gen_rowid has
# a STORED and a VIRTUAL generated column: its records hold id, v, s only.

def test_rowid_table_with_generated_columns_is_not_placed(evidence: Path) -> None:
    layouts = read_table_layouts(_ro(evidence / WAL_DB))
    gen = layouts["gen_rowid"]
    assert not gen.without_rowid
    assert gen.record_columns is None
    assert gen.issue is not None and gen.issue.code == "sqlite_btree.layout_generated_columns"


def test_wal_frames_list_unplaceable_records_as_stored(evidence: Path, widgets: Any) -> None:
    tv = widgets(TableViewer(_parse(evidence, WAL_DB), source_name=WAL_DB))
    tv._load_wal_frames()
    model = tv._source_model
    table, content = (_column(model, n) for n in ("Table", "Content"))
    gen = [r for r in range(model.rowCount()) if model.item(r, table).text() == "gen_rowid"]
    texts = [model.item(r, content).text() for r in gen]
    assert "1=None, 2=10, 3=30" in texts  # id alias, v, STORED s; VIRTUAL w not stored
    assert all(model.item(r, content).toolTip() for r in gen if model.item(r, content).text().startswith("1="))


def test_wal_frames_of_reused_pages_keep_the_table_of_their_transaction(evidence: Path, widgets: Any) -> None:
    """Frames written while a page belonged to plain keep plain, although
    reuse holds the page now: their records are plain's, placed into
    plain's columns, not reuse's."""
    tv = widgets(TableViewer(_parse(evidence, WAL_DB), source_name=WAL_DB))
    tv._load_wal_frames()
    model = tv._source_model
    frame_col, table, content = (_column(model, n) for n in ("Frame", "Table", "Content"))
    frames = {f["frame"]: f for f in tv._get_wal_frames()}
    now_reuse = [
        r for r in range(model.rowCount())
        if tv._page_table_map.get(frames[int(model.item(r, frame_col).text())]["page"]) == "reuse"
    ]
    old_plain = [r for r in now_reuse if model.item(r, table).text() == "plain"]
    assert old_plain
    assert all("plain-" in model.item(r, content).text() for r in old_plain)
    assert not [r for r in now_reuse if model.item(r, table).text() == "reuse" and "plain-" in model.item(r, content).text()]


def test_without_rowid_frames_keep_the_table_of_their_transaction(evidence: Path, widgets: Any) -> None:
    """A wr page (index b-tree) freed by the beta deletion and taken by
    reuse later: its older frames still belong to wr, frames of wr pages
    on the freelist now too, and their rows are in wr's WAL history."""
    tv = widgets(TableViewer(_parse(evidence, WAL_DB), source_name=WAL_DB))
    frames = tv._get_wal_frames()
    wal = tv._get_wal_data()
    index_leaf = [f for f in frames if f["status"] == "Superseded" and wal[f["offset"] + 24] == 0x0A]
    now_reuse = [f for f in index_leaf if tv._page_table_map.get(f["page"]) == "reuse"]
    now_free = [f for f in index_leaf if f["page"] not in tv._page_table_map]
    assert "wr" in {tv._wal_frame_tables.get(f["frame"]) for f in now_reuse}
    assert "wr" in {tv._wal_frame_tables.get(f["frame"]) for f in now_free}

    tv._table_combo.setCurrentText("wr")
    tv._load_table("wr")
    tv._wal_toggle.setChecked(True)
    model = tv._source_model
    seq, grp, source = (_column(model, n) for n in ("seq", "grp", "WAL Source"))
    old_beta = {
        int(model.item(r, seq).text()) for r in range(model.rowCount())
        if model.item(r, source).text() and model.item(r, grp).text() == "beta"
    }
    assert old_beta & set(range(40, 121))  # deleted rows from pages freed since


def _wr_root(db: Path, wal: bool) -> int:
    uri = f"file:{db}?mode=ro" if wal else f"file:{db}?mode=ro&immutable=1"
    conn = sqlite3.connect(uri, uri=True)
    try:
        return int(conn.execute("SELECT rootpage FROM sqlite_master WHERE name='wr'").fetchone()[0])
    finally:
        conn.close()


def test_page_type_issue_of_the_journal_state_names_that_state(evidence: Path) -> None:
    """A finding in the state a rollback journal restores is reported as a
    fact of that state, not of the current file (the journal's page of wr's
    root given a table-leaf type byte, passed straight to the function)."""
    db = evidence / JOURNAL_DB
    root = _wr_root(db, wal=False)
    page = bytearray(db.read_bytes()[(root - 1) * PAGE_SIZE:root * PAGE_SIZE])
    page[0] = 0x0D
    problems: list[Any] = []
    page_tables_of_state(db, PAGE_SIZE, {root: bytes(page)}, problems)
    issue = next(p for p in problems if p.params.get("page") == root)
    assert issue.code == "sqlite_btree.page_type_unexpected_state"
    assert issue.params["table"] == "wr"
    assert [s.code for s in issue.params["states"]] == ["sqlite_btree.state_journal"]
    assert str(issue).startswith("Earlier database states (as the rollback journal restores it): ")
    assert not [p for p in problems if p.code == "sqlite_btree.page_type_unexpected"]


def _ranges(numbers: list[int]) -> str:
    out: list[list[int]] = []
    for n in numbers:
        if out and n == out[-1][-1] + 1:
            out[-1].append(n)
        else:
            out.append([n])
    return ", ".join(str(r[0]) if len(r) == 1 else f"{r[0]}–{r[-1]}" for r in out)


def test_page_type_issue_of_wal_states_names_every_state(evidence: Path) -> None:
    """The same finding in WAL states is one issue naming every state it
    holds in: from the transaction of the changed frame until the page is
    written again (committed transactions as ranges, then the uncommitted
    tail if it is reached)."""
    db = evidence / WAL_DB
    root = _wr_root(db, wal=True)
    wal = bytearray((evidence / (WAL_DB + "-wal")).read_bytes())
    page_size, frames = classify_wal_frames(bytes(wal)) or (0, [])
    log = [f for f in frames if f["tx"] is not None]
    first_tx = next(f["tx"] for f in log if f["page"] == root)
    target = [f for f in log if f["page"] == root and f["tx"] == first_tx][-1]  # the page as tx commits it
    wal[target["offset"] + 24] = 0x0D
    later = [f["tx"] for f in log if f["page"] == root and f["tx"] > first_tx]
    last_commit = max(f["tx"] for f in log if f["is_commit"])
    uncommitted = {f["tx"] for f in log if f["status"] == "Uncommitted"}
    end = later[0] if later else max(uncommitted | {last_commit}) + 1
    committed = [t for t in range(first_tx, end) if t <= last_commit]
    tail = [t for t in uncommitted if first_tx <= t < end]

    problems: list[Any] = []
    wal_frame_tables(db, bytes(wal), frames, page_size, {}, problems)
    found = [p for p in problems if p.code == "sqlite_btree.page_type_unexpected_state"
             and p.params.get("page") == root]
    assert len(found) == 1
    parts = []
    if len(committed) == 1:
        parts.append(f"after WAL transaction {committed[0]}")
    elif committed:
        parts.append(f"after WAL transactions {_ranges(committed)}")
    parts += [f"with the uncommitted WAL frames of transaction {t}" for t in tail]
    assert str(found[0]).startswith(f"Earlier database states ({'; '.join(parts)}): page {root:,} of table wr")


def test_earlier_states_are_listed_compactly() -> None:
    from crush.core.issues import render_value
    from crush.core.sqlite_wal import to_issues
    from crush.formats.sqlite.states import _State, _state_labels

    states = [_State("uncommitted", 61), _State("tx", 60), _State("base"),
              *(_State("tx", t) for t in range(57, 2, -1))]
    assert render_value(to_issues(_state_labels(states))) == (
        "the database file; after WAL transactions 3–57, 60; "
        "with the uncommitted WAL frames of transaction 61")


def test_wal_history_keeps_unplaceable_records(evidence: Path, widgets: Any) -> None:
    tv = widgets(TableViewer(_parse(evidence, WAL_DB), source_name=WAL_DB))
    # plain's rows on pages reuse took later are in plain's history (their
    # frames keep the table of their transaction), placed into its columns.
    tv._table_combo.setCurrentText("plain")
    tv._load_table("plain")
    tv._wal_toggle.setChecked(True)
    model = tv._source_model
    note, source = (_column(model, n) for n in ("note", "WAL Source"))
    deleted = {
        int(model.item(r, note).text()[6:10]) for r in range(model.rowCount())
        if model.item(r, source).text() and model.item(r, note).text().startswith("plain-")
    }
    # (rows only in Active frames of pages freed since are freelist
    # candidates, not WAL history)
    assert deleted & set(range(150, 261))
    tv._table_combo.setCurrentText("reuse")
    tv._load_table("reuse")
    tv._wal_toggle.setChecked(True)
    model = tv._source_model
    assert not any("plain-" in (model.item(r, c).text() if model.item(r, c) else "")
                   for r in range(model.rowCount()) for c in range(model.columnCount()))

    tv._table_combo.setCurrentText("gen_rowid")
    tv._load_table("gen_rowid")
    tv._wal_toggle.setChecked(True)
    model = tv._source_model
    stored = _column(model, "Stored record (not placed)")
    texts = {model.item(r, stored).text() for r in range(model.rowCount())}
    assert "1=None, 2=10, 3=30" in texts
    assert "sqlite_btree.rows_not_mapped" in {p.code for p in tv._injection_problems}


def test_journal_tab_lists_unplaceable_records_as_stored(evidence: Path, widgets: Any) -> None:
    tv = widgets(TableViewer(_parse(evidence, JOURNAL_DB), source_name=JOURNAL_DB))
    tv._load_journal_records()
    model = tv._source_model
    table, value = _column(model, "Table"), _column(model, "Value")
    gen = [r for r in range(model.rowCount()) if model.item(r, table) is not None and model.item(r, table).text() == "wr_gen"]
    assert gen
    # Pre-transaction image: v = 21, g = 42 as stored.
    assert any(model.item(r, value).text() == "1=gen-key, 2=21, 3=42" for r in gen)
    assert all(model.item(r, value).toolTip() for r in gen)


def test_freelist_names_tables_it_cannot_match(evidence: Path) -> None:
    issue = unmatched_targets(carve_targets(_ro(evidence / WAL_DB)))
    assert issue is not None
    assert issue.params["tables"] == "gen_rowid, wr_gen"


# -- WAL Frames tab ---------------------------------------------------------------

def test_wal_frames_name_the_without_rowid_table(evidence: Path, widgets: Any) -> None:
    data = _parse(evidence, WAL_DB)
    tv = widgets(TableViewer(data, source_name=WAL_DB))
    tv._load_wal_frames()
    model = tv._source_model
    table, rowid, content = (_column(model, n) for n in ("Table", "RowID", "Content"))
    rows = _rows(model)
    wr_rows = [r for r in rows if r[table] == "wr"]
    assert wr_rows
    records = [r for r in wr_rows if r[content].startswith("note=")]
    assert records and all(r[rowid] == "no rowid (WITHOUT ROWID)" for r in records)
    # Declared column order, PRIMARY KEY values in their own columns.
    assert any(
        r[content].startswith("note=alpha-0005-v1-") and ", seq=5, payload=" in r[content]
        and r[content].endswith(", grp=alpha")
        for r in records
    )

    # Frames of the ordinary index's root page say what they are, no rows.
    (root,) = _ro(evidence / WAL_DB).execute(
        "SELECT rootpage FROM sqlite_master WHERE name = 'plain_note'"
    ).fetchone()
    page = _column(model, "Page")
    index_rows = [r for r in rows if r[page] == str(root)]
    assert index_rows
    assert all(r[content].startswith("(index b-tree page") for r in index_rows)


# -- Freelist Recovery -----------------------------------------------------------

def test_freelist_carves_without_rowid_rows_with_candidates(evidence: Path) -> None:
    db = evidence / WAL_DB
    wal_pages = build_wal_page_overlay(Path(f"{db}-wal").read_bytes(), PAGE_SIZE)
    carved = carve_freelist_rows(db, PAGE_SIZE, wal_pages=wal_pages)
    targets = carve_targets(_ro(db))
    index_rows = [values for c in carved if c["btree"] == "index" for _rowid, values in c["rows"]]
    deleted = [v for v in index_rows if v[0] == "beta" and isinstance(v[1], int) and 40 <= v[1] <= 120]
    assert deleted, "deleted beta rows not carved from freed index b-tree pages"
    full, _count_only = candidate_tiers(deleted[0], "index", targets)
    assert "wr" in full
    # Table-leaf cells only ever match rowid tables.
    table_rows = [values for c in carved if c["btree"] == "table" for _rowid, values in c["rows"]]
    assert table_rows
    full_t, count_t = candidate_tiers(table_rows[0], "table", targets)
    assert "plain" in full_t + count_t
    assert "wr" not in full_t + count_t


def test_freelist_view_marks_index_candidates(evidence: Path, widgets: Any) -> None:
    tv = widgets(TableViewer(_parse(evidence, WAL_DB), source_name=WAL_DB))
    tv._freelist_cache = tv._get_freelist_data()
    tv._load_freelist_recovery()
    model = tv._source_model
    kind, cand, rowid = (_column(model, n) for n in ("Kind", "Candidate Tables", "RowID"))
    index_rows = [r for r in _rows(model) if r[kind].endswith("index b-tree")]
    assert index_rows

    def names(text: str) -> list[str]:
        return text.replace("✓ ", "").replace("   |   ", ", ").split(", ")

    assert any("wr" in names(r[cand]) for r in index_rows)
    assert all(r[rowid] == "—" for r in index_rows)
    # Entries of the ordinary index's freed pages: candidate marked "(index)".
    assert any("plain_note (index)" in names(r[cand]) for r in index_rows)

    # Pivot on wr: values in its declared columns.
    idx = tv._freelist_table_filter.findData("wr")
    assert idx > 0
    tv._freelist_table_filter.setCurrentIndex(idx)
    model = tv._source_model
    note, grp = _column(model, "note"), _column(model, "grp")
    assert any(r[grp] == "beta" and r[note].startswith("beta-") for r in _rows(model))


# -- Freeblocks ------------------------------------------------------------------

def test_freeblocks_on_without_rowid_pages_are_attributed(evidence: Path, widgets: Any) -> None:
    db = evidence / WAL_DB
    tv = widgets(TableViewer(_parse(evidence, WAL_DB), source_name=WAL_DB))
    freeblocks = tv._get_freeblocks_data()
    page_map = tv._get_page_table_map()
    on_wr = [fb for fb in freeblocks if page_map.get(fb["page"]) == "wr"]
    # alpha 20-22 deleted one by one: their cells went to freeblocks.
    assert any(b"alpha-0021-v1-" in fb["data"] for fb in on_wr)
    tv._reset_source_model()
    tv._populate_freeblocks_table(freeblocks, page_map, set())
    model = tv._source_model
    table, data = _column(model, "Table"), _column(model, "Data")
    assert any(r[table] == "wr" and "alpha-0021-v1-" in r[data] for r in _rows(model))
    assert scan_database_freeblocks(db, PAGE_SIZE, tv._get_wal_page_overlay()) == freeblocks


# -- Rollback journal --------------------------------------------------------------

def test_journal_rows_of_without_rowid_pages(evidence: Path, widgets: Any) -> None:
    journal = Path(f"{evidence / JOURNAL_DB}-journal").read_bytes()
    result = parse_rollback_journal(journal)
    rows = extract_journal_rows(result)
    index_cells = [r for r in rows if r.kind == "Index cell"]
    assert index_cells
    # Pre-transaction images: record order grp, seq, note, payload, v1 notes.
    assert any(
        r.values and r.values[0] == "alpha" and str(r.values[2]).startswith(f"alpha-{r.values[1]:04d}-v1-")
        for r in index_cells
    )

    data = _parse(evidence, JOURNAL_DB)
    tv = widgets(TableViewer(data, source_name=JOURNAL_DB))
    tv._load_journal_records()
    model = tv._source_model
    table, kind, rowid, value = (_column(model, n) for n in ("Table", "Kind", "RowID", "Value"))
    wr_rows = [r for r in _rows(model) if r[table] == "wr" and r[kind] == "Live cell"]
    assert wr_rows
    assert all(r[rowid] == "no rowid (WITHOUT ROWID)" for r in wr_rows)
    # Values in declared order: note first, grp last.
    assert any(r[value].startswith("['alpha-") and r[value].endswith("'alpha']") for r in wr_rows)


def test_pre_rollback_state_of_without_rowid_table(evidence: Path, widgets: Any) -> None:
    tv = widgets(TableViewer(_parse(evidence, JOURNAL_DB), source_name=JOURNAL_DB))
    tv._table_combo.setCurrentText("wr")
    tv._load_table("wr")
    assert tv._journal_toggle.isVisibleTo(tv)
    tv._journal_toggle.setChecked(True)
    model = tv._source_model
    note, seq, grp, source = (_column(model, n) for n in ("note", "seq", "grp", "Journal Source"))
    as_found = [r for r in _rows(model) if r[source] == "As found (pre-rollback)"]
    assert as_found
    # The base file's pages as the interrupted transaction left them,
    # each row's values in its own columns.
    assert all(r[note].startswith(f"{r[grp]}-{int(r[seq]):04d}-") for r in as_found)


# -- Locate in Hex -------------------------------------------------------------------

def test_locate_in_hex_finds_without_rowid_row_by_primary_key(evidence: Path, widgets: Any) -> None:
    data = _parse(evidence, WAL_DB)
    wr = data["wr"]
    assert wr["rowids"] is not None
    key_index = next(i for i, k in enumerate(wr["rowids"]) if k == ("alpha", 25))
    tv = widgets(TableViewer(data, source_name=WAL_DB))
    locator = tv._cell_locator
    assert isinstance(locator, SqliteCellLocator)
    note_col = wr["columns"].index("note")
    location = locator.locate_cell("wr", wr["rowids"][key_index], note_col)
    assert location is not None and location.column_ranges
    file_bytes = locator.read_file(location.file_kind)
    assert file_bytes is not None
    start, end = location.column_ranges[0]
    assert file_bytes[start:end].startswith(b"alpha-0025-v1-")
    assert locator.locate_offset("wr", location.file_kind, start) == (("alpha", 25), note_col)


# -- File Structure --------------------------------------------------------------

def test_structure_labels_index_cells_in_record_order(evidence: Path, widgets: Any) -> None:
    db = evidence / WAL_DB
    tv = widgets(TableViewer(_parse(evidence, WAL_DB), source_name=WAL_DB))
    page_map = tv._ensure_page_table_map()
    wal = Path(f"{db}-wal").read_bytes()
    leaf = next(
        p for p, t in sorted(page_map.items()) if t == "wr"
        and parse_index_page(build_wal_page_overlay(wal, PAGE_SIZE).get(p, b"")) is not None
    )
    nodes = build_page_detail_nodes(db, PAGE_SIZE, leaf, page_map, tv._table_record_columns(), wal)
    cells = next(n for n in nodes if n.label == "Cells")
    first = cells.children[0]
    labels = [c.label for c in first.children]
    assert "Column 1 (grp)" in labels and "Column 3 (note)" in labels
    assert "RowID" not in labels


# -- Standalone WAL parser -----------------------------------------------------------

def test_standalone_wal_lists_index_cells(evidence: Path) -> None:
    vfs = DirectoryVFS(evidence)
    node = next(c for c in vfs.root().children if c.name == f"{WAL_DB}-wal")
    table = SQLiteWALParser().parse(node, vfs).data["WAL Frames"]
    rowid_col = table["columns"].index("RowID")
    value_col = table["columns"].index("Value")
    index_rows = [r for r in table["rows"] if r[rowid_col] == "(index b-tree cell)"]
    assert any("'alpha', 5, 'alpha-0005-v1-" in r[value_col] for r in index_rows)
