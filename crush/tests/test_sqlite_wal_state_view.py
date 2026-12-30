# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""The database states a WAL gives, shown as whole databases in the SQLite
viewer: which states there are, a table's rows and a query in an earlier
state, tables and queries refused where a checkpoint overwrote pages, the
export naming the state, the state copy's folder removed. Fixtures:
sqlite_wal_checkpoint.tar.gz and sqlite_wal_sqlcipher.tar.gz (their READMEs
list the statements, so every expected row is known content)."""
from __future__ import annotations

import shutil
import tarfile
from pathlib import Path
from typing import Any

import pytest

from crush.core.issues import ParseIssue, render
from crush.core.sqlite_states import list_states
from crush.core.sqlite_wal import classify_wal_frames, read_wal_index
from crush.core.vfs import DirectoryVFS
from crush.parsers.sqlite_parser import SQLiteParser

FIXTURES = Path(__file__).parent / "fixtures"
CHECKPOINT = FIXTURES / "sqlite_wal_checkpoint.tar.gz"
SQLCIPHER = FIXTURES / "sqlite_wal_sqlcipher.tar.gz"


def _unpack(archive: Path, out: Path) -> Path:
    with tarfile.open(archive) as tar:
        tar.extractall(out, filter="data")
    return out


@pytest.fixture(scope="module")
def unpacked(tmp_path_factory: pytest.TempPathFactory) -> Path:
    return _unpack(CHECKPOINT, tmp_path_factory.mktemp("ckpt"))


def _folder(unpacked: Path, tmp_path: Path, db: str, shm: bool = True) -> Path:
    folder = tmp_path / db.replace(".", "_")
    folder.mkdir()
    for suffix in ("", "-wal") + (("-shm",) if shm else ()):
        shutil.copy(unpacked / f"{db}{suffix}", folder / f"{db}{suffix}")
    return folder


def _parse(folder: Path, db: str, **kwargs: Any) -> Any:
    vfs = DirectoryVFS(folder)
    node = next(c for c in vfs.root().children if c.name == db)
    return SQLiteParser().parse(node, vfs, **kwargs)


def _viewer(widgets: Any, data: dict[str, Any]) -> Any:
    from crush.viewers.table_viewer import TableViewer

    viewer = widgets(TableViewer(data))
    # the states are read once a table is shown
    viewer._table_combo.setCurrentIndex(viewer._table_combo.findData("b"))
    return viewer


def _choose(viewer: Any, title: str) -> None:
    """Choose the state whose title (as exported) is *title*."""
    index = next(i for i, e in enumerate(viewer._states) if render(e.title()) == title)
    viewer._state_combo.setCurrentIndex(index)
    assert viewer._state_index == index


def _query_rows(viewer: Any) -> list[list[Any]]:
    """The SQL result's rows (without the grid's "Row" column)."""
    model = viewer._query_model
    return [[model.data(model.index(r, c)) for c in range(1, model.columnCount())]
            for r in range(model.rowCount())]


def _grid(viewer: Any, column: int = 2) -> list[str]:
    model = viewer._source_model
    return [model.item(r, column).text() for r in range(model.rowCount())]


# -- the list of states ------------------------------------------------------


@pytest.mark.forensic(
    category="Known-output Verification",
    subject="SQLite database",
    desc="The database states a WAL gives are listed newest first, one per committed transaction plus the "
         "database file before the WAL; a state a checkpoint overwrote part of the schema of is not available, "
         "and without a usable -shm no earlier state is",
)
def test_states_listed_newest_first(unpacked: Path) -> None:
    def states(db: str, shm: bool = True) -> list[tuple[str, str]]:
        wal = (unpacked / f"{db}-wal").read_bytes()
        checkpoint = read_wal_index((unpacked / f"{db}-shm").read_bytes() if shm else None, wal)
        classified = classify_wal_frames(wal)
        assert classified is not None
        return [
            (render(e.label()), render(e.unavailable) if e.unavailable else "")
            for e in list_states(unpacked / db, wal, classified[1], classified[0], checkpoint, False)
        ]

    labels = ["Current"] + [f"WAL transaction {tx}" for tx in (5, 4, 3, 2, 1)] + ["Database file before the WAL"]
    assert states("ckpt_none.db") == [(label, "") for label in labels]
    # The checkpoint copied tx 1-3 into the database file: page 1 of the file
    # before the WAL is gone.
    assert states("ckpt_partial.db") == [(label, "") for label in labels[:-1]] + [
        (labels[-1], "Not available: a checkpoint overwrote part of this state.")]
    no_shm = "Not available: without a usable -shm it can't be checked whether a checkpoint overwrote part of " \
             "this state."
    assert states("ckpt_full.db", shm=False) == [("Current", "")] + [(label, no_shm) for label in labels[1:]]


def test_viewer_lists_states_and_marks_the_tables_changes(  # noqa: ANN001
    qapp, widgets, unpacked: Path, tmp_path: Path,
) -> None:
    viewer = _viewer(widgets, _parse(_folder(unpacked, tmp_path, "ckpt_none.db"), "ckpt_none.db").data)
    combo = viewer._state_combo
    texts = [combo.itemText(i) for i in range(combo.count())]
    # b changed in tx 3, 5 and 6 (Current)
    assert texts == ["● Current", "● WAL transaction 5", "WAL transaction 4", "● WAL transaction 3",
                     "WAL transaction 2", "WAL transaction 1", "Database file before the WAL"]
    assert combo.currentIndex() == 0


# -- tables and queries in an earlier state ------------------------------------


@pytest.mark.forensic(
    category="Known-output Verification",
    subject="SQLite database",
    desc="A table in an earlier WAL state shows the rows that state held (the rows of b after transaction 2 "
         "and 4), read from a copy of that state, and the export of a table shown in part reads every row "
         "from that copy",
)
def test_table_rows_in_earlier_states(  # noqa: ANN001
    qapp, widgets, unpacked: Path, tmp_path: Path,
) -> None:
    viewer = _viewer(widgets, _parse(_folder(unpacked, tmp_path, "ckpt_none.db"), "ckpt_none.db").data)
    assert len(_grid(viewer)) == 153  # current: 3 + 150 rows
    _choose(viewer, "WAL transaction 2 (commit frame 36)")
    assert _grid(viewer) == ["b-row-001-v0-", "b-row-002-v0-", "b-row-003-v0-"]
    assert viewer._state_banner.text() == "State: WAL transaction 2 (commit frame 36)"
    _choose(viewer, "WAL transaction 4 (commit frame 71)")
    assert _grid(viewer) == ["b-row-001-v3-", "b-row-002-v3-", "b-row-003-v3-"]
    # tx 4 deleted a's rows 21-200; tx 3 still has all 200, updated in tx 2
    viewer._table_combo.setCurrentIndex(viewer._table_combo.findData("a"))
    assert len(_grid(viewer)) == 20
    _choose(viewer, "WAL transaction 3 (commit frame 37)")
    rows = _grid(viewer)
    assert len(rows) == 200 and all(r.startswith("A-row") for r in rows)
    # the toggles compare with the current state: not in an earlier one
    assert not viewer._wal_toggle.isVisibleTo(viewer)


def test_table_created_later_does_not_exist_in_earlier_state(  # noqa: ANN001
    qapp, widgets, unpacked: Path, tmp_path: Path,
) -> None:
    viewer = _viewer(widgets, _parse(_folder(unpacked, tmp_path, "ckpt_none.db"), "ckpt_none.db").data)
    viewer._table_combo.setCurrentIndex(viewer._table_combo.findData("c"))  # created in tx 1
    _choose(viewer, "Database file before the WAL")
    assert viewer._source_model.rowCount() == 0
    assert viewer._source_status.text() == "Does not exist in this state."
    # the state's own tables are listed (c stays: it is the open one)
    names = [viewer._table_combo.itemData(i) for i in range(viewer._generated_count, viewer._table_combo.count())]
    assert {"a", "b"} <= set(names)


def test_query_and_join_in_earlier_state(  # noqa: ANN001
    qapp, widgets, unpacked: Path, tmp_path: Path,
) -> None:
    viewer = _viewer(widgets, _parse(_folder(unpacked, tmp_path, "ckpt_none.db"), "ckpt_none.db").data)
    _choose(viewer, "WAL transaction 2 (commit frame 36)")
    viewer._run_sql_text("SELECT a.txt, b.txt FROM a JOIN b ON a.id = b.id ORDER BY a.id")
    assert _query_rows(viewer) == [["A-row-001-" + "a" * 140, "b-row-001-v0-"],
                                   ["A-row-002-" + "a" * 140, "b-row-002-v0-"],
                                   ["A-row-003-" + "a" * 140, "b-row-003-v0-"]]
    assert viewer._state_banner.text() == "State: WAL transaction 2 (commit frame 36)"
    # stepping to the next older state runs the same query there (before tx 2's UPDATE of a)
    viewer._step_state(1)
    assert [r[0][:6] for r in _query_rows(viewer)] == ["a-row-"] * 3
    assert viewer._state_banner.text() == "State: WAL transaction 1 (commit frame 2)"


@pytest.mark.forensic(
    category="Known-output Verification",
    subject="SQLite database",
    desc="In an earlier WAL state a checkpoint overwrote pages of, a table needing one of those pages shows "
         "why instead of rows, and a query reading it (or a virtual table or PRAGMA that may read any page) "
         "is not run",
)
def test_refused_table_and_query_after_checkpoint(  # noqa: ANN001
    qapp, widgets, unpacked: Path, tmp_path: Path,
) -> None:
    viewer = _viewer(widgets, _parse(_folder(unpacked, tmp_path, "ckpt_full.db"), "ckpt_full.db").data)
    base = next(i for i, e in enumerate(viewer._states) if e.kind == "base")
    assert not viewer._state_combo.model().item(base).isEnabled()
    assert viewer._state_combo.model().item(base).toolTip() == \
        "Not available: a checkpoint overwrote part of this state."

    _choose(viewer, "WAL transaction 3 (commit frame 37)")
    assert _grid(viewer) == ["b-row-001-v3-", "b-row-002-v3-", "b-row-003-v3-"]
    viewer._table_combo.setCurrentIndex(viewer._table_combo.findData("a"))
    assert viewer._source_model.rowCount() == 0
    assert viewer._source_status.text() == \
        "a is not available in this state: a checkpoint overwrote page(s) 2 of this table or its indexes."

    viewer._run_sql_text("SELECT txt FROM b")
    assert viewer._query_results_active
    # a state in which the query is refused: no rows of the previous state stay
    _choose(viewer, "WAL transaction 2 (commit frame 36)")
    assert not viewer._query_results_active and viewer._source_model.rowCount() == 0
    assert viewer._sql_status.text().splitlines()[0] == "Query not run in this state:"
    _choose(viewer, "WAL transaction 3 (commit frame 37)")

    viewer._run_sql_text("SELECT a.txt, b.txt FROM a JOIN b ON a.id = b.id")
    assert viewer._sql_status.text().splitlines() == [
        "Query not run in this state:",
        "a is not available in this state: a checkpoint overwrote page(s) 2 of this table or its indexes."]
    for sql, line in (
        # a virtual table every SQLite build has (dbstat and sqlite_dbpage are compile options:
        # missing e.g. in CPython's Windows build, where such a query fails as "no such table")
        ("SELECT * FROM pragma_integrity_check", "pragma_integrity_check is not available in this state: a "
                                                 "virtual table may read pages missing from this state."),
        ("PRAGMA integrity_check", "PRAGMA integrity_check is not available in this state: it may read pages "
                                   "missing from this state."),
        # statements that fail to prepare after the refused PRAGMA / table was seen: the
        # refusal is reported, not SQLite's "not authorized"
        ("PRAGMA integrity_check(nosuch)", "PRAGMA integrity_check is not available in this state: it may "
                                           "read pages missing from this state."),
        ("SELECT txt FROM a WHERE nosuch = 1", "a is not available in this state: a checkpoint overwrote "
                                               "page(s) 2 of this table or its indexes."),
    ):
        viewer._run_sql_text(sql)
        assert viewer._sql_status.text().splitlines()[:2] == ["Query not run in this state:", line], sql
    viewer._run_sql_text("SELECT txt FROM b")
    assert viewer._query_results_active and viewer._query_model.rowCount() == 3


# -- export and the copy's folder ----------------------------------------------


@pytest.mark.forensic(
    category="Known-output Verification",
    subject="SQLite database",
    desc="A CSV export of a table or query in an earlier WAL state names that state in its first line and "
         "its suggested file name",
)
def test_export_names_the_state(  # noqa: ANN001
    qapp, widgets, unpacked: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from crush.viewers import table_viewer as tv_module

    viewer = _viewer(widgets, _parse(_folder(unpacked, tmp_path, "ckpt_none.db"), "ckpt_none.db").data)
    _choose(viewer, "WAL transaction 2 (commit frame 36)")
    out = tmp_path / "out.csv"
    suggested: list[str] = []

    def save_dialog(_parent: Any, _title: str, name: str, _filter: str) -> tuple[str, str]:
        suggested.append(name)
        return str(out), ""

    monkeypatch.setattr(tv_module.QFileDialog, "getSaveFileName", save_dialog)
    viewer._export_csv()
    lines = out.read_text(encoding="utf-8").splitlines()
    assert lines[0] == "# Database state: WAL transaction 2 (commit frame 36)"
    assert lines[1] == "Row,id,txt"
    assert sorted(lines[2:]) == ["1,1,b-row-001-v0-", "2,2,b-row-002-v0-", "3,3,b-row-003-v0-"]
    assert suggested == ["b_wal-tx2.csv"]

    viewer._run_sql_text("SELECT txt FROM b")
    viewer._export_csv()
    assert out.read_text(encoding="utf-8").splitlines()[0] == \
        "# Database state: WAL transaction 2 (commit frame 36)"
    assert suggested[-1] == "query_wal-tx2.csv"


def test_full_export_of_partly_shown_table_reads_the_state(  # noqa: ANN001
    qapp, widgets, unpacked: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A table the grid shows in part is exported from the state's copy:
    after tx 3 a has 200 rows ('A-row'); the current state has 20."""
    from crush.parsers import sqlite_parser
    from crush.viewers import table_viewer as tv_module

    monkeypatch.setattr(sqlite_parser, "_ROW_LIMIT", 10)
    viewer = _viewer(widgets, _parse(_folder(unpacked, tmp_path, "ckpt_none.db"), "ckpt_none.db").data)
    viewer._table_combo.setCurrentIndex(viewer._table_combo.findData("a"))
    _choose(viewer, "WAL transaction 3 (commit frame 37)")
    assert len(_grid(viewer)) == 10 and viewer._full_export is not None
    out = tmp_path / "a.csv"
    monkeypatch.setattr(tv_module.QFileDialog, "getSaveFileName", lambda *a, **k: (str(out), ""))
    viewer._export_csv()
    lines = out.read_text(encoding="utf-8").splitlines()
    assert lines[0] == "# Database state: WAL transaction 3 (commit frame 37)"
    body = lines[2:]
    assert len(body) == 200 and all(",A-row-" in line for line in body)


def test_state_copy_folder_removed_on_switch_and_close(  # noqa: ANN001
    qapp, widgets, unpacked: Path, tmp_path: Path,
) -> None:
    viewer = _viewer(widgets, _parse(_folder(unpacked, tmp_path, "ckpt_none.db"), "ckpt_none.db").data)
    _choose(viewer, "WAL transaction 2 (commit frame 36)")
    first = viewer._state_holder["dir"]
    assert first is not None and (first / "state.db").is_file()
    _choose(viewer, "WAL transaction 4 (commit frame 71)")
    second = viewer._state_holder["dir"]
    assert not first.exists() and second.exists()
    _choose(viewer, "Current")
    assert not second.exists() and viewer._state_holder["dir"] is None
    _choose(viewer, "WAL transaction 1 (commit frame 2)")
    third = viewer._state_holder["dir"]
    viewer.close()
    assert not third.exists()


# -- SQLCipher -----------------------------------------------------------------


@pytest.fixture(scope="module")
def sqlcipher_folder(tmp_path_factory: pytest.TempPathFactory) -> Path:
    pytest.importorskip("sqlcipher3")
    return _unpack(SQLCIPHER, tmp_path_factory.mktemp("sqlcipher"))


def test_sql_bar_reads_encrypted_database(qapp, widgets, sqlcipher_folder: Path) -> None:  # noqa: ANN001
    """The SQL bar opens an SQLCipher database with the key it was opened with."""
    viewer = _viewer(widgets, _parse(sqlcipher_folder, "enc.db", password="crush-test").data)
    viewer._run_sql_text("SELECT txt FROM b ORDER BY id")
    assert _query_rows(viewer) == [["b-row-001-v5-"], ["b-row-002-v5-"], ["b-row-003-v5-"]]


@pytest.mark.forensic(
    category="Known-output Verification",
    subject="SQLite database",
    desc="An earlier WAL state of an SQLCipher database is shown with its key when no checkpoint overwrote "
         "part of it, and is not available otherwise",
)
def test_encrypted_states(qapp, widgets, sqlcipher_folder: Path) -> None:  # noqa: ANN001
    viewer = _viewer(widgets, _parse(sqlcipher_folder, "enc.db", password="crush-test").data)
    model = viewer._state_combo.model()
    refused = "Not available for an encrypted database: a checkpoint overwrote part of this state."
    tips = {render(e.label()): model.item(i).toolTip() for i, e in enumerate(viewer._states)
            if not model.item(i).isEnabled()}
    assert tips == {"WAL transaction 2": refused, "WAL transaction 1": refused,
                    "Database file before the WAL": refused}
    _choose(viewer, "WAL transaction 3 (commit frame 11)")
    assert sorted(_grid(viewer)) == ["b-row-001-v3-", "b-row-002-v3-", "b-row-003-v3-"]
    viewer._run_sql_text("SELECT count(*) FROM a WHERE txt LIKE 'A-row%'")
    assert _query_rows(viewer) == [["200"]]  # the grid's text


def test_state_issue_codes_render() -> None:
    assert render(ParseIssue("sqlite_state.title_tx", {"tx": 56, "frame": 1204})) == \
        "WAL transaction 56 (commit frame 1,204)"
