# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""crush/core/sqlite_wal.py, Crush's facade over the SQLite decoder
package: every package status becomes the ParseIssue Crush has a message
for, also inside params, dataclass fields and the caller's problems list."""
from __future__ import annotations

import dataclasses
import re
from pathlib import Path

from crush.core import sqlite_wal
from crush.core.issues import MESSAGES, ParseIssue
from crush.formats import sqlite as sq

PACKAGE = Path(sq.__file__).parent
PAGES = Path(__file__).parent / "fixtures" / "sqlite_pages"  # see generate_sqlite_pages.py


def _package_codes() -> set[str]:
    codes: set[str] = set()
    for path in PACKAGE.glob("*.py"):
        codes |= set(re.findall(
            r'"((?:wal|btree|page|state|journal|scan|freeblock|unallocated|freelist)\.[a-z_0-9]+)"',
            path.read_text(encoding="utf-8"),
        ))
    return codes


def test_every_package_code_maps_to_a_crush_message() -> None:
    codes = _package_codes()
    assert len(codes) == 43 + 21 + 8
    mapped = {sqlite_wal.to_issues(sq.Status(code)).code for code in codes}
    assert all(c.startswith((
        "sqlite_wal.", "sqlite_btree.", "sqlite_page.", "sqlite_state.", "sqlite_journal.",
        "sqlite_scan.", "freeblock.", "unallocated.", "freelist.",
    )) for c in mapped)
    assert mapped - set(MESSAGES) == set()


def test_every_freelist_code_maps_to_a_crush_message() -> None:
    freelist = {c for c in _package_codes() if c.startswith("freelist.")}
    assert freelist == {
        "freelist.cycle", "freelist.header_unreadable", "freelist.leaf_count_clamped", "freelist.none",
        "freelist.over_count", "freelist.summary", "freelist.tables_not_matched", "freelist.trunk_unreadable",
    }
    assert {sqlite_wal.to_issues(sq.Status(c)).code for c in freelist} == freelist
    assert freelist <= set(MESSAGES)


def test_state_labels_and_titles_map_to_crush_messages() -> None:
    # label_<kind> is built from the kind, not written out as one code.
    for kind in ("uncommitted", "current", "tx", "base"):
        entry = sqlite_wal.StateEntry(kind, 5, 2)
        for issue in (entry.label(), entry.title()):
            assert issue.code.startswith("sqlite_state.") and issue.code in MESSAGES
    assert sqlite_wal.StateEntry("tx", 5, 2).title() == ParseIssue("sqlite_state.title_tx", {"tx": 2, "frame": 5})
    assert sqlite_wal.StateEntry("base", 0).label() == ParseIssue("sqlite_state.label_base")


def test_crush_forms_have_the_package_fields() -> None:
    for package_cls, crush_cls in (
        (sq.TableRecordLayout, sqlite_wal.TableRecordLayout),
        (sq.ListedCell, sqlite_wal.ListedCell),
        (sq.DecodedRow, sqlite_wal.DecodedRow),
        (sq.WalCheckpoint, sqlite_wal.WalCheckpoint),
        (sq.StateEntry, sqlite_wal.StateEntry),
        (sq.JournalParseResult, sqlite_wal.JournalParseResult),
        (sq.CarveTarget, sqlite_wal.CarveTarget),
    ):
        assert [(f.name, f.default) for f in dataclasses.fields(package_cls)] == \
            [(f.name, f.default) for f in dataclasses.fields(crush_cls)], package_cls.__name__
        assert package_cls.__dataclass_params__.frozen == crush_cls.__dataclass_params__.frozen  # type: ignore[attr-defined]


def test_nested_statuses_and_problems_list() -> None:
    layout = sq.TableRecordLayout("t", ("a",), ("",), True, None, (0,),
                                  sq.Status("btree.layout_unsettled", {"table": "t"}))
    crush_layout = sqlite_wal.to_issues(layout)
    assert isinstance(crush_layout, sqlite_wal.TableRecordLayout)
    assert crush_layout.issue == ParseIssue("sqlite_btree.layout_unsettled", {"table": "t"})
    # a carve target: its layout and its issue both in Crush's form
    target = sqlite_wal.to_issues(sq.CarveTarget("t", "without_rowid", (), (), layout, layout.issue))
    assert isinstance(target, sqlite_wal.CarveTarget) and target.btree == "index"
    assert target.table == crush_layout and target.issue == crush_layout.issue

    problems = [ParseIssue("sqlite_wal.shm_missing")]
    issue = sqlite_wal.rows_not_mapped_issue(crush_layout, 7, [[1, 2]])
    assert issue == ParseIssue("sqlite_btree.rows_not_mapped", {
        "page": 7, "count": 1, "table": "t",
        "reason": ParseIssue("sqlite_btree.layout_unsettled", {"table": "t"}),
    })
    # a page that isn't a table-leaf page adds nothing; the caller's list keeps its entries
    zero_page = (PAGES / "zero_page.bin").read_bytes()
    assert sqlite_wal.parse_table_leaf_page(zero_page, problems=problems) is None
    assert problems == [ParseIssue("sqlite_wal.shm_missing")]
    # a cell pointer outside the page: one cells_skipped, after the caller's entries
    page = (PAGES / "table_leaf_bad_pointer.bin").read_bytes()
    assert sqlite_wal.parse_table_leaf_page(page, problems=problems, page_num=3) == []
    assert problems == [
        ParseIssue("sqlite_wal.shm_missing"),
        ParseIssue("sqlite_page.cells_skipped", {"page": 3, "count": 1, "total": 1}),
    ]


def test_checkpoint_built_by_crush_keeps_its_reason() -> None:
    reason = ParseIssue("sqlite_wal.shm_unreadable", {"reason": "denied"})
    checkpoint = sqlite_wal.WalCheckpoint(False, reason)
    assert checkpoint.status() == ParseIssue("sqlite_wal.checkpoint_unknown", {"reason": reason})
    assert checkpoint.header_values() is None and checkpoint.backfilled == 0
    usable = sqlite_wal.WalCheckpoint(True, None, 10, 4, 4, False)
    assert usable.status() == ParseIssue("sqlite_wal.checkpoint_frames", {"frames": 4})
    assert usable.header_values() == ParseIssue("sqlite_wal.shm_header_values", {
        "mx_frame": 10, "n_backfill": 4, "attempted": 4, "order": "little-endian",
    })
