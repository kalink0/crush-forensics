# SPDX-License-Identifier: Apache-2.0
"""Crush's facade over crush.formats.sqlite's freelist (see its README.md):
the freelist trunk/leaf pages, the cells carved from them, and the
heuristic origin of a carved cell (carve_targets(), candidate_tiers()).

CarveTarget is the Crush form (crush.core.sqlite_wal) with *table* as
Crush's TableRecordLayout and *issue* as a ParseIssue; statuses in
*problems* and unmatched_targets()' result become ParseIssues too."""
from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any, cast

from crush.core.issues import ParseIssue
from crush.core.sqlite_wal import CarveTarget, _deliver, _local, to_issues
from crush.formats import sqlite as _sq
from crush.formats.sqlite import column_affinity, read_raw_page, value_matches_affinity

__all__ = [
    "CarveTarget",
    "candidate_tiers",
    "carve_freelist_rows",
    "carve_targets",
    "cell_as_target",
    "column_affinity",
    "read_raw_page",
    "target_columns",
    "unmatched_targets",
    "value_matches_affinity",
    "walk_freelist_pages",
]


def _pkg_target(target: CarveTarget) -> _sq.CarveTarget:
    # The package reads the target's fields and passes *issue* and the
    # layout's *issue* on as they are.
    return cast(_sq.CarveTarget, target)


def _pkg_targets(targets: dict[str, CarveTarget]) -> dict[str, _sq.CarveTarget]:
    return cast("dict[str, _sq.CarveTarget]", targets)


def walk_freelist_pages(
    db_path: Path,
    page_size: int,
    wal_pages: dict[int, bytes] | None = None,
    problems: list[ParseIssue] | None = None,
) -> list[dict[str, Any]]:
    """crush.formats.sqlite.walk_freelist_pages()."""
    local = _local(problems)
    try:
        return _sq.walk_freelist_pages(db_path, page_size, wal_pages, local)
    finally:
        _deliver(problems, local)


def carve_freelist_rows(
    db_path: Path,
    page_size: int,
    entries: list[dict[str, Any]] | None = None,
    wal_pages: dict[int, bytes] | None = None,
    problems: list[ParseIssue] | None = None,
) -> list[dict[str, Any]]:
    """crush.formats.sqlite.carve_freelist_rows()."""
    local = _local(problems)
    try:
        return _sq.carve_freelist_rows(db_path, page_size, entries, wal_pages, local)
    finally:
        _deliver(problems, local)


def carve_targets(conn: sqlite3.Connection) -> dict[str, CarveTarget]:
    """crush.formats.sqlite.carve_targets()."""
    return cast("dict[str, CarveTarget]", to_issues(_sq.carve_targets(conn)))


def candidate_tiers(
    values: list[Any], btree: str, targets: dict[str, CarveTarget]
) -> tuple[list[str], list[str]]:
    """crush.formats.sqlite.candidate_tiers()."""
    return _sq.candidate_tiers(values, btree, _pkg_targets(targets))


def unmatched_targets(targets: dict[str, CarveTarget]) -> ParseIssue | None:
    """crush.formats.sqlite.unmatched_targets()."""
    return cast("ParseIssue | None", to_issues(_sq.unmatched_targets(_pkg_targets(targets))))


def target_columns(target: CarveTarget) -> tuple[str, ...]:
    """crush.formats.sqlite.target_columns()."""
    return _sq.target_columns(_pkg_target(target))


def cell_as_target(target: CarveTarget, values: list[Any]) -> list[Any]:
    """crush.formats.sqlite.cell_as_target()."""
    return _sq.cell_as_target(_pkg_target(target), values)
