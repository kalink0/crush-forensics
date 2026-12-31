# SPDX-License-Identifier: Apache-2.0
"""Crush's facade over crush.formats.sqlite's unallocated space (see its
README.md): the gap between a page's cell pointer array and its cell
content area, for one page or every page of a database file. Statuses in
*problems* become ParseIssues (crush.core.sqlite_wal.to_issues())."""
from __future__ import annotations

from pathlib import Path
from typing import Any

from crush.core.issues import ParseIssue
from crush.core.sqlite_wal import _deliver, _local
from crush.formats import sqlite as _sq

__all__ = ["extract_unallocated_space", "scan_database_unallocated"]


def extract_unallocated_space(
    page: bytes, problems: list[ParseIssue] | None = None, page_num: int = 0,
) -> dict[str, Any] | None:
    """crush.formats.sqlite.extract_unallocated_space()."""
    local = _local(problems)
    try:
        return _sq.extract_unallocated_space(page, local, page_num)
    finally:
        _deliver(problems, local)


def scan_database_unallocated(
    db_path: Path,
    page_size: int,
    wal_pages: dict[int, bytes] | None = None,
    problems: list[ParseIssue] | None = None,
) -> list[dict[str, Any]]:
    """crush.formats.sqlite.scan_database_unallocated()."""
    local = _local(problems)
    try:
        return _sq.scan_database_unallocated(db_path, page_size, wal_pages, local)
    finally:
        _deliver(problems, local)
