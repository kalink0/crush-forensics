# SPDX-License-Identifier: Apache-2.0
"""Crush's facade over crush.formats.sqlite's freeblocks (see its
README.md): freeblocks of a page, of every page of a database file, and
reading every page of a database file for a scan. Statuses in *problems*
become ParseIssues (crush.core.sqlite_wal.to_issues())."""
from __future__ import annotations

from pathlib import Path
from typing import Any, Iterator

from crush.core.issues import ParseIssue
from crush.core.sqlite_wal import _deliver, _local
from crush.formats import sqlite as _sq
from crush.formats.sqlite import RECORD_PAGE_TYPES

__all__ = ["RECORD_PAGE_TYPES", "extract_freeblocks", "iter_database_pages", "scan_database_freeblocks"]


def extract_freeblocks(
    page: bytes, problems: list[ParseIssue] | None = None, page_num: int = 0,
) -> list[dict[str, Any]]:
    """crush.formats.sqlite.extract_freeblocks()."""
    local = _local(problems)
    try:
        return _sq.extract_freeblocks(page, local, page_num)
    finally:
        _deliver(problems, local)


def scan_database_freeblocks(
    db_path: Path,
    page_size: int,
    wal_pages: dict[int, bytes] | None = None,
    problems: list[ParseIssue] | None = None,
) -> list[dict[str, Any]]:
    """crush.formats.sqlite.scan_database_freeblocks()."""
    local = _local(problems)
    try:
        return _sq.scan_database_freeblocks(db_path, page_size, wal_pages, local)
    finally:
        _deliver(problems, local)


def iter_database_pages(
    db_path: Path,
    page_size: int,
    wal_pages: dict[int, bytes] | None = None,
    problems: list[ParseIssue] | None = None,
) -> Iterator[tuple[int, bytes]]:
    """crush.formats.sqlite.iter_database_pages(); each status reaches
    *problems* before the next page is yielded, as with the package."""
    local = _local(problems)
    try:
        for item in _sq.iter_database_pages(db_path, page_size, wal_pages, local):
            if local:
                _deliver(problems, local)
                local.clear()
            yield item
    finally:
        _deliver(problems, local)
