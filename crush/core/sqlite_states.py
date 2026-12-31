# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Crush's facade over crush.formats.sqlite's state copies (see its
README.md): the database states a WAL gives, a database copy of one state,
and which tables and queries of a state read only pages the files still
hold.

StateEntry is the Crush form (crush.core.sqlite_wal) with *unavailable*, its
label() and title() as ParseIssues; StateCopy's refusals are ParseIssues."""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, cast

from crush.core.issues import ParseIssue
from crush.core.sqlite_wal import StateEntry, WalCheckpoint, to_issues
from crush.formats import sqlite as _sq
from crush.formats.sqlite import PAGE_SAFE_PRAGMAS

__all__ = ["PAGE_SAFE_PRAGMAS", "StateCopy", "StateEntry", "list_states", "write_state_copy"]


def list_states(
    db_path: Path, wal: bytes, frames: list[dict[str, Any]], page_size: int,
    checkpoint: WalCheckpoint | None, encrypted: bool,
) -> list[StateEntry]:
    """crush.formats.sqlite.list_states()."""
    return cast("list[StateEntry]", to_issues(_sq.list_states(
        db_path, wal, frames, page_size, None if checkpoint is None else checkpoint._package(), encrypted,
    )))


def write_state_copy(
    db_path: Path, wal: bytes, frames: list[dict[str, Any]], page_size: int,
    checkpoint: WalCheckpoint | None, entry: StateEntry, path: Path,
) -> None:
    """crush.formats.sqlite.write_state_copy(): writes only to *path*."""
    _sq.write_state_copy(
        db_path, wal, frames, page_size, None if checkpoint is None else checkpoint._package(),
        entry._package(), path,
    )


@dataclass
class StateCopy:
    """crush.formats.sqlite.StateCopy with the refusals as ParseIssues. A
    table's refusals are mapped once and kept: asking again gives the same
    list, as the package's own cache does."""
    entry: StateEntry
    path: Path
    page_size: int
    _copy: _sq.StateCopy = field(init=False, repr=False)
    _refused: dict[str, list[ParseIssue]] = field(default_factory=dict, init=False, repr=False)

    def __post_init__(self) -> None:
        self._copy = _sq.StateCopy(self.entry._package(), self.path, self.page_size)

    @property
    def complete(self) -> bool:
        """Whether the copy holds every page of the state."""
        return self._copy.complete

    def table_refusals(self, table: str) -> list[ParseIssue]:
        """crush.formats.sqlite.StateCopy.table_refusals()."""
        if self.complete:
            return []
        key = table.lower()
        if key not in self._refused:
            # A new list: the package's cached one keeps its statuses.
            self._refused[key] = cast("list[ParseIssue]", to_issues(list(self._copy.table_refusals(table))))
        return self._refused[key]

    def query_refusals(self, conn: Any, sql: str) -> list[ParseIssue]:
        """crush.formats.sqlite.StateCopy.query_refusals()."""
        return cast("list[ParseIssue]", to_issues(list(self._copy.query_refusals(conn, sql))))

    def install_guard(self, conn: Any) -> None:
        """crush.formats.sqlite.StateCopy.install_guard()."""
        self._copy.install_guard(conn)
