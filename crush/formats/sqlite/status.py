# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Status codes: what the SQLite decoder reports about a database, its
pages, its WAL and its WAL-index.

A status is data -- a code, its parameters and, where a library error
stopped the work, that error's own message as `detail` -- never a
translated text. Parameters are plain values or other statuses (a reason
carried inside another status, a list of state labels). The caller turns
codes into its own messages (Crush: crush/core/sqlite_wal.py). README.md
lists every code with its params.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class Status:
    """A status code with its parameters and an optional error message."""

    code: str
    params: dict[str, Any] = field(default_factory=dict, hash=False)
    detail: str = ""

    def to_json(self) -> dict[str, Any]:
        out: dict[str, Any] = {"code": self.code}
        if self.params:
            out["params"] = {k: _param_json(v) for k, v in self.params.items()}
        if self.detail:
            out["detail"] = self.detail
        return out


def _param_json(value: Any) -> Any:
    if isinstance(value, Status):
        return value.to_json()
    if isinstance(value, (list, tuple)):
        return [_param_json(v) for v in value]
    return value
