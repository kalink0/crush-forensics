# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Status codes: what the Hive reader reports about a frame, a value or a box.

A status is data -- a code, its parameters (plain JSON values) and, where a
library raised an error, that library's own message as `detail` -- never a
translated text. The caller turns codes into its own messages (Crush:
crush/parsers/hive_parser.py). README.md lists every code with its params.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class Status:
    """A status code with its parameters and an optional library message."""

    code: str
    params: dict[str, Any] = field(default_factory=dict, hash=False)
    detail: str = ""

    def to_json(self) -> dict[str, Any]:
        out: dict[str, Any] = {"code": self.code}
        if self.params:
            out["params"] = dict(self.params)
        if self.detail:
            out["detail"] = self.detail
        return out
