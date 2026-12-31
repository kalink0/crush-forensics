# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Status codes: what the FlatBuffers decoder reports about a buffer or a
schema.

A status is data -- a code, its parameters and, where a library error
stopped the work, that error's own message as `detail` -- never a
translated text. Parameters are plain JSON values or other statuses (a
root layout that failed carries the layout and the reason as statuses).
The caller turns codes into its own messages (Crush:
crush/parsers/flatbuffers_parser.py). README.md lists every code with its
params.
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
