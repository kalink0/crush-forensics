# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Status codes: what the Protobuf decoder reports about a message.

A status is data -- a code, its parameters (plain JSON values) and, where
decoding stopped on an error, that error's own message as `detail` -- never
a translated text. The caller turns codes into its own messages (Crush:
crush/parsers/protobuf_parser.py). README.md lists every code with its params.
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
            out["params"] = dict(self.params)
        if self.detail:
            out["detail"] = self.detail
        return out
