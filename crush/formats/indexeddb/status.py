# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Status codes: what a decoder reports about a value, a record or a source.

A status is data -- a code plus parameters -- never a translated text. The
caller (Crush: crush/parsers/indexeddb_bridge.py) turns codes into its own
messages. Codes are stable; parameters are plain JSON values. Every code
with its parameters is listed in README.md (section "Statuses").

Every unsupported tag, version or layout gets one of these; a decoder never
returns an empty value without a status.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class Status:
    """A status code with its parameters (plain JSON values)."""

    code: str
    params: dict[str, Any] = field(default_factory=dict)

    def to_json(self) -> dict[str, Any]:
        out: dict[str, Any] = {"code": self.code}
        if self.params:
            out["params"] = dict(self.params)
        return out


class DecodeError(Exception):
    """Raised inside a decoder; carries the status of where it stopped."""

    def __init__(self, status: Status) -> None:
        super().__init__(status.code)
        self.status = status


def truncated(offset: int, need: int) -> DecodeError:
    return DecodeError(Status("decode.truncated", {"offset": offset, "need": need}))


def invalid(fmt: str, what: str, offset: int) -> DecodeError:
    return DecodeError(Status("decode.invalid", {"format": fmt, "what": what, "offset": offset}))
