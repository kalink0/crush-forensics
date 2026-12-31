# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""The Realm package's status codes as Crush ParseIssues ("realm.<code>")."""
from __future__ import annotations

from typing import Any

from crush.core.issues import ParseIssue
from crush.formats.realm import Status


def to_issues(obj: Any) -> Any:
    """Crush's ParseIssue for every package Status in *obj*: one Status
    ("x" becomes "realm.x", params mapped the same way, detail kept), or
    the Statuses inside lists, tuples and dicts (new containers). Anything
    else stays as it is."""
    if isinstance(obj, Status):
        params = {k: to_issues(v) for k, v in obj.params.items()}
        return ParseIssue(f"realm.{obj.code}", params, detail=obj.detail)
    if isinstance(obj, list):
        return [to_issues(v) for v in obj]
    if isinstance(obj, tuple):
        return tuple(to_issues(v) for v in obj)
    if isinstance(obj, dict):
        return {k: to_issues(v) for k, v in obj.items()}
    return obj
