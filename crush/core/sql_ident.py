# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""SQLite identifier quoting -- the one way Crush puts a name into SQL text.

Table, view, index and column names often come from the evidence itself, so
they can hold any character, including ``]``, ``"`` and SQL text. Every such
name goes through :func:`quote_ident` before it becomes part of a statement.
"""
from __future__ import annotations


def quote_ident(name: str) -> str:
    """*name* as an SQLite identifier, whatever characters it holds.

    Standard SQL quoting: ``"…"`` with every ``"`` inside doubled. The
    ``[…]`` form has no escape for ``]`` and must not be used.
    """
    return '"' + name.replace('"', '""') + '"'
