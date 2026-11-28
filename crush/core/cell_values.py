# SPDX-License-Identifier: Apache-2.0
"""Table cells that carry both a text and the stored bytes behind it.

A parser hands the Table Viewer one of these when a cell has two parts.
The type says which part is the value, so the viewer knows what to show,
copy and inspect:

- DecodedValue: the text is the value, read from *raw* by the column's
  declared type (ESE text, dates, GUIDs). Copied as the text.
- RenderedBytes: *raw* is the value and the text only a rendering of it
  (a SEGB payload rendered from its protobuf bytes). Copied as hex.

Both keep *raw* for Inspect Cell, Open in Hex and Export. A bare
(str, bytes) tuple has no meaning of its own to the viewer.
"""
from __future__ import annotations

from typing import NamedTuple


class DecodedValue(NamedTuple):
    """A value decoded from stored bytes: *text* is the value as read,
    *raw* the bytes it was read from."""

    text: str
    raw: bytes


class RenderedBytes(NamedTuple):
    """Stored bytes that are the value, with *text* a rendering of them."""

    text: str
    raw: bytes


def cell_text(value: object) -> object:
    """*value* as a list item shows it: the text of a two-part cell, any
    other value as is."""
    if isinstance(value, (DecodedValue, RenderedBytes)):
        return value.text
    return value
