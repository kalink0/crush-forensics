# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Shared font helpers for text-oriented viewers."""
from __future__ import annotations

from PySide6.QtGui import QFont

# Preferred monospace families, first available wins.
MONOSPACE_FAMILIES = ("Consolas", "Lucida Console", "monospace", "Courier New")

# Same list for Qt rich text / style sheets.
MONOSPACE_CSS = ", ".join(
    f'"{f}"' if " " in f else f for f in MONOSPACE_FAMILIES
)


def monospace_font(point_size: int = 10) -> QFont:
    """Return the default monospace font used by the text viewers."""
    font = QFont()
    font.setFamilies(list(MONOSPACE_FAMILIES))
    font.setPointSize(point_size)
    font.setStyleHint(QFont.StyleHint.Monospace)
    return font
