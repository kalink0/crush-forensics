# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Tab bars that show every title in full.

A viewer's tabs name what they show (a file name, a generated view); an
elided title can hide which one it is. The tab bar scrolls instead.
"""
from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QTabWidget


def show_full_titles(tabs: QTabWidget) -> QTabWidget:
    """*tabs* with titles never elided; scroll buttons when they don't fit."""
    bar = tabs.tabBar()
    bar.setElideMode(Qt.TextElideMode.ElideNone)
    bar.setUsesScrollButtons(True)
    return tabs
