# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""The license documents a packaged build holds.

scripts/collect_licenses.py writes them while building. Run from source,
Crush bundles nothing and there are none.
"""
from __future__ import annotations

import json
import sys
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Component:
    name: str
    version: str
    license: str
    url: str
    part_of: str  # name of the component this one is inside, or ""
    copyright: str
    # (title, first line, line after the last) in THIRD_PARTY_LICENSES.txt
    texts: tuple[tuple[str, int, int], ...]

    @property
    def title(self) -> str:
        return f"{self.name} {self.version}".strip()


def licenses_folder() -> Path | None:
    """The folder with the license documents; None when run from source."""
    if not getattr(sys, "frozen", False):
        return None
    folder = Path(sys._MEIPASS) / "licenses"  # type: ignore[attr-defined]
    return folder if folder.is_dir() else None


def load_components() -> list[Component]:
    """Everything the build bundles; empty when run from source."""
    folder = licenses_folder()
    if folder is None:
        return []
    entries = json.loads((folder / "components.json").read_text(encoding="utf-8"))
    return [
        Component(
            name=entry["name"], version=entry["version"], license=entry["license"],
            url=entry["url"], part_of=entry["part_of"], copyright=entry["copyright"],
            texts=tuple((title, first, end) for title, first, end in entry["texts"]),
        )
        for entry in entries
    ]


class LicenseTexts:
    """The license texts of a build, read once."""

    def __init__(self) -> None:
        folder = licenses_folder()
        self._lines: list[str] = []
        if folder is not None:
            document = (folder / "THIRD_PARTY_LICENSES.txt").read_text(encoding="utf-8")
            self._lines = document.split("\n")

    def of(self, component: Component) -> str:
        return "\n\n\n".join(
            "\n".join(self._lines[first:end]) for _title, first, end in component.texts
        )
