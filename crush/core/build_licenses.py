# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""The license documents a packaged build holds.

scripts/collect_licenses.py writes them while building. Run from source,
Crush bundles nothing and there are none.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path


def licenses_folder() -> Path | None:
    """The folder with the license documents; None when run from source."""
    if not getattr(sys, "frozen", False):
        return None
    folder = Path(sys._MEIPASS) / "licenses"  # type: ignore[attr-defined]
    return folder if folder.is_dir() else None


def load_components(folder: Path) -> list[dict[str, str]]:
    """The packages and tools the build bundles directly: name, version,
    license and url of each."""
    components: list[dict[str, str]] = json.loads(
        (folder / "components.json").read_text(encoding="utf-8")
    )
    return components
