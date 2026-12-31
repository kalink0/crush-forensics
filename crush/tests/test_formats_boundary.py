# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Every decoder package under crush/formats/ stands alone: it imports
nothing from Crush outside its own package (crush.formats.<name>) and no Qt.
"""
from __future__ import annotations

import ast
from pathlib import Path

FORMATS = Path(__file__).resolve().parent.parent / "formats"
_FORBIDDEN_TOP = ("PySide6", "shiboken6")


def _modules() -> list[Path]:
    return sorted(p for p in FORMATS.rglob("*.py") if "__pycache__" not in p.parts)


def _own_package(path: Path) -> str | None:
    """crush.formats.<name> for a module inside a decoder package, None for
    a module directly in crush/formats/."""
    rel = path.relative_to(FORMATS)
    return f"crush.formats.{rel.parts[0]}" if len(rel.parts) > 1 else None


def _module_name(path: Path) -> str:
    rel = path.relative_to(FORMATS.parent.parent).with_suffix("")
    parts = list(rel.parts)
    if parts[-1] == "__init__":
        parts.pop()
    return ".".join(parts)


def _resolve(path: Path, node: ast.ImportFrom) -> str:
    """Absolute name of a (possibly relative) from-import."""
    if node.level == 0:
        return node.module or ""
    base = _module_name(path).split(".")
    if path.name != "__init__.py":
        base = base[:-1]
    base = base[: len(base) - (node.level - 1)]
    return ".".join(base + ([node.module] if node.module else []))


def _violations(path: Path) -> list[str]:
    own = _own_package(path)
    names: list[str] = []
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.extend(a.name for a in node.names)
        elif isinstance(node, ast.ImportFrom):
            names.append(_resolve(path, node))
    bad = []
    for name in names:
        if name.split(".")[0] in _FORBIDDEN_TOP:
            bad.append(name)
        elif name == "crush" or name.startswith("crush."):
            if own is None or not (name == own or name.startswith(own + ".")):
                bad.append(name)
    return [f"{path.relative_to(FORMATS)}: {name}" for name in bad]


def test_formats_packages_import_only_themselves() -> None:
    modules = _modules()
    assert any(p.parts[-2] == "hive" for p in modules)
    assert any(p.parts[-2] == "indexeddb" for p in modules)
    assert any(p.parts[-2] == "realm" for p in modules)
    bad = [v for p in modules for v in _violations(p)]
    assert bad == []
