# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""release-requirements.txt must meet pyproject.toml on every build platform.

The release builds and the release's forensic audit install with
`pip install --no-index` from that lock alone, so a requirement in
pyproject.toml (dependencies or the dev extra) that no pin meets breaks the
release, and only there: v2027.1.0's audit failed this way after the ruff and
mypy minimums were raised without regenerating the lock. This fails the pull
request that causes it instead.
"""
from __future__ import annotations

import importlib.util
import re
import sys
import tomllib
from pathlib import Path
from typing import Any

import pytest
from packaging.markers import Marker, default_environment
from packaging.requirements import Requirement
from packaging.utils import canonicalize_name

ROOT = Path(__file__).resolve().parents[2]

_collect: Any = sys.modules.get("collect_licenses")
if _collect is None:
    _spec = importlib.util.spec_from_file_location("collect_licenses", ROOT / "scripts" / "collect_licenses.py")
    assert _spec is not None and _spec.loader is not None
    _collect = importlib.util.module_from_spec(_spec)
    sys.modules["collect_licenses"] = _collect  # dataclasses look their module up
    _spec.loader.exec_module(_collect)

# The platforms of build.yml (kept in collect_licenses for the same markers),
# with the lock's Python (its header: --python-version 3.11).
_PLATFORMS: dict[str, dict[str, str]] = {
    f"{p['sys_platform']}-{p['platform_machine']}": p for p in _collect._PLATFORMS
}
# Marker variables that follow from sys_platform.
_SYSTEM = {"linux": ("Linux", "posix"), "darwin": ("Darwin", "posix"), "win32": ("Windows", "nt")}

_PIN = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)==([^\s;\\]+)\s*(?:;\s*(.+?))?\s*\\?$", re.M)


def _environment(platform: dict[str, str]) -> dict[str, str]:
    system, os_name = _SYSTEM[platform["sys_platform"]]
    env = dict(default_environment())
    env.update(platform, platform_system=system, os_name=os_name,
               python_version="3.11", python_full_version="3.11.9",
               implementation_name="cpython", platform_python_implementation="CPython")
    return env


def _pins() -> list[tuple[str, str, Marker | None]]:
    text = (ROOT / "release-requirements.txt").read_text(encoding="utf-8")
    return [(canonicalize_name(name), version, Marker(marker) if marker else None)
            for name, version, marker in _PIN.findall(text)]


def _requirements() -> list[Requirement]:
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    return [Requirement(r) for r in project["dependencies"] + project["optional-dependencies"]["dev"]]


@pytest.mark.parametrize("platform", sorted(_PLATFORMS))
def test_lock_meets_pyproject(platform: str) -> None:
    env = _environment(_PLATFORMS[platform])
    pins = [(name, version) for name, version, marker in _pins()
            if marker is None or marker.evaluate(env)]
    problems = []
    for req in _requirements():
        # A git dependency (crush-analyze) is left out of the lock on purpose
        # (--no-emit-package) and installed from its pinned commit.
        if req.url or (req.marker and not req.marker.evaluate(env)):
            continue
        versions = [v for name, v in pins if name == canonicalize_name(req.name)]
        if len(versions) != 1:
            problems.append(f"{req}: {len(versions)} pins in the lock ({', '.join(versions)})")
        elif not req.specifier.contains(versions[0], prereleases=True):
            problems.append(f"{req}: the lock pins {versions[0]}")
    assert not problems, (
        f"release-requirements.txt doesn't meet pyproject.toml on {platform}; regenerate it "
        "with the command in its header:\n" + "\n".join(problems)
    )
