# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Tests for scripts/collect_licenses.py and licenses/components.toml."""
from __future__ import annotations

import importlib.util
import json
import re
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "collect_licenses.py"

if not SCRIPT.is_file():
    pytest.skip("needs a source checkout", allow_module_level=True)

spec = importlib.util.spec_from_file_location("collect_licenses", SCRIPT)
assert spec is not None and spec.loader is not None
collect: Any = importlib.util.module_from_spec(spec)
sys.modules["collect_licenses"] = collect  # dataclasses look their module up
spec.loader.exec_module(collect)

TOPOSORT = [str(importlib.util.find_spec("toposort").origin)]  # type: ignore[union-attr]


@pytest.fixture
def manifest() -> dict[str, Any]:
    result: dict[str, Any] = collect.load_manifest()
    return result


@pytest.mark.parametrize(("expression", "compatible"), [
    ("MIT", True),
    ("(MIT OR Apache-2.0) AND LGPL-2.1-or-later", True),
    ("GPL-2.0-or-later WITH Bootloader-exception", True),
    ("GPL-2.0-only", False),
    ("MIT AND BSD-4-Clause", False),
    ("", False),
])
def test_gpl3_compatible(expression: str, compatible: bool) -> None:
    assert collect.gpl3_compatible(expression) is compatible


def test_every_entry_is_compatible_and_has_its_texts(manifest: dict[str, Any]) -> None:
    entries = [manifest["python"]]
    for section in ("code", "third_party", "tools", "packages"):
        entries += manifest[section].values()
    for entry in entries:
        assert collect.gpl3_compatible(entry["license"]), entry
        for file in entry.get("texts", []):
            assert (ROOT / "licenses" / file).stat().st_size > 200, file


def test_documents(tmp_path: Path) -> None:
    collect.write_documents(TOPOSORT, tmp_path)
    names = [c["name"] for c in json.loads((tmp_path / "components.json").read_text(encoding="utf-8"))]
    assert "toposort" in names and "peach" in names and "qnxprobe" in names and "Python" in names
    assert "av" not in names  # not among the files
    text = (tmp_path / "THIRD_PARTY_LICENSES.txt").read_text(encoding="utf-8")
    assert re.search(r"^toposort [\d.]+ - Apache-2\.0$", text, re.M)
    assert "LIBRARIES INSIDE THE BUNDLED PACKAGES AND TOOLS" in text
    assert "GNU GENERAL PUBLIC LICENSE" in (tmp_path / "GPL-3.0.txt").read_text(encoding="utf-8")


@pytest.mark.parametrize(("section", "name"), [
    ("packages", "toposort"), ("tools", "peach"), ("third_party", "qnxprobe"),
])
def test_missing_entry_stops_the_build(
    manifest: dict[str, Any], tmp_path: Path, section: str, name: str
) -> None:
    del manifest[section][name]
    with pytest.raises(collect.LicenseError, match=f"{name} has no entry"):
        collect.write_documents(TOPOSORT, tmp_path / "out", manifest)
    assert not (tmp_path / "out").exists()


def test_incompatible_license_stops_the_build(manifest: dict[str, Any], tmp_path: Path) -> None:
    manifest["packages"]["toposort"]["license"] = "GPL-2.0-only"
    with pytest.raises(collect.LicenseError, match="toposort: GPL-2.0-only is not compatible"):
        collect.write_documents(TOPOSORT, tmp_path, manifest)


def test_sources(manifest: dict[str, Any], monkeypatch: pytest.MonkeyPatch) -> None:
    pytest.importorskip("packaging")
    monkeypatch.setenv("GITHUB_REF_TYPE", "tag")
    monkeypatch.setenv("GITHUB_REF_NAME", "v1.2.3")
    text = collect.sources_document(manifest)
    assert "| Crush | v1.2.3 | <https://github.com/kalink0/crush-forensics/tree/v1.2.3> |" in text
    rows = re.findall(r"^\| (\S.*?) \| (\S+|in Crush) \| <https://\S+> \|", text, re.M)
    listed = {name for name, _version in rows}
    for section in ("code", "third_party", "tools", "packages"):
        assert set(manifest[section]) <= listed
    assert "{" not in text
    # Intel Macs get an older version.
    assert len([name for name, _version in rows if name == "cryptography"]) == 2


def test_sources_name_the_commit_of_a_branch_build(
    manifest: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GITHUB_REF_TYPE", "branch")
    monkeypatch.setenv("GITHUB_SHA", "abc123")
    assert "/crush-forensics/tree/abc123>" in collect.sources_document(manifest)
