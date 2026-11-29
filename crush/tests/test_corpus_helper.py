# SPDX-License-Identifier: Apache-2.0
"""The shared corpus helper (crush/tests/corpus.py), on a corpus built in a
temporary folder."""
from __future__ import annotations

import gzip
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from crush.tests.corpus import ROOT_VAR, corpus


def _write_format(folder: Path, files: dict[str, bytes], *, key: str = "files",
                  gzipped: bool = False, version: int = 1) -> list[dict[str, Any]]:
    """A format folder with a manifest listing *files*; returns its entries."""
    folder.mkdir(parents=True)
    entries = []
    for name, data in files.items():
        stored = gzip.compress(data) if gzipped else data
        path = f"files/{name}" + (".gz" if gzipped else "")
        (folder / "files").mkdir(exist_ok=True)
        (folder / path).write_bytes(stored)
        file: dict[str, Any] = {"path": path, "sha256": hashlib.sha256(data).hexdigest()}
        if gzipped:
            file["compressed_as"] = "gzip"
        entries.append({"id": name, "file": file})
    manifest = {"manifest_version": version, key: entries}
    (folder / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    return entries


def test_not_set_skips() -> None:
    c = corpus("abx", environ={})
    assert c.skip_reason and ROOT_VAR in c.skip_reason
    assert c.entries == []


def test_root_reads_format_folder(tmp_path: Path) -> None:
    _write_format(tmp_path / "abx", {"a": b"one", "b": b"two"})
    c = corpus("abx", environ={ROOT_VAR: str(tmp_path)})
    assert c.skip_reason is None
    assert [e["id"] for e in c.entries] == ["a", "b"]
    assert c.load(c.entries[1]) == b"two"


def test_missing_root_stops_the_run(tmp_path: Path) -> None:
    with pytest.raises(pytest.UsageError, match="no such folder"):
        corpus("abx", environ={ROOT_VAR: str(tmp_path / "typo")})


def test_root_without_format_folder_skips(tmp_path: Path) -> None:
    _write_format(tmp_path / "ese", {"a": b"x"})
    c = corpus("abx", environ={ROOT_VAR: str(tmp_path)})
    assert c.skip_reason and "abx/manifest.json" in c.skip_reason


def test_format_variable_takes_precedence(tmp_path: Path) -> None:
    _write_format(tmp_path / "root" / "abx", {"from-root": b"x"})
    _write_format(tmp_path / "own", {"from-own": b"y"})
    c = corpus("abx", environ={ROOT_VAR: str(tmp_path / "root"),
                               "CRUSH_ABX_CORPUS": str(tmp_path / "own")})
    assert [e["id"] for e in c.entries] == ["from-own"]


def test_format_variable_without_manifest_stops_the_run(tmp_path: Path) -> None:
    with pytest.raises(pytest.UsageError, match="no manifest.json"):
        corpus("abx", environ={"CRUSH_ABX_CORPUS": str(tmp_path)})


def test_databases_key_and_gzip(tmp_path: Path) -> None:
    _write_format(tmp_path / "ese", {"db": b"\x00ESE" * 100}, key="databases", gzipped=True)
    c = corpus("ese", environ={ROOT_VAR: str(tmp_path)})
    assert c.load(c.entries[0]) == b"\x00ESE" * 100


def test_wrong_version_stops_the_run(tmp_path: Path) -> None:
    _write_format(tmp_path / "abx", {"a": b"x"}, version=2)
    with pytest.raises(pytest.UsageError, match="manifest_version"):
        corpus("abx", environ={ROOT_VAR: str(tmp_path)})


def test_no_entry_list_stops_the_run(tmp_path: Path) -> None:
    (tmp_path / "abx").mkdir()
    (tmp_path / "abx" / "manifest.json").write_text('{"manifest_version": 1}', encoding="utf-8")
    with pytest.raises(pytest.UsageError, match="files"):
        corpus("abx", environ={ROOT_VAR: str(tmp_path)})


def test_changed_file_fails(tmp_path: Path) -> None:
    _write_format(tmp_path / "abx", {"a": b"original"})
    (tmp_path / "abx" / "files" / "a").write_bytes(b"changed")
    c = corpus("abx", environ={ROOT_VAR: str(tmp_path)})
    with pytest.raises(AssertionError, match="does not match the manifest"):
        c.load(c.entries[0])


def test_missing_file_skips(tmp_path: Path) -> None:
    _write_format(tmp_path / "abx", {"a": b"x"})
    (tmp_path / "abx" / "files" / "a").unlink()
    c = corpus("abx", environ={ROOT_VAR: str(tmp_path)})
    with pytest.raises(pytest.skip.Exception, match="not present"):
        c.load(c.entries[0])
