# SPDX-License-Identifier: Apache-2.0
"""Opt-in tests against corpora of real-world files, kept outside this
repository (some third-party files may not be redistributed).

Set ``CRUSH_TEST_CORPUS`` to a corpus root -- for example a checkout of
https://github.com/Gear-I/Public-Test-Data -- with one folder per format,
each holding a ``manifest.json`` and the files it lists::

    <root>/ese/manifest.json
    <root>/abx/manifest.json

``CRUSH_<FORMAT>_CORPUS`` (e.g. CRUSH_ESE_CORPUS) points at one format's
folder instead and takes precedence. A root that doesn't exist, or a
format variable without a manifest, stops the test run: a typo would
otherwise skip every test silently. A root without a format's folder
skips that format's tests.

A manifest lists artifacts, each one file or several::

    {"manifest_version": 1, "files": [
      {"id": "go-ese-srudb",
       "file": {"path": "files/local/go-ese-srudb/SRUDB.dat.gz",  # relative to the manifest
                "sha256": "...",                                   # of the decompressed bytes
                "compressed_as": "gzip"},                          # optional
       ...},                                  # reference data the format's checks use
      {"id": "chrome-history",                # several files: a database with its -wal ...
       "parts": [{"path": "files/redist/chrome-history/History", "sha256": "..."},
                 {"path": "files/redist/chrome-history/History-wal", "sha256": "..."}],
       ...},
      {"id": "chrome-local-storage",          # ... or a whole folder, e.g. LevelDB
       "parts": [{"path": "files/redist/ls/leveldb/CURRENT", "sha256": "..."},
                 {"path": "files/redist/ls/leveldb/000003.log", "sha256": "..."}, ...],
       "open": "."},
    ]}

A multi-file artifact's parts keep their layout below the folder they have
in common (``.gz`` dropped from a gzip-compressed part's name). ``open``
names what a test opens, relative to that folder: a file, or "." for the
folder itself; it defaults to the first part. ("databases" instead of
"files" is read too: the ESE manifest's former name.)

A format's test module::

    CORPUS = corpus("abx")
    pytestmark = CORPUS.mark

    @CORPUS.each_entry
    def test_something(entry):
        raw = CORPUS.load(entry)   # one file: skips it if not present, checks its SHA-256
        ...

    @CORPUS.each_entry
    def test_database(entry, tmp_path):
        db = CORPUS.materialize(entry, tmp_path)   # every part, checked, written to
        ...                                        # tmp_path; the path to open
"""
from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
import gzip
import hashlib
import json
import os
import posixpath
from pathlib import Path, PurePosixPath
from typing import Any, TypeVar

import pytest

ROOT_VAR = "CRUSH_TEST_CORPUS"
MANIFEST_VERSION = 1

_F = TypeVar("_F", bound=Callable[..., Any])


@dataclass(frozen=True)
class Part:
    """One file of an artifact: *path* as the manifest gives it (relative to
    the manifest), *name* where it goes in the artifact's folder."""

    path: str
    sha256: str
    compressed: bool
    name: str


def _safe(rel: str, where: str) -> PurePosixPath:
    """*rel* as a relative path that stays inside its folder."""
    path = PurePosixPath(rel)
    if path.is_absolute() or ".." in path.parts or "\\" in rel or ":" in rel:
        raise pytest.UsageError(f"{where}: {rel!r} is not a relative path inside the corpus")
    return path


def _parts(entry: Mapping[str, Any], where: str) -> tuple[list[Part], str]:
    """The entry's parts and what a test opens, checked: one "file" or a
    non-empty "parts" list, each with a safe path and a SHA-256."""
    if ("file" in entry) == ("parts" in entry):
        raise pytest.UsageError(f"{where}: needs either \"file\" or \"parts\"")
    raw_parts = [entry["file"]] if "file" in entry else entry["parts"]
    if not isinstance(raw_parts, list) or not raw_parts:
        raise pytest.UsageError(f"{where}: \"parts\" must be a non-empty list")
    paths = []
    for part in raw_parts:
        if not isinstance(part, dict) or not isinstance(part.get("path"), str) or not isinstance(
            part.get("sha256"), str
        ):
            raise pytest.UsageError(f"{where}: every part needs a \"path\" and a \"sha256\"")
        paths.append(_safe(part["path"], where))
    # The artifact's folder: the one all parts have in common.
    common = PurePosixPath(posixpath.commonpath([str(p.parent) for p in paths]))
    parts = []
    for part, path in zip(raw_parts, paths):
        compressed = part.get("compressed_as") == "gzip"
        name = str(path.relative_to(common))
        if compressed and name.endswith(".gz"):
            name = name[:-3]
        parts.append(Part(part["path"], part["sha256"], compressed, name))
    names = [p.name for p in parts]
    if len(set(names)) != len(names):
        raise pytest.UsageError(f"{where}: two parts end up with the same name")
    opened = entry.get("open", parts[0].name)
    if "open" in entry and "file" in entry:
        raise pytest.UsageError(f"{where}: \"open\" is for an entry with \"parts\"")
    if not isinstance(opened, str):
        raise pytest.UsageError(f"{where}: \"open\" must be a path")
    opened = str(_safe(opened, where))
    if opened != "." and opened not in names and not any(n.startswith(opened + "/") for n in names):
        raise pytest.UsageError(f"{where}: \"open\" {opened!r} is none of its parts or their folders")
    return parts, opened


@dataclass
class Corpus:
    """One format's corpus: its folder and manifest entries, or why its
    tests are skipped."""

    name: str
    folder: Path | None = None
    entries: list[dict[str, Any]] = field(default_factory=list)
    skip_reason: str | None = None

    @property
    def mark(self) -> pytest.MarkDecorator:
        """The module's ``pytestmark``: skips it when there is no corpus."""
        return pytest.mark.skipif(self.skip_reason is not None, reason=self.skip_reason or "")

    def each_entry(self, test: _F) -> _F:
        """Run *test(entry)* once per manifest entry, named by its id."""
        ids = [str(e["id"]) for e in self.entries] or [f"{self.name}-corpus"]
        decorated: _F = pytest.mark.parametrize("entry", self.entries or [None], ids=ids)(test)
        return decorated

    def parts(self, entry: Mapping[str, Any]) -> list[Part]:
        return _parts(entry, str(entry.get("id")))[0]

    def path(self, entry: Mapping[str, Any]) -> Path:
        """A single-file entry's file, as stored (maybe compressed)."""
        return self._stored(self._single(entry))

    def load(self, entry: Mapping[str, Any]) -> bytes:
        """A single-file entry's bytes, decompressed if the manifest says so.
        Skips the test when the file isn't there (a local-only file not
        downloaded); fails it when the SHA-256 doesn't match."""
        return self._read(entry, self._single(entry))

    def load_parts(self, entry: Mapping[str, Any]) -> dict[str, bytes]:
        """Every part's bytes by its name in the artifact's folder, each
        checked like load(); skips the test when any part isn't there."""
        parts = self.parts(entry)
        self._skip_if_missing(entry, parts)
        return {part.name: self._read(entry, part) for part in parts}

    def materialize(self, entry: Mapping[str, Any], dest: Path) -> Path:
        """Write every part, checked and decompressed, into *dest* in the
        artifact's layout; the path to open there (``open``). For a
        database with its -wal and -shm, a LevelDB folder, or anything a
        parser reads from disk."""
        parts, opened = _parts(entry, str(entry.get("id")))
        for name, data in self.load_parts(entry).items():
            target = dest / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        return dest if opened == "." else dest / opened

    def _single(self, entry: Mapping[str, Any]) -> Part:
        parts = self.parts(entry)
        if len(parts) != 1:
            pytest.fail(f"{entry['id']}: {len(parts)} parts -- use CORPUS.materialize or load_parts")
        return parts[0]

    def _stored(self, part: Part) -> Path:
        assert self.folder is not None
        return self.folder / part.path

    def _skip_if_missing(self, entry: Mapping[str, Any], parts: list[Part]) -> None:
        missing = [p.path for p in parts if not self._stored(p).is_file()]
        if missing:
            pytest.skip(
                f"{entry['id']}: {', '.join(missing)} not present (local-only file not downloaded?)"
            )

    def _read(self, entry: Mapping[str, Any], part: Part) -> bytes:
        self._skip_if_missing(entry, [part])
        data = self._stored(part).read_bytes()
        if part.compressed:
            data = gzip.decompress(data)
        digest = hashlib.sha256(data).hexdigest()
        assert digest == part.sha256, (
            f"{entry['id']}: {part.path}: SHA-256 {digest} does not match the manifest"
            " -- wrong or changed file"
        )
        return data


def corpus(name: str, environ: Mapping[str, str] | None = None) -> Corpus:
    """The corpus for format *name* (its folder name under the root, e.g.
    "ese"), from CRUSH_<NAME>_CORPUS or CRUSH_TEST_CORPUS in *environ*
    (default os.environ)."""
    env = os.environ if environ is None else environ
    own_var = f"CRUSH_{name.upper()}_CORPUS"
    if env.get(own_var):
        folder = Path(env[own_var])
        if not (folder / "manifest.json").is_file():
            raise pytest.UsageError(f"{own_var}={folder}: no manifest.json there")
    elif env.get(ROOT_VAR):
        root = Path(env[ROOT_VAR])
        if not root.is_dir():
            raise pytest.UsageError(f"{ROOT_VAR}={root}: no such folder")
        folder = root / name
        if not (folder / "manifest.json").is_file():
            return Corpus(name, skip_reason=f"no {name}/manifest.json in {ROOT_VAR}={root}")
    else:
        return Corpus(name, skip_reason=f"{ROOT_VAR} not set (opt-in {name} corpus test)")
    manifest = folder / "manifest.json"
    data = json.loads(manifest.read_text(encoding="utf-8"))
    if data.get("manifest_version") != MANIFEST_VERSION:
        raise pytest.UsageError(f"{manifest}: unsupported manifest_version")
    entries = data.get("files", data.get("databases"))
    if not isinstance(entries, list):
        raise pytest.UsageError(f"{manifest}: no \"files\" list")
    ids = [e.get("id") if isinstance(e, dict) else None for e in entries]
    if any(not isinstance(i, str) for i in ids) or len(set(ids)) != len(ids):
        raise pytest.UsageError(f"{manifest}: every entry needs its own \"id\"")
    for entry in entries:
        _parts(entry, f"{manifest}: {entry['id']}")  # a malformed entry stops the run, too
    return Corpus(name, folder, entries)
