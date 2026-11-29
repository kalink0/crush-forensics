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

A manifest::

    {"manifest_version": 1, "files": [{
        "id": "go-ese-srudb",
        "file": {"path": "files/local/go-ese-srudb/SRUDB.dat.gz",  # relative to the manifest
                 "sha256": "...",                                   # of the decompressed bytes
                 "compressed_as": "gzip"},                          # optional
        ...                                    # reference data the format's checks use
    }, ...]}

("databases" instead of "files" is read too: the ESE manifest's name.)

A format's test module::

    CORPUS = corpus("abx")
    pytestmark = CORPUS.mark

    @CORPUS.each_entry
    def test_something(entry):
        raw = CORPUS.load(entry)   # skips a file not present, checks its SHA-256
        ...
"""
from __future__ import annotations

import gzip
import hashlib
import json
import os
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, TypeVar

import pytest

ROOT_VAR = "CRUSH_TEST_CORPUS"
MANIFEST_VERSION = 1

_F = TypeVar("_F", bound=Callable[..., Any])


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

    def path(self, entry: Mapping[str, Any]) -> Path:
        assert self.folder is not None
        return self.folder / entry["file"]["path"]

    def load(self, entry: Mapping[str, Any]) -> bytes:
        """The entry's bytes, decompressed if the manifest says so. Skips
        the test when the file isn't there (a local-only file not
        downloaded); fails it when the SHA-256 doesn't match."""
        path = self.path(entry)
        if not path.is_file():
            pytest.skip(f"{entry['file']['path']} not present (local-only file not downloaded?)")
        data = path.read_bytes()
        if entry["file"].get("compressed_as") == "gzip":
            data = gzip.decompress(data)
        digest = hashlib.sha256(data).hexdigest()
        assert digest == entry["file"]["sha256"], (
            f"{entry['id']}: SHA-256 {digest} does not match the manifest -- wrong or changed file"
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
    return Corpus(name, folder, entries)
