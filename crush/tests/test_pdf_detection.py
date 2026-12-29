# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""A PDF is recognised by its content, whatever its extension."""
from __future__ import annotations

import io
from pathlib import Path

import PIL.Image
import pytest

import crush.parsers  # noqa: F401 — registers the parsers
from crush.core.registry import ParserRegistry
from crush.core.vfs import DirectoryVFS


@pytest.mark.parametrize(("name", "content", "viewer"), [
    ("scan.jpg", "PDF", "pdf"),
    ("scan.mp4", "PDF", "pdf"),
    ("photo.jpg", "JPEG", "image"),
])
def test_viewer_follows_the_content(tmp_path: Path, name: str, content: str, viewer: str) -> None:
    buffer = io.BytesIO()
    PIL.Image.new("RGB", (64, 48), "red").save(buffer, content)
    (tmp_path / name).write_bytes(buffer.getvalue())
    vfs = DirectoryVFS(tmp_path)
    (node,) = vfs.root().children
    parser = ParserRegistry.best(node, vfs)
    assert parser is not None
    assert parser is ParserRegistry.candidates(node, vfs)[0]
    assert parser.parse(node, vfs).viewer_type == viewer
