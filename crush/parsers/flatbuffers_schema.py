# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""FlatBuffers schemas in Crush: loading (.bfbs and .fbs) and the decode
against a schema with Crush's ParseIssues.

The schema model, the .bfbs reader and the decode are
crush/formats/flatbuffers (see its README.md). This module adds what is
Crush's own: a text schema (.fbs) is first compiled to .bfbs by the bundled
``flatc`` (scripts/download_flatc_binaries.py), the same way for every
platform. Which of the two a file is, is decided from its content (the
``BFBS`` file_identifier), not its name.
"""
from __future__ import annotations

import platform
import subprocess
import sys
from pathlib import Path
from typing import Any

from crush.core.issues import ParseIssue, render
from crush.formats import flatbuffers as fb
from crush.parsers.flatbuffers_parser import to_issues


class SchemaLoadError(Exception):
    """A schema file couldn't be read, compiled or understood."""

    def __init__(self, issue: ParseIssue) -> None:
        super().__init__(render(issue))
        self.issue = issue


def decode_with_schema(schema: fb.Schema, root_type: str, raw: bytes) -> dict[str, Any]:
    """The package's decode of *raw* against *schema* as *root_type*,
    statuses as ParseIssues. Raises ValueError when *root_type* isn't a
    table of *schema*."""
    result: dict[str, Any] = to_issues(fb.decode_with_schema(schema, root_type, raw))
    return result


def _read_bfbs(data: bytes) -> fb.Schema:
    try:
        return fb.read_bfbs(data)
    except fb.SchemaError as exc:
        raise SchemaLoadError(to_issues(exc.status)) from exc


# ---------------------------------------------------------------------------
# flatc (bundled): .fbs -> .bfbs
# ---------------------------------------------------------------------------

# (sys.platform, platform.machine()) -> binary file name inside _BINARY_DIR,
# as scripts/download_flatc_binaries.py writes them.
_PLATFORM_BINARY_MAP: dict[tuple[str, str], str] = {
    ("linux", "x86_64"): "flatc-linux-x86_64",
    ("linux", "aarch64"): "flatc-linux-aarch64",
    ("darwin", "x86_64"): "flatc-macos",
    ("darwin", "arm64"): "flatc-macos",
    ("win32", "AMD64"): "flatc-windows-x86_64.exe",
    ("win32", "x86_64"): "flatc-windows-x86_64.exe",
}


def _resolve_binary_dir() -> Path:
    # PyInstaller extracts data files to sys._MEIPASS when frozen;
    # --add-data places the binary at _MEIPASS/crush/bin/flatc/.
    if getattr(sys, "frozen", False):
        return Path(sys._MEIPASS) / "crush" / "bin" / "flatc"  # type: ignore[attr-defined]
    return Path(__file__).parent.parent / "bin" / "flatc"


_BINARY_DIR = _resolve_binary_dir()


def get_bundled_flatc_version() -> str | None:
    """Version of the bundled flatc, per VERSION.txt written by
    scripts/download_flatc_binaries.py next to the binaries. None when
    running from source without the binaries."""
    version_file = _BINARY_DIR / "VERSION.txt"
    if not version_file.exists():
        return None
    return version_file.read_text().strip() or None


def flatc_path() -> Path:
    """The bundled flatc for this platform; SchemaLoadError when there is
    none (no build for the platform, or not downloaded when running from
    source)."""
    name = _PLATFORM_BINARY_MAP.get((sys.platform, platform.machine()))
    if name is None:
        raise SchemaLoadError(ParseIssue("flatbuffers.schema.flatc_no_platform", {
            "platform": f"{sys.platform}/{platform.machine()}",
        }))
    path = _BINARY_DIR / name
    if not path.is_file():
        raise SchemaLoadError(ParseIssue("flatbuffers.schema.flatc_missing", {"path": str(path)}))
    return path


def compile_fbs(path: Path) -> tuple[bytes, str]:
    """(.bfbs bytes, flatc's own messages) for the .fbs at *path*, compiled
    by the bundled flatc (``flatc -b --schema --bfbs-builtins``; includes
    are looked up next to the file). --bfbs-builtins keeps the built-in
    attributes the decode reads (bit_flags, nested_flatbuffer, flexbuffer),
    which a plain .bfbs leaves out."""
    from crush.core import tempdir

    binary = flatc_path()
    out_dir = tempdir.mkdtemp(prefix="crush-fbs-")
    try:
        args = [
            str(binary), "-b", "--schema", "--bfbs-builtins",
            "-I", str(path.parent), "-o", str(out_dir), str(path),
        ]
        kwargs: dict[str, Any] = {}
        if sys.platform == "win32":
            kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW
        try:
            proc = subprocess.run(args, capture_output=True, text=True, check=False, **kwargs)
        except OSError as exc:
            raise SchemaLoadError(
                ParseIssue("flatbuffers.schema.flatc_failed", detail=str(exc))
            ) from exc
        messages = "\n".join(s.strip() for s in (proc.stdout, proc.stderr) if s.strip())
        out = out_dir / (path.stem + ".bfbs")
        if proc.returncode != 0 or not out.is_file():
            raise SchemaLoadError(ParseIssue(
                "flatbuffers.schema.fbs_compile_failed", {"code": proc.returncode}, detail=messages,
            ))
        return out.read_bytes(), messages
    finally:
        tempdir.remove(out_dir)


def load_schema(path: Path) -> fb.Schema:
    """The schema in *path*: a .bfbs read directly, anything else compiled
    as .fbs by the bundled flatc. Decided by content (the BFBS identifier at
    bytes 4-7), not by the file name."""
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise SchemaLoadError(ParseIssue("flatbuffers.schema.unreadable", detail=str(exc))) from exc
    if fb.is_bfbs(data):
        schema = _read_bfbs(data)
        schema.source_name = path.name
        return schema
    bfbs, messages = compile_fbs(path)
    schema = _read_bfbs(bfbs)
    schema.source_name = path.name
    version = get_bundled_flatc_version()
    schema.compiled_by = f"flatc {version}" if version else "flatc"
    schema.compiler_messages = messages
    return schema
