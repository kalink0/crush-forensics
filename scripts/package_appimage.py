#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Package the PyInstaller build (dist/crush) as a Linux AppImage.

Run from the repository root after PyInstaller and the icon step:
    python scripts/package_appimage.py crush-linux-<arch>-<version>.AppImage

The AppImage is built for the host's architecture (x86_64 or aarch64). The
release and nightly workflows both call this, so the appimagetool and
AppImage runtime versions are pinned here and nowhere else. The type2
runtime is static: the AppImage runs without libfuse2, which current
distributions no longer install.
"""
from __future__ import annotations

import argparse
import hashlib
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path

# ---------------------------------------------------------------------------
# Configuration — bump a version together with its SHA-256 (the release
# asset's digest on GitHub)
# ---------------------------------------------------------------------------

APPIMAGETOOL_VERSION = "1.9.1"
RUNTIME_VERSION = "20251108"

# platform.machine() of the build host -> (appimagetool SHA-256, runtime
# SHA-256). The AppImage is built for the host's architecture.
_SHA256: dict[str, tuple[str, str]] = {
    "x86_64": (
        "ed4ce84f0d9caff66f50bcca6ff6f35aae54ce8135408b3fa33abfc3cb384eb0",
        "2fca8b443c92510f1483a883f60061ad09b46b978b2631c807cd873a47ec260d",
    ),
    "aarch64": (
        "f0837e7448a0c1e4e650a93bb3e85802546e60654ef287576f46c71c126a9158",
        "00cbdfcf917cc6c0ff6d3347d59e0ca1f7f45a6df1a428a0d6d8a78664d87444",
    ),
}

_APPRUN = """#!/bin/bash
HERE="$(dirname "$(readlink -f "$0")")"
exec "$HERE/crush/crush" "$@"
"""

_DESKTOP = """[Desktop Entry]
Type=Application
Name=Crush
Exec=crush
Icon=crush
Categories=Utility;Security;
"""


def _download(url: str, dest: Path, expected_sha256: str) -> None:
    print(f"Downloading {url} …", flush=True)
    urllib.request.urlretrieve(url, dest)
    digest = hashlib.sha256(dest.read_bytes()).hexdigest()
    if digest != expected_sha256:
        sys.exit(
            f"SHA-256 mismatch for {dest.name}\n"
            f"  expected: {expected_sha256}\n"
            f"  got:      {digest}"
        )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("output", type=Path, help="AppImage file to write")
    parser.add_argument("--dist", type=Path, default=Path("dist/crush"),
                        help="PyInstaller output folder (default: dist/crush)")
    parser.add_argument("--icon", type=Path, default=Path("crush_icon_256.png"),
                        help="PNG icon (default: crush_icon_256.png)")
    args = parser.parse_args()

    arch = platform.machine()
    if arch not in _SHA256:
        sys.exit(f"No AppImage tooling pinned for architecture {arch!r} "
                 f"(supported: {', '.join(_SHA256)})")
    tool_sha256, runtime_sha256 = _SHA256[arch]
    tool_url = (
        "https://github.com/AppImage/appimagetool/releases/download/"
        f"{APPIMAGETOOL_VERSION}/appimagetool-{arch}.AppImage"
    )
    runtime_url = (
        "https://github.com/AppImage/type2-runtime/releases/download/"
        f"{RUNTIME_VERSION}/runtime-{arch}"
    )

    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        tool = work / "appimagetool"
        runtime = work / f"runtime-{arch}"
        _download(tool_url, tool, tool_sha256)
        _download(runtime_url, runtime, runtime_sha256)
        tool.chmod(0o755)

        appdir = work / "AppDir"
        shutil.copytree(args.dist, appdir / "crush", symlinks=True)
        (appdir / "AppRun").write_text(_APPRUN)
        (appdir / "AppRun").chmod(0o755)
        (appdir / "crush.desktop").write_text(_DESKTOP)
        shutil.copyfile(args.icon, appdir / "crush.png")

        # --appimage-extract-and-run: CI runners have no FUSE to mount the tool.
        subprocess.run(
            [str(tool), "--appimage-extract-and-run", "--runtime-file", str(runtime),
             str(appdir), str(args.output.resolve())],
            check=True,
            env={**os.environ, "ARCH": arch},
        )


if __name__ == "__main__":
    main()
