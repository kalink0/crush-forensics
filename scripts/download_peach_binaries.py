#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Download peach-forensics binaries for all supported platforms.

Run from the repository root:
    python scripts/download_peach_binaries.py

Downloads release assets from https://github.com/kalink0/peach-forensics
and places them in crush/bin/peach/ with the filenames expected by
crush.core.peach_launcher._select_binary(). Also writes VERSION.txt next to
them, read at runtime by peach_launcher.get_bundled_peach_version() to show
which version is actually bundled (About dialog).
"""
from __future__ import annotations

import hashlib
import stat
import sys
import tarfile
import urllib.request
import zipfile
from pathlib import Path

# ---------------------------------------------------------------------------
# Configuration — bump VERSION and update SHA256 when upgrading
# ---------------------------------------------------------------------------

# The only place the bundled version is set: the release and nightly
# workflows run this script too.
VERSION = "2027.1.0"

# (release_asset_name, target_filename_in_bin_dir, sha256)
# sha256 of the release asset (GitHub shows it as the asset's digest).
# macOS is a single universal (arm64+x86_64) binary as of v0.2.1 -- peach used
# to ship two arch-specific downloads (peach-macos-arm / peach-macos-intel).
_ASSETS: list[tuple[str, str, str]] = [
    (
        f"peach-linux-x86_64-v{VERSION}.tar.gz",
        "peach-linux-x86_64",
        "1888e44cde8ddeb004ff080a4f633079bfa2083ed6c53227f97e7ed54e072907",
    ),
    (
        f"peach-linux-aarch64-v{VERSION}.tar.gz",
        "peach-linux-aarch64",
        "46630c423a9294eef7318baa07a7ddcc2f3536b30497c4e6e5475b6087bc5b72",
    ),
    (
        f"peach-macos-v{VERSION}.tar.gz",
        "peach-macos",
        "8f2c4ff1d9b8f829fa326ffd856821d9107d5ed357da1ee2afc0b61c36528423",
    ),
    (
        f"peach-windows-v{VERSION}.zip",
        "peach-windows.exe",
        "802971bd9455607402a4c1aa90fa03f58577b5a175869f67de1d8a796780f74e",
    ),
]

_BASE_URL = f"https://github.com/kalink0/peach-forensics/releases/download/v{VERSION}"

_BIN_DIR = Path(__file__).parent.parent / "crush" / "bin" / "peach"

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _download(url: str, dest: Path) -> None:
    print(f"  Downloading {url.split('/')[-1]} …", end="", flush=True)
    urllib.request.urlretrieve(url, dest)
    print(f" {dest.stat().st_size // 1024} KB")


def _verify_sha256(path: Path, expected: str) -> None:
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    if digest != expected:
        raise ValueError(
            f"SHA-256 mismatch for {path.name}\n"
            f"  expected: {expected}\n"
            f"  got:      {digest}"
        )


# The executable in peach's release archives. Since v2027.1.0 they also hold
# LICENSE and THIRD-PARTY-LICENSES; Crush ships those from licenses/
# (components.toml), so only the executable is taken.
_BINARY_NAMES = {"peach", "peach.exe"}


def _binary_member(names: list[str], archive: Path) -> str:
    """The one member of *archive* that is the peach executable."""
    found = [n for n in names if n.rsplit("/", 1)[-1] in _BINARY_NAMES]
    if len(found) != 1:
        raise ValueError(
            f"Expected exactly one peach executable in {archive.name}, found {len(found)} "
            f"(members: {', '.join(names)})"
        )
    return found[0]


def _extract_binary(archive: Path, target: Path) -> None:
    """Extract the peach executable from a release archive."""
    if archive.name.endswith(".zip"):
        with zipfile.ZipFile(archive) as zf:
            names = [i.filename for i in zf.infolist() if not i.is_dir()]
            target.write_bytes(zf.read(_binary_member(names, archive)))
    else:
        with tarfile.open(archive, "r:gz") as tf:
            names = [m.name for m in tf.getmembers() if m.isfile()]
            member = _binary_member(names, archive)
            src = tf.extractfile(member)
            if src is None:
                raise ValueError(f"Could not read {member} from {archive.name}")
            target.write_bytes(src.read())


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------


def main() -> None:
    _BIN_DIR.mkdir(parents=True, exist_ok=True)

    version_file = _BIN_DIR / "VERSION.txt"
    up_to_date = version_file.is_file() and version_file.read_text().strip() == VERSION

    errors: list[str] = []
    downloaded: list[str] = []
    skipped: list[str] = []

    for asset_name, target_name, expected_sha256 in _ASSETS:
        target = _BIN_DIR / target_name
        archive = _BIN_DIR / asset_name
        url = f"{_BASE_URL}/{asset_name}"

        print(f"\n[{target_name}]")

        if target.exists() and up_to_date:
            print(f"  Already present at v{VERSION} — skipping (delete to re-download)")
            skipped.append(target_name)
            continue

        try:
            _download(url, archive)
            _verify_sha256(archive, expected_sha256)
            print("  SHA-256 OK")
            _extract_binary(archive, target)
            archive.unlink(missing_ok=True)

            if not target_name.endswith(".exe"):
                target.chmod(target.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

            print(f"  -> {target}")
            downloaded.append(target_name)

        except Exception as exc:  # noqa: BLE001
            print(f"  ERROR: {exc}")
            errors.append(f"{target_name}: {exc}")
            archive.unlink(missing_ok=True)

    print()
    if errors:
        # No VERSION.txt: binaries of the old version may still be there, and
        # the next run must not skip them as up to date.
        print("Some downloads failed:")
        for e in errors:
            print(f"  {e}")
        sys.exit(1)
    else:
        (_BIN_DIR / "VERSION.txt").write_text(VERSION)
        print(
            f"Done — {len(downloaded)} downloaded, {len(skipped)} already up to date "
            f"at v{VERSION}."
        )


if __name__ == "__main__":
    main()
