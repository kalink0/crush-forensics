# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Dev-only: packs the IndexedDB files of generator runs into the committed
fixtures (a .tar.gz per browser, paths as in the browser profile) and copies
each run's result.json as <name>.expected.json.

    python package_fixtures.py RUNS_DIR FIXTURE_DIR

RUNS_DIR holds one run_generator.py output folder per browser (see
../README.md for the names). The archives are reproducible: entries sorted,
owner, group and mode fixed, mtimes set to the run's result.json mtime.
"""
from __future__ import annotations

import gzip
import io
import os
import shutil
import sys
import tarfile
from pathlib import Path

ORIGIN_CHROMIUM = "http_127.0.0.1_8765"
ORIGIN_FIREFOX = "http+++127.0.0.1+8765"

# fixture name -> (run folder, function selecting the profile-relative paths)
def _chromium_leveldb(rel: str) -> bool:
    return rel.startswith(f"Default/IndexedDB/{ORIGIN_CHROMIUM}.indexeddb.")


def _chromium_sqlite(rel: str) -> bool:
    return rel.startswith(f"Default/IndexedDB/{ORIGIN_CHROMIUM}/")


def _firefox(rel: str) -> bool:
    # The origin's .metadata-v2 belongs to the quota manager, not IndexedDB.
    return rel.startswith(f"storage/default/{ORIGIN_FIREFOX}/idb/")


def _webkit(rel: str) -> bool:
    parts = rel.split("/")
    return len(parts) >= 4 and parts[0] == "storage" and (parts[3] == "IndexedDB" or parts[-1] == "origin")


def _chromium_local_storage(rel: str) -> bool:
    # A LevelDB of the same profile that isn't IndexedDB (comparator
    # leveldb.BytewiseComparator): the negative case for detection.
    return rel.startswith("Default/Local Storage/leveldb/")


FIXTURES = {
    "chromium156_leveldb": ("chromium156_kill", _chromium_leveldb),
    "chromium156_sqlite": ("chromium156_sqlite", _chromium_sqlite),
    "firefox153esr": ("firefox153", _firefox),
    "webkitgtk254": ("webkitgtk", _webkit),
}
# Fixtures without an expected file (nothing the page wrote is in them).
EXTRA_FIXTURES = {
    "chromium156_local_storage": ("chromium156_kill", _chromium_local_storage),
}


def pack(run: Path, select, out: Path) -> int:
    profile = run / "profile"
    mtime = int((run / "result.json").stat().st_mtime)
    files = sorted(
        p for p in profile.rglob("*")
        if p.is_file() and select(p.relative_to(profile).as_posix())
    )
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.PAX_FORMAT) as tar:
        dirs: set[str] = set()
        for p in files:
            rel = p.relative_to(profile).as_posix()
            parts = rel.split("/")[:-1]
            for i in range(1, len(parts) + 1):
                d = "/".join(parts[:i])
                if d not in dirs:
                    dirs.add(d)
                    info = tarfile.TarInfo(d)
                    info.type, info.mode, info.mtime = tarfile.DIRTYPE, 0o755, mtime
                    tar.addfile(info)
            info = tarfile.TarInfo(rel)
            info.size, info.mode, info.mtime = p.stat().st_size, 0o644, mtime
            with p.open("rb") as fh:
                tar.addfile(info, fh)
    with out.open("wb") as fh, gzip.GzipFile(filename="", mode="wb", fileobj=fh, mtime=mtime) as gz:
        gz.write(raw.getvalue())
    return len(files)


def main() -> int:
    runs, dest = Path(sys.argv[1]), Path(sys.argv[2])
    for name, (folder, select) in {**FIXTURES, **EXTRA_FIXTURES}.items():
        run = runs / folder
        if not (run / "result.json").is_file():
            print("missing run:", run)
            continue
        out = dest / f"{name}.tar.gz"
        n = pack(run, select, out)
        if name in FIXTURES:
            shutil.copyfile(run / "result.json", dest / f"{name}.expected.json")
        print(f"{name}: {n} files, {os.path.getsize(out):,} B")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
