#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Regenerate licenses/generated/: license texts no bundled file ships.

    python scripts/gen_license_texts.py [rust|qt]

rust  The Rust crates compiled into Python packages (listed in the SBOM of
      the installed package) and into unifiedlog_iterator (listed in
      licenses/unifiedlog_iterator.crates; the project has no Cargo.lock).
qt    The third-party code inside Qt, from the qt_attribution.json files of
      the Qt version PySide6 is installed in.

Needs the network and the packages of release-requirements.txt; downloads
sources, runs none. Run it after changing one of those versions: the build
(scripts/collect_licenses.py) fails until the texts match. The result is
committed, so building needs no network. File names carry the version;
licenses/components.toml names them.
"""
from __future__ import annotations

import argparse
import importlib.metadata
import io
import json
import re
import tarfile
import tomllib
import urllib.request
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path, PurePosixPath
from typing import Any

_ROOT = Path(__file__).resolve().parent.parent
_OUT = _ROOT / "licenses" / "generated"
_SPDX_TEXT = "https://raw.githubusercontent.com/spdx/license-list-data/v3.27.0/text/{}.txt"
_RULE = "=" * 78
_THIN = "-" * 78

# Python packages with Rust code. Each ships a CycloneDX SBOM.
RUST_DISTS = ("cryptography", "pendulum", "pillow-jxl-plugin")
# Further versions release-requirements.txt pins for one platform only.
RUST_WHEELS = (("cryptography", "48.0.1", "macosx"),)
_LICENSE_NAME = re.compile(r"^(licen[cs]e|copying|copyright|notice|unlicense|patents)", re.I)

# The Qt repositories whose libraries or plugins the builds hold.
QT_MODULES = ("qtbase", "qtdeclarative", "qtmultimedia", "qtsvg", "qtwayland",
              "qtimageformats", "qtwebengine")
# Parts of Qt an attribution can name that no build holds.
_QT_UNUSED_PARTS = {"tests", "examples", "tools", "docs"}
# Folders with code no build holds, though the attributions don't say so:
# Qt Test and what only the WebAssembly and Android ports use.
_QT_UNUSED_FOLDERS = (
    "src/testlib/", "src/testinternal/", "src/3rdparty/wasm/", "src/3rdparty/android/",
)


def _get(url: str) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": "license-text-collector"})
    with urllib.request.urlopen(request, timeout=60) as response:  # noqa: S310 -- fixed https hosts
        data: bytes = response.read()
    return data


def _text(data: bytes) -> str:
    text = data.decode("utf-8", errors="replace").replace("\r\n", "\n").replace("\f", "\n")
    return "\n".join(line.rstrip() for line in text.split("\n")).strip("\n")


def _write(name: str, header: list[str], sections: list[tuple[list[str], str]]) -> None:
    out = [*header, ""]
    for title, text in sections:
        out += [_THIN, *title, _THIN, "", text, ""]
    path = _OUT / name
    path.write_text("\n".join(out), encoding="utf-8", newline="\n")
    print(f"wrote {path.relative_to(_ROOT)} ({len(sections)} texts)")


# --- Rust ------------------------------------------------------------------


_SBOM = re.compile(r"sboms/.*cyclonedx\.json$")


def _crates_of_sboms(name: str, sboms: list[str]) -> list[tuple[str, str]]:
    crates = set()
    for sbom in sboms:
        for part in json.loads(sbom)["components"]:
            if str(part.get("purl", "")).startswith("pkg:cargo/") and "download_url" not in part["purl"]:
                crates.add((part["name"], part["version"]))
    if not crates:
        raise SystemExit(f"{name}: no crates in an SBOM")
    return sorted(crates)


def _crates_of_dist(name: str) -> tuple[str, list[tuple[str, str]]]:
    dist = importlib.metadata.distribution(name)
    sboms = [f.read_text(encoding="utf-8") for f in dist.files or [] if _SBOM.search(str(f))]
    return dist.version, _crates_of_sboms(name, sboms)


def _crates_of_wheel(name: str, version: str, platform: str) -> list[tuple[str, str]]:
    files = json.loads(_get(f"https://pypi.org/pypi/{name}/{version}/json"))["urls"]
    url = next(f["url"] for f in files if platform in f["filename"])
    with zipfile.ZipFile(io.BytesIO(_get(url))) as wheel:
        sboms = [wheel.read(n).decode("utf-8") for n in wheel.namelist() if _SBOM.search(n)]
    return _crates_of_sboms(name, sboms)


def _crate_texts(crate: tuple[str, str]) -> tuple[str, str, dict[str, str]]:
    """(license expression, repository, {file name: text})."""
    name, version = crate
    data = _get(f"https://static.crates.io/crates/{name}/{name}-{version}.crate")
    texts, package = {}, {}
    with tarfile.open(fileobj=io.BytesIO(data)) as tar:
        for member in tar.getmembers():
            path = PurePosixPath(*PurePosixPath(member.name).parts[1:])
            file = tar.extractfile(member) if member.isfile() else None
            if file is None:
                continue
            if str(path) == "Cargo.toml":
                package = tomllib.loads(file.read().decode("utf-8"))["package"]
            elif _LICENSE_NAME.match(path.name) and path.suffix not in (".rs", ".py", ".h"):
                texts[str(path)] = _text(file.read())
    authors = ", ".join(package.get("authors", [])) or "the authors named in its repository"
    if not texts:
        texts[""] = (
            f"The crate ships no license file. Its Cargo.toml states \"{package.get('license')}\";\n"
            f"authors: {authors}.\nThe standard texts are part of this document."
        )
    # "MIT/Apache-2.0" is the notation crates used before SPDX expressions.
    expression = package.get("license", "").replace("/", " OR ") or "see text"
    return expression, package.get("repository", ""), texts


def rust() -> None:
    lists = [(name, *_crates_of_dist(name)) for name in RUST_DISTS]
    lists += [(name, version, _crates_of_wheel(name, version, platform))
              for name, version, platform in RUST_WHEELS]
    lines = (_ROOT / "licenses" / "unifiedlog_iterator.crates").read_text(encoding="utf-8")
    entries = [line.split() for line in lines.splitlines() if line and not line.startswith("#")]
    lists.append(("unifiedlog_iterator", entries[0][1], sorted((n, v) for n, v in entries[1:])))
    for name, version, crates in lists:
        with ThreadPoolExecutor(8) as pool:
            found = dict(zip(crates, pool.map(_crate_texts, crates), strict=True))
        by_text: dict[str, list[str]] = {}
        for (crate, crate_version), (_expr, _repo, texts) in found.items():
            for file, text in texts.items():
                by_text.setdefault(text, []).append(f"{crate} {crate_version}  {file}".rstrip())
        header = [f"Rust crates in {name} {version}", _RULE, ""]
        header += [f"{c} {v} - {found[(c, v)][0]}\n    {found[(c, v)][1]}" for c, v in crates]
        _write(f"rust-{name}-{version}.txt", header, [(users, text) for text, users in by_text.items()])


# --- Qt --------------------------------------------------------------------


def _qt_file(module: str, version: str, path: str) -> bytes:
    return _get(f"https://raw.githubusercontent.com/qt/{module}/v{version}/{path}")


def _qt_module(
    module: str, version: str
) -> tuple[list[tuple[str, str]], list[tuple[list[str], str]]]:
    tree = json.loads(_get(
        f"https://api.github.com/repos/qt/{module}/git/trees/v{version}?recursive=1"
    ))
    if tree.get("truncated"):
        raise SystemExit(f"{module}: file list truncated")
    paths = {entry["path"] for entry in tree["tree"]}
    sections: list[tuple[list[str], str]] = []
    overview: list[tuple[str, str]] = []
    for path in sorted(p for p in paths if p.endswith("qt_attribution.json")):
        if path.startswith(_QT_UNUSED_FOLDERS):
            continue
        folder = PurePosixPath(path).parent
        # Some of these files hold raw line breaks inside strings.
        parsed: Any = json.loads(_qt_file(module, version, path), strict=False)
        for item in parsed if isinstance(parsed, list) else [parsed]:
            parts = set(item.get("QtParts") or ["libs"])
            if parts <= _QT_UNUSED_PARTS:
                continue
            files = item.get("LicenseFiles") or [item.get("LicenseFile")]
            texts = []
            for file in filter(None, files):
                resolved: list[str] = []
                for part in (folder / file).parts:
                    if part == "..":
                        resolved.pop()
                    elif part != ".":
                        resolved.append(part)
                texts.append(_text(_qt_file(module, version, "/".join(resolved))))
            if not texts:
                # No file named: the repository's or SPDX's standard texts.
                for spdx in re.findall(r"[\w.+-]+", item.get("LicenseId", "")):
                    if spdx in ("AND", "OR", "WITH"):
                        continue
                    if f"LICENSES/{spdx}.txt" in paths:
                        texts.append(_text(_qt_file(module, version, f"LICENSES/{spdx}.txt")))
                    else:
                        texts.append(_text(_get(_SPDX_TEXT.format(spdx))))
            if not texts and "public domain" not in item.get("License", "").lower():
                raise SystemExit(f"{module}: {path}: no license text for {item['Name']}")
            copyright_ = item.get("Copyright", "")
            if isinstance(copyright_, list):
                copyright_ = "\n".join(copyright_)
            title = [
                f"{item['Name']} {item.get('Version', '')}".rstrip() + f" (in {module})",
                f"License: {item.get('License', '')} [{item.get('LicenseId', '-')}]",
                *([item["Homepage"]] if item.get("Homepage") else []),
            ]
            overview.append((
                f"{item['Name']} {item.get('Version', '')}".rstrip()
                + f" - {item.get('LicenseId') or 'LicenseRef-Public-Domain'}",
                item.get("Homepage", ""),
            ))
            sections.append((title, "\n\n".join(filter(None, [_text(copyright_.encode()), *texts]))))
    return overview, sections


def qt() -> None:
    version = importlib.metadata.version("PySide6")
    with ThreadPoolExecutor(4) as pool:
        modules = list(pool.map(lambda m: _qt_module(m, version), QT_MODULES))
    overview = sorted({entry for entries, _sections in modules for entry in entries})
    sections = [section for _entries, found in modules for section in found]
    # Print each text once.
    merged: dict[str, list[str]] = {}
    for title, text in sections:
        merged.setdefault(text, []).extend(title)
    header = [
        f"Third-party code in Qt {version}", _RULE, "",
        "From the qt_attribution.json files of " + ", ".join(QT_MODULES) + ".",
        "Not every part listed is in every Crush build.", "",
        *(f"{title}\n    {url}".rstrip() for title, url in overview),
    ]
    _write(f"qt-{version}.txt", header, [(title, text) for text, title in merged.items()])


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("part", nargs="?", choices=["rust", "qt"], help="default: both")
    part = parser.parse_args().part
    if part != "qt":
        rust()
    if part != "rust":
        qt()


if __name__ == "__main__":
    main()
