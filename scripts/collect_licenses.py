# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Write the license documents of a build and SOURCES.md, or stop the build.

crush.spec calls write_documents() with the files PyInstaller is about to
bundle. The build stops when a package or tool Crush bundles directly has no
entry in licenses/components.toml, or one whose license is not compatible
with GPL-3.0, the license of the builds. Libraries inside the packages are
not checked. The folder `licenses` of the build then holds:

    README.txt                 what is licensed how
    LICENSE                    Crush's own license (Apache-2.0)
    GPL-3.0.txt                the license of the build as a whole
    THIRD_PARTY_LICENSES.txt   the bundled packages and all license texts
    SOURCES.md                 where the source of each package is
    components.json            the packages for the About dialog
"""
from __future__ import annotations

import importlib.metadata
import json
import os
import re
import subprocess
import sys
import tomllib
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
LICENSES = ROOT / "licenses"
REPOSITORY = "https://github.com/kalink0/crush-forensics"

# SPDX identifiers whose code may be part of a GPL-3.0-or-later work, see
# https://www.gnu.org/licenses/license-list.html.
GPL3_COMPATIBLE = frozenset("""
    0BSD Apache-2.0 BSD-1-Clause BSD-2-Clause BSD-3-Clause BSL-1.0 CC-BY-4.0
    CC0-1.0 GPL-2.0-or-later GPL-3.0-only GPL-3.0-or-later HPND ISC
    LGPL-2.1-only LGPL-2.1-or-later LGPL-3.0-only LGPL-3.0-or-later MIT MIT-0
    MIT-CMU MPL-2.0 PSF-2.0 Unicode-3.0 Unlicense Zlib
    Bootloader-exception LLVM-exception LicenseRef-Public-Domain
""".split())


class LicenseError(Exception):
    """The build must not go out; the message lists every reason."""


@dataclass
class Component:
    name: str
    version: str
    license: str
    url: str
    # (title, text) of each license document
    texts: list[tuple[str, str]] = field(default_factory=list)


def gpl3_compatible(expression: str) -> bool:
    """Whether every license in the SPDX *expression* fits GPL-3.0-or-later."""
    names = set(re.findall(r"[^\s()]+", expression)) - {"AND", "OR", "WITH"}
    return bool(names) and names <= GPL3_COMPATIBLE


def load_manifest() -> dict[str, Any]:
    return tomllib.loads((LICENSES / "components.toml").read_text(encoding="utf-8"))


def _normalized(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _path_key(path: str | Path) -> str:
    # Python.org's macOS installation is reached through several symlinks.
    return os.path.normcase(os.path.realpath(path))


# --- What the build bundles -------------------------------------------------


def bundled_packages(sources: Iterable[str]) -> dict[str, importlib.metadata.Distribution]:
    """The installed Python packages the files *sources* belong to."""
    owners = {
        _path_key(str(dist.locate_file(file))): dist
        for dist in importlib.metadata.distributions()
        for file in dist.files or []
    }
    found = {}
    for source in sources:
        dist = owners.get(_path_key(source))
        if dist is not None and _normalized(dist.name) != "crush":
            found[_normalized(dist.name)] = dist
    return dict(sorted(found.items()))


def _shipped_texts(dist: importlib.metadata.Distribution) -> Iterator[tuple[str, str]]:
    for file in dist.files or []:
        path = PurePosixPath(str(file).replace("\\", "/"))
        if (
            ".dist-info" in path.parts[0] and path.suffix not in (".py", ".pyc")
            and re.search(r"licen[cs]e|copying|copyright|notice", "/".join(path.parts[1:]), re.I)
        ):
            yield path.name, Path(str(dist.locate_file(file))).read_text(encoding="utf-8", errors="replace")


def _pinned_version(entry: dict[str, Any]) -> str:
    script = (ROOT / entry["pinned_in"]).read_text(encoding="utf-8")
    found = re.search(r'^(?:RUNTIME_)?VERSION = "(.+)"', script, re.M)
    if found is None:
        raise LicenseError(f"no VERSION in {entry['pinned_in']}")
    return found[1]


def components(sources: Iterable[str], manifest: dict[str, Any]) -> list[Component]:
    """The packages and tools bundled directly. LicenseError when one has no
    entry in the *manifest* or an incompatible license."""
    result = []
    errors = []

    def add(section: dict[str, Any], key: str, name: str, version: str,
            shipped: Iterable[tuple[str, str]] = ()) -> None:
        entry = section.get(key)
        if entry is None:
            errors.append(f"{name} has no entry in licenses/components.toml")
            return
        if not gpl3_compatible(entry["license"]):
            errors.append(f"{name}: {entry['license']} is not compatible with GPL-3.0")
        texts = [(Path(f).name, (LICENSES / f).read_text(encoding="utf-8")) for f in entry.get("texts", [])]
        result.append(Component(
            name, version, entry["license"], entry.get("url", f"https://pypi.org/project/{key}/"),
            texts or list(shipped),
        ))

    for name in manifest["code"]:
        add(manifest["code"], name, name, "")
    for module in sorted((ROOT / "crush" / "third_party").glob("*/__init__.py")):
        name = module.parent.name
        text = (module.parent / "LICENSE").read_text(encoding="utf-8")
        add(manifest["third_party"], name, name, "", [("LICENSE", text)])
    tools = manifest["tools"]
    # One folder per program crush.spec bundles.
    for name in sorted({p.parent.name for p in (ROOT / "crush" / "bin").glob("*/README.md")} | set(tools)):
        if tools.get(name, {}).get("platform", sys.platform) == sys.platform:
            add(tools, name, name, _pinned_version(tools[name]) if name in tools else "")
    add(manifest, "python", "Python", ".".join(map(str, sys.version_info[:3])))
    for key, dist in bundled_packages(sources).items():
        add(manifest["packages"], key, dist.name, dist.version, _shipped_texts(dist))
    if errors:
        raise LicenseError("see licenses/README.md:\n  " + "\n  ".join(errors))
    return result


# --- Documents --------------------------------------------------------------

_README = """\
Crush - licenses of this build

The source code of Crush is licensed under the Apache License 2.0
(LICENSE). This build also contains libraries under the GNU General Public
License, among them x264, x265 and libimagequant. As a whole, it is therefore
distributed under the

    GNU General Public License, version 3 or (at your option) any later
    version (GPL-3.0-or-later), see GPL-3.0.txt.

The programs in crush/bin (flatc, peach, unifiedlog_iterator) are separate
programs that Crush starts; they are under their own licenses alone.

It comes WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.

Everything the build contains keeps its own license:
THIRD_PARTY_LICENSES.txt lists the packages and holds the license texts.
SOURCES.md links the source code of Crush and of every package.
"""

_RULE = "=" * 78


def _third_party_document(listed: list[Component]) -> str:
    lines = ["THIRD-PARTY LICENSES - Crush", "", "The packages and tools of this build:", ""]
    texts: dict[str, list[str]] = {}
    for component in listed:
        title = f"{component.name} {component.version}".strip()
        lines += [f"{title} - {component.license}", f"    {component.url}"]
        for file, text in component.texts:
            text = text.replace("\r\n", "\n").replace("\f", "\n").strip("\n")
            texts.setdefault(text, []).append(f"{title}: {file}")
    for text, titles in texts.items():
        lines += ["", _RULE, *titles, _RULE, "", text]
    nested = (LICENSES / "nested-libraries.txt").read_text(encoding="utf-8")
    return "\n".join([*lines, "", _RULE, nested])


# The builds of build.yml, for the markers in release-requirements.txt.
_PLATFORMS = [
    {"sys_platform": "linux", "platform_machine": "x86_64"},
    {"sys_platform": "linux", "platform_machine": "aarch64"},
    {"sys_platform": "win32", "platform_machine": "AMD64"},
    {"sys_platform": "darwin", "platform_machine": "arm64"},
    {"sys_platform": "darwin", "platform_machine": "x86_64"},
]


def _locked_versions(name: str) -> list[str]:
    """The versions of a package the builds install."""
    from packaging.requirements import Requirement

    python = {"python_version": "3.11", "python_full_version": "3.11.9"}
    versions = []
    lock = (ROOT / "release-requirements.txt").read_text(encoding="utf-8")
    for line in re.findall(r"^[A-Za-z][^\\\n]*==[^\\\n]*", lock, re.M):
        package = Requirement(line)
        if _normalized(package.name) == name and (
            package.marker is None
            or any(package.marker.evaluate({**python, **platform}) for platform in _PLATFORMS)
        ):
            versions.append(str(package.specifier).removeprefix("=="))
    return versions


def _crush_source() -> tuple[str, str]:
    """(tag or commit, its page) of the Crush being built."""
    ref = os.environ.get("GITHUB_SHA", "")
    if os.environ.get("GITHUB_REF_TYPE") == "tag":
        ref = os.environ["GITHUB_REF_NAME"]
    elif not ref:
        git = subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True)
        ref = git.stdout.strip() or "main"
    return ref, f"{REPOSITORY}/tree/{ref}"


def sources_document(manifest: dict[str, Any]) -> str:
    """SOURCES.md: one line per package or tool of the builds for all
    platforms, with its version and the link to its source."""
    ref, crush = _crush_source()
    rows = [("Crush", ref, crush, [])]
    rows += [(name, "in Crush", f"{crush}/{entry['path']}", []) for name, entry in manifest["code"].items()]
    rows += [(name, "in Crush", f"{crush}/crush/third_party/{name}", []) for name in manifest["third_party"]]

    def add(name: str, version: str, entry: dict[str, Any]) -> None:
        def link(template: str) -> str:
            series = ".".join(version.split(".")[:2])
            return template.replace("{version}", version).replace("{series}", series)

        source = entry.get("source", f"https://pypi.org/project/{name}/{{version}}/#files")
        rows.append((name, version, link(source), [link(url) for url in entry.get("contains", [])]))

    for name, entry in manifest["tools"].items():
        add(name, _pinned_version(entry), entry)
    running = ".".join(map(str, sys.version_info[:3]))
    for version in dict.fromkeys([running, manifest["python"]["installer"]]):
        add("Python", version, manifest["python"])
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    for name, entry in sorted(manifest["packages"].items()):
        # Pinned by commit in pyproject.toml, not in the lock.
        if commit := re.search(rf'"{name} @ git\+(\S+?)(?:\.git)?@(\w+)"', pyproject):
            rows.append((name, commit[2], f"{commit[1]}/tree/{commit[2]}", []))
            continue
        for version in _locked_versions(name):
            add(name, version, entry)

    lines = [
        "# Source code of the Crush builds", "",
        "Everything the release and nightly builds for Linux, Windows and macOS bundle directly, "
        "with the source of the exact version. For packages that contain other libraries, the "
        "last column links the upstream files that list them.", "",
        "| Name | Version | Source | Libraries inside |", "|---|---|---|---|",
    ]
    for name, version, source, contains in rows:
        inside = " · ".join(f"[{url.rstrip('/').rsplit('/', 1)[-1]}]({url})" for url in contains)
        lines.append(f"| {name} | {version} | <{source}> | {inside} |")
    lines += [
        "", "The Linux builds also hold system libraries of Ubuntu 24.04; their sources are at "
        "<https://packages.ubuntu.com/source/noble/>.", "",
    ]
    return "\n".join(lines)


def write_documents(sources: Iterable[str], out: Path, manifest: dict[str, Any] | None = None) -> None:
    """Check the packages the files *sources* of a build belong to and write
    its license documents to the folder *out*."""
    manifest = manifest if manifest is not None else load_manifest()
    listed = components(sources, manifest)
    for component in listed:
        if not component.texts:
            print(f"WARNING: {component.name} {component.version} ships no license text")
    about = [{k: getattr(c, k) for k in ("name", "version", "license", "url")} for c in listed]
    files = {
        "README.txt": _README,
        "LICENSE": (ROOT / "LICENSE").read_text(encoding="utf-8"),
        "GPL-3.0.txt": (LICENSES / "texts" / "GPL-3.0.txt").read_text(encoding="utf-8"),
        "THIRD_PARTY_LICENSES.txt": _third_party_document(listed),
        "SOURCES.md": sources_document(manifest),
        "components.json": json.dumps(about, indent=1, ensure_ascii=False) + "\n",
    }
    out.mkdir(parents=True, exist_ok=True)
    for name, text in files.items():
        (out / name).write_text(text, encoding="utf-8", newline="\n")
    print(f"Licenses: {len(listed)} packages and tools, written to {out}")
