# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Write the license documents of a build, or stop the build.

crush.spec calls write_documents() with everything PyInstaller is about to
bundle. Each file is assigned to a component of licenses/components.toml. The
build fails when

- a file belongs to no component,
- a package's version is not the one the manifest was checked against,
- a component has no license text, or
- a license is not compatible with GPL-3.0, the license of the builds.

The result is the folder `licenses` of the build:

    README.txt                 what is licensed how
    LICENSE                    Crush's own license (Apache-2.0)
    GPL-3.0.txt                the license of the build as a whole
    THIRD_PARTY_LICENSES.txt   all components, then all license texts
    components.json            the same list for the About dialog
"""
from __future__ import annotations

import fnmatch
import importlib.metadata
import json
import os
import re
import subprocess
import sys
import tomllib
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
LICENSES = ROOT / "licenses"

_RULE = "=" * 78
_THIN = "-" * 78

# --- License expressions ---------------------------------------------------

# SPDX identifiers whose code may be part of a GPL-3.0-or-later work: the
# FSF's list (https://www.gnu.org/licenses/license-list.html) and permissive
# licenses that only ask for their notice. Read a license before adding it.
GPL3_COMPATIBLE = frozenset("""
    0BSD Apache-2.0 blessing BSD-1-Clause BSD-2-Clause BSD-2-Clause-Patent
    BSD-3-Clause BSD-3-Clause-Clear BSD-Source-Code BSL-1.0 bzip2-1.0.6
    CC-BY-4.0 CC0-1.0 CDLA-Permissive-2.0 FTL GPL-2.0-or-later GPL-3.0-only
    GPL-3.0-or-later HPND HPND-sell-variant ICU IJG Imlib2 ISC
    LGPL-2.0-or-later LGPL-2.1-only LGPL-2.1-or-later LGPL-3.0-only
    LGPL-3.0-or-later Libpng libpng-2.0 libtiff MIT MIT-0 MIT-CMU
    MIT-Modern-Variant MIT-open-group MPL-2.0 NCSA PSF-2.0 Unicode-3.0
    Unlicense X11 X11-distribute-modifications-variant Zlib
    zlib-acknowledgement
    LicenseRef-BSD-3-Clause-with-PCRE2-Binary-Like-Packages-Exception
    LicenseRef-ICC-License LicenseRef-Lcs-Telegraphics
    LicenseRef-Public-Domain LicenseRef-SHA1-Public-Domain
""".split())

# An exception only adds permissions; these are the ones in use.
_EXCEPTIONS = frozenset({
    "Bootloader-exception", "GCC-exception-3.1", "LLVM-exception",
})


def gpl3_compatible(expression: str, also: Iterable[str] = ()) -> bool:
    """Whether a work under the SPDX *expression* may be part of a
    GPL-3.0-or-later work; the licenses *also* count as compatible.
    ValueError when it is not an expression."""
    accepted = GPL3_COMPATIBLE.union(also)
    tokens = re.findall(r"[()]|[^\s()]+", expression)

    def alternatives() -> bool:
        result = combination()
        while tokens[:1] == ["OR"]:
            tokens.pop(0)
            result = combination() or result
        return result

    def combination() -> bool:
        result = single()
        while tokens[:1] == ["AND"]:
            tokens.pop(0)
            result = single() and result
        return result

    def single() -> bool:
        token = tokens.pop(0) if tokens else ""
        if token == "(":
            result = alternatives()
            if tokens[:1] != [")"]:
                raise ValueError(expression)
            tokens.pop(0)
            return result
        if token in ("", ")", "AND", "OR", "WITH"):
            raise ValueError(expression)
        result = token in accepted
        if tokens[:1] == ["WITH"]:
            tokens.pop(0)
            result = (tokens.pop(0) if tokens else "") in _EXCEPTIONS and result
        return result

    result = alternatives()
    if tokens:
        raise ValueError(expression)
    return result


# --- Components ------------------------------------------------------------


@dataclass
class Component:
    name: str
    version: str
    license: str
    url: str
    # (title, text) of each license document
    texts: list[tuple[str, str]]
    copyright: str = ""
    part_of: str = ""
    exception: str = ""
    accept: tuple[str, ...] = ()


@dataclass
class _Package:
    """An installed Python package, as far as the collector needs it."""

    name: str
    version: str
    license_files: list[tuple[str, str]] = field(default_factory=list)


@dataclass
class _DebianFile:
    package: str
    source: str
    version: str
    copyright: str


class LicenseError(Exception):
    """The build must not go out; the message lists every reason."""


def _normalized(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _clean(text: str) -> str:
    text = text.replace("\r\n", "\n").replace("\f", "\n")
    return "\n".join(line.rstrip() for line in text.split("\n")).strip("\n")


def _path_key(path: str | Path) -> str:
    # Python.org's macOS installation is reached through several symlinks.
    return os.path.normcase(os.path.realpath(path))


# A module Python imports, as opposed to a library it is linked against.
_EXTENSION_MODULE = re.compile(r"\.(pyd|abi3\.so|abi3t\.so|cpython-\d+t?(-[\w-]+)?\.so)$", re.I)
_LIBRARY = re.compile(r"\.(dll|dylib|so(\.\d+)*)$|\.framework/(Versions/[^/]+/)?[^/.]+$", re.I)
_LICENSE_FILE = re.compile(r"(licen[cs]e|copying|copyright|notice)", re.I)


def _installed_packages() -> dict[str, tuple[_Package, str]]:
    """{path: (package, path below site-packages)} of all installed files."""
    owners = {}
    for dist in importlib.metadata.distributions():
        package = _Package(dist.metadata["Name"], dist.version)
        for file in dist.files or []:
            path = Path(str(dist.locate_file(file)))
            relative = PurePosixPath(str(file).replace("\\", "/"))
            owners[_path_key(path)] = (package, str(relative))
            if ".dist-info" in relative.parts[0] and relative.suffix not in (".py", ".pyc") and (
                _LICENSE_FILE.search("/".join(relative.parts[1:]))
            ) and path.is_file():
                text = path.read_text(encoding="utf-8", errors="replace")
                package.license_files.append((relative.name, _clean(text)))
    return owners


def _debian_file(path: str) -> _DebianFile | None:
    """The Ubuntu package that installed *path*, from dpkg's database."""
    real = os.path.realpath(path)
    # Packages can name /lib/…, which is /usr/lib/… since the /usr merge.
    for candidate in (real, path, real.removeprefix("/usr")):
        found = subprocess.run(["dpkg", "-S", candidate], capture_output=True, text=True)
        if found.returncode == 0:
            package = found.stdout.splitlines()[0].rsplit(": ", 1)[0].split(",")[0]
            break
    else:
        return None
    info = subprocess.run(
        ["dpkg-query", "-W", "-f", "${source:Package}\n${source:Version}\n", package],
        capture_output=True, text=True, check=True,
    ).stdout.split("\n")
    name = package.split(":")[0]
    file = Path("/usr/share/doc") / name / "copyright"
    text = file.read_text(encoding="utf-8", errors="replace") if file.is_file() else ""
    return _DebianFile(name, info[0], info[1], _clean(text))


def _listing(text: str) -> list[tuple[str, str, str, str]]:
    """(name, version, license, url) of each component in the overview of
    a generated text or of Peach's THIRD-PARTY-LICENSES."""
    if "RUST CRATES: OVERVIEW" in text:
        overview = text.split("RUST CRATES: OVERVIEW", 1)[1].split(_RULE)[1]
    else:
        overview = text.split("\n" + _THIN, 1)[0]
    # name version - license
    #     url
    return re.findall(
        r"^(\S.*?)(?: (v?\d\S*))? - ((?:(?! - ).)+)(?:\n {4}(\S+))?$", overview, re.M
    )


class Collector:
    """Assigns the files of a build to components.

    The keyword arguments replace what is read from the running machine; the
    tests use them to check builds for other platforms.
    """

    def __init__(
        self,
        *,
        platform: str = sys.platform,
        manifest: dict[str, Any] | None = None,
        root: Path = ROOT,
        python_prefix: str = sys.base_prefix,
        python_version: str = ".".join(map(str, sys.version_info[:3])),
        packages: dict[str, tuple[_Package, str]] | None = None,
        debian_file: Callable[[str], _DebianFile | None] = _debian_file,
    ) -> None:
        self.platform = platform
        self.manifest = manifest if manifest is not None else tomllib.loads(
            (LICENSES / "components.toml").read_text(encoding="utf-8")
        )
        self.root = root
        self.python_prefix = _path_key(python_prefix)
        self.python_version = python_version
        self.packages = packages if packages is not None else _installed_packages()
        self.debian_file = debian_file
        self.errors: list[str] = []
        # Component key -> where it was found; filled by assign().
        self._found_packages: dict[str, _Package] = {}
        self._found_system: set[str] = set()
        self._found_debian: dict[str, _DebianFile] = {}
        self._found_third_party: set[str] = set()
        self._found_tools: set[str] = set()

    # --- files ---

    def assign(self, dest: str, source: str) -> None:
        """Assign one file of the build: *source*, bundled as *dest*."""
        error = self._assign(dest.replace("\\", "/"), source)
        if error:
            self.errors.append(f"{dest}: {error} (from {source})")

    def _assign(self, dest: str, source: str) -> str:
        key = _path_key(source)
        # Microsoft's runtime comes from many places, packages among them.
        for library in self._libraries(self.manifest["system"]["includes"]):
            if self._matches(library, dest):
                self._found_system.add(library)
                return ""
        if owner := self.packages.get(key):
            return self._assign_package(*owner)
        root = _path_key(self.root)
        if key.startswith(root + os.sep) and "site-packages" not in key:
            return self._assign_own(key[len(root) + 1:].replace("\\", "/"))
        if self.platform == "linux" and source.startswith(("/usr/", "/lib")):
            return self._assign_debian(source)
        if key.startswith(self.python_prefix + os.sep):
            return self._assign_python(key.replace("\\", "/"))
        return "belongs to no component of licenses/components.toml"

    def _assign_own(self, path: str) -> str:
        parts = path.split("/")
        if parts[:2] == ["crush", "third_party"] and len(parts) > 3:
            if parts[2] not in self.manifest["third_party"]:
                return "not in [third_party] of licenses/components.toml"
            self._found_third_party.add(parts[2])
        elif parts[:2] == ["crush", "bin"] and len(parts) > 3:
            if parts[2] not in self.manifest["tools"]:
                return "not in [tools] of licenses/components.toml"
            self._found_tools.add(parts[2])
        return ""

    def _assign_package(self, package: _Package, path: str) -> str:
        name = _normalized(package.name)
        if name == "crush":  # Crush itself, installed
            return self._assign_own(path)
        entry = self.manifest["packages"].get(name)
        if entry is None:
            return f"package {package.name} is not in licenses/components.toml"
        self._found_packages[name] = package
        if not _LIBRARY.search(path) or _EXTENSION_MODULE.search(path):
            return ""
        libraries = self._libraries(self._includes(entry, package.version))
        if self._matches_any(entry.get("files", []), path) or any(
            self._matches(library, path) for library in libraries
        ):
            return ""
        return f"library of package {package.name} matches no entry in licenses/components.toml"

    def _assign_python(self, path: str) -> str:
        name = path.rsplit("/", 1)[-1].lower()
        if (
            not _LIBRARY.search(path) or _EXTENSION_MODULE.search(path)
            or "lib-dynload" in path or re.match(r"(lib)?python(3[\d.]*t?\..*)?$", name)
        ):
            return ""
        if any(self._matches(library, path)
               for library in self._libraries(self.manifest["python"]["includes"])):
            return ""
        return "library of the Python installation matches no entry in licenses/components.toml"

    def _assign_debian(self, source: str) -> str:
        file = self.debian_file(source)
        if file is None:
            return "belongs to no Ubuntu package; builds need the Ubuntu of build.yml"
        if file.source not in self.manifest["debian"]:
            return f"Ubuntu source package {file.source} is not in licenses/components.toml"
        self._found_debian.setdefault(file.source, file)
        return ""

    def _libraries(self, includes: Iterable[str]) -> list[str]:
        """Those of *includes* the builds for this platform hold."""
        return [
            name for name in includes
            if self.platform in self.manifest["libraries"][name].get("platforms", [self.platform])
        ]

    @staticmethod
    def _includes(entry: dict[str, Any], version: str) -> list[str]:
        special = entry.get("by_version", {}).get(version, {})
        includes: list[str] = special.get("includes", entry.get("includes", []))
        return includes

    def _matches(self, library: str, path: str) -> bool:
        return self._matches_any(self.manifest["libraries"][library].get("files", []), path)

    @staticmethod
    def _matches_any(patterns: Iterable[str], path: str) -> bool:
        name = path.rsplit("/", 1)[-1]
        return any(
            fnmatch.fnmatchcase((path if "/" in pattern else name).lower(), pattern.lower())
            for pattern in patterns
        )

    # --- components ---

    def _component(
        self, name: str, version: str, entry: dict[str, Any],
        texts: list[tuple[str, str]] | None = None, part_of: str = "",
    ) -> list[Component]:
        """The component of a manifest *entry*, with those of its listing."""
        found = list(texts or [])
        for file in entry.get("texts", []):
            path = self._text_path(file)
            if path.is_file():
                found.append((path.name, _clean(path.read_text(encoding="utf-8"))))
            else:
                self.errors.append(f"{name}: license text {file} is missing")
        component = Component(
            entry.get("name", name), entry.get("version", version), entry["license"],
            entry.get("url", ""), found, entry.get("copyright", ""), part_of,
            entry.get("exception", ""),
        )
        result = [component]
        if "listing" in entry and (path := self._text_path(entry["listing"])).is_file():
            text = _clean(path.read_text(encoding="utf-8"))
            listed = _listing(text)
            if not listed:
                self.errors.append(f"{name}: no components listed in {entry['listing']}")
            result += [
                Component(part, part_version, expression, url, [(path.name, text)],
                          part_of=component.name, accept=tuple(entry.get("accept", {})))
                for part, part_version, expression, url in listed
            ]
        return result

    @staticmethod
    def _text_path(file: str) -> Path:
        # Like the paths in components.toml: the plain names are in texts/.
        if file.startswith("generated/"):
            return LICENSES / file
        return (LICENSES / "texts" / file).resolve()

    def _package_components(self, name: str, package: _Package) -> list[Component]:
        entry = self.manifest["packages"][name]
        versions = entry.get("versions")
        if versions and package.version not in versions:
            self.errors.append(
                f"package {name} {package.version}: licenses/components.toml was checked for "
                f"{', '.join(versions)}; check what the new version bundles and update it"
            )
        own = [] if "texts" in entry else list(package.license_files)
        result = self._component(package.name, package.version, entry, own)
        for library in self._libraries(self._includes(entry, package.version)):
            part = self.manifest["libraries"][library]
            texts = []
            if phrase := part.get("text_in_package"):
                texts = [t for t in package.license_files if phrase.lower() in t[1].lower()]
                if not texts:
                    self.errors.append(f"{part['name']}: \"{phrase}\" is in no license file of {name}")
            result += self._component(library, "", part, texts, part_of=package.name)
        return result

    def components(self) -> list[Component]:
        """Every component of the build. Collects errors on the way."""
        manifest = self.manifest
        result = []
        for name, entry in manifest["crush"].items():
            result += self._component(name, "", entry, part_of="Crush")
        for name in sorted(self._found_third_party):
            file = ROOT / "crush" / "third_party" / name / "LICENSE"
            texts = [("LICENSE", _clean(file.read_text(encoding="utf-8")))] if file.is_file() else []
            result += self._component(name, "", manifest["third_party"][name], texts)
        for name in sorted(self._found_tools):
            entry = manifest["tools"][name]
            version = (self.root / "crush" / "bin" / name / "VERSION.txt").read_text().strip()
            if version.lstrip("v") != entry["version"]:
                self.errors.append(
                    f"{name} {version}: licenses/components.toml was checked for {entry['version']}"
                )
            result += self._component(name, "", entry)

        python = manifest["python"]
        versions = python["versions"].get(self.platform)
        if versions and self.python_version not in versions:
            self.errors.append(
                f"Python {self.python_version}: licenses/components.toml was checked for "
                f"{', '.join(versions)}; update the libraries its installer brings"
            )
        result += self._component("Python", self.python_version, python)
        for library in self._libraries(python["includes"]):
            result += self._component(library, "", manifest["libraries"][library], part_of="Python")

        for name, package in sorted(self._found_packages.items()):
            result += self._package_components(name, package)
        for library in sorted(self._found_system):
            result += self._component(library, "", manifest["libraries"][library])
        for source, file in sorted(self._found_debian.items()):
            result += self._debian_component(source, file)

        installed = {_normalized(p.name): p.version for p, _path in self.packages.values()}
        for name, entry in manifest["build"].items():
            if self.platform in entry.get("platforms", [self.platform]):
                version = installed.get(entry.get("package", ""), "")
                result += self._component(name, version, entry)
        return self._checked(result)

    def _debian_component(self, source: str, file: _DebianFile) -> list[Component]:
        texts = [(f"{file.package}: copyright", file.copyright)] if file.copyright else []
        # Debian's files name the common licenses by their path only.
        for name in sorted(set(re.findall(r"/usr/share/common-licenses/([A-Za-z]+-[\d.]*\d)", file.copyright))):
            text = LICENSES / "texts" / f"{_COMMON_LICENSES.get(name, name)}.txt"
            if text.is_file():
                texts.append((text.name, _clean(text.read_text(encoding="utf-8"))))
        entry = {
            "name": f"{source} (Ubuntu)", "license": self.manifest["debian"][source],
            "url": f"https://packages.ubuntu.com/source/noble/{source}",
        }
        return self._component(source, file.version, entry, texts)

    def _checked(self, components: list[Component]) -> list[Component]:
        # Several packages can bring the same component (the PySide6 wheels).
        unique: dict[tuple[str, str, str], Component] = {}
        for component in components:
            title = f"{component.name} {component.version}".strip()
            key = (component.name, component.version, component.license)
            if key in unique:
                continue
            unique[key] = component
            if not any(text for _title, text in component.texts):
                self.errors.append(f"{title}: no license text")
            try:
                compatible = gpl3_compatible(component.license, component.accept)
            except ValueError:
                self.errors.append(f"{title}: \"{component.license}\" is no license expression")
                continue
            if not compatible and not component.exception:
                self.errors.append(f"{title}: {component.license} is not compatible with GPL-3.0")
        return list(unique.values())


# Names in /usr/share/common-licenses -> licenses/texts.
_COMMON_LICENSES = {"GPL-2": "GPL-2.0", "GPL-3": "GPL-3.0", "LGPL-2": "LGPL-2.0", "LGPL-3": "LGPL-3.0"}

# --- Documents -------------------------------------------------------------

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
THIRD_PARTY_LICENSES.txt lists the components and holds their license texts.
Crush shows the same under Help > About Crush > Licenses.

Source code of Crush: https://github.com/kalink0/crush-forensics
"""


def _third_party_document(components: list[Component]) -> tuple[str, list[dict[str, Any]]]:
    """THIRD_PARTY_LICENSES.txt and the component list for the About dialog.
    The list refers to the texts by their lines in the document."""
    lines = [
        "THIRD-PARTY LICENSES - Crush", "",
        "The components of this build and their licenses. Written by",
        "scripts/collect_licenses.py from the files the build bundles.", "",
        _RULE, "COMPONENTS", _RULE, "",
    ]
    users: dict[str, list[str]] = {}
    titles: dict[str, str] = {}
    for component in components:
        title = f"{component.name} {component.version}".strip()
        lines.append(f"{title} - {component.license}")
        details = [
            f"part of {component.part_of}" if component.part_of else "", component.url,
            *component.copyright.splitlines(),
            f"Note: {component.exception}" if component.exception else "",
        ]
        lines += [f"    {detail}" for detail in details if detail]
        for text_title, text in component.texts:
            titles.setdefault(text, text_title)
            users.setdefault(text, []).append(title)
    lines += ["", _RULE, "LICENSE TEXTS", _RULE]
    where: dict[str, tuple[int, int]] = {}
    for text, used_by in users.items():
        lines += ["", _THIN, f"{titles[text]}, used by:"]
        lines += [f"  {title}" for title in dict.fromkeys(used_by)]
        lines += [_THIN, ""]
        body = text.split("\n")
        where[text] = (len(lines), len(lines) + len(body))
        lines += body
    listed = [
        {
            "name": c.name, "version": c.version, "license": c.license, "url": c.url,
            "part_of": c.part_of, "copyright": c.copyright,
            "texts": [[title, *where[text]] for title, text in c.texts],
        }
        for c in components
    ]
    return "\n".join(lines) + "\n", listed


def write_documents(entries: Iterable[tuple[str, str]], out: Path, **options: Any) -> list[Component]:
    """Check the *entries* (bundled path, source file) of a build and write
    its license documents to the folder *out*. LicenseError when a check
    fails."""
    collector = Collector(**options)
    for dest, source in entries:
        collector.assign(dest, source)
    components = collector.components()
    if collector.errors:
        raise LicenseError(
            f"{len(collector.errors)} license problems, see licenses/README.md:\n  "
            + "\n  ".join(collector.errors)
        )
    for component in components:
        if component.exception:
            print(f"WARNING: {component.name} is {component.exception}")
    document, listed = _third_party_document(components)
    out.mkdir(parents=True, exist_ok=True)
    files = {
        "README.txt": _README,
        "LICENSE": (ROOT / "LICENSE").read_text(encoding="utf-8"),
        "GPL-3.0.txt": (LICENSES / "texts" / "GPL-3.0.txt").read_text(encoding="utf-8"),
        "THIRD_PARTY_LICENSES.txt": document,
        "components.json": json.dumps(listed, indent=1, ensure_ascii=False) + "\n",
    }
    for name, text in files.items():
        (out / name).write_text(text, encoding="utf-8", newline="\n")
    print(f"Licenses: {len(components)} components written to {out}")
    return components
