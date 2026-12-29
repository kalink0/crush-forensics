# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Tests for scripts/collect_licenses.py and licenses/components.toml.

The script runs in the builds and stops them. Here its checks run on made-up
builds, and the manifest is compared with the versions pinned elsewhere, so
an update that needs a license review shows up before a build does.
"""
from __future__ import annotations

import importlib.util
import json
import re
import sys
import tomllib
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
MANIFEST = ROOT / "licenses" / "components.toml"

if not MANIFEST.is_file():
    pytest.skip("needs a source checkout", allow_module_level=True)


def _script(name: str) -> Any:
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module  # dataclasses look their module up
    spec.loader.exec_module(module)
    return module


collect = _script("collect_licenses")
manifest: dict[str, Any] = tomllib.loads(MANIFEST.read_text(encoding="utf-8"))

SITE = "/env/site-packages"
PYTHON = "/env/python"


def _package(name: str, version: str, *files: str, text: str = "Some license") -> dict[str, Any]:
    package = collect._Package(name, version, [("LICENSE", text)] if text else [])
    return {collect._path_key(f"{SITE}/{file}"): (package, file) for file in files}


def _collector(platform: str = "linux", packages: dict[str, Any] | None = None, **more: Any) -> Any:
    return collect.Collector(
        platform=platform, packages=packages or {}, python_prefix=PYTHON,
        python_version="3.11.9", **more,
    )


# --- license expressions ---


@pytest.mark.parametrize("expression", [
    "MIT", "GPL-3.0-or-later", "GPL-2.0-or-later", "LGPL-2.1-only",
    "FTL OR GPL-2.0-only", "GPL-2.0-only OR MIT",
    "(MIT OR Apache-2.0) AND Unicode-3.0",
    "GPL-2.0-or-later WITH Bootloader-exception",
    "Apache-2.0 WITH LLVM-exception OR GPL-2.0-only",
])
def test_compatible_license(expression: str) -> None:
    assert collect.gpl3_compatible(expression)


@pytest.mark.parametrize("expression", [
    "GPL-2.0-only", "BSD-4-Clause", "CC-BY-NC-4.0", "Proprietary",
    "MIT AND GPL-2.0-only", "(MIT OR GPL-2.0-only) AND BSD-4-Clause",
    "GPL-2.0-only WITH Linux-syscall-note", "GPL-2.0-or-later WITH Unknown-exception",
    "MIT WITH",
])
def test_incompatible_license(expression: str) -> None:
    assert not collect.gpl3_compatible(expression)


@pytest.mark.parametrize("expression", ["", "MIT OR", "(MIT", "MIT Apache-2.0", "AND MIT"])
def test_malformed_license(expression: str) -> None:
    with pytest.raises(ValueError):
        collect.gpl3_compatible(expression)


# --- what stops a build ---


def _errors(collector: Any) -> str:
    collector.components()
    return "\n".join(collector.errors)


def test_known_files_pass() -> None:
    collector = _collector(packages=_package("lxml", "6.2.1", "lxml/etree.cpython-311-x86_64-linux-gnu.so"))
    collector.assign("lxml/etree.cpython-311-x86_64-linux-gnu.so",
                     f"{SITE}/lxml/etree.cpython-311-x86_64-linux-gnu.so")
    collector.assign("python3.11/lib-dynload/_ssl.so", f"{PYTHON}/lib/python3.11/lib-dynload/_ssl.so")
    collector.assign("libpython3.11.so.1.0", f"{PYTHON}/lib/libpython3.11.so.1.0")
    # A module, though its name ends like a library's.
    collector.assign("ctypes.macholib.dylib", f"{PYTHON}/lib/python3.11/ctypes/macholib/dylib.py")
    names = {component.name for component in collector.components()}
    assert collector.errors == []
    assert {"lxml", "libxml2 (lxml)", "Python", "PyInstaller bootloader",
            "AppImage type 2 runtime", "iphone-dataprotection"} <= names


def test_unknown_file_is_reported() -> None:
    collector = _collector()
    collector.assign("libfoo.so.1", "/opt/foo/libfoo.so.1")
    assert "libfoo.so.1: belongs to no component" in _errors(collector)


def test_unknown_package_is_reported() -> None:
    collector = _collector(packages=_package("foo", "1.0", "foo/__init__.py"))
    collector.assign("foo", f"{SITE}/foo/__init__.py")
    assert "package foo is not in licenses/components.toml" in _errors(collector)


def test_new_library_in_a_known_package_is_reported() -> None:
    collector = _collector(packages=_package(
        "av", "18.1.1", "av.libs/libx264-3d1f6fe9.so.165", "av.libs/libfdk-aac-1234.so.2"
    ))
    collector.assign("libx264-3d1f6fe9.so.165", f"{SITE}/av.libs/libx264-3d1f6fe9.so.165")
    collector.assign("libfdk-aac-1234.so.2", f"{SITE}/av.libs/libfdk-aac-1234.so.2")
    errors = _errors(collector)
    assert "libfdk-aac-1234.so.2: library of package av matches no entry" in errors
    assert "x264" not in errors


def test_other_package_version_is_reported() -> None:
    collector = _collector(packages=_package("av", "99.0", "av/__init__.py"))
    collector.assign("av", f"{SITE}/av/__init__.py")
    assert "package av 99.0: licenses/components.toml was checked for 18.1.1" in _errors(collector)


def test_missing_license_text_is_reported() -> None:
    collector = _collector(packages=_package("toposort", "1.10", "toposort.py", text=""))
    collector.assign("toposort", f"{SITE}/toposort.py")
    assert "toposort 1.10: no license text" in _errors(collector)


def test_incompatible_license_is_reported() -> None:
    changed = tomllib.loads(MANIFEST.read_text(encoding="utf-8"))
    changed["packages"]["toposort"]["license"] = "GPL-2.0-only"
    collector = _collector(packages=_package("toposort", "1.10", "toposort.py"), manifest=changed)
    collector.assign("toposort", f"{SITE}/toposort.py")
    assert "toposort 1.10: GPL-2.0-only is not compatible with GPL-3.0" in _errors(collector)


def test_other_python_version_is_reported_where_its_libraries_ship() -> None:
    def errors(platform: str) -> str:
        return _errors(collect.Collector(
            platform=platform, packages={}, python_prefix=PYTHON, python_version="3.11.15"
        ))

    assert "Python 3.11.15" in errors("win32")
    assert errors("linux") == ""


def test_ubuntu_libraries() -> None:
    known = collect._DebianFile("libx11-6", "libx11", "2:1.8.7", "Copyright, see /usr/share/common-licenses/GPL-2")
    unknown = collect._DebianFile("libfoo1", "foo", "1.0", "Copyright")
    collector = _collector(
        debian_file=lambda path: known if "X11" in path else unknown if "foo" in path else None
    )
    collector.assign("libX11.so.6", "/usr/lib/x86_64-linux-gnu/libX11.so.6")
    collector.assign("libfoo.so.1", "/usr/lib/x86_64-linux-gnu/libfoo.so.1")
    collector.assign("libbar.so.1", "/usr/lib/x86_64-linux-gnu/libbar.so.1")
    component = next(c for c in collector.components() if c.name == "libx11 (Ubuntu)")
    assert component.version == "2:1.8.7"
    assert [title for title, _text in component.texts] == ["libx11-6: copyright", "GPL-2.0.txt"]
    assert len(collector.errors) == 2
    assert "Ubuntu source package foo" in collector.errors[0]
    assert "belongs to no Ubuntu package" in collector.errors[1]


def test_microsoft_runtime_is_an_open_exception() -> None:
    collector = _collector("win32", _package("pyside6", "6.10.3", "PySide6/MSVCP140.dll"))
    collector.assign("PySide6\\MSVCP140.dll", f"{SITE}/PySide6/MSVCP140.dll")
    collector.assign("api-ms-win-crt-heap-l1-1-0.dll", "C:/Windows/System32/api-ms-win-crt-heap-l1-1-0.dll")
    found = [c for c in collector.components() if c.exception]
    assert [c.name for c in found] == ["Microsoft Visual C++ and Universal C runtime"]
    assert collector.errors == []


def test_libraries_are_listed_for_their_platform_only() -> None:
    names = {}
    for platform in ("linux", "win32", "darwin"):
        collector = _collector(platform, _package("av", "18.1.1", "av/__init__.py"))
        collector.assign("av", f"{SITE}/av/__init__.py")
        names[platform] = {c.name for c in collector.components()}
        assert collector.errors == []
    assert "GnuTLS (av)" in names["linux"] - names["win32"] - names["darwin"]
    assert "winpthreads (MinGW-w64)" in names["win32"] - names["linux"] - names["darwin"]
    assert "AppImage type 2 runtime" in names["linux"] - names["win32"] - names["darwin"]
    assert "x264 (av)" in names["linux"] & names["win32"] & names["darwin"]


# --- documents ---


def test_documents(tmp_path: Path) -> None:
    out = tmp_path / "licenses"
    collect.write_documents(
        [("toposort", f"{SITE}/toposort.py")], out, platform="linux",
        packages=_package("toposort", "1.10", "toposort.py", text="The toposort license"),
        python_prefix=PYTHON, python_version="3.11.9",
    )
    assert {file.name for file in out.iterdir()} == {
        "README.txt", "LICENSE", "GPL-3.0.txt", "THIRD_PARTY_LICENSES.txt", "components.json",
    }
    assert "GNU GENERAL PUBLIC LICENSE" in (out / "GPL-3.0.txt").read_text(encoding="utf-8")
    lines = (out / "THIRD_PARTY_LICENSES.txt").read_text(encoding="utf-8").split("\n")
    assert "toposort 1.10 - Apache-2.0" in lines
    components = json.loads((out / "components.json").read_text(encoding="utf-8"))
    (toposort,) = [c for c in components if c["name"] == "toposort"]
    ((title, first, end),) = toposort["texts"]
    assert (title, lines[first:end]) == ("LICENSE", ["The toposort license"])


def test_failed_check_writes_nothing(tmp_path: Path) -> None:
    out = tmp_path / "licenses"
    with pytest.raises(collect.LicenseError, match="1 license problems"):
        collect.write_documents([("x.so", "/opt/x.so")], out, platform="linux", packages={},
                                python_prefix=PYTHON, python_version="3.11.9")
    assert not out.exists()


# --- the manifest ---


def _tables() -> list[tuple[str, dict[str, Any]]]:
    tables = [("python", manifest["python"])]
    for section in ("crush", "tools", "build", "libraries", "packages", "third_party"):
        tables += [(f"{section}.{name}", entry) for name, entry in manifest[section].items()]
    return tables


@pytest.mark.parametrize(("name", "entry"), _tables(), ids=[name for name, _ in _tables()])
def test_manifest_entry(name: str, entry: dict[str, Any]) -> None:
    assert collect.gpl3_compatible(entry["license"]) or entry.get("exception")
    for file in [*entry.get("texts", []), *([entry["listing"]] if "listing" in entry else [])]:
        text = collect.Collector._text_path(file).read_text(encoding="utf-8")
        assert len(text) > 200, file
        assert "404: Not Found" not in text[:200] and "<html" not in text[:300].lower(), file
    if "listing" in entry:
        path = collect.Collector._text_path(entry["listing"])
        listed = collect._listing(path.read_text(encoding="utf-8"))
        assert len(listed) >= 10
        assert [c for c in listed if not collect.gpl3_compatible(c[2], entry.get("accept", {}))] == []
    includes = [*entry.get("includes", [])]
    for special in entry.get("by_version", {}).values():
        includes += special["includes"]
    assert set(includes) <= set(manifest["libraries"])
    if name.startswith("packages.") and includes:
        assert entry["versions"], "a package that includes libraries needs the versions checked"


def test_debian_licenses() -> None:
    assert [n for n, lic in manifest["debian"].items() if not collect.gpl3_compatible(lic)] == []


def test_every_library_and_text_is_used() -> None:
    used = set(manifest["python"]["includes"]) | set(manifest["system"]["includes"])
    for entry in manifest["packages"].values():
        used |= set(entry.get("includes", []))
        for special in entry.get("by_version", {}).values():
            used |= set(special["includes"])
    assert set(manifest["libraries"]) - used == set()

    texts = {Path(file).name for _name, entry in _tables() for file in entry.get("texts", [])}
    # Named by the copyright files of the Ubuntu packages.
    texts |= {"GPL-2.0.txt", "GPL-3.0.txt", "LGPL-2.0.txt", "LGPL-2.1.txt", "LGPL-3.0.txt",
              "Apache-2.0.txt", "CC0-1.0.txt", "MPL-2.0.txt"}
    files = {f.name for folder in ("texts", "generated") for f in (ROOT / "licenses" / folder).iterdir()}
    assert files - texts == set()


# --- versions pinned elsewhere ---

_ENVIRONMENTS = [
    {"sys_platform": "linux", "platform_machine": "x86_64"},
    {"sys_platform": "linux", "platform_machine": "aarch64"},
    {"sys_platform": "win32", "platform_machine": "AMD64"},
    {"sys_platform": "darwin", "platform_machine": "arm64"},
    {"sys_platform": "darwin", "platform_machine": "x86_64"},
]


def test_package_versions_match_the_release_lock() -> None:
    from packaging.requirements import Requirement

    lock = (ROOT / "release-requirements.txt").read_text(encoding="utf-8")
    wrong = []
    for line in re.findall(r"^[A-Za-z][^\\\n]*==[^\\\n]*", lock, re.M):
        requirement = Requirement(line)
        version = str(requirement.specifier).removeprefix("==")
        entry = manifest["packages"].get(collect._normalized(requirement.name), {})
        used = requirement.marker is None or any(
            requirement.marker.evaluate({**env, "python_full_version": "3.11.9",
                                         "platform_python_implementation": "CPython",
                                         "implementation_name": "cpython"})
            for env in _ENVIRONMENTS
        )
        if used and "versions" in entry and version not in entry["versions"]:
            wrong.append(f"{requirement.name} {version}")
    assert wrong == [], "review the licenses of these versions, see licenses/README.md"


def test_tool_versions_match_the_downloads() -> None:
    for name, script in [("flatc", "download_flatc_binaries"), ("peach", "download_peach_binaries"),
                         ("unifiedlog_iterator", "download_unifiedlog_binaries")]:
        text = (ROOT / "scripts" / f"{script}.py").read_text(encoding="utf-8")
        assert re.search(rf"\"v?{re.escape(manifest['tools'][name]['version'])}\"", text), name


def test_appimage_runtime_version() -> None:
    text = (ROOT / "scripts" / "package_appimage.py").read_text(encoding="utf-8")
    assert f'RUNTIME_VERSION = "{manifest["build"]["appimage-runtime"]["version"]}"' in text
