# -*- mode: python ; coding: utf-8 -*-
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""PyInstaller build of Crush for every platform, used by build.yml and
nightly.yml:

    python -m PyInstaller --noconfirm --clean crush.spec

Needs the binaries of the scripts/download_*_binaries.py scripts and the
icon steps of the workflows (crush_icon_256.png / crush.icns / crush.ico).
The build stops when a package or tool it bundles has no license entry or a
license that doesn't fit the build's own (scripts/collect_licenses.py).
dist/licenses holds the license documents and SOURCES.md; the build contains
a copy.
scripts/smoke_test_frozen_build.py checks the result.
"""
import platform
import re
import sys
from pathlib import Path

from PyInstaller.utils.hooks import collect_all, collect_data_files

sys.path.insert(0, str(Path(SPECPATH, "scripts")))
from collect_licenses import LicenseError, write_documents

IS_WINDOWS = sys.platform == "win32"
IS_MACOS = sys.platform == "darwin"

# --- What goes in ----------------------------------------------------------

datas = [
    ("crush/data/formats.db", "data"),
    ("crush/i18n", "crush/i18n"),
    ("crush/resources/icons/crush_icon_128.svg", "crush/resources/icons"),
]
binaries = []
# protoc: PyInstaller sees neither the module its compiled part imports nor
# the google/protobuf/*.proto files schemas import.
hiddenimports = ["grpc_tools.grpc_version"]
datas += collect_data_files("grpc_tools")

# Not PySide6: collecting all of it bundles every Qt library (WebEngine,
# Designer, GPL-only modules, SQL drivers). PyInstaller's hooks take the
# modules Crush imports and their plugins.
for package in ("magic", "pillow_heif", "pillow_jxl", "av", "argon2"):
    pkg_datas, pkg_binaries, pkg_hidden = collect_all(package)
    datas += pkg_datas
    binaries += pkg_binaries
    hiddenimports += pkg_hidden

# The external tools of the platform (see crush/bin/*/README.md).
if IS_WINDOWS:
    tools = {
        "unifiedlog_iterator": "unifiedlog_iterator-x86_64-pc-windows-msvc.exe",
        "peach": "peach-windows.exe",
        "flatc": "flatc-windows-x86_64.exe",
    }
elif IS_MACOS:
    arch = "aarch64" if platform.machine() == "arm64" else "x86_64"
    tools = {
        "unifiedlog_iterator": f"unifiedlog_iterator-{arch}-apple-darwin",
        "peach": "peach-macos",
        "flatc": "flatc-macos",
    }
else:
    arch = platform.machine()  # x86_64 or aarch64
    tools = {
        "unifiedlog_iterator": f"unifiedlog_iterator-{arch}-unknown-linux-gnu",
        "peach": f"peach-linux-{arch}",
        "flatc": f"flatc-linux-{arch}",
    }
    datas.append(("crush_icon_256.png", "crush/resources/icons"))
for tool, filename in tools.items():
    datas.append((f"crush/bin/{tool}/{filename}", f"crush/bin/{tool}"))
    datas.append((f"crush/bin/{tool}/VERSION.txt", f"crush/bin/{tool}"))

# --- What stays out --------------------------------------------------------

excludes = [
    # Brings libreadline (GPL-3.0) on Linux; only interactive shells use it.
    "readline",
    # Build and test tools nothing uses at runtime. Not listed on purpose:
    # pycparser (pycryptodomex drives its libraries through cffi, which needs
    # it) and distutils (setuptools' alias for it breaks the analysis).
    "setuptools", "_distutils_hack", "pkg_resources", "wheel",
    "unittest", "pdb", "doctest",
]

# Qt's virtual keyboard is GPL-3.0 (or commercial). PyInstaller's hook adds
# its input plugin with all others, which pulls in the libraries. The other
# input plugins (IBus, Compose) stay.
_VIRTUAL_KEYBOARD = "virtualkeyboard"
# Only the virtual keyboard needs Qt Quick/QML on Windows and macOS. On Linux
# the FFmpeg media plugin links against them.
_QUICK = set()
if not sys.platform.startswith("linux"):
    for lib in ("Quick", "Qml", "QmlMeta", "QmlModels", "QmlWorkerScript"):
        _QUICK |= {f"qt6{lib}.dll".lower(), f"qt{lib}.framework".lower(), f"qt{lib}".lower()}


# QtPdf and its image format plugin (qpdf): the PDF viewer uses pypdfium2.
# The Universal C Runtime (ucrtbase, api-ms-win-*) is part of Windows 10 and
# later; PyInstaller copies it from the build machine.
# Qt's GStreamer plugin is only in the Linux aarch64 wheel and needs an
# installed GStreamer; Qt plays through its FFmpeg plugin everywhere.
_UNUSED = re.compile(r"(lib)?qt6?pdf|(lib)?qpdf\.|ucrtbase\.dll|api-ms-win-|libgst")


def _keep(entry):
    parts = entry[0].replace("\\", "/").lower().split("/")
    return not any(
        _VIRTUAL_KEYBOARD in part or part in _QUICK or _UNUSED.match(part) for part in parts
    )


# --- Build -----------------------------------------------------------------

a = Analysis(
    ["crush/__main__.py"],
    datas=datas,
    binaries=binaries,
    hiddenimports=hiddenimports,
    excludes=excludes,
)
# Before EXE/COLLECT/BUNDLE, so macOS signs the bundle without these files.
a.binaries = [entry for entry in a.binaries if _keep(entry)]
a.datas = [entry for entry in a.datas if _keep(entry)]

# --- Licenses --------------------------------------------------------------

licenses = Path(DISTPATH, "licenses")
try:
    write_documents(
        [
            source
            for _dest, source, kind in [*a.scripts, *a.pure, *a.binaries, *a.datas]
            # Symlinks point to entries of their own.
            if kind != "SYMLINK" and source
        ],
        licenses,
    )
except LicenseError as exc:
    raise SystemExit(f"crush.spec: {exc}") from None
a.datas += [(f"licenses/{file.name}", str(file), "DATA") for file in licenses.iterdir()]

pyz = PYZ(a.pure)

if IS_WINDOWS:
    exe = EXE(
        pyz, a.scripts, a.binaries, a.datas,
        name="crush", console=False, upx=True, icon="crush.ico",
    )
else:
    exe = EXE(
        pyz, a.scripts,
        exclude_binaries=True, name="crush", console=False, upx=True,
        icon="crush.icns" if IS_MACOS else None,
    )
    coll = COLLECT(exe, a.binaries, a.datas, name="crush", upx=True)
    if IS_MACOS:
        app = BUNDLE(coll, name="crush.app", icon="crush.icns", bundle_identifier=None)
