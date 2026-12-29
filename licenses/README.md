# Licenses of the builds

Crush's source code is licensed under Apache-2.0 ([LICENSE](../LICENSE)). The release and nightly builds contain libraries under the GPL (x264, x265, libimagequant and others) and are distributed as a whole under GPL-3.0-or-later.

| Path | Content |
|------|---------|
| `components.toml` | the packages and tools Crush bundles directly, with license and source |
| `texts/` | license texts the bundled packages don't ship themselves |
| `nested-libraries.txt` | texts of the libraries inside the packages, collected once; neither checked nor maintained |
| `peach-<version>.txt` | `THIRD-PARTY-LICENSES` of the bundled Peach, until a Peach release ships its own |
| `release-notes.md` | the license note in the release notes |

`crush.spec` runs `scripts/collect_licenses.py`, which writes the license documents and `SOURCES.md` of the build. The build stops when a package or tool

- has no entry in `components.toml`, or
- has a license that is not compatible with GPL-3.0.

**New package:** look up its license and add an entry; the header of `components.toml` explains the fields. If its wheels contain other libraries, look for GPL ones and link the upstream file that lists them in `contains`. A new version needs no change unless the package's license changes.

## Exception: Microsoft Visual C++ runtime

The Windows build ships `VCRUNTIME140*.dll` and `MSVCP140*.dll`, which come with Python and PySide6 and are needed to run them. They are under Microsoft's license for distributable code, which is not compatible with the GPL. The Universal C Runtime (`ucrtbase.dll`, `api-ms-win-*.dll`) is part of Windows 10 and later and is left out.
