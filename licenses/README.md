# Licenses of the builds

Crush's source code is licensed under Apache-2.0 ([LICENSE](../LICENSE)). The release and nightly builds contain libraries under the GPL (x264, x265, libimagequant and others) and are distributed as a whole under GPL-3.0-or-later.

| Path | Content |
|------|---------|
| `components.toml` | what the builds bundle, with licenses checked by hand |
| `texts/` | license texts the bundled packages don't ship themselves |
| `generated/` | texts of the Rust crates and of the third-party code in Qt, written by `scripts/gen_license_texts.py` |
| `peach-<version>.txt` | `THIRD-PARTY-LICENSES` of the bundled Peach version, copied from its repository |
| `unifiedlog_iterator.crates` | the Rust crates in unifiedlog_iterator |
| `release-notes.md` | the license note in the release notes |

`crush.spec` runs `scripts/collect_licenses.py`, which assigns every file of the build to a component and writes the `licenses` folder of the build. The build stops when

- a file belongs to no component,
- a package or tool has another version than the one `components.toml` was checked for,
- a component has no license text,
- a license is not compatible with GPL-3.0.

## When the build stops

**New package:** look up the license in its source, not only in the package metadata, and check which libraries its wheels contain (`*.libs`, `.dylibs`, DLLs, `sboms/` in the `.dist-info` folder, the build scripts for what is linked statically). Add `[packages.<name>]` and `[libraries.<id>]` entries.

**Other version of a package:** check what changed in what it bundles, then update `versions`, the libraries' versions and, for packages with Rust code and PySide6, run `python scripts/gen_license_texts.py` (needs the network and the packages of `release-requirements.txt`) and update the file names in `components.toml`.

**Peach:** copy `THIRD-PARTY-LICENSES` of the new version to `peach-<version>.txt`. **unifiedlog_iterator:** the project has no `Cargo.lock`; list the crates of the new version in `unifiedlog_iterator.crates` and run the generator.

**License not compatible with GPL-3.0:** the component can't be part of a build. An entry can carry an `exception` with the reason it is accepted anyway; the build prints it as a warning.
