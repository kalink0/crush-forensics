# Contributing to Crush

Thanks for your interest in contributing. This document covers how to set up a development environment, run the test suite, and submit changes.

## Development setup

```bash
git clone https://github.com/kalink0/crush-forensics.git
cd crush-forensics
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
python scripts/download_unifiedlog_binaries.py
python scripts/download_peach_binaries.py
python scripts/download_flatc_binaries.py
```

System dependencies (Qt, libmagic, GStreamer) are listed in the [README](README.md#development-setup).

## Running the checks

```bash
python -m pytest -q          # tests
python -m ruff check .       # linting
python -m mypy crush         # type checking
```

CI runs all three on every push. A pull request should pass all three before review.

## Tests

Every change to a parser or core logic comes with tests. A test whose input is a file reads a committed fixture in `crush/tests/fixtures/`; no test creates its input at runtime (no `sqlite3` writes, no byte builders such as `struct.pack`). Next to each fixture, a README or the script that made it says how it was made (tool and version, statements or spec construction), so its expected values can be traced. Expected values come from that known content or another tool, never from the code under test. Tests that build widgets check behaviour (what is shown, copied, exported or marked), not layout.

A parser can also be checked against real-world files kept outside this repository. These tests are optional and don't run in CI; see [Real-world corpus tests](crush/docs/developer-guide.md#real-world-corpus-tests).

## Builds

**Stable releases** are tagged and built manually via `build.yml`.

**Nightly builds** run automatically at 02:00 UTC via `nightly.yml` and produce pre-release artifacts for Linux, Windows and MacOS. The `__build__` field in `crush/__init__.py` is stamped by CI with the date and short commit SHA (e.g. `20260425-nightly-a3f9c12`); this string appears in **Help → About**. The field is empty in source checkouts — that is intentional.

Both build with [`crush.spec`](crush.spec), which says what goes into a build and what stays out. `scripts/smoke_test_frozen_build.py` runs the build's own self-test (`crush/self_test.py`); it fails when a feature doesn't load or a file that must not ship is inside.

### Licenses of the builds

The source code is Apache-2.0; the release and nightly builds are distributed under GPL-3.0-or-later, because they contain GPL libraries. Every package or tool the builds bundle directly needs an entry in [`licenses/components.toml`](licenses/components.toml); the build stops when one is missing or its license doesn't fit GPL-3.0. Details: [licenses/README.md](licenses/README.md).

## Adding a parser or viewer

To add support for a new file format, see the [Developer Guide](crush/docs/developer-guide.md).
It covers the full parser and viewer architecture, step-by-step implementation, the `VFS` API,
the `ParseResult` contract, registration, and a checklist of every file you need to touch.
A new format's decoder goes into its own package under `crush/formats/`; the guide says how.

## Translating

To translate Crush's user interface into another language, see [TRANSLATING.md](TRANSLATING.md).

## Submitting changes

- Keep pull requests focused — one feature or fix per PR.
- Follow the existing code style (line length 100, ruff-enforced).

## Third-party code and licenses

- Packages under the GPL may be dependencies, as long as their license is compatible with GPL-3.0 (not GPL-2.0-only, not non-commercial).
- GPL code must not be copied into this repository, also not in parts or translated from another language: the source code stays Apache-2.0.
- Code copied or ported from a project under a permissive license (MIT, BSD, Apache-2.0) names its source, author and license in the file header, and its license text is in the repository (`crush/third_party/<name>/LICENSE`, or `licenses/texts/` with an entry in `licenses/components.toml`).

## Forensic data

Do **not** include real device acquisitions, case data, or personal information in tests or examples. Test data is synthetic, or third-party data whose license allows redistribution, with its source and license named.

## Reporting bugs

Open an issue with one of the [issue forms](https://github.com/kalink0/crush-forensics/issues/new/choose). Security issues: see [SECURITY.md](SECURITY.md).
