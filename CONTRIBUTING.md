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
```

System dependencies (Qt, libmagic, GStreamer) are listed in the [README](README.md#system-dependencies).

## Running the checks

```bash
python -m pytest -q          # tests
python -m ruff check .       # linting
python -m mypy crush         # type checking
```

CI runs all three on every push. A pull request should pass all three before review.

## Tests

Every change to a parser or core logic comes with tests on generated data, built in the test itself or by a script in `crush/tests/fixtures/`, so they run in CI.

A parser can also be checked against real-world files kept outside this repository. These tests are optional and don't run in CI; see [Real-world corpus tests](crush/docs/developer-guide.md#real-world-corpus-tests).

## Builds

**Stable releases** are tagged and built manually via `build.yml`.

**Nightly builds** run automatically at 02:00 UTC via `nightly.yml` and produce pre-release artifacts for Linux, Windows and MacOS. The `__build__` field in `crush/__init__.py` is stamped by CI with the date and short commit SHA (e.g. `20260425-nightly-a3f9c12`); this string appears in **Help → About**. The field is empty in source checkouts — that is intentional.

Both build with [`crush.spec`](crush.spec), which says what goes into a build and what stays out. `scripts/smoke_test_frozen_build.py` runs the build's own self-test (`crush/self_test.py`); it fails when a feature doesn't load or a file that must not ship is inside.

## Adding a parser or viewer

To add support for a new file format, see the [Developer Guide](crush/docs/developer-guide.md).
It covers the full parser and viewer architecture, step-by-step implementation, the `VFS` API,
the `ParseResult` contract, registration, and a checklist of every file you need to touch.

## Translating

To translate Crush's user interface into another language, see [TRANSLATING.md](TRANSLATING.md).

## Submitting changes

- Keep pull requests focused — one feature or fix per PR.
- Follow the existing code style (line length 100, ruff-enforced).

## Forensic data

Do **not** include real device acquisitions, case data, or personal information in tests or examples. Test data is synthetic, or third-party data whose license allows redistribution, with its source and license named.

## Reporting bugs

Open an issue with one of the [issue forms](https://github.com/kalink0/crush-forensics/issues/new/choose). Security issues: see [SECURITY.md](SECURITY.md).
