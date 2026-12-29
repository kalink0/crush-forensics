#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""CI smoke test: does a packaged Crush build work, and hold nothing it must not?

Runs the build's own self-test (crush/self_test.py) and prints its checks.

Usage:
    python scripts/smoke_test_frozen_build.py EXECUTABLE [ARG ...]

Extra ARGs go before the sentinel, e.g. `--appimage-extract-and-run` for an
AppImage on a runner without FUSE.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

# Not imported from crush.self_test: the build under test decides.
SENTINEL = "--internal-self-test"
FIXTURES = Path(__file__).resolve().parent.parent / "crush" / "tests" / "fixtures"


def main() -> int:
    if len(sys.argv) < 2:
        print(f"Usage: python {sys.argv[0]} EXECUTABLE [ARG ...]", file=sys.stderr)
        return 2
    command = [*sys.argv[1:], SENTINEL, str(FIXTURES)]
    print(f"Running: {' '.join(command)}", flush=True)
    env = {"QT_QPA_PLATFORM": "offscreen", **os.environ}
    proc = subprocess.run(command, capture_output=True, text=True, encoding="utf-8",
                          errors="replace", timeout=900, env=env)
    summary = None
    for line in proc.stdout.splitlines():
        try:
            result = json.loads(line)
        except json.JSONDecodeError:
            print(f"      {line}")
            continue
        if "check" in result:
            print(f"{'ok  ' if result['ok'] else 'FAIL'}  {result['check']}: {result['detail']}")
        else:
            summary = result
    ok = proc.returncode == 0 and summary is not None and summary["failed"] == 0
    if not ok and proc.stderr.strip():
        print(f"stderr:\n{proc.stderr.strip()}")
    print(f"{'PASS' if ok else 'FAIL'}: exit {proc.returncode}, {summary}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
