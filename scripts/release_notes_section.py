#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Put the forensic audit section into a release body, replacing an earlier one.

The section sits between fixed markers, so a re-run of the release workflow
replaces it instead of adding another one. Everything outside the markers is
the release author's text and is kept byte-for-byte, line endings included.

Usage (release JSON as returned by the GitHub releases API):
    python scripts/release_notes_section.py --release-json release.json \\
        --section forensic-audit-notes.md --out payload.json

payload.json is {"body": ...}, ready for
`gh api -X PATCH repos/OWNER/REPO/releases/ID --input payload.json`.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

START = "<!-- forensic-audit:start -->"
END = "<!-- forensic-audit:end -->"


class SectionError(ValueError):
    """The body's markers don't delimit exactly one section."""


def replace_marked_section(body: str, section: str) -> str:
    """Return `body` with its marked section replaced by `section`.

    No markers (the body is the author's notes alone): the section is
    appended after one blank line. Anything else than one start marker
    followed by one end marker is an error rather than a guess.
    """
    inner = section.strip("\n")
    block = f"{START}\n{inner}\n{END}"
    n_start, n_end = body.count(START), body.count(END)
    if n_start == 0 and n_end == 0:
        if not body:
            return block
        nl = "\r\n" if "\r\n" in body else "\n"
        sep = nl if body.endswith("\n") else nl + nl
        return body + sep + block
    if n_start != 1 or n_end != 1:
        raise SectionError(
            f"release body has {n_start} start and {n_end} end marker(s); "
            "expected exactly one marked audit section"
        )
    i, j = body.index(START), body.index(END)
    if j < i:
        raise SectionError("release body has the end marker before the start marker")
    return body[:i] + block + body[j + len(END):]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--release-json", type=Path, required=True,
                    help="the release as returned by the GitHub API")
    ap.add_argument("--section", type=Path, required=True,
                    help="Markdown section to put in (combine_forensic_audit.py --notes)")
    ap.add_argument("--out", type=Path, required=True, help='{"body": ...} payload to write')
    args = ap.parse_args(argv)

    release = json.loads(args.release_json.read_text(encoding="utf-8"))
    # A release created without notes has body null.
    body = release.get("body") or ""
    section = args.section.read_text(encoding="utf-8")
    try:
        new_body = replace_marked_section(body, section)
    except SectionError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    args.out.write_text(json.dumps({"body": new_body}), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
