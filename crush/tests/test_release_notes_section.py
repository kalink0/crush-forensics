# SPDX-License-Identifier: Apache-2.0
"""scripts/release_notes_section.py: the audit section in a release body is
replaced on a re-run, never added again, and the author's text stays as it was."""
from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


def _load_script():
    spec = importlib.util.spec_from_file_location(
        "release_notes_section_script", ROOT / "scripts" / "release_notes_section.py"
    )
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


rns = _load_script()
START, END = rns.START, rns.END
SECTION_1 = "\n## :x: Forensic Integrity Audit &mdash; INCOMPLETE\n\n| a |\n"
SECTION_2 = "\n## :white_check_mark: Forensic Integrity Audit &mdash; PASS\n\n| b |\n"


def test_no_markers_appends_after_one_blank_line():
    body = "## What's new\n\n- thing\n"
    assert rns.replace_marked_section(body, SECTION_1) == (
        body + "\n" + START + "\n## :x: Forensic Integrity Audit &mdash; INCOMPLETE\n\n| a |\n"
        + END)
    # no trailing newline: still one blank line in between
    assert rns.replace_marked_section("- thing", SECTION_1).startswith(f"- thing\n\n{START}\n")
    assert rns.replace_marked_section("", SECTION_1).startswith(START)


def test_markers_are_replaced_and_the_rest_kept():
    body = "notes before\n\n" + rns.replace_marked_section("", SECTION_1) + "\n\nnotes after\n"
    new = rns.replace_marked_section(body, SECTION_2)
    assert new.startswith("notes before\n\n" + START + "\n")
    assert new.endswith(END + "\n\nnotes after\n")
    assert "INCOMPLETE" not in new and "PASS" in new
    assert new.count(START) == 1 and new.count(END) == 1


def test_repeated_runs_leave_one_section_without_drift():
    body = "## Notes\r\n\r\n- x\r\n"
    once = rns.replace_marked_section(body, SECTION_1)
    twice = rns.replace_marked_section(once, SECTION_2)
    thrice = rns.replace_marked_section(twice, SECTION_2)
    assert thrice == twice
    assert twice.count(START) == 1


def test_crlf_body_kept_byte_for_byte():
    body = "## Notes\r\n\r\n- first\r\n- second\r\n"
    new = rns.replace_marked_section(body, SECTION_1)
    assert new.startswith(body + "\r\n" + START)
    tail = "\r\n\r\nSigned: author\r\n"
    replaced = rns.replace_marked_section(new + tail, SECTION_2)
    assert replaced.startswith(body + "\r\n" + START)
    assert replaced.endswith(END + tail)


@pytest.mark.parametrize("body", [
    f"{START}\na\n{END}\n{START}\nb\n{END}\n",
    f"{START}\na\n",
    f"a\n{END}\n",
    f"{END}\na\n{START}\n",
])
def test_anything_but_one_marked_section_is_an_error(body):
    with pytest.raises(rns.SectionError):
        rns.replace_marked_section(body, SECTION_1)


def test_main_reads_release_json_and_writes_payload(tmp_path, capsys):
    section = tmp_path / "notes.md"
    section.write_text(SECTION_1, encoding="utf-8")
    release = tmp_path / "release.json"
    release.write_text(json.dumps({"id": 1, "body": "a\r\nb"}), encoding="utf-8")
    out = tmp_path / "payload.json"
    args = ["--release-json", str(release), "--section", str(section), "--out", str(out)]
    assert rns.main(args) == 0
    assert json.loads(out.read_text(encoding="utf-8"))["body"].startswith(
        f"a\r\nb\r\n\r\n{START}\n")
    # a release without notes has body null
    release.write_text(json.dumps({"id": 1, "body": None}), encoding="utf-8")
    assert rns.main(args) == 0
    assert json.loads(out.read_text(encoding="utf-8"))["body"].startswith(START)
    # two sections: error, no payload written
    out.unlink()
    release.write_text(json.dumps({"body": f"{START}{END}{START}{END}"}), encoding="utf-8")
    assert rns.main(args) == 2
    assert "error:" in capsys.readouterr().err
    assert not out.exists()


def test_license_note_and_audit_section_stay_apart() -> None:
    body = rns.replace_marked_section("Notes", "License A", rns.LICENSE)
    body = rns.replace_marked_section(body, "Audit A")
    body = rns.replace_marked_section(body, "License B", rns.LICENSE)
    body = rns.replace_marked_section(body, "Audit B")
    assert body == (
        "Notes\n\n<!-- license:start -->\nLicense B\n<!-- license:end -->"
        "\n\n<!-- forensic-audit:start -->\nAudit B\n<!-- forensic-audit:end -->"
    )
