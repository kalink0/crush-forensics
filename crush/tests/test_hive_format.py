# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""The Hive reader (crush/formats/hive) through its own API and command line,
without Crush, on the fixtures Hive's own writer produced
(crush/tests/fixtures/hive).

Expected values come from the generators' input (*.expected.json), never
from this reader."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from crush.formats import hive
from crush.formats.hive.__main__ import main

HIVE = Path(__file__).parent / "fixtures" / "hive"
KEY_HEX = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"


def _expected(name: str) -> dict[str, Any]:
    stem = name.split(".")[0]
    return json.loads((HIVE / f"{stem}.expected.json").read_text(encoding="utf-8"))


def _box(name: str, key: bytes | None = None) -> hive.BoxRead:
    return hive.read_box((HIVE / name).read_bytes(), key)


def _all_statuses(box: hive.BoxRead) -> list[Any]:
    out: list[Any] = []
    for rec in box.records + box.unverified + box.recovered:
        out.extend(rec["issues"])
    return out


# -- API -----------------------------------------------------------------------

def test_box_read_to_its_end() -> None:
    exp = _expected("h223_types.hive")
    box = _box("h223_types.hive")
    assert box.stop is None and box.recovered == [] and box.unverified == []
    assert [r["state"] for r in box.records] == [f["state"] for f in exp["frames"]]
    assert all(isinstance(st, hive.Status) for st in _all_statuses(box))


def test_box_whose_walk_stops_names_offset_and_status() -> None:
    exp = _expected("ce_damaged_tail.hive")
    box = _box("ce_damaged_tail.hive")
    dmg = exp["damage"]
    assert len(box.records) == dmg["incomplete_frame_index"]
    assert box.stop is not None
    assert box.stop["offset"] == dmg["incomplete_frame_offset"]
    assert box.stop["reason"].code == "stop_past_eof"
    assert box.stop["behaviour"].code == "behaviour_recovery"


def test_crc_stop_without_key_lists_recovered_frames() -> None:
    exp = _expected("ce_crc_mid.hive")
    box = _box("ce_crc_mid.hive")
    assert box.stop is not None and box.stop["offset"] == exp["damage"]["frame_offset"]
    assert box.stop["reason"].code == "stop_crc_no_key"
    assert len(box.recovered) == exp["damage"]["frames_after"]
    assert {r["state"] for r in box.recovered} == {hive.STATE_RECOVERED}


def test_encrypted_box_with_key() -> None:
    exp = _expected("ce_encrypted.hive")
    box = _box("ce_encrypted.hive", bytes.fromhex(exp["aes_key_hex"]))
    assert box.stop is None and hive.key_problem(box) is None
    assert [r["state"] for r in box.records] == [f["state"] for f in exp["frames"]]
    first = box.records[0]
    assert first["key"] == exp["frames"][0]["key"]["v"]
    assert first["value"]["text"] == exp["frames"][0]["value"]["v"]


def test_encrypted_box_without_key() -> None:
    exp = _expected("ce_encrypted.hive")
    box = _box("ce_encrypted.hive")
    assert box.records == []
    assert box.stop is not None and box.stop["offset"] == 0
    assert box.stop["hint"].code == "stop_crc_hint"
    assert len(box.unverified) == len(exp["frames"])
    assert all(r["value"] is None for r in box.unverified)
    assert box.unverified_info is not None and box.unverified_info["reaches_end"]


def test_wrong_key_is_a_status() -> None:
    box = _box("ce_encrypted.hive", bytes(32))
    problem = hive.key_problem(box)
    assert problem is not None and problem.code == "wrong_key_crc"


def test_without_cryptography_frames_are_listed_with_a_status(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("cryptography", "cryptography.hazmat.primitives.ciphers"):
        monkeypatch.setitem(sys.modules, name, None)  # makes the import fail
    exp = _expected("ce_encrypted.hive")
    box = _box("ce_encrypted.hive", bytes.fromhex(exp["aes_key_hex"]))
    assert len(box.records) == len(exp["frames"])
    values = [r for r in box.records if not r["deleted"]]
    assert values and all(r["value_plain"] is None for r in values)
    assert all(any(st.code == "aes_unavailable" for st in r["issues"]) for r in values)
    assert hive.key_problem(box) is None


def test_reader_imports_nothing_from_crush_outside_its_package() -> None:
    code = (
        "import sys, crush.formats.hive\n"
        "bad = sorted(m for m in sys.modules if (m.startswith('crush.') "
        "and not m.startswith('crush.formats')) or m.startswith('PySide6'))\n"
        "print(bad)\n"
    )
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True)
    assert out.stdout.strip() == "[]"


# -- command line --------------------------------------------------------------

def test_cli_json_fields_of_one_frame(capsys: pytest.CaptureFixture[str]) -> None:
    exp = _expected("ce_encrypted.hive")
    assert main([str(HIVE / "ce_encrypted.hive"), "--key", exp["aes_key_hex"], "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["stop"] is None and out["key_problem"] is None
    frame = out["frames"][0]
    want = exp["frames"][0]
    assert frame["offset"] == 0
    assert frame["state"] == want["state"]
    assert frame["key"] == want["key"]["v"] and frame["key_type"] == 1
    assert frame["type_id"] == want["value"]["type"] and frame["type_name"] == "String"
    assert frame["value"]["text"] == want["value"]["v"]
    assert frame["crc_seed"] == exp["crc_seed"]
    data = (HIVE / "ce_encrypted.hive").read_bytes()
    # length field, key type, key length byte, key bytes; CRC at the end
    value_start = frame["offset"] + 4 + 1 + 1 + want["key"]["utf8_len"]
    assert bytes.fromhex(frame["value_hex"]) == data[value_start:frame["offset"] + frame["length"] - 4]
    assert frame["value_plain_hex"] is not None
    assert frame["statuses"] == []
    assert [f["offset"] for f in out["frames"]] == sorted(f["offset"] for f in out["frames"])


def test_cli_json_stop_and_unverified_frames(capsys: pytest.CaptureFixture[str]) -> None:
    exp = _expected("ce_encrypted.hive")
    assert main([str(HIVE / "ce_encrypted.hive"), "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["stop"]["offset"] == 0
    assert out["stop"]["reason"]["code"] == "stop_crc_no_key"
    assert [f["state"] for f in out["frames"]] == [hive.STATE_UNVERIFIED] * len(exp["frames"])
    assert all(f["value"] is None and f["type_id"] is None for f in out["frames"])
    assert {"code": "unverified_frame"} in out["frames"][0]["statuses"]
    assert out["unverified_chain"]["reaches_end"] is True


def test_cli_stopped_walk_exits_zero(capsys: pytest.CaptureFixture[str]) -> None:
    exp = _expected("ce_damaged_tail.hive")
    assert main([str(HIVE / "ce_damaged_tail.hive")]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert lines[-1].startswith(f"stop @{exp['damage']['incomplete_frame_offset']}: stop_past_eof")
    frame_lines = [ln for ln in lines if ln.startswith("#")]
    assert len(frame_lines) == exp["damage"]["incomplete_frame_index"]


def test_cli_key_of_wrong_length(capsys: pytest.CaptureFixture[str]) -> None:
    assert main([str(HIVE / "ce_encrypted.hive"), "--key", "0011", "--json"]) == 2
    err = json.loads(capsys.readouterr().err)
    assert err == {"code": "key_length", "params": {"length": 2}}


def test_cli_key_not_hex() -> None:
    with pytest.raises(SystemExit) as exc:
        main([str(HIVE / "ce_encrypted.hive"), "--key", "zz"])
    assert exc.value.code == 2


def test_cli_unreadable_file(tmp_path: Path) -> None:
    assert main([str(tmp_path / "missing.hive")]) == 1


def test_cli_as_module_writes_json(tmp_path: Path) -> None:
    out_file = tmp_path / "out.json"
    with out_file.open("w", encoding="utf-8") as fh:
        proc = subprocess.run(
            [sys.executable, "-m", "crush.formats.hive", str(HIVE / "h223_types.hive"), "--json"],
            stdout=fh, check=False,
        )
    assert proc.returncode == 0
    out = json.loads(out_file.read_text(encoding="utf-8"))
    assert len(out["frames"]) == len(_expected("h223_types.hive")["frames"])
