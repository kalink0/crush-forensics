# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""The schema-less Protobuf decoder package (crush/formats/protobuf) through
its own API and command line, without Crush, on the committed fixtures
(protobuf_*.pb and fixtures/protobuf/, generate_protobuf_fixtures.py)."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from crush.formats import protobuf
from crush.formats.protobuf.__main__ import main

FIXTURES = Path(__file__).parent / "fixtures"
CASES = FIXTURES / "protobuf"
BASIC = FIXTURES / "protobuf_basic_wire_types.pb"


def _decode(name: str) -> tuple[dict[str, Any], protobuf.Status | None]:
    return protobuf.decode_message((CASES / f"{name}.pb").read_bytes())


def _codes(entry: dict[str, Any]) -> dict[str, str]:
    return {i.code: i.value for i in entry["interpretations"]}


# -- statuses ------------------------------------------------------------------

@pytest.mark.parametrize(
    ("name", "status", "entries"),
    [
        ("truncated_key", protobuf.Status("truncated_key"), 0),
        ("truncated_varint", protobuf.Status("truncated_varint"), 0),
        ("truncated_fixed64", protobuf.Status("truncated_fixed64"), 0),
        ("truncated_fixed32", protobuf.Status("truncated_fixed32"), 0),
        ("truncated_length", protobuf.Status("truncated_length"), 0),
        ("truncated_payload", protobuf.Status("truncated_payload"), 0),
        ("truncated_group", protobuf.Status("truncated_group", {"field": 1}), 1),
        ("unexpected_end_group", protobuf.Status("unexpected_end_group", {"field": 1}), 1),
        ("unknown_wire_type", protobuf.Status("unknown_wire_type", {"wire_type": 6}), 1),
        ("nested_groups", protobuf.Status("nesting_limit"), 0),
    ],
)
def test_status_codes_keep_the_fields_before(
    name: str, status: protobuf.Status, entries: int
) -> None:
    decoded, st = _decode(name)
    assert st == status
    assert len(decoded["entries"]) == entries


def test_decode_error_carries_the_exception_message(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(value: int) -> list[protobuf.Interpretation]:
        raise ValueError(f"boom {value}")

    monkeypatch.setattr("crush.formats.protobuf.message.interpret_varint", boom)
    decoded, st = protobuf.decode_message(BASIC.read_bytes())
    assert st == protobuf.Status("decode_error", detail="boom 1")
    assert decoded["entries"] == []


def test_whole_message_read_has_no_status_and_a_skipped_group() -> None:
    decoded, st = _decode("group_skipped")
    assert st is None
    [entry] = decoded["entries"]
    assert (entry["field"], entry["wire_type"], entry["value"]) == (2, "varint", 2)
    assert entry["byte_range"] == (4, 6)


# -- candidate readings --------------------------------------------------------

def test_candidate_codes_per_wire_type() -> None:
    decoded, st = protobuf.decode_message(BASIC.read_bytes())
    assert st is None
    by_field = {e["field"]: e for e in decoded["entries"]}
    assert _codes(by_field[4]) == {
        "uint64": "1700000000",
        "sint64_zigzag": "850000000",
        "unix_s": "2023-11-14 22:13:20 UTC",
    }
    assert _codes(by_field[5]) == {
        "uint32": "1108475904",
        "float": "36.5",
        "unix_uint32_s": "2005-02-15 13:58:24 UTC",
    }
    assert _codes(by_field[7]) == {
        "uint64": "4618722892845154304",
        "double": "6.25",
        "cocoa": "2001-01-01 00:00:06.25 UTC",
    }
    assert [i.code for i in by_field[1]["interpretations"]] == ["uint64", "sint64_zigzag", "bool"]
    blob = by_field[10]  # 00 ff 10 80 7f 42 happens to be a valid message
    assert blob["value"]["type"] == "message"
    assert [tuple(i) for i in blob["interpretations"]] == [
        ("raw_bytes", "raw bytes", "00 ff 10 80 7f 42"),
    ]
    assert blob["raw"] == bytes.fromhex("00ff10807f42")


def test_labels_stay_the_english_text() -> None:
    decoded, _st = _decode("timestamps")
    labels = {i.code: i.label for e in decoded["entries"] for i in e["interpretations"]}
    assert labels["chrome_us"] == "Chrome/WebKit timestamp (µs)"
    assert labels["cocoa"] == "Cocoa timestamp"
    assert labels["unix_double_s"] == "Unix timestamp (double, s)"


def test_text_that_is_also_a_message_gives_candidates() -> None:
    decoded, st = _decode("text_and_message")
    assert st is None
    assert decoded["ambiguous"] == 1
    [entry] = decoded["entries"]
    message, string = entry["value"]["candidates"]
    assert entry["value"]["type"] == "candidates"
    assert (message["type"], message["entries"][0]["field"]) == ("message", 12)
    assert message["entries"][0]["wire_type"] == "fixed32"
    assert string == {"type": "string", "text": "event"}
    assert _codes(entry) == {"raw_bytes": "65 76 65 6e 74"}
    assert entry["raw"] == b"event"


def test_timestamp_candidates_keep_every_fraction_digit() -> None:
    decoded, st = _decode("timestamps")
    assert st is None
    chrome, cocoa, unix_double = decoded["entries"]
    assert _codes(chrome)["chrome_us"] == "2024-01-17 21:20:00.123456 UTC"
    assert _codes(cocoa)["cocoa"] == "2023-01-06 00:00:00.123456 UTC"
    assert _codes(unix_double)["unix_double_s"] == "2023-11-14 22:13:20.25 UTC"
    assert _codes(unix_double)["cocoa"] == "2054-11-14 22:13:20.25 UTC"


def test_small_integer_in_fixed64_has_no_cocoa_candidate() -> None:
    decoded, st = _decode("fixed64_small_int")
    assert st is None
    [entry] = decoded["entries"]
    assert _codes(entry) == {"uint64": "5", "double": "2.5e-323"}


def test_double_just_above_one_second_is_a_cocoa_candidate() -> None:
    decoded, st = _decode("cocoa_lower_bound")
    assert st is None
    [entry] = decoded["entries"]
    assert _codes(entry)["cocoa"] == "2001-01-01 00:00:01.25 UTC"


def test_hex_preview_is_capped_raw_is_full() -> None:
    decoded, st = _decode("long_bytes")
    assert st is None
    [entry] = decoded["entries"]
    payload = bytes(range(0x80, 0xE4))
    assert entry["value"] == {
        "type": "bytes", "length": 100, "hex_preview": payload[:64].hex(" ") + " …",
    }
    assert entry["raw"] == payload


# -- command line --------------------------------------------------------------

def test_cli_json_one_field(capsys: pytest.CaptureFixture[str]) -> None:
    assert main([str(CASES / "timestamps.pb"), "--json"]) == 0
    out: dict[str, Any] = json.loads(capsys.readouterr().out)
    assert out["status"] is None
    assert (out["depth_limited"], out["ambiguous"]) == (0, 0)
    assert out["entries"][1] == {
        "field": 2,
        "wire_type": "fixed64",
        "value": 4739110405246274920,
        "interpretations": [
            {"code": "uint64", "label": "uint64", "value": "4739110405246274920"},
            {"code": "double", "label": "double", "value": "694656000.123456"},
            {"code": "cocoa", "label": "Cocoa timestamp",
             "value": "2023-01-06 00:00:00.123456 UTC"},
        ],
        "byte_range": [9, 18],
        "key_range": [9, 10],
        "value_range": [10, 18],
    }


def test_cli_json_raw_in_full_and_status(capsys: pytest.CaptureFixture[str]) -> None:
    assert main([str(CASES / "long_bytes.pb"), "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["entries"][0]["raw"] == bytes(range(0x80, 0xE4)).hex()
    assert main([str(CASES / "truncated_group.pb"), "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["status"] == {"code": "truncated_group", "params": {"field": 1}}


def _run(*args: str) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        [sys.executable, "-m", "crush.formats.protobuf", *args], capture_output=True, check=False,
    )


def test_cli_stdout_lists_fields_and_candidates() -> None:
    proc = _run(str(CASES / "text_and_message.pb"))
    assert proc.returncode == 0
    assert proc.stdout.decode("utf-8").splitlines() == [
        "1 length-delimited [0, 7): candidates",
        "  = raw_bytes: 65 76 65 6e 74",
        "  candidate message:",
        "    12 fixed32 [2, 7): 1953391990",
        "      = uint32: 1953391990",
        "      = float: 7.555081327053433e+31",
        "      = unix_uint32_s: 2031-11-25 16:53:10 UTC",
        '  candidate string: "event"',
    ]
    assert proc.stderr.decode("utf-8").splitlines() == ["ambiguous 1"]


def test_cli_status_on_stderr() -> None:
    proc = _run(str(CASES / "unknown_wire_type.pb"))
    assert proc.returncode == 0  # a stopped decode is a result
    assert proc.stdout.decode("utf-8").splitlines()[0] == "1 varint [0, 2): 1"
    assert proc.stderr.decode("utf-8").splitlines() == ['unknown_wire_type {"wire_type": 6}']


def test_cli_exit_codes(tmp_path: Path) -> None:
    assert _run(str(CASES / "truncated_key.pb")).returncode == 0
    assert main([str(tmp_path / "missing.pb")]) == 1
    with pytest.raises(SystemExit) as exc:
        main([])
    assert exc.value.code == 2
