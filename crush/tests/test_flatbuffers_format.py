# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""The FlatBuffers decoder package (crush/formats/flatbuffers) through its
own API and command line, without Crush, on the committed fixtures
(flatbuffers_record*, generate_flatbuffers_fixtures.py)."""
from __future__ import annotations

import json
import subprocess
import sys
from typing import Any

import pytest

from crush.formats import flatbuffers as fb
from crush.formats.flatbuffers.__main__ import main
from crush.formats.protobuf import interpret_fixed32, interpret_fixed64
from crush.tests.conftest import FIXTURES_DIR

RECORD_PATH = FIXTURES_DIR / "flatbuffers_record.bin"
RECORD = RECORD_PATH.read_bytes()
BFBS = FIXTURES_DIR / "flatbuffers_record.bfbs"
FBS = FIXTURES_DIR / "flatbuffers_record.fbs"
ROOT = "crush.fixtures.Record"


def _root_table(decoded: dict[str, Any]) -> dict[str, Any]:
    return decoded["buffers"][0]["children"][-1]


def _scalar8_of_created(decoded: dict[str, Any]) -> dict[str, Any]:
    created = next(c for c in _root_table(decoded)["children"]
                   if c["node"] == "field" and c["id"] == 1)  # created_ms
    return next(c for c in created["children"] if c.get("as") == "scalar" and c["width"] == 8)


def _protobuf_readings(raw: bytes) -> list[Any]:
    return interpret_fixed32(raw) if len(raw) == 4 else interpret_fixed64(raw)


# -- schema-less ---------------------------------------------------------------

def test_schemaless_decode_of_the_record() -> None:
    decoded = fb.decode_buffer(RECORD)
    [buffer] = decoded["buffers"]
    assert buffer["layout"] == "plain"
    assert [(c["node"], c.get("field")) for c in buffer["children"]] == [
        ("header", "root_offset"), ("header", "file_identifier"), ("table", None),
    ]
    assert decoded["ambiguous"] > 0
    assert (8, 10) in decoded["unreferenced"]


def test_failed_layout_carries_layout_and_reason_as_statuses() -> None:
    [failure] = fb.decode_buffer(RECORD)["root_failures"]
    assert failure == fb.Status("layout_failed", {
        "layout": fb.Status("layout_size_prefixed"),
        "reason": fb.Status("root_out_of_bounds", {"table": 1213420103, "size": 60}),
    })
    assert failure.to_json() == {"code": "layout_failed", "params": {
        "layout": {"code": "layout_size_prefixed"},
        "reason": {"code": "root_out_of_bounds", "params": {"table": 1213420103, "size": 60}},
    }}


def test_without_scalar_readings_a_status_says_timestamps_are_missing() -> None:
    decoded = fb.decode_buffer(RECORD)
    assert decoded["statuses"] == [fb.Status("timestamp_readings_not_computed")]
    readings = _scalar8_of_created(decoded)["interpretations"]
    assert [(i.code, i.label, i.value) for i in readings] == [
        ("uint64", "uint64", "1730106000123"),
        ("double", "double", "8.547859383246e-312"),
    ]


def test_passed_protobuf_readings_give_timestamp_candidates() -> None:
    decoded = fb.decode_buffer(RECORD, scalar_readings=_protobuf_readings)
    assert decoded["statuses"] == []
    codes = {i.code: i.value for i in _scalar8_of_created(decoded)["interpretations"]}
    assert codes["unix_ms"] == "2024-10-28 09:00:00.123 UTC"


def test_own_type_readings_match_the_protobuf_type_readings() -> None:
    for raw in (b"\xff\xff\xff\xff", b"\x00\x00\x80\x3f", bytes(8), b"\x00" * 6 + b"\xf8\x7f"):
        own = fb.interpret_scalar(raw)
        types = [tuple(i) for i in _protobuf_readings(raw)
                 if i.code in ("uint32", "int32", "float", "uint64", "int64", "double")]
        assert [tuple(i) for i in own] == types


# -- schema --------------------------------------------------------------------

def test_schema_decode_from_bfbs() -> None:
    schema = fb.read_bfbs(BFBS.read_bytes())
    assert schema.root_table == ROOT
    decoded = fb.decode_with_schema(schema, ROOT, RECORD)
    assert decoded["issues"] == 0
    fields = {c["name"]: c for c in _root_table(decoded)["children"] if c.get("name")}
    assert fields["title"]["value"] == "evidence"
    assert "statuses" not in decoded


def test_schema_mismatch_is_a_status_on_its_field() -> None:
    schema = fb.read_bfbs((FIXTURES_DIR / "flatbuffers_record_v1.bfbs").read_bytes())
    decoded = fb.decode_with_schema(schema, ROOT, RECORD)
    issues = [c["issue"] for c in _root_table(decoded)["children"] if c.get("issue") is not None]
    assert {i.code for i in issues} >= {"schema.slot_not_in_schema", "schema.enum_undeclared"}
    assert all(isinstance(i, fb.Status) for i in issues)


def test_schema_error_is_a_status() -> None:
    with pytest.raises(fb.SchemaError) as exc:
        fb.read_bfbs(RECORD)
    assert exc.value.status == fb.Status("schema.not_bfbs")


# -- command line --------------------------------------------------------------

def test_cli_json_one_node(capsys: pytest.CaptureFixture[str]) -> None:
    assert main([str(RECORD_PATH), "--json"]) == 0
    out: dict[str, Any] = json.loads(capsys.readouterr().out)
    assert out["schema"] is None
    assert out["statuses"] == [{"code": "timestamp_readings_not_computed"}]
    assert out["root_failures"][0]["params"]["layout"] == {"code": "layout_size_prefixed"}
    table = out["buffers"][0]["children"][-1]
    assert table["children"][0]["children"][0] == {
        "node": "vtable_entry", "range": [10, 12], "highlight": [[10, 12]],
        "value_range": [10, 12], "entry": "vtable_size", "value": 46,
    }
    ident = out["buffers"][0]["children"][1]
    assert ident["value"] == b"CRSH".hex()


def test_cli_json_with_schema(capsys: pytest.CaptureFixture[str]) -> None:
    assert main([str(RECORD_PATH), "--schema", str(BFBS), "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert (out["root_type"], out["issues"]) == (ROOT, 0)


def _run(*args: str) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        [sys.executable, "-m", "crush.formats.flatbuffers", *args], capture_output=True, check=False,
    )


def test_cli_listing_and_statuses_on_stderr() -> None:
    proc = _run(str(RECORD_PATH))
    assert proc.returncode == 0
    lines = proc.stdout.decode("utf-8").splitlines()
    assert lines[0].startswith("buffer layout=\"plain\"")
    assert any('text="evidence"' in line for line in lines)
    assert any(line.strip() == "= uint64: 1730106000123" for line in lines)
    assert "unreferenced [8, 10)" in lines
    err = proc.stderr.decode("utf-8").splitlines()
    assert err[0] == "timestamp_readings_not_computed"
    assert err[1].startswith("root_failure layout_failed ")


def test_cli_refuses_a_text_schema(capsys: pytest.CaptureFixture[str]) -> None:
    assert main([str(RECORD_PATH), "--schema", str(FBS)]) == 2
    err = capsys.readouterr().err
    assert "schema.not_bfbs" in err
    assert "flatc -b --schema" in err


def test_cli_exit_codes(tmp_path: Any, capsys: pytest.CaptureFixture[str]) -> None:
    assert main([str(FIXTURES_DIR / "flatbuffers_include.fbs")]) == 0  # no root: a result
    assert main([str(tmp_path / "missing.bin")]) == 1
    assert main([str(RECORD_PATH), "--schema", str(BFBS), "--root-type", "Nope"]) == 2
    with pytest.raises(SystemExit) as exc:
        main([str(RECORD_PATH), "--root-type", ROOT])
    assert exc.value.code == 2
    with pytest.raises(SystemExit) as exc:
        main([])
    assert exc.value.code == 2
