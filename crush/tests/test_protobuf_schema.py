# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Tests for loading .proto schemas (crush/parsers/protobuf_schema.py)."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

from crush.parsers.protobuf_schema import SchemaLoadError, decode_for_tree, load_descriptor_set

_SCHEMA = """\
syntax = "proto3";
package crush.test;
import "google/protobuf/timestamp.proto";
message Event {
  string name = 1;
  google.protobuf.Timestamp created = 2;
}
"""


def _write(path: Path, text: str) -> Path:
    path.write_text(text, encoding="utf-8")
    return path


def test_schema_importing_google_timestamp(tmp_path: Path) -> None:
    loaded = load_descriptor_set(_write(tmp_path / "event.proto", _SCHEMA))
    assert loaded["message_names"] == ["crush.test.Event", "google.protobuf.Timestamp"]

    # Encoded by hand: name = "hi"; created = {seconds: 1700000000, nanos: 500000000}
    raw = bytes.fromhex("0a026869" "120c" "0880e2cfaa06" "1080cab5ee01")
    decoded, _ranges = decode_for_tree(loaded["pool"], "crush.test.Event", raw)
    assert decoded == {"name": "hi", "created": "2023-11-14T22:13:20.500Z"}


def test_import_next_to_the_schema_wins(tmp_path: Path) -> None:
    """A google/protobuf file beside the schema is used, not the shipped one."""
    own = tmp_path / "google" / "protobuf"
    own.mkdir(parents=True)
    _write(
        own / "timestamp.proto",
        'syntax = "proto3"; package google.protobuf;'
        " message Timestamp { int64 seconds = 1; } message Own { int64 x = 1; }",
    )
    loaded = load_descriptor_set(_write(tmp_path / "event.proto", _SCHEMA))
    assert "google.protobuf.Own" in loaded["message_names"]


def test_missing_grpcio_tools_is_named(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    class _NoGrpcTools:
        def find_spec(self, name: str, path: object = None, target: object = None) -> None:
            if name == "grpc_tools":
                raise ModuleNotFoundError("No module named 'grpc_tools'", name="grpc_tools")

    for name in [m for m in sys.modules if m.split(".")[0] == "grpc_tools"]:
        monkeypatch.delitem(sys.modules, name)
    monkeypatch.setattr(sys, "meta_path", [_NoGrpcTools(), *sys.meta_path])
    with pytest.raises(SchemaLoadError, match="requires grpcio-tools"):
        load_descriptor_set(_write(tmp_path / "event.proto", _SCHEMA))


@pytest.mark.parametrize(
    "error",
    [
        ImportError("cannot import name grpc_version"),
        ModuleNotFoundError("No module named 'grpc_tools.x'", name="grpc_tools.x"),
    ],
)
def test_broken_grpcio_tools_reports_the_reason(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, error: ImportError
) -> None:
    """Installed but not loadable (as in the v0.27.1 builds) isn't "missing"."""

    class _Broken:
        def find_spec(self, name: str, path: object = None, target: object = None) -> None:
            if name == "grpc_tools.protoc":
                raise error

    import grpc_tools

    monkeypatch.delitem(sys.modules, "grpc_tools.protoc", raising=False)
    monkeypatch.delattr(grpc_tools, "protoc", raising=False)
    monkeypatch.setattr(sys, "meta_path", [_Broken(), *sys.meta_path])
    with pytest.raises(SchemaLoadError) as exc:
        load_descriptor_set(_write(tmp_path / "event.proto", _SCHEMA))
    assert str(error) in str(exc.value)
    assert "requires grpcio-tools" not in str(exc.value)
