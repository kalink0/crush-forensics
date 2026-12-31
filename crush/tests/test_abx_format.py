# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""The ABX decoder package (crush/formats/abx) through its own API and
command line, without Crush, on the committed fixtures in fixtures/abx/
(generate_abx_fixtures.py)."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from crush.formats import abx
from crush.formats.abx.__main__ import main

ABX = Path(__file__).parent / "fixtures" / "abx"


def _load(name: str) -> tuple[bytes, dict[str, list[int]]]:
    raw = (ABX / f"{name}.abx").read_bytes()
    tokens = json.loads((ABX / f"{name}.expected.json").read_text(encoding="utf-8"))["tokens"]
    return raw, tokens


def _decode(name: str) -> tuple[abx.AbxDecodeResult, bytes, dict[str, list[int]]]:
    raw, tokens = _load(name)
    return abx.decode_abx(raw), raw, tokens


def _rng(tokens: dict[str, list[int]], label: str) -> tuple[int, int]:
    start, end = tokens[label]
    return (start, end)


# -- values and nodes ----------------------------------------------------------

def test_well_formed_values_nodes_and_no_status() -> None:
    result, _raw, tok = _decode("well_formed")
    assert result.warnings == []
    assert result.wrapper is None
    assert result.xml == (
        abx.XML_DECLARATION
        + '<map><!--written by test--><entry s="plain" interned="pooled" i="-42" ih="ff"'
        ' l="1700000000000" lh="-10" f="1.5" d="2.25" t="true" fa="false" bh="00abff"'
        ' b64="YWJj" n="">text<![CDATA[cdata]]></entry></map>'
    )
    m, comment, entry = result.nodes
    assert (m.kind, m.name, m.start, m.end) == ("element", "map", _rng(tok, "map.start"),
                                                _rng(tok, "map.end"))
    assert (comment.kind, comment.start) == ("comment", _rng(tok, "comment"))
    assert entry.attrs[0] == ("s", _rng(tok, "attr.string"))
    assert [n for n, _ in entry.attrs] == [
        "s", "interned", "i", "ih", "l", "lh", "f", "d", "t", "fa", "bh", "b64", "n",
    ]
    assert entry.text == [_rng(tok, "entry.text"), _rng(tok, "entry.cdata")]


def test_origin_of_elements_and_real_comments_is_file() -> None:
    result, _raw, _tok = _decode("well_formed")
    assert [(n.kind, n.origin) for n in result.nodes] == [
        ("element", abx.ORIGIN_FILE), ("comment", abx.ORIGIN_FILE), ("element", abx.ORIGIN_FILE),
    ]


def test_unsupported_tokens_are_decoder_comments() -> None:
    result, _raw, tok = _decode("unsupported_tokens")
    assert [(n.kind, n.origin, n.start) for n in result.nodes] == [
        ("comment", abx.ORIGIN_DECODER, _rng(tok, "docdecl")),
        ("element", abx.ORIGIN_FILE, _rng(tok, "r.start")),
        ("comment", abx.ORIGIN_DECODER, _rng(tok, "entity_ref")),
        ("comment", abx.ORIGIN_DECODER, _rng(tok, "pi")),
        ("comment", abx.ORIGIN_FILE, _rng(tok, "comment")),
    ]
    assert result.warnings == [
        abx.Status("unsupported_token", {"token": t})
        for t in ("DOCDECL", "ENTITY_REF", "PROCESSING_INSTRUCTION")
    ]
    assert "<!--PROCESSING_INSTRUCTION: target data-->" in result.xml
    assert "<!--real-->" in result.xml


def test_several_roots_name_the_wrapper() -> None:
    result, _raw, _tok = _decode("multiple_roots")
    assert result.wrapper == abx.WRAPPER_ELEMENT == "abx-root"
    assert result.warnings == [abx.Status("multiple_roots", {"count": 2})]
    assert result.xml == abx.XML_DECLARATION + '<abx-root><a/><b k="v"/></abx-root>'
    assert [n.name for n in result.nodes] == ["a", "b"]  # no node for the wrapper


# -- statuses ------------------------------------------------------------------

def test_no_magic() -> None:
    result, _raw, _tok = _decode("no_magic")
    assert result.warnings == [abx.Status("no_magic")]
    assert result.xml == "" and result.nodes == [] and result.wrapper is None


def test_cut_inside_a_fixed_size_value() -> None:
    result, raw, tok = _decode("truncated_token")
    offset = tok["i.start"][0]  # the start tag whose attribute is cut
    assert result.warnings == [abx.Status(
        "truncated", {"offset": offset, "remaining": len(raw) - offset, "total": len(raw)},
        detail=result.warnings[0].detail,
    )]
    assert result.warnings[0].detail
    marker = result.nodes[-1]
    assert (marker.kind, marker.origin, marker.start) == (
        "comment", abx.ORIGIN_DECODER, (offset, len(raw)),
    )
    assert result.xml.endswith(
        f"<!--ABX-DECODE-TRUNCATED at offset {offset}: {len(raw) - offset} bytes not decoded "
        f"({result.warnings[0].detail})-->"
    )


def test_cut_inside_a_string_is_not_written_partially() -> None:
    result, raw, tok = _decode("truncated_string")
    offset = tok["text"][0]
    assert result.warnings == [abx.Status(
        "truncated", {"offset": offset, "remaining": len(raw) - offset, "total": len(raw)},
        detail="ABX value runs past the end of the file: 10 bytes declared, 3 left",
    )]
    assert "abc" not in result.xml.split("<!--")[0]
    assert result.nodes[-1].origin == abx.ORIGIN_DECODER


def test_control_characters_once_per_file() -> None:
    result, _raw, _tok = _decode("control_char")
    assert result.warnings == [abx.Status("control_chars")]  # two values, one status
    assert '<r v="bad\\x01char">tab\tand\\x02</r>' in result.xml


def test_empty_tag_dangling_attribute_unknown_token() -> None:
    result, _raw, _tok = _decode("odd_tokens")
    assert result.warnings == [
        abx.Status("empty_start_tag"),
        abx.Status("dangling_attribute"),
        abx.Status("unknown_token", {"token": 11}),
    ]
    assert result.nodes[0].name == "unknown"


def test_invalid_modified_utf8_is_replaced_and_counted() -> None:
    result, raw, _tok = _decode("invalid_utf8")
    first = raw.index(b"\xe4\xb8A")  # bad continuation byte, the first of three
    assert result.warnings == [abx.Status("invalid_utf8", {"count": 3, "offset": first})]
    # Each invalid sequence is one U+FFFD; the byte after a bad continuation
    # stays a character of its own.
    assert 'bad_continuation="x�Ay"' in result.xml
    assert 'cut_off="ab�"' in result.xml
    assert ">s�t</r>" in result.xml
    result.xml.encode("utf-8")  # no lone surrogate left


def test_supplementary_characters_both_encodings() -> None:
    result, _raw, _tok = _decode("supplementary")
    assert 'four_byte="\U0001F600"' in result.xml
    assert 'surrogates="\U0001F600"' in result.xml
    assert 'nul="a\\x00b"' in result.xml  # C0 80 is U+0000
    assert result.warnings == [abx.Status("control_chars")]  # no invalid_utf8


# -- command line --------------------------------------------------------------

def test_cli_json_fields_of_one_node(capsys: pytest.CaptureFixture[str]) -> None:
    raw, tok = _load("well_formed")
    assert main([str(ABX / "well_formed.abx"), "--json"]) == 0
    out: dict[str, Any] = json.loads(capsys.readouterr().out)
    assert out["xml"] == abx.decode_abx(raw).xml
    assert out["wrapper"] is None and out["statuses"] == []
    entry = out["nodes"][2]
    assert entry == {
        "kind": "element",
        "origin": "file",
        "name": "entry",
        "start": tok["entry.start"],
        "end": tok["entry.end"],
        "attrs": entry["attrs"],
        "text": [tok["entry.text"], tok["entry.cdata"]],
        "tail": [],
        "has_child": False,
        "top_level": False,
    }
    assert entry["attrs"][0] == {"name": "s", "range": tok["attr.string"]}
    assert len(entry["attrs"]) == 13


def test_cli_json_statuses_wrapper_and_decoder_nodes(capsys: pytest.CaptureFixture[str]) -> None:
    assert main([str(ABX / "multiple_roots.abx"), "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["wrapper"] == "abx-root"
    assert out["statuses"] == [{"code": "multiple_roots", "params": {"count": 2}}]
    assert main([str(ABX / "unsupported_tokens.abx"), "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert [n["origin"] for n in out["nodes"]] == ["decoder", "file", "decoder", "decoder", "file"]


def _run(*args: str) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        [sys.executable, "-m", "crush.formats.abx", *args], capture_output=True, check=False,
    )


def test_cli_stdout_is_exactly_the_xml() -> None:
    for name in ("well_formed", "supplementary", "invalid_utf8"):
        proc = _run(str(ABX / f"{name}.abx"))
        assert proc.returncode == 0
        assert proc.stdout == abx.decode_abx((ABX / f"{name}.abx").read_bytes()).xml.encode("utf-8")


def test_cli_statuses_on_stderr_one_per_line() -> None:
    proc = _run(str(ABX / "truncated_string.abx"))
    assert proc.returncode == 0  # a stopped decode is a result
    lines = proc.stderr.decode("utf-8").splitlines()
    assert len(lines) == 1
    assert lines[0].startswith('truncated {"offset": 10, "remaining": 6, "total": 16} (')


def test_cli_exit_codes(tmp_path: Path) -> None:
    assert _run(str(ABX / "no_magic.abx")).returncode == 0
    assert main([str(tmp_path / "missing.abx")]) == 1
    with pytest.raises(SystemExit) as exc:
        main([])
    assert exc.value.code == 2
