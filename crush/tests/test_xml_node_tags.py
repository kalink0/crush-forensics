# SPDX-License-Identifier: Apache-2.0
"""The "@tag" of tree rows that aren't elements: comments, processing
instructions and entity references among an element's children.

lxml lists them as children with a factory function as their tag, whose
repr (``<cyfunction Comment at 0x...>``) has a memory address: different on
every run, and meaningless in the tree. Both XML tree builders (the XML and
ABX parsers) show them as XML writes them instead.
"""
from __future__ import annotations

import struct
from typing import Any

from crush.core.vfs import BytesVFS
from crush.parsers.abx_parser import AbxParser
from crush.parsers.xml_parser import XmlParser


def _xml_tree(raw: bytes) -> Any:
    vfs = BytesVFS(raw, name="test.xml")
    return XmlParser().parse(vfs.root(), vfs).data


def test_xml_comment_and_processing_instruction_rows() -> None:
    tree = _xml_tree(b'<r><!-- note --><?style href="a.css"?><a>t</a></r>')
    assert [c["@tag"] for c in tree["@children"]] == ["#comment", "?style", "a"]
    assert tree["@children"][0]["@text"] == "note"


def _utf(s: str) -> bytes:
    raw = s.encode("utf-8")
    return struct.pack(">H", len(raw)) + raw


def test_abx_comment_row() -> None:
    # <r><!--note--></r>: START_TAG, COMMENT and END_TAG with plain strings.
    raw = b"ABX\x00" + b"\x22" + _utf("r") + b"\x29" + _utf("note") + b"\x23" + _utf("r")
    vfs = BytesVFS(raw, name="test.xml")
    tree = AbxParser().parse(vfs.root(), vfs).data["tree"]
    assert tree["@children"] == [{"@tag": "#comment", "@text": "note"}]
