# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""What the XML and ABX trees show of text between elements, of entity
references, and what is said when a document goes past a limit of the
library or of Crush (not a defect of the file)."""
from __future__ import annotations

import struct
from typing import Any

import pytest

from crush.core.formatters import xml_text
from crush.core.issues import ParseIssue, exception_detail, issue_from_exception, render
from crush.core.vfs import BytesVFS
from crush.parsers.abx_parser import AbxParser
from crush.parsers.json_parser import JsonParser
from crush.parsers.plist_parser import PlistParser
from crush.parsers.xml_parser import XmlParser


def _parse(parser: Any, raw: bytes, name: str = "test.xml") -> Any:
    vfs = BytesVFS(raw, name=name)
    return parser.parse(vfs.root(), vfs)


@pytest.mark.forensic(
    category="Completeness",
    subject="XML",
    desc="Text after a child element (mixed content) must be in the tree, not dropped",
)
def test_text_after_a_child_element_is_in_the_tree() -> None:
    tree = _parse(XmlParser(), b"<r>before<b/>after<c>in</c> end</r>").data
    assert tree["@text"] == "before"
    assert tree["@children"][0] == {"@tag": "b", "@tail": "after"}
    assert tree["@children"][1] == {"@tag": "c", "@text": "in", "@tail": "end"}


@pytest.mark.forensic(
    category="Known-output Verification",
    subject="XML",
    desc="An entity reference must be shown as written, its declared value apart from it",
)
def test_entity_reference_is_shown_as_written_with_its_declared_value() -> None:
    raw = b'<!DOCTYPE r [<!ENTITY a "EXPANDED">]><r>t &a; tail</r>'
    tree = _parse(XmlParser(), raw).data
    assert tree["@text"] == "t"
    assert tree["@children"] == [
        {"@tag": "&a;", "@text": "&a;", "@declared": "EXPANDED", "@tail": "tail"},
    ]


def test_entity_declared_outside_the_document_says_so() -> None:
    tree = _parse(XmlParser(), b'<!DOCTYPE r SYSTEM "x.dtd"><r>&b;</r>').data
    assert tree["@children"][0]["@declared"] == ParseIssue("xml.entity_not_declared")


def test_xml_text_keeps_references_and_the_declarations() -> None:
    text = xml_text(b'<!DOCTYPE r [<!ENTITY a "X">]><r>t &a;</r>')
    assert '<!ENTITY a "X">' in text and "<r>t &a;</r>" in text


@pytest.mark.forensic(
    category="Known-output Verification",
    subject="XML",
    desc="XML past a limit of the XML library must be reported as that limit, not as malformed",
)
def test_library_limit_is_not_reported_as_malformed() -> None:
    deep = b"<a>" * 300 + b"</a>" * 300
    meta = _parse(XmlParser(), deep).metadata
    assert meta["Status"].code == "xml.library_limit"
    assert meta["Format"] == ParseIssue("xml.format_library_limit")
    broken = _parse(XmlParser(), b"<a><b></a>").metadata
    assert broken["Status"].code == "xml.syntax_error"


def test_older_libxml2_limits_are_recognised_by_their_messages() -> None:
    """lxml's Windows wheels bundle a libxml2 older than 2.12, which reports
    its limits under generic codes (1, 2), not XML_ERR_RESOURCE_LIMIT."""
    from crush.core.xml_read import is_library_limit

    class _Older(Exception):
        def __init__(self, code: int, message: str) -> None:
            super().__init__(message)
            self.code = code

    assert is_library_limit(_Older(1, "Excessive depth in document: 256 use XML_PARSE_HUGE option"))
    assert is_library_limit(_Older(2, "Memory allocation failed : xmlSAX2Characters: huge text node"))
    assert not is_library_limit(_Older(76, "Opening and ending tag mismatch: b line 1 and a"))


def _utf(s: str) -> bytes:
    raw = s.encode("utf-8")
    return struct.pack(">H", len(raw)) + raw


def test_abx_text_after_a_child_element_is_in_the_tree() -> None:
    # <r><b/>after</r>: START_TAG r, START_TAG b, END_TAG b, TEXT, END_TAG r.
    raw = (
        b"ABX\x00" + b"\x22" + _utf("r") + b"\x22" + _utf("b") + b"\x23" + _utf("b")
        + b"\x24" + _utf("after") + b"\x23" + _utf("r")
    )
    tree = _parse(AbxParser(), raw).data["tree"]
    assert tree["@children"] == [{"@tag": "b", "@tail": "after"}]


def test_recursion_limit_is_said_as_crushs_limit() -> None:
    issue = ParseIssue("plist.parse_failed", detail=exception_detail(RecursionError("x")))
    assert "nested deeper than Crush can follow" in render(issue)
    assert issue_from_exception(RecursionError()) == ParseIssue("common.nesting_limit")
    assert exception_detail(ValueError("plain")) == "plain"


@pytest.mark.forensic(
    category="Known-output Verification",
    subject="JSON",
    desc="JSON nested deeper than Crush can follow must say so, not end in a generic parse error",
)
def test_deep_json_says_it_is_crushs_limit() -> None:
    result = _parse(JsonParser(), b"[" * 100_000 + b"]" * 100_000, name="deep.json")
    assert result.metadata["Status"] == ParseIssue("common.nesting_limit")
    assert result.metadata["Format"] == ParseIssue("json.format_not_decoded")
    assert result.viewer_type == "text"


def test_deep_plist_says_it_is_crushs_limit() -> None:
    depth = 5000
    raw = (
        b'<?xml version="1.0" encoding="UTF-8"?><plist version="1.0">'
        + b"<array>" * depth + b"</array>" * depth + b"</plist>"
    )
    result = _parse(PlistParser(), raw, name="deep.plist")
    assert result.metadata["Parse error"].detail == ParseIssue("common.nesting_limit")
