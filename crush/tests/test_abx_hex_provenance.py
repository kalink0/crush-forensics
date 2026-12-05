# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Byte provenance of the ABX tree for its embedded Show Hex pane
(abx_decoder.AbxNode, abx_parser._byte_ranges).

The test file is written here token by token, so every check knows which
bytes each tree row has to point at and reads them back out of the file.
"""
from __future__ import annotations

import struct
from typing import Any

import pytest

from crush.core.vfs import BytesVFS
from crush.parsers import abx_parser
from crush.parsers.abx_decoder import decode_abx
from crush.parsers.abx_parser import AbxParser
from crush.viewers.abx_viewer import AbxViewer
from crush.viewers.tree_viewer import TreeViewer

# Token types (low nibble) and value types (high nibble) of Android's
# BinaryXmlSerializer.
START_DOCUMENT, END_DOCUMENT, START_TAG, END_TAG, TEXT, CDSECT, COMMENT = 0, 1, 2, 3, 4, 5, 9
ATTRIBUTE = 15
NULL, STRING, INTERNED, INT, TRUE = 0x10, 0x20, 0x30, 0x60, 0xC0


class _Writer:
    """Writes ABX tokens and remembers where each one is."""

    def __init__(self) -> None:
        self.data = bytearray(b"ABX\x00")
        self._pool: list[str] = []
        self.at: dict[str, tuple[int, int]] = {}

    @staticmethod
    def _utf(s: str) -> bytes:
        raw = s.encode("utf-8")
        return struct.pack(">H", len(raw)) + raw

    def _interned(self, s: str) -> bytes:
        if s in self._pool:
            return struct.pack(">H", self._pool.index(s))
        self._pool.append(s)
        return b"\xff\xff" + self._utf(s)

    def token(self, label: str | None, head: int, body: bytes = b"") -> None:
        start = len(self.data)
        self.data += bytes([head]) + body
        if label:
            self.at[label] = (start, len(self.data))

    def start(self, name: str, label: str | None = None) -> None:
        self.token(label, INTERNED | START_TAG, self._interned(name))

    def end(self, name: str, label: str | None = None) -> None:
        self.token(label, INTERNED | END_TAG, self._interned(name))

    def attr(self, name: str, value: Any, label: str | None = None) -> None:
        if value is True:
            self.token(label, TRUE | ATTRIBUTE, self._interned(name))
        elif isinstance(value, int):
            self.token(label, INT | ATTRIBUTE, self._interned(name) + struct.pack(">i", value))
        else:
            self.token(label, STRING | ATTRIBUTE, self._interned(name) + self._utf(value))

    def text(self, s: str, label: str | None = None, kind: int = TEXT) -> None:
        self.token(label, STRING | kind, self._utf(s))


def _prefs() -> _Writer:
    """A SharedPreferences file as Android writes it:

    <map xmlns:app="urn:x"><!--note--><string name="greeting">hello</string>
    <int name="count" value="5"/><boolean name="on" value="true"/>
    <set name="tags"><string>x</string><string><![CDATA[y]]></string></set></map>
    """
    w = _Writer()
    w.token(None, NULL | START_DOCUMENT)
    w.start("map", "map")
    w.attr("xmlns:app", "urn:x", "xmlns")
    w.text("note", "comment", kind=COMMENT)
    w.start("string", "greeting.start")
    w.attr("name", "greeting", "greeting.name")
    w.text("hello", "greeting.text")
    w.end("string", "greeting.end")
    w.start("int", "count.start")
    w.attr("name", "count")
    w.attr("value", 5, "count.value")
    w.end("int", "count.end")
    w.start("boolean")
    w.attr("name", "on")
    w.attr("value", True, "on.value")
    w.end("boolean")
    w.start("set", "tags.start")
    w.attr("name", "tags")
    w.start("string")
    w.text("x", "tags.x")
    w.end("string")
    w.start("string")
    w.text("y", "tags.y", kind=CDSECT)
    w.end("string")
    w.end("set", "tags.end")
    w.end("map", "map.end")
    w.token(None, NULL | END_DOCUMENT)
    return w


def _parse(raw: bytes) -> Any:
    vfs = BytesVFS(raw, name="prefs.xml")
    return AbxParser().parse(vfs.root(), vfs)


def _paths(obj: Any, path: tuple[str, ...] = ()) -> set[tuple[str, ...]]:
    """Every row path TreeViewer builds for *obj* (dict keys and list indexes)."""
    out = {path} if path else set()
    if isinstance(obj, dict):
        for k, v in obj.items():
            out |= _paths(v, path + (str(k),))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            out |= _paths(v, path + (str(i),))
    return out


def test_every_range_is_a_tree_row_inside_the_file() -> None:
    w = _prefs()
    data = _parse(bytes(w.data)).data
    ranges = data["ranges"]
    assert data["raw"] == bytes(w.data)
    assert ranges and set(ranges) <= _paths(data["tree"])
    for meta in ranges.values():
        s, e = meta["byte_range"]
        assert 0 <= s < e <= len(w.data)
        for hs, he in meta["highlight_ranges"]:
            assert s <= hs < he <= e


def test_rows_point_at_the_tokens_they_were_decoded_from() -> None:
    w = _prefs()
    data = _parse(bytes(w.data)).data
    tree, ranges = data["tree"], data["ranges"]
    at = w.at

    def rng(*path: str) -> tuple[int, int]:
        return ranges[path]["byte_range"]

    # The root's tag: its start and end tag tokens.
    assert ranges[("@tag",)]["highlight_ranges"] == [at["map"], at["map.end"]]
    # The comment, its first child.
    assert tree["@children"][0]["@text"] == "note"
    assert rng("@children", "0") == at["comment"]
    # An element's own rows.
    greeting = ("@children", "1")
    assert rng(*greeting) == (at["greeting.start"][0], at["greeting.end"][1])
    assert rng(*greeting, "@attribs", "name") == at["greeting.name"]
    assert rng(*greeting, "@text") == at["greeting.text"]
    # The map entries <map> shows by name: the text, the value attribute.
    assert tree["greeting"] == "hello" and rng("greeting") == at["greeting.text"]
    assert tree["count"] == "5" and rng("count") == at["count.value"]
    assert w.data[at["count.value"][1] - 4:at["count.value"][1]] == struct.pack(">i", 5)
    assert tree["on"] == "true" and rng("on") == at["on.value"]
    # An entry whose value is the element itself, with its rows below it.
    assert rng("tags") == (at["tags.start"][0], at["tags.end"][1])
    assert rng("tags", "@children", "0", "@text") == at["tags.x"]
    assert rng("tags", "@children", "1", "@text") == at["tags.y"]  # CDATA
    # The namespace declaration isn't an attribute of the parsed XML.
    assert "@attribs" not in tree
    assert ("@attribs",) not in ranges
    assert () not in ranges  # the root's rows are the tree's top level


def test_several_roots_skip_the_wrapper_the_decoder_adds() -> None:
    w = _Writer()
    w.start("a", "a")
    w.end("a")
    w.start("b", "b")
    w.attr("k", "v", "b.k")
    w.end("b")
    data = _parse(bytes(w.data)).data
    assert data["tree"]["@tag"] == "abx-root"
    ranges = data["ranges"]
    assert ("@tag",) not in ranges  # the wrapper is in no byte of the file
    assert ranges[("@children", "0", "@tag")]["byte_range"][0] == w.at["a"][0]
    assert ranges[("@children", "1", "@attribs", "k")]["byte_range"] == w.at["b.k"]


def test_no_ranges_when_the_parsed_xml_does_not_line_up(monkeypatch: pytest.MonkeyPatch) -> None:
    w = _prefs()
    real = abx_parser.decode_abx

    def dropping(raw: bytes) -> Any:
        decoded = real(raw)
        del decoded.nodes[2]
        return decoded

    monkeypatch.setattr(abx_parser, "decode_abx", dropping)
    result = _parse(bytes(w.data))
    assert result.data["tree"]["greeting"] == "hello"  # the tree itself is as before
    assert result.data["ranges"] == {}
    # ... and the Properties panel says why Show Hex highlights nothing.
    issue = result.metadata["Hex offsets"]
    assert issue.code == "abx.offsets_mismatch"
    assert issue.params == {"index": 3, "parsed": "<string>", "decoded": "<int>"}
    assert "node 3" in str(issue)


def test_mismatch_names_a_comment_as_the_tree_does(monkeypatch: pytest.MonkeyPatch) -> None:
    w = _prefs()
    real = abx_parser.decode_abx

    def as_comment(raw: bytes) -> Any:
        decoded = real(raw)
        decoded.nodes[2].kind = "comment"
        return decoded

    monkeypatch.setattr(abx_parser, "decode_abx", as_comment)
    issue = _parse(bytes(w.data)).metadata["Hex offsets"]
    assert issue.code == "abx.offsets_mismatch"
    assert issue.params == {"index": 3, "parsed": "<string>", "decoded": "#comment"}


def test_no_ranges_when_one_side_has_more_nodes(monkeypatch: pytest.MonkeyPatch) -> None:
    w = _prefs()
    real = abx_parser.decode_abx
    counts: dict[str, int] = {}

    def dropping_last(raw: bytes) -> Any:
        decoded = real(raw)
        counts["whole"] = len(decoded.nodes)
        del decoded.nodes[-1]
        return decoded

    monkeypatch.setattr(abx_parser, "decode_abx", dropping_last)
    result = _parse(bytes(w.data))
    assert result.data["ranges"] == {}
    issue = result.metadata["Hex offsets"]
    assert issue.code == "abx.offsets_count"
    assert issue.params == {"parsed": counts["whole"], "decoded": counts["whole"] - 1}


def test_no_tree_says_why_there_are_no_ranges() -> None:
    w = _prefs()
    cut = bytes(w.data[:w.at["tags.x"][0] + 2])  # inside open elements: no tree
    result = _parse(cut)
    assert "error" in result.data["tree"] and result.data["ranges"] == {}
    assert result.metadata["Hex offsets"].code == "abx.offsets_unavailable"


def test_decoder_nodes_in_document_order() -> None:
    w = _prefs()
    nodes = decode_abx(bytes(w.data)).nodes
    assert [(n.kind, n.name) for n in nodes] == [
        ("element", "map"), ("comment", ""), ("element", "string"), ("element", "int"),
        ("element", "boolean"), ("element", "set"), ("element", "string"), ("element", "string"),
    ]
    assert nodes[0].text == []  # its first child came first
    assert nodes[0].attrs == [("xmlns:app", w.at["xmlns"])]


def test_file_cut_after_its_root_keeps_its_ranges() -> None:
    w = _prefs()
    whole = _parse(bytes(w.data))
    # END_DOCUMENT replaced by a TEXT token cut inside its length: the
    # decoder stops there and writes its truncation marker, a comment after
    # the root -- outside the root's subtree, so outside the tree.
    cut = bytes(w.data[:-1]) + bytes([STRING | TEXT, 0])
    result = _parse(cut)
    warnings = result.metadata["Warnings"]
    assert any(w.code == "abx.truncated" for w in warnings)
    assert "error" not in result.data["tree"]
    assert result.data["ranges"] and result.data["ranges"] == whole.data["ranges"]
    assert "Hex offsets" not in result.metadata


def test_comment_before_the_root_keeps_the_ranges() -> None:
    w = _Writer()
    w.text("generated", kind=COMMENT)  # outside every element
    w.start("r", "r")
    w.attr("k", "v", "r.k")
    w.end("r")
    result = _parse(bytes(w.data))
    ranges = result.data["ranges"]
    assert ranges[("@attribs", "k")]["byte_range"] == w.at["r.k"]
    assert "Hex offsets" not in result.metadata


def test_tail_rows_point_at_the_text_tokens_after_their_node() -> None:
    # <r>before<a/>after<!--c-->two<b>in</b>thr<![CDATA[ee]]></r>
    w = _Writer()
    w.start("r")
    w.text("before", "before")
    w.start("a")
    w.end("a")
    w.text("after", "a.tail")
    w.text("c", kind=COMMENT)
    w.text("two", "c.tail")
    w.start("b")
    w.text("in", "b.text")
    w.end("b")
    w.text("thr", "b.tail1")
    w.text("ee", "b.tail2", kind=CDSECT)
    w.end("r")
    data = _parse(bytes(w.data)).data
    tree, ranges, at = data["tree"], data["ranges"], w.at
    assert [c.get("@tail") for c in tree["@children"]] == ["after", "two", "three"]
    assert ranges[("@text",)]["highlight_ranges"] == [at["before"]]
    assert ranges[("@children", "0", "@tail")]["highlight_ranges"] == [at["a.tail"]]
    assert ranges[("@children", "1", "@tail")]["highlight_ranges"] == [at["c.tail"]]
    assert ranges[("@children", "2", "@tail")]["highlight_ranges"] == [at["b.tail1"], at["b.tail2"]]
    assert ranges[("@children", "2", "@text")]["highlight_ranges"] == [at["b.text"]]
    assert set(ranges) <= _paths(tree)


def test_map_and_repeated_name_rows_cover_their_entries() -> None:
    # <r><item name="x" value="1"/><item name="x" value="2"/><item name="y">t</item></r>:
    # not a <map>, so the entries are under "@map"; "x" is listed twice.
    w = _Writer()
    w.start("r")
    for label, value in (("x0", "1"), ("x1", "2")):
        w.start("item")
        w.attr("name", "x")
        w.attr("value", value, label)
        w.end("item")
    w.start("item")
    w.attr("name", "y")
    w.text("t", "y")
    w.end("item")
    w.end("r")
    data = _parse(bytes(w.data)).data
    tree, ranges = data["tree"], data["ranges"]
    assert tree["@map"] == {"x": ["1", "2"], "y": "t"}
    at = w.at
    assert ranges[("@map", "x", "0")]["byte_range"] == at["x0"]
    assert ranges[("@map", "x")]["highlight_ranges"] == [at["x0"], at["x1"]]
    assert ranges[("@map",)]["highlight_ranges"] == [at["x0"], at["x1"], at["y"]]


# -- Through the viewer -------------------------------------------------------

def _viewer(qapp: Any, raw: bytes) -> tuple[AbxViewer, TreeViewer]:  # noqa: ARG001 -- qapp starts the QApplication
    viewer = AbxViewer(_parse(raw).data)
    viewer.show()
    tv = viewer._tree
    assert tv._raw == raw
    tv._toggle_hex_view()
    return viewer, tv  # the caller keeps the viewer alive


def _top_row(tv: TreeViewer, key: str) -> Any:
    for row in range(tv._model.rowCount()):
        index = tv._model.index(row, 0)
        if index.data() == key:
            return index
    raise AssertionError(key)


def test_selecting_a_row_highlights_its_bytes(qapp: Any) -> None:
    w = _prefs()
    _keep, tv = _viewer(qapp, bytes(w.data))
    tv._tree.setCurrentIndex(_top_row(tv, "count"))
    assert tv._mapped_view is not None
    assert tv._mapped_view.hex_viewer._focus_range == w.at["count.value"]


def test_clicking_a_byte_selects_its_row(qapp: Any) -> None:
    w = _prefs()
    _keep, tv = _viewer(qapp, bytes(w.data))
    assert tv._mapped_view is not None
    tv._mapped_view._select_deepest_item_for_offset(w.at["on.value"][0] + 1)
    current = tv._tree.currentIndex()
    assert current.data() == "on"
