# SPDX-License-Identifier: Apache-2.0
"""Show Hex for binary plists: where each row's value is in the file
(crush/parsers/bplist_offsets.py), and the trees that show it."""
from __future__ import annotations

import datetime
from io import BytesIO
import plistlib
import struct
from typing import Any

from PySide6.QtGui import QStandardItem

from crush.core.vfs import BytesVFS
from crush.parsers.bplist_offsets import bplist_offsets
from crush.parsers.plist_parser import PlistParser
from crush.third_party.ccl_bplist import load
from crush.viewers.tree_text_viewer import TreeTextViewer
from crush.viewers.tree_viewer import _USER_ROLE, TreeViewer, _ObjRef

_DOC = {
    "name": "Crush", "n": -5, "big": 2**40, "pi": 3.5, "ok": True,
    "when": datetime.datetime(2020, 1, 2), "blob": b"\x00\x01\x02", "uni": "Grüße",
    "list": [1, "two", {"three": 3}], "empty": {}, "none": [], "long": "x" * 40,
}


def _bplist(objects: list[bytes], top: int = 0, ref_size: int = 1) -> bytes:
    """A bplist00 file of *objects* (each already encoded, with references
    of *ref_size* bytes), in that order."""
    body = bytearray(b"bplist00")
    offsets = []
    for obj in objects:
        offsets.append(len(body))
        body += obj
    table_at = len(body)
    body += bytes(offsets) if table_at < 256 else b"".join(struct.pack(">H", o) for o in offsets)
    size = 1 if table_at < 256 else 2
    body += struct.pack(">6xBBQQQ", size, ref_size, len(objects), top, table_at)
    return bytes(body)


def _ascii(text: str) -> bytes:
    return bytes([0x50 | len(text)]) + text.encode("ascii")


def _parse(raw: bytes) -> Any:
    vfs = BytesVFS(raw, name="test.plist")
    return PlistParser().parse(vfs.root(), vfs)


def _tree_paths(viewer: TreeViewer) -> set[tuple[str, ...]]:
    viewer._populate_all(viewer._model.invisibleRootItem())
    paths: set[tuple[str, ...]] = set()

    def walk(parent: QStandardItem) -> None:
        for row in range(parent.rowCount()):
            item = parent.child(row, 0)
            ref = item.data(_USER_ROLE)
            if isinstance(ref, _ObjRef):
                paths.add(ref.path)
            walk(item)

    walk(viewer._model.invisibleRootItem())
    return paths


def test_every_row_gets_its_object_bytes() -> None:
    raw = plistlib.dumps(_DOC, fmt=plistlib.FMT_BINARY)
    offsets = bplist_offsets(raw, load(BytesIO(raw)))
    assert offsets.issue is None

    def payload(path: tuple[str, ...]) -> bytes:
        start, end = offsets.ranges[path]["byte_range"]
        return raw[start:end]

    assert payload(("name",)) == b"\x55Crush"
    assert payload(("uni",)).endswith("Grüße".encode("utf_16_be"))
    assert payload(("blob",)) == b"\x43\x00\x01\x02"
    assert payload(("n",))[1:] == struct.pack(">q", -5)
    assert payload(("pi",))[1:] == struct.pack(">d", 3.5)
    assert payload(("ok",)) == b"\x09"
    assert payload(("long",))[-40:] == b"x" * 40
    assert payload(("list", "1")) == b"\x53two"
    assert payload(("list", "2", "three")) == b"\x10\x03"
    assert payload(("empty",)) == b"\xd0"


def test_paths_are_the_tree_rows(qapp) -> None:
    raw = plistlib.dumps(_DOC, fmt=plistlib.FMT_BINARY)
    offsets = bplist_offsets(raw, load(BytesIO(raw)))
    viewer = TreeViewer(_parse(raw).data)
    assert set(offsets.ranges) == _tree_paths(viewer)


def test_dict_entry_highlights_its_key_too() -> None:
    raw = plistlib.dumps({"key": "value"}, fmt=plistlib.FMT_BINARY)
    meta = bplist_offsets(raw, load(BytesIO(raw))).ranges[("key",)]
    highlighted = [raw[s:e] for s, e in meta["highlight_ranges"]]
    assert highlighted == [b"\x55value", b"\x53key"]  # the value first: scrolled to


def test_duplicate_key_shows_its_last_value() -> None:
    # {"a": "first", "a": "second"}: ccl_bplist keeps the last value.
    raw = _bplist([b"\xd2\x01\x01\x02\x03", _ascii("a"), _ascii("first"), _ascii("second")])
    loaded = load(BytesIO(raw))
    assert loaded == {"a": "second"}
    start, end = bplist_offsets(raw, loaded).ranges[("a",)]["byte_range"]
    assert raw[start:end] == _ascii("second")


def test_shared_object_and_click_back() -> None:
    # ["same", "same"] as one string object referenced twice.
    raw = _bplist([b"\xa2\x01\x01", _ascii("same")])
    offsets = bplist_offsets(raw, load(BytesIO(raw)))
    assert offsets.ranges[("0",)]["byte_range"] == offsets.ranges[("1",)]["byte_range"]
    start, _end = offsets.ranges[("1",)]["byte_range"]
    assert offsets.index(start) == ("0",)  # a byte belongs to the first row that shows it
    assert offsets.index(len(raw) - 1) is None  # the trailer belongs to no row


def test_top_level_scalar() -> None:
    raw = plistlib.dumps("just text", fmt=plistlib.FMT_BINARY)
    ranges = bplist_offsets(raw, load(BytesIO(raw))).ranges
    assert list(ranges) == [("value",)]


def test_disagreement_gives_an_issue_not_ranges() -> None:
    raw = plistlib.dumps({"a": [1, 2]}, fmt=plistlib.FMT_BINARY)
    mismatch = bplist_offsets(raw, {"a": [1]})
    assert mismatch.ranges == {}
    assert mismatch.issue is not None and mismatch.issue.code == "plist.offsets_mismatch"
    assert mismatch.issue.params["path"] == "a"
    # A trailer whose offset table runs into the trailer itself.
    bad_trailer = raw[:-8] + struct.pack(">Q", len(raw) - 33)
    unreadable = bplist_offsets(bad_trailer, load(BytesIO(raw)))
    assert unreadable.ranges == {}
    assert unreadable.issue is not None and unreadable.issue.code == "plist.offsets_unavailable"


def test_two_byte_offset_table() -> None:
    # ["x" * 300, "end"]: "end" starts past byte 255, so the offset table
    # needs two bytes per offset. The string's length is a long count
    # (0x5F, then an int marker 0x11 and two bytes).
    long_text = b"\x5f\x11" + struct.pack(">H", 300) + b"x" * 300
    raw = _bplist([b"\xa2\x01\x02", long_text, _ascii("end")])
    assert raw[-26] == 2  # the trailer's offset size
    offsets = bplist_offsets(raw, load(BytesIO(raw)))
    assert offsets.issue is None
    start, end = offsets.ranges[("0",)]["byte_range"]
    assert raw[start:end] == long_text
    start, end = offsets.ranges[("1",)]["byte_range"]
    assert start > 255 and raw[start:end] == _ascii("end")


def test_two_byte_object_references() -> None:
    # {"k": ["x"]} with references of two bytes each.
    raw = _bplist(
        [b"\xd1\x00\x01\x00\x02", _ascii("k"), b"\xa1\x00\x03", _ascii("x")], ref_size=2,
    )
    loaded = load(BytesIO(raw))
    assert loaded == {"k": ["x"]}
    offsets = bplist_offsets(raw, loaded)
    assert offsets.issue is None
    entry = offsets.ranges[("k",)]["highlight_ranges"]
    assert [raw[s:e] for s, e in entry] == [b"\xa1\x00\x03", _ascii("k")]
    start, end = offsets.ranges[("k", "0")]["byte_range"]
    assert raw[start:end] == _ascii("x")


def test_sixteen_byte_int() -> None:
    # plistlib writes an int of 2**63 or more as a 16-byte int (marker 0x14).
    raw = plistlib.dumps({"big": 2**63}, fmt=plistlib.FMT_BINARY)
    offsets = bplist_offsets(raw, load(BytesIO(raw)))
    assert offsets.issue is None
    start, end = offsets.ranges[("big",)]["byte_range"]
    assert raw[start:end] == b"\x14" + (2**63).to_bytes(16, "big")


def test_data_running_past_the_end_of_the_file() -> None:
    # [data] whose long count says 65,535 bytes; the file ends long before.
    raw = _bplist([b"\xa1\x01", b"\x4f\x11\xff\xff" + b"\x00" * 4])
    offsets = bplist_offsets(raw, load(BytesIO(raw)))
    assert offsets.ranges == {}
    assert offsets.issue is not None and offsets.issue.code == "plist.offsets_unavailable"
    assert "past the end of the file" in offsets.issue.detail


def test_clicking_a_byte_selects_its_row(qapp) -> None:
    raw = plistlib.dumps(_DOC, fmt=plistlib.FMT_BINARY)
    result = _parse(raw)
    viewer = TreeTextViewer(result.data, **result.viewer_hints)
    decoded = viewer._tabs.widget(0)
    assert isinstance(decoded, TreeViewer) and decoded._mapped_view is not None
    start, end = result.viewer_hints["byte_ranges"][("list", "2", "three")]["byte_range"]
    decoded._mapped_view._select_deepest_item_for_offset(start + 1)
    item = decoded._model.itemFromIndex(decoded._tree.currentIndex())
    assert item.data(_USER_ROLE).path == ("list", "2", "three")
    assert decoded._mapped_view.hex_viewer._focus_range == (start, end)


def _keyed_archive() -> bytes:
    return plistlib.dumps({
        "$archiver": "NSKeyedArchiver", "$version": 100000,
        "$top": {"root": plistlib.UID(1)},
        "$objects": [
            "$null",
            {"$class": plistlib.UID(2), "NS.string": "hello"},
            {"$classname": "NSMutableString", "$classes": ["NSMutableString", "NSString", "NSObject"]},
        ],
    }, fmt=plistlib.FMT_BINARY)


def test_keyed_archive_hex_on_stored_archive_only(qapp) -> None:
    result = _parse(_keyed_archive())
    assert result.viewer_hints["resolved"]
    viewer = TreeTextViewer(result.data, **result.viewer_hints)
    tabs = {viewer._tabs.tabText(i): viewer._tabs.widget(i) for i in range(viewer._tabs.count())}
    # The resolved tree isn't the file's structure: no Show Hex (yet).
    assert tabs["Decoded"]._mapped_view is None
    stored = tabs["Stored archive"]
    assert stored._mapped_view is not None
    assert _tree_paths(stored) == set(result.viewer_hints["byte_ranges"])


def test_xml_plist_has_no_hex(qapp) -> None:
    result = _parse(plistlib.dumps(_DOC, fmt=plistlib.FMT_XML))
    assert "byte_ranges" not in result.viewer_hints
    assert "Hex offsets" not in result.metadata
