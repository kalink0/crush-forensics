# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Hive box reader and parser against the fixtures Hive's own writer
produced (crush/tests/fixtures/hive, see its README for the coverage matrix).

Expected values come from the generators' input (*.expected.json), never
from this reader."""
from __future__ import annotations

import gzip
import json
import math
import os
import shutil
import struct
from pathlib import Path
from typing import Any

import pytest

from crush.core.passwords import WrongPasswordError
from crush.core.registry import ParserRegistry
from crush.core.vfs import DirectoryVFS, VFSNode
from crush.formats import hive as hf
from crush.parsers.hive_parser import HiveParser, parse_key_text, read_box, to_issues

FIXTURES = Path(__file__).parent / "fixtures"
HIVE = FIXTURES / "hive"
KEY = bytes(range(32))

_BOX_SUFFIXES = (".hive", ".hivec", ".hive.gz")


def _box_files() -> list[Path]:
    return sorted(p for p in HIVE.iterdir() if p.name.endswith(_BOX_SUFFIXES))


def _stem(path: Path) -> str:
    for ext in (".hive.gz", ".hivec", ".hive"):
        if path.name.endswith(ext):
            return path.name[: -len(ext)]
    return path.name


def _data(path: Path) -> bytes:
    raw = path.read_bytes()
    return gzip.decompress(raw) if path.name.endswith(".gz") else raw


def _expected(path: Path) -> dict[str, Any]:
    return json.loads((HIVE / f"{_stem(path)}.expected.json").read_text(encoding="utf-8"))


def _key_for(exp: dict[str, Any]) -> bytes | None:
    return bytes.fromhex(exp["aes_key_hex"]) if "aes_key_hex" in exp else None


def _read(path: Path, key: bytes | None = None):
    data = _data(path)
    return read_box(data, key, len(data)), data


# -- expected-value comparison ------------------------------------------------

def _dart_tdiv(a: int, b: int) -> int:
    """Dart's ~/ on ints: truncation toward zero."""
    q = abs(a) // abs(b)
    return q if (a >= 0) == (b > 0) else -q


def _stored_int(text: str) -> int:
    """What Hive reads back for an int it wrote: int -> float64 -> toInt."""
    return int(float(int(text)))


def _f64_hex(buf: bytes, end: int) -> str:
    return struct.pack(">d", struct.unpack_from("<d", buf, end - 8)[0]).hex()


def _class_reading(node: dict[str, Any]) -> dict[str, Any]:
    """The class (field count + index/value) reading of a custom node."""
    for alt in node.get("interpretations") or [node]:
        if "field count" in alt["facts"]:
            return alt
    raise AssertionError(f"no class reading in {node['text']}")


def _enum_reading(node: dict[str, Any]) -> dict[str, Any]:
    for alt in node.get("interpretations") or [node]:
        if "enum byte" in alt["facts"]:
            return alt
    raise AssertionError(f"no enum reading in {node['text']}")


def _check(exp: dict[str, Any], node: dict[str, Any], buf: bytes, where: str) -> None:
    t = exp["type"]
    assert node["type_id"] == t, f"{where}: type {node['type_id']} != {t}"
    kids = [c["node"] for c in node["children"]]
    if t == hf.T_NULL:
        assert node["text"] == "null", where
    elif t == hf.T_INT:
        assert int(node["text"]) == _stored_int(exp["input"]), where
    elif t == hf.T_DOUBLE:
        assert _f64_hex(buf, node["end"]) == exp["f64"], where
    elif t == hf.T_BOOL:
        assert node["text"] == ("true" if exp["v"] else "false"), where
    elif t == hf.T_STRING:
        assert node["text"] == exp["v"], where
    elif t == hf.T_BYTES:
        if "hex" in exp:
            assert node["text"].replace(" ", "") == exp["hex"], where
        else:
            n = exp["len"]
            assert node["facts"]["length"] == n, where
            content = buf[node["end"] - n:node["end"]]
            assert content == bytes(i & 0xFF for i in range(n)), where
    elif t in (hf.T_INT_LIST, hf.T_INT_SET):
        assert [int(k["text"]) for k in kids] == [_stored_int(x) for x in exp["items"]], where
    elif t in (hf.T_DOUBLE_LIST, hf.T_DOUBLE_SET):
        assert [_f64_hex(buf, k["end"]) for k in kids] == exp["items"], where
    elif t == hf.T_BOOL_LIST:
        assert [k["text"] == "true" for k in kids] == exp["items"], where
    elif t in (hf.T_STRING_LIST, hf.T_STRING_SET):
        assert [k["text"] for k in kids] == exp["items"], where
    elif t in (hf.T_LIST, hf.T_SET):
        assert len(kids) == len(exp["items"]), where
        for i, (e, k) in enumerate(zip(exp["items"], kids)):
            _check(e, k, buf, f"{where}[{i}]")
    elif t == hf.T_MAP:
        assert len(kids) == 2 * len(exp["entries"]), where
        for i, (ek, ev) in enumerate(exp["entries"]):
            _check(ek, kids[2 * i], buf, f"{where} key #{i}")
            _check(ev, kids[2 * i + 1], buf, f"{where} value #{i}")
    elif t == hf.T_HIVE_LIST:
        assert node["facts"]["box"] == exp["box"], where
        assert [k["text"] for k in kids] == [str(k["v"]) for k in exp["keys"]], where
    elif t == hf.T_DATETIME_LEGACY:
        assert node["facts"]["milliseconds since epoch"] == int(exp["ms"]), where
    elif t == hf.T_BIGINT:
        assert node["text"] == exp["v"], where
    elif t == hf.T_DATETIME:
        us = int(exp["us"])
        if exp["encoding"] == "ms":
            us = _dart_tdiv(us, 1000) * 1000
        assert node["facts"]["microseconds since epoch"] == us, where
        assert node["facts"]["isUtc"] is exp["is_utc"], where
    elif t == hf.T_DURATION:
        us = int(exp["us"])
        if exp["encoding"] == "ms":
            us = _dart_tdiv(us, 1000) * 1000
        assert node["facts"]["microseconds"] == us, where
    else:
        assert node["facts"]["declared type ID"] == exp["declared"], where
        if "fields" in exp:
            reading = _class_reading(node)
            assert reading["heuristic"], where
            got = [(c["label"], c["node"]) for c in reading["children"]]
            assert [lbl for lbl, _ in got] == [f"field {i}" for i, _ in exp["fields"]], where
            for (idx, e), (_lbl, k) in zip(exp["fields"], got):
                _check(e, k, buf, f"{where}.field{idx}")
        elif "enum_byte" in exp:
            assert _enum_reading(node)["facts"]["enum byte"] == exp["enum_byte"], where
        elif "counter" in exp:
            # Hand-written adapter: no generator reading fits, raw bytes shown.
            assert node["issue"].code == "hive.custom_no_reading", where
            payload = struct.pack("<I", exp["counter"]) + exp["text"].encode("utf-8")
            assert node["facts"]["payload length"] == len(payload), where
            assert buf[node["end"] - len(payload):node["end"]] == payload, where
        else:
            assert "no payload" in node["text"], where


def _check_frames(exp_frames: list[dict[str, Any]], records: list[dict[str, Any]], data: bytes) -> None:
    assert len(records) == len(exp_frames)
    for e, r in zip(exp_frames, records):
        where = f"frame {e['index']}"
        assert r["key"] == e["key"]["v"], where
        assert r["key_type"] == (0 if e["key"]["t"] == "int" else 1), where
        assert r["deleted"] is e["deleted"], where
        assert r["state"] == e["state"], where
        if not e["deleted"]:
            buf = r["value_plain"] if r["value_plain"] is not None else data
            assert r["value"] is not None, f"{where}: {[str(i) for i in r['issues']]}"
            _check(e["value"], r["value"], buf, where)


_INTACT = [
    p for p in _box_files()
    if "damage" not in _expected(p) and "overlong" not in p.name
]


@pytest.mark.parametrize("path", [p for p in _INTACT if "aes_key_hex" not in _expected(p)], ids=lambda p: p.name)
def test_fixture_matches_expected(path: Path) -> None:
    exp = _expected(path)
    result, data = _read(path)
    assert result.data["stop"] is None
    assert result.data["recovered"] == []
    _check_frames(exp["frames"], result.data["records"], data)


@pytest.mark.parametrize("path", [p for p in _INTACT if "aes_key_hex" in _expected(p)], ids=lambda p: p.name)
def test_encrypted_fixture_matches_expected(path: Path) -> None:
    exp = _expected(path)
    result, data = _read(path, _key_for(exp))
    assert result.data["stop"] is None
    _check_frames(exp["frames"], result.data["records"], data)
    seeds = exp.get("crc_seeds") or [exp["crc_seed"]] * len(exp["frames"])
    assert [r["crc_seed"] for r in result.data["records"]] == seeds
    # RAW stays the stored ciphertext; the decrypted bytes are separate.
    for r in result.data["records"]:
        if not r["deleted"]:
            assert r["value_raw"] == data[r["value_range"][0]:r["value_range"][1]]
            assert r["value_plain"] is not None and r["value_plain"] != r["value_raw"]


# -- detection ----------------------------------------------------------------

def _node(vfs: DirectoryVFS, name: str) -> VFSNode:
    return next(c for c in vfs.root().children if c.name == name)


def test_detection_of_every_unencrypted_fixture() -> None:
    """Every intact unencrypted box (incl. one whose first frame is a
    Duration, and the seed-0 encrypted IsolatedHive box) is detected by
    content; key-seeded encrypted boxes are not."""
    import crush.parsers  # noqa: F401 -- registers the parsers

    vfs = DirectoryVFS(HIVE)
    for path in _box_files():
        if path.name.endswith(".gz"):
            continue
        exp = _expected(path)
        node = _node(vfs, path.name)
        detected = HiveParser().can_parse_node(node, vfs)
        # An empty file holds no frame to recognise; a key-seeded first
        # frame fails the seed-0 CRC.
        expected = path.stat().st_size > 0 and exp.get("crc_seed") != "key"
        assert detected is expected, path.name
        if detected:
            assert isinstance(ParserRegistry.best(node, vfs), HiveParser), path.name


def test_no_other_fixture_is_detected_as_hive() -> None:
    """False-positive check over every other committed fixture."""
    vfs = DirectoryVFS(FIXTURES)
    parser = HiveParser()
    for node in vfs.root().children:
        if node.is_dir:
            continue
        assert not parser.can_parse_node(node, vfs), node.name


def test_detection_does_not_use_the_name(tmp_path: Path) -> None:
    src = HIVE / "ce_types.hive"
    dst = tmp_path / "no_extension"
    shutil.copyfile(src, dst)
    vfs = DirectoryVFS(tmp_path)
    assert HiveParser().can_parse_node(_node(vfs, "no_extension"), vfs)


# -- states, damage, recovery ---------------------------------------------------

def test_states_and_counts() -> None:
    result, _ = _read(HIVE / "ce_overwrite_delete.hive")
    states = [r["state"] for r in result.data["records"]]
    assert states == [
        "Overwritten", "Overwritten", "Live", "Deleted", "Overwritten",
        "Overwritten", "Live", "Overwritten", "Deleted", "Live",
    ]
    assert result.metadata["Live"] == "3"
    assert result.metadata["Overwritten"] == "5"
    assert result.metadata["Deleted"] == "2"


def test_int_and_string_keys_are_distinct() -> None:
    result, _ = _read(HIVE / "ce_keys.hive")
    sevens = [r for r in result.data["records"] if r["key_text"] == "7"]
    assert [r["key_type"] for r in sevens] == [0, 1]
    assert all(r["state"] == "Live" for r in sevens)


@pytest.mark.parametrize("name", [
    "ce_damaged_tail.hive", "h223_damaged_tail.hive", "ce_compaction_interrupted.hivec",
])
def test_truncated_files_stop_where_hive_stops(name: str) -> None:
    path = HIVE / name
    exp = _expected(path)
    result, data = _read(path)
    dmg = exp["damage"]
    stop = result.data["stop"]
    assert stop["offset"] == dmg["incomplete_frame_offset"]
    assert stop["reason"].code == "hive.stop_past_eof"
    assert stop["behaviour"].code == "hive.behaviour_recovery"
    assert stop["bytes_after"] == dmg["file_size"] - dmg["incomplete_frame_offset"]
    complete = exp["frames"][: dmg["incomplete_frame_index"]]
    # The live view is what Hive reads: the frames before the cut, with the
    # states Hive's keystore gives them.
    _check_frames(
        [{**f, "state": f["state"]} for f in complete], result.data["records"], data,
    )
    assert result.data["recovered"] == []
    assert "Read stopped" in result.metadata


def test_crc_mismatch_stops_and_recovers() -> None:
    path = HIVE / "ce_crc_mid.hive"
    exp = _expected(path)
    result, data = _read(path)
    dmg = exp["damage"]
    stop = result.data["stop"]
    assert stop["offset"] == dmg["frame_offset"]
    # Without a key a CRC mismatch is either damage or a key-seeded frame.
    assert stop["reason"].code == "hive.stop_crc_no_key"
    assert stop["behaviour"].code == "hive.behaviour_recovery_if_not_encrypted"
    # The damaged frame's value isn't AES-shaped: no unverified frames.
    assert result.data["unverified"] == []
    live = result.data["records"]
    assert [r["key_text"] for r in live] == ["k1", "k2"]
    # Before the damage nothing overwrote k2: in the live view it is Live,
    # as Hive reads it. The later k2 frame is only among the recovered.
    assert [r["state"] for r in live] == ["Live", "Live"]
    assert result.metadata["Live"] == "2"
    rec = result.data["recovered"]
    after = exp["frames"][dmg["frame_index"] + 1:]
    assert [r["key_text"] for r in rec] == [f["key"]["v"] for f in after]
    assert all(r["state"] == "Recovered" for r in rec)
    for e, r in zip(after, rec):
        _check(e["value"], r["value"], data, f"recovered {r['key_text']}")


def test_large_frame() -> None:
    exp = _expected(HIVE / "ce_large_frame.hive.gz")
    result, data = _read(HIVE / "ce_large_frame.hive.gz")
    assert result.data["stop"] is None
    _check_frames(exp["frames"], result.data["records"], data)
    big = result.data["records"][1]
    assert big["length"] > 1024 * 1024
    assert big["inspect_kind"] == "bytes"
    assert len(big["inspect_bytes"]) == 1536 * 1024


def test_overlong_key_reads_as_hive_does() -> None:
    """Hive writes the UTF-8 length modulo 256 into the key length byte: the
    frame is CRC-valid, the key reads as its first 144 bytes and the rest is
    read as the value -- shown with the reason it doesn't decode."""
    for name in ("ce_key_overlong.hive", "h223_key_overlong.hive"):
        result, _ = _read(HIVE / name)
        assert result.data["stop"] is None
        records = result.data["records"]
        assert [r["key_text"] for r in (records[0], records[2])] == ["before", "after"]
        mid = records[1]
        assert mid["key_text"] == "ü" * 72
        assert any(i.code == "hive.custom_no_reading" for i in mid["issues"])


def test_map_repeated_keys_note() -> None:
    result, _ = _read(HIVE / "ce_nested.hive")
    rec = next(r for r in result.data["records"] if r["key_text"] == "map_repeated_keys")
    issue = rec["value"]["issue"]
    assert issue.code == "hive.map_repeated_keys"
    assert issue.params["groups"] == "#0, #1; #2, #3"
    lists = next(r for r in result.data["records"] if r["key_text"] == "map_with_list_keys")
    assert lists["value"]["issue"] is None


def test_enum_zero_lists_both_readings() -> None:
    result, _ = _read(HIVE / "ce_custom.hive")
    rec = next(r for r in result.data["records"] if r["key_text"] == "mood_happy")
    readings = rec["value"]["interpretations"]
    assert {tuple(sorted(r["facts"])) for r in readings} >= {
        ("declared type ID", "enum byte", "layout (heuristic)"),
        ("declared type ID", "field count", "layout (heuristic)"),
    }
    assert rec["heuristic"]


def test_reserved_type_id_is_explicit() -> None:
    """No writer stores type IDs 22-31 or 256-319 (README: gap); the decoder
    reports them instead of guessing."""
    for buf in (bytes([22]), bytes([31]), bytes([21, 0x00, 0x01]), bytes([21, 0x3F, 0x01])):
        vr = hf.decode_value(buf, 0, len(buf))
        assert vr.node is None
        assert to_issues(vr.issues[0]).code == "hive.type_reserved"
    assert hf.declared_type_id(255) == 223
    assert hf.declared_type_id(256) is None and hf.declared_type_id(319) is None
    assert hf.declared_type_id(320) == 224


# -- encryption -----------------------------------------------------------------

def test_wrong_key_is_rejected() -> None:
    wrong = bytes(32)
    for name in ("ce_encrypted.hive", "ce2170_isolated_encrypted.hive", "h223_encrypted.hive"):
        data = (HIVE / name).read_bytes()
        with pytest.raises(WrongPasswordError):
            read_box(data, wrong, len(data))


def test_key_length_is_checked() -> None:
    vfs = DirectoryVFS(HIVE)
    node = _node(vfs, "ce_encrypted.hive")
    with pytest.raises(WrongPasswordError) as info:
        HiveParser().parse(node, vfs, password=b"short")
    assert info.value.args[0].code == "hive.key_length"


def test_seed_zero_encrypted_box() -> None:
    result, _ = _read(HIVE / "ce2170_isolated_encrypted.hive", KEY)
    assert result.data["crc_seeds"] == {"zero": 4, "key": 0}
    assert result.metadata["Encryption"].code == "hive.encryption_key"


def test_seed_zero_encrypted_box_without_key() -> None:
    """Without the key the box is read as Hive would read it; values of AES
    shape that don't decode carry the note, never a claim of encryption."""
    result, _ = _read(HIVE / "ce2170_isolated_encrypted.hive")
    values = [r for r in result.data["records"] if not r["deleted"]]
    assert values and all(r.get("aes_shaped") for r in values)
    assert all(any(i.code == "hive.value_aes_shape" for i in r["issues"]) for r in values)
    assert result.metadata["Values of AES-CBC shape"].params["count"] == len(values)
    # Unencrypted boxes never get the note.
    plain, _ = _read(HIVE / "ce_types.hive")
    assert not any(r.get("aes_shaped") for r in plain.data["records"])


def test_key_seeded_box_without_key_stops_at_zero_with_hint() -> None:
    result, _ = _read(HIVE / "ce_encrypted.hive")
    stop = result.data["stop"]
    assert stop["offset"] == 0 and stop["reason"].code == "hive.stop_crc_no_key"
    assert stop["behaviour"].code == "hive.behaviour_recovery_if_not_encrypted"
    assert stop["hint"].code == "hive.stop_crc_hint"


def test_crc_stop_with_key_keeps_the_plain_texts() -> None:
    result, _ = _read(HIVE / "ce_encrypted_damaged_tail.hive", KEY)
    stop = result.data["stop"]
    assert stop["reason"].code == "hive.stop_past_eof"
    assert stop["behaviour"].code == "hive.behaviour_recovery"
    assert stop["hint"] is None
    assert result.data["unverified"] == [] and result.data["unverified_info"] is None


# -- unverified frames (encrypted box read without its key) --------------------

@pytest.mark.parametrize("name", [
    "ce_encrypted.hive", "h223_encrypted.hive", "ce_isolated_encrypted.hive",
])
def test_encrypted_box_without_key_lists_unverified_frames(name: str) -> None:
    """The keys come from the generator's input; offsets and lengths are
    those of the frames as read with the key, where every CRC is checked."""
    exp = _expected(HIVE / name)
    result, data = _read(HIVE / name)
    assert result.data["records"] == []
    assert result.metadata["Live"] == "0"
    assert result.metadata["Overwritten"] == "0" and result.metadata["Deleted"] == "0"
    unverified = result.data["unverified"]
    assert [r["key"] for r in unverified] == [f["key"]["v"] for f in exp["frames"]]
    assert [r["deleted"] for r in unverified] == [f["deleted"] for f in exp["frames"]]
    assert all(r["state"] == "Unverified" for r in unverified)
    assert all(r["value"] is None for r in unverified)
    assert all(any(i.code == "hive.unverified_frame" for i in r["issues"]) for r in unverified)
    for r in unverified:
        assert r["value_raw"] == data[r["value_range"][0]:r["value_range"][1]]
    verified, _ = _read(HIVE / name, _key_for(exp))
    assert [(r["offset"], r["length"]) for r in unverified] == [
        (r["offset"], r["length"]) for r in verified.data["records"]
    ]
    info = result.data["unverified_info"]
    assert info["count"] == len(exp["frames"]) and info["reaches_end"] is True
    assert result.metadata["Unverified (no key)"].code == "hive.unverified_summary_end"


def test_unverified_positions_are_conditional() -> None:
    result, _ = _read(HIVE / "ce_isolated_encrypted.hive")
    codes = [[i.code for i in r["issues"] if "position" in i.code][0] for r in result.data["unverified"]]
    assert codes == [
        "hive.unverified_position_last",
        "hive.unverified_position_earlier",
        "hive.unverified_position_deleted",
    ]


def test_encrypted_box_with_cut_tail_ends_the_chain_with_its_reason() -> None:
    path = HIVE / "ce_encrypted_damaged_tail.hive"
    exp = _expected(path)
    dmg = exp["damage"]
    result, _ = _read(path)
    unverified = result.data["unverified"]
    complete = exp["frames"][: dmg["incomplete_frame_index"]]
    assert [r["key"] for r in unverified] == [f["key"]["v"] for f in complete]
    info = result.data["unverified_info"]
    assert info["reaches_end"] is False
    assert info["end_offset"] == dmg["incomplete_frame_offset"]
    assert info["end_reason"].code == "hive.stop_past_eof"
    assert result.metadata["Unverified (no key)"].code == "hive.unverified_summary_stop"


def test_mixed_seed_box() -> None:
    """IsolatedHive 2.17 frames (seed 0) continued by 2.26.5 (key seed):
    without the key Hive's reader stops at the first key-seeded frame, the
    rest is unverified; with the key all frames read."""
    path = HIVE / "ce_mixed_seed_encrypted.hive"
    exp = _expected(path)
    result, _ = _read(path)
    assert [r["crc_seed"] for r in result.data["records"]] == ["zero"] * 4
    stop = result.data["stop"]
    assert stop["offset"] > 0 and stop["reason"].code == "hive.stop_crc_no_key"
    assert [r["key"] for r in result.data["unverified"]] == [f["key"]["v"] for f in exp["frames"][4:]]
    assert result.data["unverified_info"]["reaches_end"] is True
    keyed, _ = _read(path, KEY)
    assert keyed.data["stop"] is None
    assert keyed.data["crc_seeds"] == {"zero": 4, "key": 2}


def test_verified_frame_with_a_later_unverified_frame_gets_a_note() -> None:
    """Without the key, the verified "string" frame is Live, but the
    unverified chain holds a later frame for "string": noted, state kept."""
    path = HIVE / "ce_mixed_seed_encrypted.hive"
    result, _ = _read(path)
    later = {r["key"] for r in result.data["unverified"]}
    for rec in result.data["records"]:
        noted = any(i.code == "hive.later_frame_unverified" for i in rec["issues"])
        assert noted is (rec["key"] in later), rec["key"]
    string = next(r for r in result.data["records"] if r["key"] == "string")
    assert string["state"] == "Live"
    assert result.metadata["Live"] == "2"
    keyed, _ = _read(path, KEY)
    assert not any(
        i.code == "hive.later_frame_unverified" for r in keyed.data["records"] for i in r["issues"]
    )


def test_empty_file_says_so() -> None:
    result, _ = _read(HIVE / "ce_empty.hive")
    assert result.data["empty"] is True
    assert result.data["records"] == [] and result.data["stop"] is None
    assert result.metadata["Content status"].code == "hive.file_empty"
    assert "Read stopped" not in result.metadata


# -- choosing the parser ----------------------------------------------------------

class _CountingVFS(DirectoryVFS):
    """Records the size of every peek, the only read choosing a parser makes."""

    def __init__(self, root: Path) -> None:
        super().__init__(root)
        self.peeks: list[int] = []

    def peek(self, node: VFSNode, n: int = 32) -> bytes:
        self.peeks.append(n)
        return super().peek(node, n)


def test_choosing_a_magic_parser_does_not_read_the_first_hive_frame() -> None:
    """A file an earlier parser takes by its magic bytes (Realm) is not read
    further for Hive detection."""
    import crush.parsers  # noqa: F401 -- registers the parsers
    from crush.parsers.realm_parser import RealmParser

    vfs = _CountingVFS(FIXTURES)
    parser = ParserRegistry.best(_node(vfs, "mcdonalds_v9_data.realm"), vfs)
    assert isinstance(parser, RealmParser)
    assert max(vfs.peeks) <= 256


def test_best_still_finds_hive_without_extension(tmp_path: Path) -> None:
    import crush.parsers  # noqa: F401 -- registers the parsers

    shutil.copyfile(HIVE / "ce_custom.hive", tmp_path / "box")
    vfs = _CountingVFS(tmp_path)
    assert isinstance(ParserRegistry.best(_node(vfs, "box"), vfs), HiveParser)


@pytest.mark.parametrize("text", [
    KEY.hex(), KEY.hex(" "), "0x" + KEY.hex().upper(), KEY.hex(":"),
    "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
    "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
])
def test_parse_key_text(text: str) -> None:
    assert parse_key_text(text) == KEY


@pytest.mark.parametrize("text", ["", "zz", KEY.hex()[:-2], "AAEC", "not a key at all"])
def test_parse_key_text_rejects(text: str) -> None:
    assert parse_key_text(text) is None


# -- forensic checks --------------------------------------------------------------

def _copy(tmp_path: Path, name: str = "ce_overwrite_delete.hive") -> Path:
    dst = tmp_path / name
    shutil.copyfile(HIVE / name, dst)
    return dst


def _parse_copy(path: Path):
    vfs = DirectoryVFS(path.parent)
    return HiveParser().parse(_node(vfs, path.name), vfs)


@pytest.mark.forensic(
    category="Source Immutability",
    subject="Hive box",
    desc="HiveParser.parse must leave the box's bytes and mtime unchanged",
)
def test_hive_parser_does_not_modify_source(tmp_path: Path) -> None:
    path = _copy(tmp_path)
    before = (path.read_bytes(), path.stat().st_mtime_ns)
    _parse_copy(path)
    assert (path.read_bytes(), path.stat().st_mtime_ns) == before


@pytest.mark.forensic(
    category="No Side Effects",
    subject="Hive box",
    desc="HiveParser.parse must not create files next to the box (no .lock, no .hivec)",
)
def test_hive_parse_creates_no_sibling_files(tmp_path: Path) -> None:
    path = _copy(tmp_path)
    before = set(tmp_path.iterdir())
    _parse_copy(path)
    assert set(tmp_path.iterdir()) == before


@pytest.mark.skipif(os.name == "nt", reason="chmod semantics differ on Windows")
@pytest.mark.forensic(
    category="Read-only Media",
    subject="Hive box",
    desc="HiveParser.parse must work when the box file is chmod 0o444",
)
def test_hive_parser_works_on_readonly_media(tmp_path: Path) -> None:
    path = _copy(tmp_path)
    path.chmod(0o444)
    try:
        result = _parse_copy(path)
        assert len(result.data["records"]) == 10
    finally:
        path.chmod(0o644)


@pytest.mark.forensic(
    category="Known-output Verification",
    subject="Hive box",
    desc="Boxes written by hive 2.2.3 and hive_ce 2.26.5 must read to the values the writer was given",
)
def test_hive_known_output() -> None:
    for name in ("ce_types.hive", "h223_types.hive"):
        exp = _expected(HIVE / name)
        result, data = _read(HIVE / name)
        _check_frames(exp["frames"], result.data["records"], data)


@pytest.mark.forensic(
    category="Completeness",
    subject="Hive box",
    desc="Frames after a damaged frame must be listed as recovered, and every reading of a custom value that covers the same bytes must be kept",
)
def test_hive_completeness() -> None:
    result, _ = _read(HIVE / "ce_crc_mid.hive")
    assert len(result.data["recovered"]) == 3
    custom, _ = _read(HIVE / "ce_custom.hive")
    happy = next(r for r in custom.data["records"] if r["key_text"] == "mood_happy")
    assert len(happy["value"]["interpretations"]) == 2


@pytest.mark.forensic(
    category="Reproducibility",
    subject="Hive box",
    desc="Parsing the same Hive box twice must produce identical results",
)
def test_hive_parse_is_reproducible() -> None:
    vfs = DirectoryVFS(HIVE)
    node = _node(vfs, "ce_custom.hive")
    r1 = HiveParser().parse(node, vfs)
    r2 = HiveParser().parse(node, vfs)
    assert r1.metadata == r2.metadata
    strip = lambda recs: [{k: v for k, v in r.items() if k != "value"} for r in recs]  # noqa: E731
    assert strip(r1.data["records"]) == strip(r2.data["records"])
    assert [r["value_text"] for r in r1.data["records"]] == [r["value_text"] for r in r2.data["records"]]


def test_doubles_special_values_text() -> None:
    result, _ = _read(HIVE / "ce_doubles.hive")
    texts = {r["key_text"]: r["value_text"] for r in result.data["records"]}
    assert texts["nan"] == "NaN"
    assert texts["inf"] == "Infinity"
    assert texts["neg_inf"] == "-Infinity"
    assert texts["neg_zero"] == "-0.0"
    assert math.isclose(float(texts["max_finite"]), 1.7976931348623157e308)
