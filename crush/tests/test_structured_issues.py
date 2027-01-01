"""plist, XML, ABX, Protobuf, LevelDB, MMKV, SEGB and the hex fallback
report why something is missing or could not be read (parser-reason
audit, part 2e)."""
from __future__ import annotations

import plistlib
import struct
from pathlib import Path
from typing import Any

import pytest

from crush.core.issues import ParseIssue
from crush.core.vfs import DirectoryVFS, VFSNode
from crush.formats.abx import AbxDecodeResult, Status
from crush.parsers.hex_fallback import HexFallbackParser, _parser_support
from crush.parsers.leveldb_parser import LeveldbParser, _key_columns
from crush.parsers.mmkv_parser import MMKVParser
from crush.parsers.plist_parser import PlistParser
from crush.parsers.protobuf_parser import MAX_DEPTH, ProtobufParser, _decode_message
from crush.parsers.segb_parser import (
    SegbParser,
    _create_segb_sqlite,
    _render_proto_payload,
    discover_segb_nodes,
)
from crush.parsers.xml_parser import XmlParser
from crush.tests.conftest import FIXTURES_DIR
from crush.tests.test_parsers import _log_record, _make_minimal_leveldb


def _node(tmp_path: Path, name: str, content: bytes) -> tuple[VFSNode, DirectoryVFS]:
    (tmp_path / name).write_bytes(content)
    vfs = DirectoryVFS(tmp_path)
    node = next(c for c in vfs.root().children if c.name == name)
    return node, vfs


def _varint(n: int) -> bytes:
    out = bytearray()
    while n > 127:
        out.append((n & 0x7F) | 0x80)
        n >>= 7
    out.append(n)
    return bytes(out)


# -- XML ----------------------------------------------------------------------

def test_xml_syntax_error_shows_excerpt_around_error_position(tmp_path: Path) -> None:
    body = "<root>" + "".join(f"<i>{n}</i>" for n in range(500)) + "<broken></root>"
    node, vfs = _node(tmp_path, "doc.xml", body.encode())
    result = XmlParser().parse(node, vfs)

    status = result.metadata["Status"]
    assert status.code == "xml.syntax_error"
    assert "line 1" in status.detail
    assert "raw" not in result.data
    excerpt_key = next(k for k in result.data if k.startswith("excerpt (chars "))
    assert "<broken>" in result.data[excerpt_key]  # the error region, not the file start
    assert not result.data[excerpt_key].startswith("<root>")


# -- plist --------------------------------------------------------------------

def test_plist_nskeyedarchiver_failure_reason_is_shown(tmp_path: Path) -> None:
    broken = {"$archiver": "NSKeyedArchiver", "$version": 100000, "$objects": ["$null"]}
    node, vfs = _node(tmp_path, "a.plist", plistlib.dumps(broken, fmt=plistlib.FMT_BINARY))
    meta = PlistParser().parse(node, vfs).metadata
    assert meta["Format"].code == "plist.format_nska_failed"
    assert meta["Status"].code == "plist.nska_failed"
    assert meta["Status"].detail


# -- ABX ----------------------------------------------------------------------

def test_abx_shows_every_warning(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import crush.parsers.abx_parser as abx_parser

    statuses = [Status("unknown_token", {"token": n}) for n in range(5)]
    monkeypatch.setattr(
        abx_parser, "decode_abx", lambda _raw: AbxDecodeResult("<a/>", list(statuses)),
    )
    node, vfs = _node(tmp_path, "settings.xml", b"ABX\x00")
    meta = abx_parser.AbxParser().parse(node, vfs).metadata
    # all five, no "(+N more)"
    assert meta["Warnings"] == [ParseIssue("abx.unknown_token", {"token": n}) for n in range(5)]


def test_abx_invalid_utf8_is_in_the_properties() -> None:
    from crush.core.vfs import BytesVFS
    from crush.parsers.abx_parser import AbxParser

    raw = (FIXTURES_DIR / "abx" / "invalid_utf8.abx").read_bytes()
    vfs = BytesVFS(raw, name="settings.xml")
    meta = AbxParser().parse(vfs.root(), vfs).metadata
    first = raw.index(b"\xe4\xb8A")
    assert meta["Warnings"] == [ParseIssue("abx.invalid_utf8", {"count": 3, "offset": first})]
    assert f"first at offset {first}" in str(meta["Warnings"][0])


# -- Protobuf -------------------------------------------------------------------

def test_protobuf_has_no_entry_limit() -> None:
    raw = b"\x08\x01" * 60_000
    decoded, warning, _ = _decode_message(raw)
    assert warning is None
    assert len(decoded["entries"]) == 60_000


def test_protobuf_depth_limit_is_reported(tmp_path: Path) -> None:
    payload = b"\x08\x01"
    for _ in range(MAX_DEPTH + 5):
        payload = b"\x0a" + _varint(len(payload)) + payload
    node, vfs = _node(tmp_path, "deep.pb", payload)
    meta = ProtobufParser().parse(node, vfs).metadata
    assert meta["Nesting"] == ParseIssue("protobuf.depth_limit", {"count": 1, "limit": MAX_DEPTH})


def test_protobuf_shallow_message_has_no_nesting_row(tmp_path: Path) -> None:
    node, vfs = _node(tmp_path, "flat.pb", b"\x08\x01\x12\x02hi")
    assert "Nesting" not in ProtobufParser().parse(node, vfs).metadata


@pytest.mark.parametrize(
    ("name", "issue"),
    [
        ("truncated_key", ParseIssue("protobuf.truncated_key")),
        ("truncated_varint", ParseIssue("protobuf.truncated_varint")),
        ("truncated_fixed64", ParseIssue("protobuf.truncated_fixed64")),
        ("truncated_fixed32", ParseIssue("protobuf.truncated_fixed32")),
        ("truncated_length", ParseIssue("protobuf.truncated_length")),
        ("truncated_payload", ParseIssue("protobuf.truncated_payload")),
        ("truncated_group", ParseIssue("protobuf.truncated_group", {"field": 1})),
        ("unexpected_end_group", ParseIssue("protobuf.unexpected_end_group", {"field": 1})),
        ("unknown_wire_type", ParseIssue("protobuf.unknown_wire_type", {"wire_type": 6})),
        # Python's recursion limit: Crush's own words as the detail
        ("nested_groups", ParseIssue(
            "protobuf.decode_error", detail=ParseIssue("common.nesting_limit"))),
    ],
)
def test_protobuf_decoder_status_is_the_parse_warning(name: str, issue: ParseIssue) -> None:
    from crush.core.vfs import BytesVFS

    vfs = BytesVFS((FIXTURES_DIR / "protobuf" / f"{name}.pb").read_bytes(), name=f"{name}.pb")
    assert ProtobufParser().parse(vfs.root(), vfs).metadata["Parse warning"] == issue


def test_protobuf_decode_error_detail_is_the_exception_message() -> None:
    from crush.formats.protobuf import Status
    from crush.parsers.protobuf_parser import to_issue

    assert to_issue(Status("decode_error", detail="boom")) == ParseIssue(
        "protobuf.decode_error", detail="boom"
    )


def test_protobuf_translated_labels_are_the_decoder_labels() -> None:
    """Every label marked for translation is, for its code, exactly the
    label the decoder writes -- otherwise the catalog entry is never used."""
    from crush.formats import protobuf
    from crush.parsers.protobuf_parser import INTERPRETATION_LABELS

    readings = [
        *protobuf.interpret_varint(1_700_000_000),
        *protobuf.interpret_varint(1_700_000_000_000),
        *protobuf.interpret_varint(1_700_000_000_000_000),
        *protobuf.interpret_varint((1_700_000_000 + 11_644_473_600) * 10_000_000),
        *protobuf.interpret_varint((1_700_000_000 + 11_644_473_600) * 1_000_000),
        *protobuf.interpret_fixed64(struct.pack("<d", 1_700_000_000.5)),
        *protobuf.interpret_fixed64(struct.pack("<Q", 1_700_000_000)),
        *protobuf.interpret_fixed32(struct.pack("<I", 1_700_000_000)),
    ]
    decoded, _warning, _text = _decode_message(b"\x0a\x02\x08\x01")
    readings += decoded["entries"][0]["interpretations"]
    labels = {i.code: i.label for i in readings}
    assert {code: labels[code] for code in INTERPRETATION_LABELS} == INTERPRETATION_LABELS


# -- LevelDB --------------------------------------------------------------------

def test_leveldb_manifest_keys_are_not_truncated() -> None:
    long_key = "k" * 600
    assert _key_columns("k", long_key.encode() + bytes(8)) == {
        "k_text": long_key, "k_hex": long_key.encode().hex(),
    }
    binary_key = bytes(range(128, 228))
    assert _key_columns("k", binary_key + bytes(8)) == {"k_text": "", "k_hex": binary_key.hex()}


def test_leveldb_key_text_and_hex_are_separate() -> None:
    """Regression: a key was shown as text when it was UTF-8 and as hex
    otherwise, unmarked -- the text key "deadbeef" read like the bytes
    de ad be ef."""
    text_key = _key_columns("k", b"deadbeef" + bytes(8))
    hex_bytes = _key_columns("k", bytes.fromhex("deadbeef") + bytes(8))
    assert text_key == {"k_text": "deadbeef", "k_hex": b"deadbeef".hex()}
    assert hex_bytes == {"k_text": "", "k_hex": "deadbeef"}


def test_leveldb_empty_user_key_is_empty() -> None:
    """Regression: an internal key of exactly 8 bytes (empty user key)
    showed its sequence/type tag as the key."""
    assert _key_columns("k", bytes(range(8))) == {"k_text": "", "k_hex": ""}


def test_leveldb_unreadable_file_is_listed_with_reason(tmp_path: Path) -> None:
    db = tmp_path / "db"
    _make_minimal_leveldb(db, [(b"k", b"v")])
    (db / "LOG").mkdir()  # exists, but can't be read as a file
    vfs = DirectoryVFS(tmp_path)
    node = next(c for c in vfs.root().children if c.name == "db")
    result = LeveldbParser().parse(node, vfs)
    unreadable = result.data["manifests"]["Read problems"]
    assert unreadable["LOG"].code == "leveldb.file_unreadable"


def _leveldb(tmp_path: Path) -> tuple[VFSNode, DirectoryVFS]:
    vfs = DirectoryVFS(tmp_path)
    return next(c for c in vfs.root().children if c.name == "db"), vfs


@pytest.mark.forensic(
    category="Completeness",
    subject="LevelDB",
    desc="A data file that can't be opened must be listed with its reason and must not hide the other files' records",
)
def test_leveldb_table_file_without_magic_keeps_the_other_files(tmp_path: Path) -> None:
    """Regression: one .ldb without the SSTable magic made the whole database
    "could not be opened", with none of the other files' records shown and
    the reader's temporary copy named instead of the evidence path."""
    db = tmp_path / "db"
    _make_minimal_leveldb(db, [(b"k", b"v")])
    (db / "000005.ldb").write_bytes(bytes(64))
    node, vfs = _leveldb(tmp_path)
    result = LeveldbParser().parse(node, vfs)

    assert result.viewer_type == "leveldb"
    assert [(r["user_key_bytes"], r["value_bytes"]) for r in result.data["records"]] == [
        (b"k", b"v")
    ]
    issue = result.data["manifests"]["Read problems"]["000005.ldb"]
    assert issue.code == "leveldb.file_unreadable"
    assert "crush-leveldb-" not in issue.detail
    assert node.path.rstrip("/") in issue.detail
    assert result.metadata["Parse warning"] == ParseIssue(
        "leveldb.data_files_not_read", {"count": 1, "total": 2}
    )


@pytest.mark.forensic(
    category="Completeness",
    subject="LevelDB",
    desc="A data file that fails partway must keep the records read before it, say where it stopped, and not stop the files after it",
)
def test_leveldb_file_failing_midway_keeps_its_records_and_the_others(tmp_path: Path) -> None:
    """A file whose records can't be read on (a batch announcing more
    entries than it holds) keeps the records read before the failure, says
    after how many it stopped, and the files after it are still read."""
    db = tmp_path / "db"
    db.mkdir()
    batch = struct.pack("<QI", 1, 2) + b"\x01" + _varint(1) + b"a" + _varint(1) + b"1"  # 2 announced
    (db / "000001.log").write_bytes(_log_record(1, batch))
    from crush.tests.test_parsers import _make_log_entry
    (db / "000002.log").write_bytes(_make_log_entry(b"b", b"2", seq=2))
    node, vfs = _leveldb(tmp_path)
    result = LeveldbParser().parse(node, vfs)

    assert [r["user_key_bytes"] for r in result.data["records"]] == [b"a", b"b"]
    issue = result.data["manifests"]["Read problems"]["000001.log"]
    assert issue.code == "leveldb.read_stopped"
    assert issue.params["count"] == 1
    assert "000002.log" not in result.data["manifests"]["Read problems"]
    assert result.metadata["Parse warning"] == ParseIssue(
        "leveldb.data_files_not_read", {"count": 1, "total": 2}
    )


@pytest.mark.forensic(
    category="Completeness",
    subject="LevelDB",
    desc="A damaged part of a .log must be skipped and named, and the records after it read, as LevelDB reads on",
)
def test_leveldb_damaged_log_part_is_skipped_and_reading_goes_on(tmp_path: Path) -> None:
    """Regression: a record part without its start ended the whole file.
    LevelDB (log_reader.cc) reports such a part, drops it and reads on."""
    from crush.tests.test_parsers import _make_log_entry

    db = tmp_path / "db"
    db.mkdir()
    first = _make_log_entry(b"a", b"1", seq=1)
    middle_without_first = struct.pack("<IHB", 0, 0, 3)
    (db / "000001.log").write_bytes(first + middle_without_first + _make_log_entry(b"c", b"3", seq=3))
    node, vfs = _leveldb(tmp_path)
    result = LeveldbParser().parse(node, vfs)

    assert [r["user_key_bytes"] for r in result.data["records"]] == [b"a", b"c"]
    issue = result.data["manifests"]["Read problems"]["000001.log"]
    assert issue.code == "leveldb.parts_skipped"
    assert issue.params["count"] == 1
    assert f"Record part at offset {len(first)} has no start" in issue.detail
    assert result.metadata["Parse warning"] == ParseIssue(
        "leveldb.data_files_not_read", {"count": 1, "total": 1}
    )


def test_leveldb_copies_beside_the_files_are_not_read_as_its_files(tmp_path: Path) -> None:
    """Regression: "000005.ldb.bak" matched the unanchored data-file pattern
    and made the whole parse fail; "MANIFEST-000002.bak" was taken as the
    current MANIFEST."""
    db = tmp_path / "db"
    _make_minimal_leveldb(db, [(b"k", b"v")])
    (db / "000005.ldb.bak").write_bytes(bytes(64))
    (db / "MANIFEST-000001").write_bytes(_manifest_with_new_file(0, 1, 10))
    (db / "MANIFEST-000002.bak").write_bytes(_manifest_with_new_file(3, 1, 20))
    (db / "CURRENT").write_bytes(b"MANIFEST-000001\n")
    node, vfs = _leveldb(tmp_path)
    result = LeveldbParser().parse(node, vfs)

    assert [r["user_key_bytes"] for r in result.data["records"]] == [b"k"]
    assert "Parse warning" not in result.metadata
    manifests = result.data["manifests"]
    assert "MANIFEST-000001 (current)" in manifests
    assert "MANIFEST-000002.bak" in manifests  # shown, never current
    assert result.data["files"][0]["level"] == 0


def test_leveldb_upper_case_log_extension_is_read(tmp_path: Path) -> None:
    """Regression: a directory with "000007.LOG" was recognised as LevelDB,
    but the file itself was never read and nothing said so."""
    from crush.tests.test_parsers import _make_log_entry

    db = tmp_path / "db"
    _make_minimal_leveldb(db, [(b"a", b"1")])
    (db / "000007.LOG").write_bytes(_make_log_entry(b"b", b"2", seq=2))
    node, vfs = _leveldb(tmp_path)
    result = LeveldbParser().parse(node, vfs)

    assert [r["user_key_bytes"] for r in result.data["records"]] == [b"a", b"b"]


def _manifest_with_new_file(level: int, file_no: int, size: int) -> bytes:
    """A MANIFEST log record holding one VersionEdit that adds *file_no*."""
    edit = (
        b"\x07" + _varint(level) + _varint(file_no) + _varint(size)
        + _varint(9) + b"a" + bytes(8) + _varint(9) + b"z" + bytes(8)
    )
    return _log_record(1, edit)


@pytest.mark.forensic(
    category="Known-output Verification",
    subject="LevelDB",
    desc="File numbers must be read as LevelDB writes them (decimal), so a file's level, size and key range are its own",
)
def test_leveldb_file_numbers_are_decimal(tmp_path: Path) -> None:
    """Regression: file numbers were read as hex, so 000010.log looked up
    file 16 in the MANIFEST and the Overview listed it as "00000a"."""
    from crush.tests.test_parsers import _make_log_entry

    db = tmp_path / "db"
    db.mkdir()
    (db / "000010.log").write_bytes(_make_log_entry(b"k", b"v", seq=1))
    (db / "MANIFEST-000011").write_bytes(_manifest_with_new_file(2, 10, 999))
    (db / "CURRENT").write_bytes(b"MANIFEST-000011\n")
    node, vfs = _leveldb(tmp_path)
    result = LeveldbParser().parse(node, vfs)

    (row,) = result.data["files"]
    assert (row["name"], row["level"], row["size"]) == ("000010.log", 2, 999)
    assert (row["smallest_key_text"], row["largest_key_text"]) == ("a", "z")
    assert (row["smallest_key_hex"], row["largest_key_hex"]) == ("61", "7a")
    manifest = result.data["manifests"]["MANIFEST-000011 (current)"]
    assert manifest["Files by level"] == {"Level 2": "000010"}
    assert manifest["Compaction history"][0]["new"][0]["file"] == "000010"


def test_leveldb_file_numbers_past_six_digits(tmp_path: Path) -> None:
    """LevelDB pads file numbers to at least six digits; a long-lived
    database has longer names, read like any other."""
    from crush.tests.test_parsers import _make_log_entry

    db = tmp_path / "db"
    db.mkdir()
    (db / "1000001.log").write_bytes(_make_log_entry(b"k", b"v", seq=1))
    (db / "MANIFEST-1000000").write_bytes(_manifest_with_new_file(0, 1000001, 64))
    (db / "CURRENT").write_bytes(b"MANIFEST-1000000\n")
    node, vfs = _leveldb(tmp_path)
    result = LeveldbParser().parse(node, vfs)

    assert [r["user_key_bytes"] for r in result.data["records"]] == [b"k"]
    (row,) = result.data["files"]
    assert (row["name"], row["level"], row["size"]) == ("1000001.log", 0, 64)
    assert "MANIFEST-1000000 (current)" in result.data["manifests"]


def _db_with_two_manifests(tmp_path: Path, current: bytes | None) -> Path:
    """000001.log on level 1 per MANIFEST-000001 and on level 4 per the
    higher-numbered MANIFEST-000002; CURRENT holds *current* (None: no
    CURRENT file)."""
    db = tmp_path / "db"
    _make_minimal_leveldb(db, [(b"k", b"v")])
    (db / "MANIFEST-000001").write_bytes(_manifest_with_new_file(1, 1, 10))
    (db / "MANIFEST-000002").write_bytes(_manifest_with_new_file(4, 1, 20))
    if current is not None:
        (db / "CURRENT").write_bytes(current)
    return db


@pytest.mark.forensic(
    category="Known-output Verification",
    subject="LevelDB",
    desc="The current MANIFEST must be the one CURRENT names, not the highest-numbered; a higher-numbered one is shown and marked",
)
def test_leveldb_current_names_the_manifest(tmp_path: Path) -> None:
    """Regression: the highest-numbered MANIFEST was taken as current, e.g.
    one LevelDB created but never switched CURRENT to."""
    _db_with_two_manifests(tmp_path, b"MANIFEST-000001\n")
    node, vfs = _leveldb(tmp_path)
    result = LeveldbParser().parse(node, vfs)

    manifests = result.data["manifests"]
    assert "MANIFEST-000001 (current)" in manifests
    assert manifests["MANIFEST-000002"]["Status"] == ParseIssue("leveldb.manifest_after_current")
    assert manifests["CURRENT"] == {"Active MANIFEST": "MANIFEST-000001"}
    assert (result.data["files"][0]["level"], result.data["files"][0]["size"]) == (1, 10)


@pytest.mark.parametrize(("current", "issue"), [
    (None, ParseIssue("leveldb.current_missing")),
    (b"MANIFEST-000009\n", ParseIssue("leveldb.current_target_missing", {"name": "MANIFEST-000009"})),
    (b"not a manifest\n", ParseIssue("leveldb.current_invalid")),
])
def test_leveldb_unusable_current_takes_no_manifest_as_current(
    tmp_path: Path, current: bytes | None, issue: ParseIssue
) -> None:
    """Without a usable CURRENT nothing is guessed: no MANIFEST is labelled
    current, files have no level, and every MANIFEST is still shown."""
    _db_with_two_manifests(tmp_path, current)
    node, vfs = _leveldb(tmp_path)
    result = LeveldbParser().parse(node, vfs)

    manifests = result.data["manifests"]
    assert manifests["CURRENT"]["Status"] == issue
    assert not any(label.endswith("(current)") for label in manifests)
    assert {"MANIFEST-000001", "MANIFEST-000002"} <= set(manifests)
    assert (result.data["files"][0]["level"], result.data["files"][0]["size"]) == (-1, None)


def test_leveldb_current_without_line_break_is_noted(tmp_path: Path) -> None:
    """LevelDB treats a CURRENT without a line break at its end as corrupt.
    The MANIFEST it names still gives the levels, and both CURRENT and that
    MANIFEST say that LevelDB wouldn't accept it."""
    _db_with_two_manifests(tmp_path, b"MANIFEST-000001")
    node, vfs = _leveldb(tmp_path)
    result = LeveldbParser().parse(node, vfs)

    manifests = result.data["manifests"]
    assert manifests["CURRENT"] == {
        "Active MANIFEST": "MANIFEST-000001",
        "Status": ParseIssue("leveldb.current_no_newline"),
    }
    assert manifests["MANIFEST-000001 (current)"]["Status"] == ParseIssue(
        "leveldb.named_by_invalid_current"
    )
    assert result.data["files"][0]["level"] == 1


def _manifest_record(edit: bytes, *, good_crc: bool = True) -> bytes:
    return _log_record(1, edit, good_crc=good_crc)


def test_leveldb_manifest_takes_deleted_files_out_of_their_level(tmp_path: Path) -> None:
    """Regression: only a MANIFEST's added files were counted, so a file
    compacted away was still listed on its old level."""
    db = tmp_path / "db"
    _make_minimal_leveldb(db, [(b"k", b"v")])
    added_5 = _manifest_with_new_file(0, 5, 10)
    compacted = _manifest_record(
        b"\x06" + _varint(0) + _varint(5)  # deleted: file 5 from level 0
        + _manifest_with_new_file(1, 6, 20)[7:]  # new: file 6 on level 1
    )
    (db / "MANIFEST-000001").write_bytes(added_5 + compacted)
    (db / "CURRENT").write_bytes(b"MANIFEST-000001\n")
    node, vfs = _leveldb(tmp_path)
    result = LeveldbParser().parse(node, vfs)

    manifest = result.data["manifests"]["MANIFEST-000001 (current)"]
    assert manifest["Files by level"] == {"Level 1": "000006"}
    assert manifest["Compaction history"][1]["deleted"] == [{"level": 0, "file": "000005"}]


def test_leveldb_empty_manifest_named_by_current_is_shown(tmp_path: Path) -> None:
    """Regression: an empty MANIFEST was left out of the Overview, so CURRENT
    named a file that appeared nowhere."""
    db = tmp_path / "db"
    _make_minimal_leveldb(db, [(b"k", b"v")])  # MANIFEST-000001 is empty
    (db / "CURRENT").write_bytes(b"MANIFEST-000001\n")
    node, vfs = _leveldb(tmp_path)
    result = LeveldbParser().parse(node, vfs)

    assert result.data["manifests"]["MANIFEST-000001 (current)"] == {
        "Status": ParseIssue("leveldb.manifest_empty")
    }


def test_leveldb_invalid_current_shows_its_bytes(tmp_path: Path) -> None:
    """A CURRENT that doesn't name a MANIFEST is shown byte for byte, not
    with undecodable bytes replaced."""
    raw = b"MANIFEST-\xff\x00\n"
    _db_with_two_manifests(tmp_path, raw)
    node, vfs = _leveldb(tmp_path)
    result = LeveldbParser().parse(node, vfs)
    assert result.data["manifests"]["CURRENT"]["Content"] == repr(raw)


def test_leveldb_zero_padding_ends_a_log_block_quietly(tmp_path: Path) -> None:
    """Regression: zero bytes after the last record of a .log stopped the
    read with an empty reason. LevelDB skips a zero header as padding."""
    from crush.tests.test_parsers import _make_log_entry

    db = tmp_path / "db"
    db.mkdir()
    (db / "000001.log").write_bytes(_make_log_entry(b"k", b"v", seq=1) + bytes(64))
    node, vfs = _leveldb(tmp_path)
    result = LeveldbParser().parse(node, vfs)

    assert [r["user_key_bytes"] for r in result.data["records"]] == [b"k"]
    assert "Read problems" not in result.data["manifests"]
    assert "Parse warning" not in result.metadata


def test_leveldb_unknown_log_record_type_is_named_and_skipped(tmp_path: Path) -> None:
    """An unknown record type is named with its offset, skipped, and the
    records after it are read, as LevelDB reads on."""
    from crush.tests.test_parsers import _make_log_entry

    db = tmp_path / "db"
    db.mkdir()
    first = _make_log_entry(b"k", b"v", seq=1)
    unknown = struct.pack("<IHB", 0, 3, 9) + b"abc"
    (db / "000001.log").write_bytes(first + unknown + _make_log_entry(b"l", b"w", seq=2))
    node, vfs = _leveldb(tmp_path)
    result = LeveldbParser().parse(node, vfs)

    assert [r["user_key_bytes"] for r in result.data["records"]] == [b"k", b"l"]
    issue = result.data["manifests"]["Read problems"]["000001.log"]
    assert issue.code == "leveldb.parts_skipped"
    assert f"Unknown record type 9 (length 3) at offset {len(first)}" in issue.detail


@pytest.mark.forensic(
    category="Known-output Verification",
    subject="LevelDB",
    desc="A .log record whose stored checksum doesn't match must be shown and marked, not passed off as a normal record",
)
def test_leveldb_log_record_with_wrong_checksum_is_marked(tmp_path: Path) -> None:
    """Regression: a record whose stored checksum doesn't match (LevelDB
    doesn't apply it) showed as an ordinary Live record."""
    from crush.tests.test_parsers import _make_log_entry

    db = tmp_path / "db"
    db.mkdir()
    (db / "000001.log").write_bytes(
        _make_log_entry(b"a", b"1", seq=1, good_crc=False) + _make_log_entry(b"b", b"2", seq=2)
    )
    node, vfs = _leveldb(tmp_path)
    result = LeveldbParser().parse(node, vfs)

    assert [(r["user_key_bytes"], r["checksum_ok"]) for r in result.data["records"]] == [
        (b"a", False), (b"b", True),
    ]
    assert result.data["manifests"]["Read problems"]["000001.log"] == ParseIssue(
        "leveldb.records_checksum", {"count": 1}
    )
    assert result.metadata["Parse warning"] == ParseIssue("leveldb.records_checksum_total", {"count": 1})


def test_leveldb_table_records_are_not_checksum_checked(tmp_path: Path) -> None:
    """Records from a table file carry None: their blocks' checksums aren't
    checked, which must not read as "matches"."""
    from crush.viewers.leveldb_viewer import _checksum_text

    assert _checksum_text(None) == "not checked"
    assert _checksum_text(True) == "matches"
    assert _checksum_text(False) == "doesn't match"


def test_leveldb_manifest_edit_with_wrong_checksum_is_noted(tmp_path: Path) -> None:
    """A MANIFEST edit whose stored checksum doesn't match is still read
    (its levels count), and the MANIFEST says so with the edit's offset."""
    db = tmp_path / "db"
    _make_minimal_leveldb(db, [(b"k", b"v")])
    good = _manifest_with_new_file(1, 1, 10)
    bad = _manifest_record(_manifest_with_new_file(2, 2, 20)[7:], good_crc=False)
    (db / "MANIFEST-000001").write_bytes(good + bad)
    (db / "CURRENT").write_bytes(b"MANIFEST-000001\n")
    node, vfs = _leveldb(tmp_path)
    result = LeveldbParser().parse(node, vfs)

    manifest = result.data["manifests"]["MANIFEST-000001 (current)"]
    assert manifest["Checksum"] == ParseIssue(
        "leveldb.manifest_checksum", {"count": 1, "offsets": f"{len(good):,}"}
    )
    assert manifest["Files by level"] == {"Level 1": "000001", "Level 2": "000002"}


def test_leveldb_unfinished_record_is_named_by_its_header_offset(tmp_path: Path) -> None:
    """A record whose first part has no end is named by the offset of that
    part's header, as the other damaged parts are -- not of its data."""
    from crush.tests.test_parsers import _make_log_entry

    db = tmp_path / "db"
    db.mkdir()
    first = _make_log_entry(b"k", b"v", seq=1)
    (db / "000001.log").write_bytes(first + _log_record(2, b"part"))
    node, vfs = _leveldb(tmp_path)
    result = LeveldbParser().parse(node, vfs)

    issue = result.data["manifests"]["Read problems"]["000001.log"]
    assert f"Record starting at offset {len(first)} has no end before the end of the file" in issue.detail


def test_leveldb_record_cut_off_by_the_end_of_a_whole_block_file_is_named(tmp_path: Path) -> None:
    """A .log of exactly whole 32 KiB blocks: a record cut off at its end is
    cut off by the end of the file, not just of its block."""
    from crush.tests.test_parsers import _make_log_entry

    db = tmp_path / "db"
    db.mkdir()
    first = _make_log_entry(b"k", b"v", seq=1)
    header = struct.pack("<IHB", 0, 60000 % 65536, 1)
    filler = bytes(32768 - len(first) - len(header))
    (db / "000001.log").write_bytes(first + header + b"\x01" + filler[1:])
    node, vfs = _leveldb(tmp_path)
    result = LeveldbParser().parse(node, vfs)

    issue = result.data["manifests"]["Read problems"]["000001.log"]
    assert f"Record at offset {len(first)} gives a length of 60,000 bytes, past the end of the file" in issue.detail


def test_leveldb_record_cut_off_by_the_end_of_the_file_is_named(tmp_path: Path) -> None:
    """LevelDB drops a record the writer didn't finish before the file ends
    without a word; Crush keeps the records before it and says so."""
    from crush.tests.test_parsers import _make_log_entry

    db = tmp_path / "db"
    db.mkdir()
    first = _make_log_entry(b"k", b"v", seq=1)
    (db / "000001.log").write_bytes(first + struct.pack("<IHB", 0, 50, 1) + b"only part")
    node, vfs = _leveldb(tmp_path)
    result = LeveldbParser().parse(node, vfs)

    assert [r["user_key_bytes"] for r in result.data["records"]] == [b"k"]
    issue = result.data["manifests"]["Read problems"]["000001.log"]
    assert issue.code == "leveldb.parts_skipped"
    assert f"Record at offset {len(first)} gives a length of 50 bytes, past the end of the file" in issue.detail


def test_leveldb_unsupported_compression_type_is_named(tmp_path: Path) -> None:
    """Regression: every compression type but 0 was decoded as Snappy, so a
    block of another type (2 is zstd in newer LevelDB) failed with a Snappy
    error that didn't say why."""
    block = b"abcd"
    trailer = bytes([2]) + bytes(4)  # compression type 2, CRC
    handles = _varint(0) + _varint(0) + _varint(0) + _varint(len(block))  # metaindex, index
    footer = handles.ljust(40, b"\x00") + struct.pack("<Q", 0xDB4775248B80FB57)
    db = tmp_path / "db"
    _make_minimal_leveldb(db, [(b"k", b"v")])
    (db / "000005.ldb").write_bytes(block + trailer + footer)
    node, vfs = _leveldb(tmp_path)
    result = LeveldbParser().parse(node, vfs)

    issue = result.data["manifests"]["Read problems"]["000005.ldb"]
    assert issue.code == "leveldb.file_unreadable"
    assert "Compression type 2 of the block at offset 0" in issue.detail
    assert "not supported" in issue.detail
    assert [r["user_key_bytes"] for r in result.data["records"]] == [b"k"]


def _assert_rocksdb_not_read(result: Any, sign_file: str, sign: ParseIssue) -> None:
    database = result.data["manifests"]["Database"]
    assert database["Status"] == ParseIssue("leveldb.rocksdb_not_read")
    assert database["RocksDB signs"][sign_file] == sign
    assert sign_file in database["Files"]
    assert result.data["records"] == []
    assert result.metadata["Format"] == ParseIssue("leveldb.rocksdb_format")


@pytest.mark.forensic(
    category="Known-output Verification",
    subject="LevelDB",
    desc="A RocksDB directory (LevelDB's file names, other formats) must be recognised by content and not read as LevelDB",
)
def test_rocksdb_options_file_is_recognised(tmp_path: Path) -> None:
    db = tmp_path / "db"
    _make_minimal_leveldb(db, [(b"k", b"v")])
    (db / "OPTIONS-000007").write_bytes(b"[Version]\n  rocksdb_version=8.11.3\n")
    node, vfs = _leveldb(tmp_path)
    result = LeveldbParser().parse(node, vfs)
    _assert_rocksdb_not_read(result, "OPTIONS-000007", ParseIssue("leveldb.rocksdb_options"))


def test_rocksdb_table_magic_is_recognised(tmp_path: Path) -> None:
    db = tmp_path / "db"
    _make_minimal_leveldb(db, [(b"k", b"v")])
    (db / "000009.sst").write_bytes(bytes(40) + struct.pack("<Q", 0x88E241B785F4CFF7))
    node, vfs = _leveldb(tmp_path)
    result = LeveldbParser().parse(node, vfs)
    _assert_rocksdb_not_read(result, "000009.sst", ParseIssue(
        "leveldb.rocksdb_table", {"kind": "block-based table", "magic": "0x88e241b785f4cff7"},
    ))


def test_rocksdb_manifest_tag_is_recognised(tmp_path: Path) -> None:
    """Regression: a MANIFEST tag LevelDB doesn't define was read past
    silently, misreading the rest of the edit."""
    db = tmp_path / "db"
    _make_minimal_leveldb(db, [(b"k", b"v")])
    (db / "MANIFEST-000001").write_bytes(_manifest_record(b"\xc8\x01" + _varint(0)))  # tag 200
    (db / "CURRENT").write_bytes(b"MANIFEST-000001\n")
    node, vfs = _leveldb(tmp_path)
    result = LeveldbParser().parse(node, vfs)
    _assert_rocksdb_not_read(
        result, "MANIFEST-000001", ParseIssue("leveldb.rocksdb_manifest_tag", {"tag": 200})
    )


@pytest.mark.forensic(
    category="Completeness",
    subject="LevelDB",
    desc="A damaged MANIFEST record must not make a LevelDB look like RocksDB and leave all its records unread",
)
@pytest.mark.parametrize(("tag", "good_crc"), [
    (9000, True),  # no tag RocksDB defines (it stops at 8203)
    (200, False),  # a RocksDB tag, but in a record whose checksum doesn't match
    (8193, False),
])
def test_damaged_manifest_record_is_not_taken_for_rocksdb(
    tmp_path: Path, tag: int, good_crc: bool
) -> None:
    """Regression: any unknown tag from 8192 on counted as RocksDB, so a
    damaged edit -- even in an old MANIFEST CURRENT doesn't name -- left
    the whole database unread as "RocksDB (not supported)"."""
    db = tmp_path / "db"
    _make_minimal_leveldb(db, [(b"k", b"v")])
    (db / "MANIFEST-000001").write_bytes(_manifest_record(_varint(tag) + _varint(0), good_crc=good_crc))
    (db / "MANIFEST-000002").write_bytes(_manifest_with_new_file(1, 1, 10))
    (db / "CURRENT").write_bytes(b"MANIFEST-000002\n")
    node, vfs = _leveldb(tmp_path)
    result = LeveldbParser().parse(node, vfs)

    assert "Database" not in result.data["manifests"]
    assert result.metadata["Format"] == "LevelDB"
    assert [r["user_key_bytes"] for r in result.data["records"]] == [b"k"]
    status = result.data["manifests"]["MANIFEST-000001"]["Status"]
    assert status.code == "leveldb.manifest_partial"
    assert f"Unknown VersionEdit tag {tag}" in status.detail
    match = "matches" if good_crc else "doesn't match"
    assert f"the record's stored checksum {match}" in status.detail


def test_leveldb_internal_key_shorter_than_its_tag_is_noted(tmp_path: Path) -> None:
    """An internal key needs its 8-byte sequence/type tag (ParseInternalKey);
    a shorter one is shown as stored, with a note on the file's row."""
    from crush.tests.test_parsers import _make_log_entry

    db = tmp_path / "db"
    db.mkdir()
    (db / "000010.log").write_bytes(_make_log_entry(b"k", b"v", seq=1))
    edit = (
        b"\x07" + _varint(0) + _varint(10) + _varint(5)
        + _varint(3) + b"abc" + _varint(9) + b"z" + bytes(8)  # smallest key: 3 bytes
    )
    (db / "MANIFEST-000011").write_bytes(_manifest_record(edit))
    (db / "CURRENT").write_bytes(b"MANIFEST-000011\n")
    node, vfs = _leveldb(tmp_path)
    result = LeveldbParser().parse(node, vfs)

    (row,) = result.data["files"]
    assert (row["smallest_key_text"], row["smallest_key_hex"]) == ("abc", "616263")
    assert row["note"] == ParseIssue("leveldb.smallest_key_short", {"length": 3})
    assert (row["largest_key_text"], row["largest_key_hex"]) == ("z", "7a")


def test_leveldb_unknown_manifest_tag_stops_that_manifest(tmp_path: Path) -> None:
    """A tag neither LevelDB nor RocksDB defines stops reading the MANIFEST
    there, saying where; the database is still read as LevelDB."""
    db = tmp_path / "db"
    _make_minimal_leveldb(db, [(b"k", b"v")])
    first = _manifest_with_new_file(1, 1, 10)
    (db / "MANIFEST-000001").write_bytes(first + _manifest_record(b"\x32" + _varint(7)))  # tag 50
    (db / "CURRENT").write_bytes(b"MANIFEST-000001\n")
    node, vfs = _leveldb(tmp_path)
    result = LeveldbParser().parse(node, vfs)

    manifest = result.data["manifests"]["MANIFEST-000001 (current)"]
    status = manifest["Status"]
    assert status.code == "leveldb.manifest_partial"
    assert f"Unknown VersionEdit tag 50 at offset {len(first) + 7}" in status.detail
    assert node.path.rstrip("/") in status.detail
    assert manifest["Files by level"] == {"Level 1": "000001"}  # the edit before it counts
    assert [r["user_key_bytes"] for r in result.data["records"]] == [b"k"]


def test_leveldb_empty_data_file_has_a_files_row(tmp_path: Path) -> None:
    """A data file that opens but holds no records is listed with zero
    records, not left out of the Files tab."""
    db = tmp_path / "db"
    _make_minimal_leveldb(db, [(b"k", b"v")])
    (db / "000003.log").write_bytes(b"")
    node, vfs = _leveldb(tmp_path)
    result = LeveldbParser().parse(node, vfs)

    rows = {f["name"]: f for f in result.data["files"]}
    assert set(rows) == {"000001.log", "000003.log"}
    assert (rows["000003.log"]["type"], rows["000003.log"]["total"]) == ("Log", 0)
    assert "Parse warning" not in result.metadata


def test_leveldb_with_every_file_readable_has_no_warning(tmp_path: Path) -> None:
    db = tmp_path / "db"
    _make_minimal_leveldb(db, [(b"k", b"v")])
    node, vfs = _leveldb(tmp_path)
    result = LeveldbParser().parse(node, vfs)
    assert "Parse warning" not in result.metadata
    assert "Read problems" not in result.data["manifests"]


# -- MMKV -----------------------------------------------------------------------

def _mmkv_store() -> bytes:
    key, value = b"channel", b"\x0agoogleplay"
    entry = _varint(len(key)) + key + _varint(len(value)) + value
    region = _varint(len(entry)) + entry
    return struct.pack("<I", len(region)) + region + bytes(64)


def test_mmkv_crc_too_short_is_not_reported_as_missing(tmp_path: Path) -> None:
    (tmp_path / "mmkv.default.crc").write_bytes(bytes(10))
    node, vfs = _node(tmp_path, "mmkv.default", _mmkv_store())
    result = MMKVParser().parse(node, vfs)
    assert result.metadata["Meta file"].code == "mmkv.meta_too_short"
    assert result.data["meta_status"].code == "mmkv.meta_too_short_short"


def test_mmkv_unreadable_crc_is_not_reported_as_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    (tmp_path / "mmkv.default.crc").write_bytes(bytes(32))
    node, vfs = _node(tmp_path, "mmkv.default", _mmkv_store())
    real_read = vfs.read

    def _read(n: VFSNode) -> bytes:
        if n.name.endswith(".crc"):
            raise PermissionError("denied")
        return real_read(n)

    monkeypatch.setattr(vfs, "read", _read)
    meta = MMKVParser().parse(node, vfs).metadata
    assert meta["Meta file"] == ParseIssue("mmkv.meta_unreadable", detail="denied")


def test_mmkv_missing_crc_wording_unchanged(tmp_path: Path) -> None:
    node, vfs = _node(tmp_path, "mmkv.default", _mmkv_store())
    meta = MMKVParser().parse(node, vfs).metadata
    assert str(meta["Meta file"]) == (
        "not found (.crc companion missing) — encryption status unverified"
    )


# -- SEGB -----------------------------------------------------------------------

def test_segb_payload_decode_stop_is_marked() -> None:
    text, complete = _render_proto_payload(b"\x08\x01\x12\x09hi")
    assert not complete
    assert text.endswith("[not decoded from byte 2 on]")
    assert _render_proto_payload(b"\x08\x01") == ("1: 1", True)


def test_segb_marks_rendering_as_heuristic(tmp_path: Path) -> None:
    node, vfs = _node(tmp_path, "minimal.segb2", (FIXTURES_DIR / "minimal.segb2").read_bytes())
    meta = SegbParser().parse(node, vfs).metadata
    assert meta["Payload rendering"].code == "segb.payload_heuristic"


def test_segb_sql_failure_has_reason(monkeypatch: pytest.MonkeyPatch) -> None:
    import crush.parsers.segb_parser as segb_parser

    def _boom(**_kwargs: Any) -> Any:
        raise OSError("disk full")

    monkeypatch.setattr(segb_parser.tempdir, "mkdtemp", _boom)
    path, issue = _create_segb_sqlite(["Payload"], [])
    assert path is None
    assert issue == ParseIssue("segb.sql_failed", detail="disk full")


def test_segb_discovery_only_peeks(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "big.bin").write_bytes(bytes(1024))
    vfs = DirectoryVFS(tmp_path)

    def _no_full_read(_node: VFSNode) -> bytes:
        raise AssertionError("discovery must not read whole files")

    monkeypatch.setattr(vfs, "read", _no_full_read)
    assert discover_segb_nodes(vfs.root(), vfs) == []


# -- Hex fallback ---------------------------------------------------------------

def test_hex_fallback_identification_failure_has_reason(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from crush.core import format_db

    def _boom() -> Any:
        raise RuntimeError("formats.db missing")

    monkeypatch.setattr(format_db.FormatDatabase, "get", staticmethod(_boom))
    node, vfs = _node(tmp_path, "x.bin", b"\x00\x01")
    meta = HexFallbackParser().parse(node, vfs).metadata
    assert meta["Format (identified)"] == ParseIssue(
        "hexfallback.identify_failed", detail="formats.db missing",
    )


@pytest.mark.parametrize(
    ("parser_class", "code"),
    [
        (None, "hexfallback.parser_none"),
        ("MMKVParser", "hexfallback.parser_open_as"),
        ("ProtobufParser", "hexfallback.parser_open_as"),
        ("ZipVFS", "hexfallback.parser_source"),
        ("LeveldbParser", "hexfallback.parser_folder"),
        ("UnifiedLogConverter", "hexfallback.parser_logs"),
        ("SQLiteParser", "hexfallback.parser_mismatch"),
    ],
)
def test_hex_fallback_parser_support_says_how(parser_class: str | None, code: str) -> None:
    assert _parser_support(parser_class).code == code


def test_hex_fallback_lists_every_reference_link(tmp_path: Path) -> None:
    # SQLite has several reference links in the format database.
    node, vfs = _node(tmp_path, "db.bin", (FIXTURES_DIR / "minimal.sqlite").read_bytes())
    meta = HexFallbackParser().parse(node, vfs).metadata
    from crush.core.format_db import FormatDatabase

    fmt = FormatDatabase.get().identify((FIXTURES_DIR / "minimal.sqlite").read_bytes()[:512], "db.bin")
    assert fmt is not None and len(fmt.links) > 1
    assert meta["Reference"].split("\n") == [url for _label, url in fmt.links]
