# SPDX-License-Identifier: Apache-2.0
"""Unit coverage for realm_parser.py's byte-provenance decoders on the
legacy pre-Cluster path (_decode_pre_cluster_column_value_ranges and
friends), against a real format-9 fixture. Mirrors
test_realm_byte_ranges.py, which covers the same feature for the modern
Cluster/ClusterTree path.
"""
from __future__ import annotations

from pathlib import Path

import pytest

from crush.core.vfs import DirectoryVFS
from crush.parsers.realm_parser import RealmParser

_FIXTURE = Path(__file__).parent / "fixtures" / "format9_alltypes.realm"


def _parse_all_types() -> tuple[dict, dict, bytes]:
    vfs = DirectoryVFS(_FIXTURE.parent)
    root = vfs.root()
    node = next(c for c in root.children if c.name == _FIXTURE.name)
    result = RealmParser().parse(node, vfs)
    all_types = next(t for t in result.data["tables"] if t["name"] == "class_AllTypes")
    enum_strings = next(t for t in result.data["tables"] if t["name"] == "class_EnumStrings")
    return all_types, enum_strings, _FIXTURE.read_bytes()


def _cell(t: dict, raw: bytes, column: str, row: int) -> tuple[object, bytes | None]:
    i = t["column_names"].index(column)
    value = t["columns"][i][row]
    rng = t["byte_ranges"][i][row]
    if rng is None:
        return value, None
    ranges = rng if isinstance(rng, list) else [rng]
    return value, b"".join(raw[s:e] for s, e in ranges)


def test_pre_cluster_string_columns_range_is_the_actual_bytes() -> None:
    t, _enum, raw = _parse_all_types()
    for column in ("col_string_short", "col_string_medium", "col_string_big"):
        value, highlighted = _cell(t, raw, column, 0)
        assert highlighted is not None, column
        assert highlighted.rstrip(b"\x00").decode("utf-8") == value, column


def test_pre_cluster_timestamp_range_covers_seconds_and_nanos() -> None:
    t, _enum, raw = _parse_all_types()
    i = t["column_names"].index("col_timestamp")
    rng = t["byte_ranges"][i][0]
    assert isinstance(rng, list) and len(rng) == 2


def test_pre_cluster_bit_packed_bool_column_still_gets_a_range() -> None:
    t, _enum, raw = _parse_all_types()
    i = t["column_names"].index("col_bool")
    ranges = t["byte_ranges"][i]
    assert all(r is not None for r in ranges)


def test_pre_cluster_linklist_range_covers_its_own_backing_array() -> None:
    t, _enum, raw = _parse_all_types()
    value, highlighted = _cell(t, raw, "col_linklist", 1)
    assert value == [0, 1]
    assert highlighted is not None
    assert highlighted[:4] == b"AAAA"


def test_pre_cluster_mixed_int_range_is_its_own_data_cell() -> None:
    t, _enum, raw = _parse_all_types()
    value, highlighted = _cell(t, raw, "col_mixed", 1)
    assert value == 123456789
    assert highlighted is not None
    assert len(highlighted) == 8


def test_pre_cluster_string_enum_range_is_the_row_own_index_cell_not_none() -> None:
    """Primary-only design: the row's own index cell, not the shared keys
    blob it resolves to (that's cross-row shared storage, not this row's
    own exclusive bytes)."""
    _all_types, enum_strings, raw = _parse_all_types()
    i = enum_strings["column_names"].index("enum_value")
    values = enum_strings["columns"][i]
    ranges = enum_strings["byte_ranges"][i]
    assert values == ["ALPHA", "BETA", "GAMMA"] * 4
    assert all(r is not None for r in ranges)
    # Rows sharing the same packed-index byte have identical ranges --
    # expected for bit-packed shared storage, not a bug.
    assert ranges[0] == ranges[1] == ranges[2] == ranges[3]


@pytest.mark.forensic(
    category="Known-output Verification",
    subject="Realm database",
    desc="format9_nullable_bool.realm (realm-core v5.23.9 output) must decode a nullable "
    "Boolean column to exactly [true, null, false, true, false] with 5 rows and per-row "
    "byte ranges, whether the column comes first or second",
)
def test_pre_cluster_nullable_bool_skips_marker_in_values_and_ranges() -> None:
    fixture = _FIXTURE.with_name("format9_nullable_bool.realm")
    vfs = DirectoryVFS(fixture.parent)
    node = next(c for c in vfs.root().children if c.name == fixture.name)
    result = RealmParser().parse(node, vfs)
    tables = {t["name"]: t for t in result.data["tables"]}
    raw = fixture.read_bytes()

    # The first column determines the row count. Check both column orders.
    for name in ("class_Flags", "class_ById"):
        t = tables[name]
        assert t["row_count"] == 5
        flag = t["column_names"].index("flag")
        values = t["columns"][flag]
        assert values == [True, None, False, True, False]
        assert all(v is None or isinstance(v, bool) for v in values)
        assert t["columns"][t["column_names"].index("id")] == [1, 2, 3, 4, 5]
        assert t["columns"][t["column_names"].index("active")] == [False, True, False, True, False]

        # Four two-bit slots per byte. The first byte holds the marker and
        # rows 0..2, so row 3 starts the next byte, even with a null at row 1.
        ranges = t["byte_ranges"][flag]
        start = ranges[0][0]
        assert raw[start:start + 2] == bytes([0x37, 0x01])
        assert ranges == [(start, start + 1)] * 3 + [(start + 1, start + 2)] * 2


@pytest.mark.forensic(
    category="Known-output Verification",
    subject="Realm database",
    desc="format9_nullable_olddatetime.realm (realm-core v5.23.9 output) must decode a "
    "nullable OldDateTime column to exactly 5 rows, with the null row as null, 0 and a "
    "negative value as real dates, and per-row byte ranges past the null marker, whether "
    "the column comes first or second",
)
def test_pre_cluster_nullable_olddatetime_skips_marker_in_values_and_ranges() -> None:
    fixture = _FIXTURE.with_name("format9_nullable_olddatetime.realm")
    vfs = DirectoryVFS(fixture.parent)
    node = next(c for c in vfs.root().children if c.name == fixture.name)
    result = RealmParser().parse(node, vfs)
    tables = {t["name"]: t for t in result.data["tables"]}
    raw = fixture.read_bytes()

    # Expected strings computed as epoch + timedelta from the generator's
    # seconds: 1700000000, null, 0, -86400, 4102444800.
    expected = [
        "2023-11-14 22:13:20 UTC",
        None,
        "1970-01-01 00:00:00 UTC",
        "1969-12-31 00:00:00 UTC",
        "2100-01-01 00:00:00 UTC",
    ]
    # The first column determines the row count. Check both column orders.
    for name in ("class_Times", "class_ById"):
        t = tables[name]
        assert t["row_count"] == 5
        when = t["column_names"].index("when")
        assert t["columns"][when] == expected
        assert t["columns"][t["column_names"].index("id")] == [1, 2, 3, 4, 5]
        assert t["columns"][t["column_names"].index("fixed")] == [
            f"1970-01-01 0{h}:00:00 UTC" for h in range(5)
        ]

        # 64-bit slots. Slot 0 is the null marker, so row i is slot i + 1;
        # the null row's slot holds the marker value itself.
        ranges = t["byte_ranges"][when]
        start = ranges[0][0]
        assert ranges == [(start + 8 * i, start + 8 * i + 8) for i in range(5)]
        marker = raw[start - 8:start]
        assert raw[start:start + 8] == (1700000000).to_bytes(8, "little", signed=True)
        assert raw[start + 8:start + 16] == marker
        assert raw[start + 24:start + 32] == (-86400).to_bytes(8, "little", signed=True)
