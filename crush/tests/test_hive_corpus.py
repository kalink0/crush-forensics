# SPDX-License-Identifier: Apache-2.0
"""Opt-in check of the Hive reader against real Hive boxes.

Skipped unless a corpus is set: CRUSH_TEST_CORPUS at a corpus root with a
``hive/`` folder, or CRUSH_HIVE_CORPUS at that folder (see
crush/tests/corpus.py for the manifest format). An entry may state what is
known about the box::

    "expect": {"encrypted": true}     # key-seeded CRCs: not detected without a key

For each box that is present: it must match its SHA-256, read without an
exception, and every frame's value must be decoded or carry the reason it
isn't. A box that isn't marked encrypted and isn't empty must be detected by
content and read to the end of the file, or the stop must name its offset
and reason. An encrypted one must not be detected, must stop at offset 0
with the hint to open it with a key, and list its frames as unverified.

    CRUSH_HIVE_CORPUS=/path/to/hive python -m pytest crush/tests/test_hive_corpus.py -v
"""
from __future__ import annotations

from typing import Any

from crush.parsers import hive_format as hf
from crush.parsers.hive_parser import read_box
from crush.tests.corpus import corpus

CORPUS = corpus("hive")
pytestmark = CORPUS.mark


@CORPUS.each_entry
def test_box_reads_and_says_why(entry: dict[str, Any]) -> None:
    data = CORPUS.load(entry)
    result = read_box(data, None, len(data))
    records = result.data["records"] + result.data["recovered"]
    for rec in records:
        if rec["deleted"]:
            continue
        assert rec["value"] is not None or rec["issues"], (
            f"{entry['id']}: frame at {rec['offset']} has neither a value nor a reason"
        )
    stop = result.data["stop"]
    if stop is not None:
        assert stop["reason"] is not None and stop["behaviour"] is not None


@CORPUS.each_entry
def test_detection(entry: dict[str, Any]) -> None:
    data = CORPUS.load(entry)
    detected = hf.first_frame_is_hive(lambda o, n: data[o:o + n], len(data))
    expect = entry.get("expect", {})
    if not data:
        assert not detected
        return
    if expect.get("encrypted"):
        assert not detected, entry["id"]
        result = read_box(data, None, len(data))
        stop = result.data["stop"]
        assert stop is not None and stop["offset"] == 0
        assert stop["reason"].code == "hive.stop_crc_no_key"
        assert stop["hint"] is not None and stop["hint"].code == "hive.stop_crc_hint"
        # Its frames are listed as unverified, never as live.
        assert result.data["records"] == []
        assert result.data["unverified"], entry["id"]
    else:
        assert detected, entry["id"]
