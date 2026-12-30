# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""A whole Hive box: every frame with its state, value and statuses.

read_box() follows the frame chain as Hive does (reader.walk), gives each
frame its state among the frames of the same key, decodes the values (and
decrypts them with a key), and lists what lies after the place where Hive
stops: frames followed by their lengths alone when a CRC stop may come from
an encrypted box read without its key ("Unverified"), and CRC-valid frames
found by scanning ("Recovered", a heuristic). Neither is part of the live
chain or its counts.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from . import reader as hf
from .status import Status

STATE_LIVE = "Live"
STATE_OVERWRITTEN = "Overwritten"
STATE_DELETED = "Deleted"
STATE_RECOVERED = "Recovered"
STATE_UNVERIFIED = "Unverified"


def _inspect_bytes(node: dict[str, Any] | None, buf: bytes) -> tuple[bytes, str]:
    """The bytes of a value without Hive's framing, and what they are: a
    string's or byte list's content without its type ID and length; empty
    (the caller takes the stored value bytes) otherwise."""
    if node is not None and node.get("content") is not None:
        start, end = node["content"]
        kind = "string" if node.get("type_id") == hf.T_STRING else "bytes"
        return bytes(buf[start:end]), kind
    return b"", "value"


def frame_states(frames: list[hf.FrameRead]) -> list[str]:
    """State of each frame of the chain: the last frame of a key is Live (or
    Deleted for a deletion frame), every earlier one Overwritten."""
    last: dict[tuple[int, int | str], int] = {}
    for i, fr in enumerate(frames):
        last[(fr.key_type, fr.key)] = i
    out = []
    for i, fr in enumerate(frames):
        if last[(fr.key_type, fr.key)] != i:
            out.append(STATE_OVERWRITTEN)
        else:
            out.append(STATE_DELETED if fr.deleted else STATE_LIVE)
    return out


def frame_record(
    data: bytes, fr: hf.FrameRead, index: int, state: str, key: bytes | None,
    *, decode: bool = True,
) -> dict[str, Any]:
    """One frame as a plain dict: place, key, stored value bytes, the decoded
    value and its statuses."""
    value_raw = bytes(data[fr.value_start:fr.value_end])
    rec: dict[str, Any] = {
        "index": index,
        "offset": fr.offset,
        "length": fr.length,
        "state": state,
        "crc_seed": fr.crc_seed,
        "key_type": fr.key_type,
        "key": fr.key,
        "key_text": fr.key_text,
        "deleted": fr.deleted,
        "value_raw": value_raw,       # stored value bytes, untouched (ciphertext when encrypted)
        "value_plain": None,          # decrypted value bytes (encrypted boxes)
        "value": None,
        "value_type_id": None,
        "value_type": "",
        "value_text": "",
        "issues": [],
        "heuristic": False,
        "inspect_bytes": b"",
        "inspect_kind": "value",
        "entry_range": (fr.offset, fr.offset + fr.length),
        "key_range": (fr.offset + 4, fr.key_end),
        "value_range": (fr.value_start, fr.value_end),
    }
    if fr.deleted:
        rec["value_type"] = "(deletion frame)"
        return rec
    if not decode:
        rec["value_type"] = "(not decoded)"
        rec["inspect_bytes"] = value_raw
        return rec

    buf, start, end = data, fr.value_start, fr.value_end
    if key is not None:
        plain = hf.decrypt_value(key, value_raw)
        if isinstance(plain, Status):
            rec["issues"].append(plain)
            rec["value_type"] = "(encrypted)"
            return rec
        rec["value_plain"] = plain
        buf, start, end = plain, 0, len(plain)

    vr = hf.decode_value(buf, start, end)
    rec["issues"].extend(vr.issues)
    if vr.node is not None:
        node = vr.node
        rec["value"] = node
        rec["value_type_id"] = node["type_id"]
        rec["value_type"] = node["type"]
        rec["value_text"] = node["text"]
        rec["heuristic"] = node["heuristic"]
        if node["issue"] is not None and node["issue"] not in rec["issues"]:
            rec["issues"].append(node["issue"])
        rec["inspect_bytes"], rec["inspect_kind"] = _inspect_bytes(node, buf)
    else:
        stored = hf.stored_type_id(buf, start, end)
        rec["value_type"] = hf.type_name(stored) if stored is not None else ""
    if not rec["inspect_bytes"]:
        rec["inspect_bytes"] = bytes(buf[start:end])
    rec["value_decoded_exactly"] = vr.node is not None and not any(
        i.code in ("trailing_value_bytes", "custom_no_reading") for i in rec["issues"]
    )

    # Without a key: a value of AES-CBC shape that doesn't read exactly by
    # its type may be ciphertext (hive_ce 2.11 - 2.17 IsolatedHive wrote
    # encrypted values with a seed-0 CRC). Never confirmed without the key.
    if key is None and hf.aes_shaped(len(value_raw)) and (
        not rec["value_decoded_exactly"] or rec["heuristic"]
    ):
        rec["issues"].append(Status("value_aes_shape", {"length": len(value_raw)}))
        rec["aes_shaped"] = True
    return rec


def _unverified_records(
    data: bytes, frames: list[hf.FrameRead], first_index: int,
) -> list[dict[str, Any]]:
    """Records for frames of the unverified chain: key, stored value bytes
    and place in the file, the value not decoded. Where each frame would
    stand among the frames of its key is a fact only if their CRCs are
    valid, and is worded so."""
    last: dict[tuple[int, int | str], int] = {}
    for i, fr in enumerate(frames):
        last[(fr.key_type, fr.key)] = i
    out = []
    for i, fr in enumerate(frames):
        rec = frame_record(data, fr, first_index + i, STATE_UNVERIFIED, None, decode=False)
        rec["issues"].append(Status("unverified_frame"))
        if last[(fr.key_type, fr.key)] != i:
            rec["issues"].append(Status("unverified_position_earlier"))
        elif fr.deleted:
            rec["issues"].append(Status("unverified_position_deleted"))
        else:
            rec["issues"].append(Status("unverified_position_last"))
        out.append(rec)
    return out


@dataclass
class BoxRead:
    """Everything read from a box. Records are plain dicts (frame_record);
    statuses are Status objects, also inside the value trees."""

    size: int
    encrypted: bool
    records: list[dict[str, Any]] = field(default_factory=list)
    unverified: list[dict[str, Any]] = field(default_factory=list)
    # count, reaches_end, end_offset, end_reason (Status or None); None when
    # no unverified chain was followed
    unverified_info: dict[str, Any] | None = None
    recovered: list[dict[str, Any]] = field(default_factory=list)
    # offset, reason, behaviour, declared_length, hint, bytes_after; None
    # when the frames reach exactly to the end of the file
    stop: dict[str, Any] | None = None
    raw_stop: hf.Stop | None = None
    counts: dict[str, int] = field(default_factory=dict)
    crc_seeds: dict[str, int] = field(default_factory=dict)
    aes_count: int = 0


def read_box(data: bytes, key: bytes | None = None, size: int | None = None) -> BoxRead:
    """Read a whole box. *key* is the 32-byte AES key of an encrypted box
    (key_problem() tells whether it can be right); *size* the file size
    when *data* isn't the whole file's bytes (default: len(data))."""
    if size is None:
        size = len(data)
    frames, stop = hf.walk(data, key)
    states = frame_states(frames)
    records = [frame_record(data, fr, i, st, key) for i, (fr, st) in enumerate(zip(frames, states))]

    # Without a key, a frame failing the seed-0 CRC is either damaged or
    # written with a key-seeded CRC. That holds at any offset, not only at
    # 0: IsolatedHive in hive_ce 2.11 - 2.17 wrote encrypted frames with a
    # seed-0 CRC, and from 2.18 it reads those (BinaryReaderImpl.readFrame
    # falls back to seed 0) and appends new frames with the key-seeded CRC,
    # while compaction copies frames byte for byte -- so after an app update
    # a box holds seed-0 frames followed by key-seeded ones
    # (fixture ce_mixed_seed_encrypted.hive).
    crc_stop_without_key = (
        key is None and stop is not None and stop.reason.code == "stop_crc"
    )

    unverified: list[dict[str, Any]] = []
    unverified_end: hf.Stop | None = None
    if crc_stop_without_key and stop is not None:
        chain, unverified_end = hf.unverified_chain(data, stop.offset)
        unverified = _unverified_records(data, chain, len(records))
        # The chain starts where the verified frames end, so a key in it has
        # a later frame than any verified one: with the key, Hive would read
        # that one. The verified frame's state stays what Hive reads now.
        later = {(fr.key_type, fr.key) for fr in chain}
        for rec in records:
            if (rec["key_type"], rec["key"]) in later:
                rec["issues"].append(Status("later_frame_unverified"))

    recovered: list[dict[str, Any]] = []
    if stop is not None:
        carved = hf.carve(data, stop.offset, key)
        spans: list[tuple[int, int, int]] = []
        first = len(records) + len(unverified)
        for fr in carved:
            rec = frame_record(data, fr, first + len(recovered), STATE_RECOVERED, key)
            inside = next((idx for s, e, idx in spans if s < fr.offset < e), None)
            if inside is not None:
                rec["issues"].append(Status("recovered_inside", {"index": inside}))
            spans.append((fr.offset, fr.offset + fr.length, rec["index"]))
            recovered.append(rec)

    stop_info: dict[str, Any] | None = None
    if stop is not None:
        reason = stop.reason
        behaviour = Status(
            "behaviour_recovery" if stop.hive_behaviour == "recovery" else "behaviour_error"
        )
        hint = None
        if crc_stop_without_key:
            reason = Status("stop_crc_no_key", stop.reason.params)
            behaviour = Status("behaviour_recovery_if_not_encrypted")
            hint = Status("stop_crc_hint")
        stop_info = {
            "offset": stop.offset,
            "reason": reason,
            "behaviour": behaviour,
            "declared_length": stop.declared_length,
            "hint": hint,
            "bytes_after": size - stop.offset,
        }

    unverified_info: dict[str, Any] | None = None
    if crc_stop_without_key:
        unverified_info = {
            "count": len(unverified),
            "reaches_end": unverified_end is None,
            "end_offset": unverified_end.offset if unverified_end is not None else size,
            "end_reason": unverified_end.reason if unverified_end is not None else None,
        }

    return BoxRead(
        size=size,
        encrypted=key is not None,
        records=records,
        unverified=unverified,
        unverified_info=unverified_info,
        recovered=recovered,
        stop=stop_info,
        raw_stop=stop,
        counts={s: sum(1 for r in records if r["state"] == s)
                for s in (STATE_LIVE, STATE_OVERWRITTEN, STATE_DELETED)},
        crc_seeds={s: sum(1 for r in records if r["crc_seed"] == s) for s in ("zero", "key")},
        aes_count=sum(1 for r in records + recovered if r.get("aes_shaped")),
    )


def key_problem(box: BoxRead) -> Status | None:
    """Why the key a box was read with can't be right, or None.

    A key is confirmed by a frame whose CRC matches the key-seeded CRC, or
    by a value that decrypts with valid padding. Frames IsolatedHive wrote
    before hive_ce 2.18 carry a seed-0 CRC, so for them only the padding
    tells. A box whose first frame fails both CRCs is refused (as Hive does
    with a wrong cipher)."""
    if not box.encrypted:
        return None
    stop = box.raw_stop
    if stop is not None and stop.offset == 0 and stop.reason.code == "stop_crc":
        return Status("wrong_key_crc")
    all_recs = box.records + box.recovered
    if any(r["crc_seed"] == "key" for r in all_recs):
        return None
    values = [r for r in all_recs if not r["deleted"]]
    if any(i.code == "aes_unavailable" for r in values for i in r["issues"]):
        return None  # nothing was decrypted: the padding can't tell
    if values and all(r["value_plain"] is None for r in values):
        return Status("wrong_key_padding")
    return None
