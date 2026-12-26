# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Hive box parser (Dart/Flutter Hive 2.x and Hive CE) -- see hive_format.py.

Detection is by content: Hive boxes have no magic bytes, so the registry's
256-byte peek isn't enough. can_parse_node() reads the first frame (its
declared length, no size limit) and accepts the file when that frame's
CRC32 with seed 0 matches and its key and value read completely. Where the
first 256 bytes already imply the frame length (a fixed-size, string or
byte-list value) and it differs from the declared one, nothing more is read. Encrypted
boxes (CRC seeded with the key) are opened through "Open as -> Hive
(Encrypted)...".
"""
from __future__ import annotations

from typing import Any

from crush.core.issues import ParseIssue
from crush.core.passwords import WrongPasswordError
from crush.core.vfs import VFS, VFSNode
from crush.parsers import hive_format as hf
from crush.parsers.base import AbstractParser, ParseResult

AES_KEY_LENGTH = 32

STATE_LIVE = "Live"
STATE_OVERWRITTEN = "Overwritten"
STATE_DELETED = "Deleted"
STATE_RECOVERED = "Recovered"
STATE_UNVERIFIED = "Unverified"


def parse_key_text(text: str) -> bytes | None:
    """A 32-byte Hive key from hex (spaces, colons, dashes and a 0x prefix
    allowed) or base64; None when the text is neither."""
    import base64
    import binascii

    cleaned = text.strip()
    hex_text = cleaned[2:] if cleaned.lower().startswith("0x") else cleaned
    hex_text = hex_text.replace(" ", "").replace(":", "").replace("-", "")
    if len(hex_text) == 2 * AES_KEY_LENGTH:
        try:
            return bytes.fromhex(hex_text)
        except ValueError:
            pass
    try:
        raw = base64.b64decode(cleaned, validate=True)
    except (binascii.Error, ValueError):
        try:
            raw = base64.urlsafe_b64decode(cleaned + "=" * (-len(cleaned) % 4))
        except (binascii.Error, ValueError):
            return None
    return raw if len(raw) == AES_KEY_LENGTH else None


def _inspect_bytes(node: dict[str, Any] | None, buf: bytes) -> tuple[bytes, str]:
    """The bytes Inspect Value opens, and what they are: a string's or byte
    list's content without Hive's type ID and length; empty (the caller
    takes the stored value bytes) otherwise."""
    if node is not None and node.get("content") is not None:
        start, end = node["content"]
        kind = "string" if node.get("type_id") == hf.T_STRING else "bytes"
        return bytes(buf[start:end]), kind
    return b"", "value"


class HiveParser(AbstractParser):
    """Hive box (Dart/Flutter key-value store)."""

    DISPLAY_NAME = "Hive Box (Dart / Flutter)"
    SUPPORTED_EXTENSIONS: list[str] = []
    SUPPORTS_PASSWORD = True
    PARSE_OFF_UI_THREAD = True

    def can_parse(self, path: str, peek_bytes: bytes) -> bool:  # noqa: ARG002
        return False  # by the first frame, see can_parse_node

    def can_parse_node(self, node: VFSNode, vfs: VFS) -> bool:
        if node.is_dir or node.size < 10:
            return False

        def read(offset: int, n: int) -> bytes:
            return vfs.peek(node, offset + n)[offset:]

        try:
            return hf.first_frame_is_hive(read, node.size)
        except OSError:
            return False

    def parse(
        self, node: VFSNode, vfs: VFS, password: str | bytes | None = None,
    ) -> ParseResult:
        data = vfs.read(node)
        key: bytes | None = None
        if password is not None:
            key = password.encode("utf-8") if isinstance(password, str) else bytes(password)
            if len(key) != AES_KEY_LENGTH:
                raise WrongPasswordError(ParseIssue("hive.key_length", {"length": len(key)}))
        return read_box(data, key, node.size)


def _states(frames: list[hf.FrameRead]) -> list[str]:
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


def _record(
    data: bytes, fr: hf.FrameRead, index: int, state: str, key: bytes | None,
    *, decode: bool = True,
) -> dict[str, Any]:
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
        if isinstance(plain, ParseIssue):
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
        i.code in ("hive.trailing_value_bytes", "hive.custom_no_reading") for i in rec["issues"]
    )

    # Without a key: a value of AES-CBC shape that doesn't read exactly by
    # its type may be ciphertext (hive_ce 2.11 - 2.17 IsolatedHive wrote
    # encrypted values with a seed-0 CRC). Never confirmed without the key.
    if key is None and hf.aes_shaped(len(value_raw)) and (
        not rec["value_decoded_exactly"] or rec["heuristic"]
    ):
        rec["issues"].append(ParseIssue("hive.value_aes_shape", {"length": len(value_raw)}))
        rec["aes_shaped"] = True
    return rec


def _unverified_records(
    data: bytes, frames: list[hf.FrameRead], first_index: int,
) -> list[dict[str, Any]]:
    """Rows for frames of the unverified chain: key, stored value bytes and
    place in the file, the value not decoded. Where each frame would stand
    among the frames of its key is a fact only if their CRCs are valid,
    and is worded so."""
    last: dict[tuple[int, int | str], int] = {}
    for i, fr in enumerate(frames):
        last[(fr.key_type, fr.key)] = i
    out = []
    for i, fr in enumerate(frames):
        rec = _record(data, fr, first_index + i, STATE_UNVERIFIED, None, decode=False)
        rec["issues"].append(ParseIssue("hive.unverified_frame"))
        if last[(fr.key_type, fr.key)] != i:
            rec["issues"].append(ParseIssue("hive.unverified_position_earlier"))
        elif fr.deleted:
            rec["issues"].append(ParseIssue("hive.unverified_position_deleted"))
        else:
            rec["issues"].append(ParseIssue("hive.unverified_position_last"))
        out.append(rec)
    return out


def read_box(data: bytes, key: bytes | None, size: int) -> ParseResult:
    """Read a whole box into a ParseResult for the Hive viewer."""
    frames, stop = hf.walk(data, key)
    states = _states(frames)
    records = [_record(data, fr, i, st, key) for i, (fr, st) in enumerate(zip(frames, states))]

    # Without a key, a frame failing the seed-0 CRC is either damaged or
    # written with a key-seeded CRC. That holds at any offset, not only at
    # 0: IsolatedHive in hive_ce 2.11 - 2.17 wrote encrypted frames with a
    # seed-0 CRC, and from 2.18 it reads those (BinaryReaderImpl.readFrame
    # falls back to seed 0) and appends new frames with the key-seeded CRC,
    # while compaction copies frames byte for byte -- so after an app update
    # a box holds seed-0 frames followed by key-seeded ones
    # (fixture ce_mixed_seed_encrypted.hive).
    crc_stop_without_key = (
        key is None and stop is not None and stop.reason.code == "hive.stop_crc"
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
                rec["issues"].append(ParseIssue("hive.later_frame_unverified"))

    recovered: list[dict[str, Any]] = []
    if stop is not None:
        carved = hf.carve(data, stop.offset, key)
        spans: list[tuple[int, int, int]] = []
        first = len(records) + len(unverified)
        for fr in carved:
            rec = _record(data, fr, first + len(recovered), STATE_RECOVERED, key)
            inside = next((idx for s, e, idx in spans if s < fr.offset < e), None)
            if inside is not None:
                rec["issues"].append(ParseIssue("hive.recovered_inside", {"index": inside}))
            spans.append((fr.offset, fr.offset + fr.length, rec["index"]))
            recovered.append(rec)

    if key is not None:
        _check_key(records, recovered, stop)

    stop_info: dict[str, Any] | None = None
    if stop is not None:
        reason = stop.reason
        behaviour = ParseIssue(
            "hive.behaviour_recovery" if stop.hive_behaviour == "recovery"
            else "hive.behaviour_error"
        )
        hint = None
        if crc_stop_without_key:
            reason = ParseIssue("hive.stop_crc_no_key", stop.reason.params)
            behaviour = ParseIssue("hive.behaviour_recovery_if_not_encrypted")
            hint = ParseIssue("hive.stop_crc_hint")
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

    counts = {s: sum(1 for r in records if r["state"] == s)
              for s in (STATE_LIVE, STATE_OVERWRITTEN, STATE_DELETED)}
    aes_count = sum(1 for r in records + recovered if r.get("aes_shaped"))
    seeds = {s: sum(1 for r in records if r["crc_seed"] == s) for s in ("zero", "key")}

    meta: dict[str, Any] = {
        "Format": "Hive Box (Dart / Flutter)",
        "File size": f"{size:,} B",
        "Frames read": f"{len(records):,}",
        "Live": f"{counts[STATE_LIVE]:,}",
        "Overwritten": f"{counts[STATE_OVERWRITTEN]:,}",
        "Deleted": f"{counts[STATE_DELETED]:,}",
    }
    if size == 0:
        # Hive creates the file on openBox, before any write.
        meta["Content status"] = ParseIssue("hive.file_empty")
    elif stop_info is not None:
        meta["Read stopped"] = ParseIssue("hive.stopped_at", {
            "offset": stop_info["offset"], "reason": stop_info["reason"],
            "behaviour": stop_info["behaviour"],
        })
        if unverified_info is not None:
            meta["Unverified (no key)"] = ParseIssue(
                "hive.unverified_summary_end" if unverified_info["reaches_end"]
                else "hive.unverified_summary_stop",
                {
                    "count": unverified_info["count"],
                    "offset": unverified_info["end_offset"],
                    "reason": unverified_info["end_reason"] or "",
                },
            )
        meta["Recovered (heuristic)"] = f"{len(recovered):,}"
    else:
        meta["Read stopped"] = ParseIssue("hive.read_to_end")
    if key is None:
        meta["Encryption"] = ParseIssue("hive.encryption_none_read")
        if aes_count:
            meta["Values of AES-CBC shape"] = ParseIssue("hive.aes_shape_summary", {"count": aes_count})
    elif seeds["key"] == 0 and not any(r["value_plain"] is not None for r in records):
        meta["Encryption"] = ParseIssue("hive.encryption_key_unverified")
    else:
        meta["Encryption"] = ParseIssue("hive.encryption_key", {
            "key_seed": seeds["key"], "zero_seed": seeds["zero"],
        })

    return ParseResult(
        viewer_type="hive",
        data={
            "records": records,
            "unverified": unverified,
            "unverified_info": unverified_info,
            "recovered": recovered,
            "stop": stop_info,
            "empty": size == 0,
            "encrypted": key is not None,
            "crc_seeds": seeds,
            "__hive_file_bytes": data,
        },
        metadata=meta,
        format_short_name="Hive",
    )


def _check_key(
    records: list[dict[str, Any]], recovered: list[dict[str, Any]], stop: hf.Stop | None,
) -> None:
    """Raise WrongPasswordError when the key can't be right.

    A key is confirmed by a frame whose CRC matches the key-seeded CRC, or
    by a value that decrypts with valid padding. Frames IsolatedHive wrote
    before hive_ce 2.18 carry a seed-0 CRC, so for them only the padding
    tells. A box whose first frame fails both CRCs is refused (as Hive does
    with a wrong cipher)."""
    if stop is not None and stop.offset == 0 and stop.reason.code == "hive.stop_crc":
        raise WrongPasswordError(ParseIssue("hive.wrong_key_crc"))
    all_recs = records + recovered
    if any(r["crc_seed"] == "key" for r in all_recs):
        return
    values = [r for r in all_recs if not r["deleted"]]
    if values and all(r["value_plain"] is None for r in values):
        raise WrongPasswordError(ParseIssue("hive.wrong_key_padding"))
