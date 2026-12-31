# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""The Realm file header (24 bytes) and the streaming-form footer."""
from __future__ import annotations

from typing import Any

_HEADER_SIZE = 24
_MNEMONIC = b"T-DB"

# Realm's "streaming form" (alloc_slab.hpp/.cpp SlabAlloc::is_file_on_streaming_form
# / StreamingFooter, verified against realm-core v5.23.9 source): Group::write()
# — used by e.g. Realm Studio's file-export feature, not the normal
# SharedGroup-driven form an app leaves on disk — writes top_ref[0] as this
# sentinel with the select-bit flag left unset, and puts the real top ref in a
# 16-byte footer at the very end of the file (8 bytes top ref, then 8 bytes
# magic cookie). See issue #55 follow-up: a streaming-form file was silently
# decoding to schema: [] because top_ref[0]'s literal value (the sentinel) was
# being read as an offset.
_STREAMING_SENTINEL = 0xFFFFFFFFFFFFFFFF
_STREAMING_FOOTER_MAGIC = 0x3034125237E526C8

# File format 10 introduced the Cluster/ClusterTree row layout this module's
# row/table decoders are written against; older formats use a structurally
# different layout they can't read. See issue #55.
_MIN_CLUSTER_FORMAT_VERSION = 10


# ---------------------------------------------------------------------------
# File header (24 bytes)
# ---------------------------------------------------------------------------

def _parse_realm_header(data: bytes) -> dict[str, Any] | None:
    if len(data) < _HEADER_SIZE:
        return None

    mnemonic = data[16:20]
    if mnemonic != _MNEMONIC:
        return None

    top_ref0 = int.from_bytes(data[0:8], "little")
    top_ref1 = int.from_bytes(data[8:16], "little")
    fmt0 = data[20]
    fmt1 = data[21]
    reserved = data[22]
    flags = data[23]
    active = 1 if (flags & 0x01) else 0

    return {
        "Top reference 0": f"{top_ref0} (0x{top_ref0:x})",
        "Top reference 1": f"{top_ref1} (0x{top_ref1:x})",
        "Mnemonic": mnemonic.decode("ascii", errors="replace"),
        "File format (top ref 0)": fmt0,
        "File format (top ref 1)": fmt1,
        "Reserved": reserved,
        "Flags": f"0x{flags:02x}",
        "Active top reference": active,
    }


def _resolve_streaming_form(
    data: bytes, top_ref0: int, active_idx: int,
) -> dict[str, Any] | None:
    """Detect and resolve Realm's "streaming form" top ref, if this file is one.

    Only meaningful when active_idx == 0 (slot_selector == 0) and top_ref0 is
    the sentinel — a streaming file has no second/inactive top ref at all
    (SlabAlloc::init_streaming_header sets top_ref[1]=0, format[1]=0, so
    top_ref1 is not a real alternative version, just padding).

    Returns None when the file is not in streaming form. Otherwise returns
    {"top_ref": int | None, "footer_valid": bool} — footer_valid is False
    when the file is too short for a 16-byte footer or the magic cookie
    doesn't match (corrupt/truncated), which must not be treated the same
    as "zero tables" (see feedback_explicit_unsupported_marking).
    """
    if not (active_idx == 0 and top_ref0 == _STREAMING_SENTINEL):
        return None
    if len(data) < _HEADER_SIZE + 16:
        return {"top_ref": None, "footer_valid": False}
    footer = data[-16:]
    top_ref = int.from_bytes(footer[0:8], "little")
    magic = int.from_bytes(footer[8:16], "little")
    if magic != _STREAMING_FOOTER_MAGIC:
        return {"top_ref": None, "footer_valid": False}
    return {"top_ref": top_ref, "footer_valid": True}
