# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Realm database parser: reads the file (decrypting it when a key is
given), decodes it through crush.formats.realm and turns the package's
status codes into Crush's ParseIssues ("realm.<code>")."""
from __future__ import annotations

from typing import Any

from crush.core.byte_strings import scan_strings
from crush.core.issues import ParseIssue
from crush.core.vfs import VFS, VFSNode
from crush.formats.realm import Status
from crush.formats.realm.array import _parse_array_header
from crush.formats.realm.cluster import _extract_table_data
from crush.formats.realm.freelist import _extract_free_list
from crush.formats.realm.group import _build_table_key_map, _extract_root_children, _extract_schema
from crush.formats.realm.header import (
    _HEADER_SIZE,
    _MIN_CLUSTER_FORMAT_VERSION,
    _MNEMONIC,
    _parse_realm_header,
    _resolve_streaming_form,
)
from crush.formats.realm.pre_cluster import _extract_pre_cluster_tables_data
from crush.parsers.base import AbstractParser, ParseResult


def to_issues(obj: Any) -> Any:
    """Crush's ParseIssue for every package Status in *obj*: one Status
    ("x" becomes "realm.x", params mapped the same way, detail kept), or
    the Statuses inside lists, tuples and dicts (new containers). Anything
    else stays as it is."""
    if isinstance(obj, Status):
        params = {k: to_issues(v) for k, v in obj.params.items()}
        return ParseIssue(f"realm.{obj.code}", params, detail=obj.detail)
    if isinstance(obj, list):
        return [to_issues(v) for v in obj]
    if isinstance(obj, tuple):
        return tuple(to_issues(v) for v in obj)
    if isinstance(obj, dict):
        return {k: to_issues(v) for k, v in obj.items()}
    return obj


# ---------------------------------------------------------------------------
# Parser
# ---------------------------------------------------------------------------

class RealmParser(AbstractParser):
    SUPPORTED_EXTENSIONS = [".realm"]
    DISPLAY_NAME = "Realm Database"
    SUPPORTS_PASSWORD = True

    # An encrypted Realm file has no readable header: only its name can
    # open it.
    NAME_ONLY_EXTENSIONS = (".realm",)

    def can_parse(self, path: str, peek_bytes: bytes) -> bool:  # noqa: ARG002
        return len(peek_bytes) >= _HEADER_SIZE and peek_bytes[16:20] == _MNEMONIC

    # Cap for the hex-preview panel; full file is read separately for structure analysis
    _HEX_PREVIEW_BYTES = 1024 * 256  # 256 KB

    def parse(self, node: VFSNode, vfs: VFS, password: str | None = None) -> ParseResult:
        # Read the full file so columns near the end of large Realm files are not missed.
        # A separate 256 KB slice is kept for the HexViewer tab.
        with vfs.open(node) as src:
            full_data = src.read()

        if password is not None:
            # Explicit "Open as Realm DB (Encrypted)…" path only -- the normal
            # open flow never passes a password, since a header that doesn't
            # decode is equally consistent with "encrypted" and "corrupt/
            # non-standard", and only the explicit action means the caller
            # actually has a key to try (see WrongPasswordError below for the
            # retry loop that action drives).
            from crush.core.realm_crypto import decrypt_realm_file, parse_hex_key

            key = parse_hex_key(password)
            full_data = decrypt_realm_file(full_data, key)
            if len(full_data) < _HEADER_SIZE or full_data[16:20] != _MNEMONIC:
                from crush.core.passwords import WrongPasswordError

                raise WrongPasswordError(
                    "Decrypted data doesn't look like a Realm file (wrong key?)"
                )

        # Not node.size: after decryption full_data is the plaintext buffer,
        # shorter than the on-disk encrypted file (metadata pages stripped
        # out) -- every offset bounds-check below must be against the
        # buffer that's actually being read, not the physical file size.
        file_size = len(full_data)

        preview = full_data[: self._HEX_PREVIEW_BYTES]

        header_info = _parse_realm_header(full_data)

        top_refs: dict[str, Any] = {}
        schema: list[str] = []
        inactive_schema: list[str] = []
        inactive_ref_idx: int = 0
        active_idx = 0
        streaming_form: dict[str, Any] | None = None

        if header_info:
            top_ref0_val = int.from_bytes(full_data[0:8], "little")
            top_ref1_val = int.from_bytes(full_data[8:16], "little")
            active_idx = header_info["Active top reference"]

            streaming_form = _resolve_streaming_form(full_data, top_ref0_val, active_idx)

            if streaming_form is not None:
                # Group::write() streaming form: no second/inactive version
                # exists (top_ref1 is unused padding, always 0), and the real
                # top ref lives in the footer, not in top_ref0's literal value.
                resolved_ref = streaming_form["top_ref"]
                footer_valid = streaming_form["footer_valid"]
                display_offset = resolved_ref if footer_valid else top_ref0_val
                hdr0 = _parse_array_header(full_data, display_offset) if footer_valid else None
                children0 = (
                    _extract_root_children(full_data, display_offset, file_size)
                    if footer_valid else []
                )
                top_refs = {
                    "top_ref_0": {
                        "offset": display_offset,
                        "active": True,
                        "array_header": hdr0,
                        "children": children0,
                    },
                    "top_ref_1": {
                        "offset": top_ref1_val,
                        "active": False,
                        "array_header": None,
                        "children": [],
                    },
                    "active_index": 0,
                    "streaming_form": streaming_form,
                }

                active_offset = display_offset if footer_valid else -1
                inactive_offset = -1
                inactive_ref_idx = 0
                active_format = header_info["File format (top ref 0)"]
                inactive_format = 0
                schema = _extract_schema(full_data, active_offset, file_size) if footer_valid else []
                inactive_schema = []
            else:
                hdr0 = _parse_array_header(full_data, top_ref0_val)
                hdr1 = _parse_array_header(full_data, top_ref1_val)
                children0 = _extract_root_children(full_data, top_ref0_val, file_size)
                children1 = _extract_root_children(full_data, top_ref1_val, file_size)

                top_refs = {
                    "top_ref_0": {
                        "offset": top_ref0_val,
                        "active": active_idx == 0,
                        "array_header": hdr0,
                        "children": children0,
                    },
                    "top_ref_1": {
                        "offset": top_ref1_val,
                        "active": active_idx == 1,
                        "array_header": hdr1,
                        "children": children1,
                    },
                    "active_index": active_idx,
                }

                active_offset = top_ref1_val if active_idx == 1 else top_ref0_val
                inactive_offset = top_ref0_val if active_idx == 1 else top_ref1_val
                inactive_ref_idx = 0 if active_idx == 1 else 1
                # Each top ref carries its own format byte (fmt0/fmt1) rather
                # than a single file-wide value: mid-upgrade, Realm briefly
                # writes the new format to one ref while the other still
                # reads the old one.
                active_format = (
                    header_info["File format (top ref 1)"] if active_idx == 1
                    else header_info["File format (top ref 0)"]
                )
                inactive_format = (
                    header_info["File format (top ref 0)"] if active_idx == 1
                    else header_info["File format (top ref 1)"]
                )
                schema = _extract_schema(full_data, active_offset, file_size)
                inactive_schema = _extract_schema(full_data, inactive_offset, file_size)

        # Row/table data below _MIN_CLUSTER_FORMAT_VERSION uses the
        # pre-Cluster Table/Spec layout (_extract_pre_cluster_tables_data)
        # instead of the Cluster-based path. unsupported_row_format now
        # only means "this file format predates format 10 and used the old
        # layout" (informational, not a decode failure) -- a handful of old
        # column types still can't be decoded per-column; those are flagged
        # per-table via each table's "unsupported_columns" instead.
        unsupported_row_format: int | None = None
        pre_cluster_status: list[Status] | None = None
        cluster_status: list[Status] | None = None

        tables: list[dict[str, Any]] = []
        if header_info and schema:
            if active_format < _MIN_CLUSTER_FORMAT_VERSION:
                unsupported_row_format = active_format
                tables, pre_cluster_status = _extract_pre_cluster_tables_data(
                    full_data, active_offset, schema, file_size
                )
            else:
                table_key_map = _build_table_key_map(full_data, active_offset, schema, file_size)
                tables, cluster_status = _extract_table_data(
                    full_data, active_offset, schema, file_size, table_key_map
                )

        inactive_tables: list[dict[str, Any]] = []
        if header_info and inactive_schema:
            if inactive_format < _MIN_CLUSTER_FORMAT_VERSION:
                if unsupported_row_format is None:
                    unsupported_row_format = inactive_format
                inactive_tables, inactive_pre_cluster_status = _extract_pre_cluster_tables_data(
                    full_data, inactive_offset, inactive_schema, file_size
                )
                if pre_cluster_status is None:
                    pre_cluster_status = inactive_pre_cluster_status
            else:
                inactive_table_key_map = _build_table_key_map(
                    full_data, inactive_offset, inactive_schema, file_size
                )
                inactive_tables, inactive_cluster_status = _extract_table_data(
                    full_data, inactive_offset, inactive_schema, file_size, inactive_table_key_map
                )
                if cluster_status is None:
                    cluster_status = inactive_cluster_status

        pre_cluster_reason: list[ParseIssue] | None = to_issues(pre_cluster_status)
        cluster_reason: list[ParseIssue] | None = to_issues(cluster_status)

        # Inject schema-level diff into top_refs so the viewer can display it.
        if top_refs and (schema or inactive_schema):
            active_set = set(schema)
            inactive_set = set(inactive_schema)
            active_rows = {t["name"]: t.get("row_count", 0) for t in tables}
            inactive_rows = {t["name"]: t.get("row_count", 0) for t in inactive_tables}
            changed: dict[str, str] = {}
            for name in active_set & inactive_set:
                ar = active_rows.get(name, 0) or 0
                ir = inactive_rows.get(name, 0) or 0
                if ar != ir:
                    changed[name] = f"active={ar}  vs  inactive={ir}"
            top_refs["schema_diff"] = {
                "only_in_active": sorted(active_set - inactive_set),
                "only_in_inactive": sorted(inactive_set - active_set),
                "row_count_changed": changed,
            }

        # Free-list extraction from both refs — merged with source tagging.
        freed_blocks: list[dict[str, Any]] = []
        if header_info:
            active_fl  = _extract_free_list(full_data, active_offset,   file_size)
            inactive_fl = _extract_free_list(full_data, inactive_offset, file_size)
            # Merge: prefer the entry object from whichever ref has it;
            # "both" wins over individual, active-only appears last (most recently freed)
            seen: dict[tuple[int, int], dict[str, Any]] = {}
            for entry in inactive_fl:
                k = (entry["offset"], entry["size"])
                entry["source"] = "inactive"
                seen[k] = entry
            for entry in active_fl:
                k = (entry["offset"], entry["size"])
                if k in seen:
                    seen[k] = dict(seen[k])
                    seen[k]["source"] = "both"
                else:
                    entry["source"] = "active"
                    seen[k] = entry
            freed_blocks = sorted(seen.values(), key=lambda e: e["offset"])
            # Each block's text runs by byte_strings.scan_strings, the rule
            # every Strings view uses, in block order.
            for entry in freed_blocks:
                entry["strings"] = [hit.value for hit in scan_strings(entry["bytes"])]

        data: dict[str, Any] = {
            "header": header_info,
            "preview": preview,
            # Full (already-decrypted, if applicable) file bytes -- every
            # offset in each table's "byte_ranges" is relative to exactly
            # this buffer, not the original on-disk ciphertext for an
            # encrypted file. RealmViewer feeds this to a RealmCellLocator
            # (crush/core/realm_offsets.py) for the embedded Hex pane's
            # real byte-provenance, distinct from "preview" above (which is
            # truncated and only meant for the standalone Hex Preview tab).
            "__realm_file_bytes": full_data,
            "top_refs": top_refs,
            "schema": schema,
            "tables": tables,
            "inactive_schema": inactive_schema,
            "inactive_tables": inactive_tables,
            "inactive_ref_index": inactive_ref_idx if header_info else None,
            # The Strings tab scans __realm_file_bytes when opened (see
            # crush/core/realm_strings.py); this says whether those bytes
            # are the decrypted file.
            "decrypted": password is not None,
            "freed_blocks": freed_blocks,
            "unsupported_row_format": unsupported_row_format,
            "streaming_form": streaming_form,
            "cluster_reason": cluster_reason,
        }

        meta: dict[str, Any] = {
            "Format": "Realm Database",
            "File size": f"{node.size:,} B",
        }
        if password is not None:
            meta["Encrypted"] = ParseIssue("realm.encrypted_key_supplied")
            meta["Decrypted size"] = f"{file_size:,} B"
        if header_info:
            meta["Header mnemonic"] = header_info.get("Mnemonic", "?")
            meta["File format"] = (
                f"{header_info['File format (top ref 0)']}/"
                f"{header_info['File format (top ref 1)']}"
            )
            meta["Active top ref"] = str(active_idx)
            if streaming_form is not None:
                # Group::write() "streaming" form (e.g. a Realm Studio file
                # export) — top_ref[0] is a sentinel, not an offset; see
                # _resolve_streaming_form. Always state this explicitly,
                # since a corrupt footer must not read the same as "decoded,
                # zero tables".
                if streaming_form["footer_valid"]:
                    meta["Streaming form"] = ParseIssue(
                        "realm.streaming_footer_ok", {"top_ref": streaming_form["top_ref"]}
                    )
                else:
                    meta["Streaming form"] = ParseIssue("realm.streaming_footer_bad")
            if schema:
                meta["Tables found"] = str(len(schema))
            elif streaming_form is not None and not streaming_form["footer_valid"]:
                meta["Tables found"] = ParseIssue("realm.tables_unresolved")
            if unsupported_row_format is not None:
                # File format is already shown above ("File format"); this
                # message adds the parser's own concrete diagnosis, not a
                # restated format number (feedback_explicit_unsupported_marking:
                # say *why*, not just *that* something didn't decode).
                pc_tables = tables + inactive_tables
                gaps = {
                    t["name"]: t["unsupported_columns"]
                    for t in pc_tables
                    if t.get("unsupported_columns")
                }
                reasons: list[ParseIssue] = list(pre_cluster_reason or [])
                if gaps:
                    reasons.append(ParseIssue(
                        "realm.pre_cluster_undecoded_columns",
                        {"columns": sum(len(v) for v in gaps.values()), "tables": len(gaps)},
                    ))
                if reasons:
                    meta["Row data"] = ParseIssue("realm.pre_cluster_partial", {"reasons": reasons})
                else:
                    meta["Row data"] = ParseIssue("realm.pre_cluster_decoded")
            elif cluster_reason:
                # Same principle for format >=10: schema/class names may
                # have resolved from Group.m_table_names while the
                # Cluster/ClusterTree structure itself didn't -- say why,
                # not just leave "tables" silently empty.
                meta["Row data"] = cluster_reason
        else:
            meta["Header"] = ParseIssue("realm.header_not_detected")
            meta["Possibly Encrypted"] = ParseIssue("realm.try_encrypted")

        text_parts: list[str] = []
        for t in tables:
            for vals in t.get("columns", {}).values():
                for v in vals:
                    if isinstance(v, str) and v.strip() and not v.startswith("<blob"):
                        text_parts.append(v)

        return ParseResult(
            viewer_type="realm",
            data=data,
            metadata=meta,
            text_index=" ".join(text_parts[:2000]),
        )
