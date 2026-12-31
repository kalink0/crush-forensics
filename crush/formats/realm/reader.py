# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""``read_realm``: the whole decode of one Realm file's plaintext bytes."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .array import _parse_array_header
from .cluster import _extract_table_data
from .freelist import _extract_free_list
from .group import (
    _build_table_key_map,
    _extract_removed_tables,
    _extract_root_children,
    _extract_schema,
)
from .header import _MIN_CLUSTER_FORMAT_VERSION, _parse_realm_header, _resolve_streaming_form
from .pre_cluster import _extract_pre_cluster_tables_data
from .status import Status


@dataclass
class RealmResult:
    """What ``read_realm`` decoded from one file.

    header
        The 24-byte header's fields, or None when the bytes don't start
        with a Realm header (then ``header_status`` says so and every other
        field keeps its empty default).
    active_index
        The header's active top ref (0 or 1).
    top_refs
        ``top_ref_0`` / ``top_ref_1`` (offset, active, array_header,
        children), ``active_index``, ``streaming_form`` for a file in
        streaming form, and ``schema_diff`` (only_in_active,
        only_in_inactive, row_count_changed) when either snapshot has a
        schema.
    schema, tables
        Table names and decoded tables of the active snapshot. ``schema``
        has one entry per table slot, in slot order: None for a removed
        table's slot, ``table[N]`` for a table whose name is empty. Each
        table's ``statuses`` lists what stopped short while decoding it
        (empty when nothing did).
    removed_tables
        The active snapshot's removed-table slots, ``{"slot", "tag"}`` each
        (Group::remove_table keeps the slot and stores the tag for its next
        table); empty when there are none.
    inactive_schema, inactive_tables, inactive_removed_tables
        The same for the other top ref (empty for a streaming-form file,
        which has only one).
    inactive_ref_index
        Which top ref (0 or 1) the inactive snapshot is; None without a
        header.
    streaming_form
        ``{"top_ref", "footer_valid"}`` for a file in streaming form, else None.
    unsupported_row_format
        The file format of a snapshot older than format 10 (pre-Cluster
        table layout); None when both use the Cluster layout.
    cluster_status, pre_cluster_status
        Why Cluster / pre-Cluster row data didn't decode completely: the
        active snapshot's list, or the inactive one's when the active one
        has none. None when that path didn't run.
    freed_blocks
        The free lists of both top refs, merged by (offset, size), each
        entry tagged with ``source`` ("active", "inactive" or "both"),
        sorted by offset. An entry that names no block inside the file has
        ``status`` ``freed_block_out_of_range`` and empty ``bytes``; the
        others have ``status`` None.
    free_list_statuses
        For each top ref (0 or 1): ``array_truncated {offset, declared,
        read, top_ref}`` for a free-list array the file ends inside, and
        ``free_list_length_mismatch {positions, sizes, versions, top_ref}``
        when its free-list arrays differ in length.
    streaming
        ``streaming_footer_ok {top_ref}`` / ``streaming_footer_bad`` for a
        file in streaming form, else None.
    tables_status
        ``tables_unresolved`` when no schema was found because the
        streaming footer is bad, else None.
    row_data
        For a pre-Cluster file: ``pre_cluster_partial {reasons}`` or
        ``pre_cluster_decoded``. Otherwise the Cluster reasons list when
        there is one, else None. When tables of either snapshot have
        ``unsupported_columns``, ``pre_cluster_undecoded_columns`` /
        ``cluster_undecoded_columns {columns, tables}`` is one of the
        reasons; when they have ``statuses``, ``tables_incomplete {active,
        inactive}`` (how many tables of each).
    header_status
        ``header_not_detected`` when ``header`` is None.
    """

    header: dict[str, Any] | None = None
    active_index: int = 0
    top_refs: dict[str, Any] = field(default_factory=dict)
    schema: list[str | None] = field(default_factory=list)
    tables: list[dict[str, Any]] = field(default_factory=list)
    removed_tables: list[dict[str, int]] = field(default_factory=list)
    inactive_schema: list[str | None] = field(default_factory=list)
    inactive_tables: list[dict[str, Any]] = field(default_factory=list)
    inactive_removed_tables: list[dict[str, int]] = field(default_factory=list)
    inactive_ref_index: int | None = None
    streaming_form: dict[str, Any] | None = None
    unsupported_row_format: int | None = None
    cluster_status: list[Status] | None = None
    pre_cluster_status: list[Status] | None = None
    freed_blocks: list[dict[str, Any]] = field(default_factory=list)
    free_list_statuses: list[Status] = field(default_factory=list)
    streaming: Status | None = None
    tables_status: Status | None = None
    row_data: Status | list[Status] | None = None
    header_status: Status | None = None


def read_realm(data: bytes) -> RealmResult:
    """Decode a Realm file from its plaintext bytes (an encrypted file must
    be decrypted first). Every offset in the result is into *data*."""
    full_data = data
    file_size = len(full_data)

    header_info = _parse_realm_header(full_data)

    top_refs: dict[str, Any] = {}
    schema: list[str | None] = []
    inactive_schema: list[str | None] = []
    removed_tables: list[dict[str, int]] = []
    inactive_removed_tables: list[dict[str, int]] = []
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
            if footer_valid:
                schema = _extract_schema(full_data, active_offset, file_size)
                removed_tables = _extract_removed_tables(full_data, active_offset, file_size)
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
            removed_tables = _extract_removed_tables(full_data, active_offset, file_size)
            inactive_removed_tables = _extract_removed_tables(
                full_data, inactive_offset, file_size
            )

    # Row/table data below _MIN_CLUSTER_FORMAT_VERSION uses the
    # pre-Cluster Table/Spec layout (_extract_pre_cluster_tables_data)
    # instead of the Cluster-based path. unsupported_row_format only
    # means "this file format predates format 10 and used the old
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

    # Schema-level diff between the two snapshots, carried in top_refs.
    if top_refs and (schema or inactive_schema):
        active_set = {name for name in schema if name is not None}
        inactive_set = {name for name in inactive_schema if name is not None}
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
    free_list_statuses: list[Status] = []
    if header_info:
        active_fl, active_fl_statuses = _extract_free_list(full_data, active_offset, file_size)
        inactive_fl, inactive_fl_statuses = _extract_free_list(full_data, inactive_offset, file_size)
        # Which top ref (0 or 1) each list belongs to; a streaming-form
        # file has one list, top ref 0's.
        for top_ref, fl_statuses in (
            (active_idx if streaming_form is None else 0, active_fl_statuses),
            (inactive_ref_idx, inactive_fl_statuses),
        ):
            free_list_statuses.extend(
                Status(s.code, {**s.params, "top_ref": top_ref}, s.detail) for s in fl_statuses
            )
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

    streaming: Status | None = None
    tables_status: Status | None = None
    row_data: Status | list[Status] | None = None
    header_status: Status | None = None
    if header_info:
        if streaming_form is not None:
            # Group::write() "streaming" form (e.g. a Realm Studio file
            # export) — top_ref[0] is a sentinel, not an offset; see
            # _resolve_streaming_form. Always state this explicitly,
            # since a corrupt footer must not read the same as "decoded,
            # zero tables".
            if streaming_form["footer_valid"]:
                streaming = Status("streaming_footer_ok", {"top_ref": streaming_form["top_ref"]})
            else:
                streaming = Status("streaming_footer_bad")
        if not schema and streaming_form is not None and not streaming_form["footer_valid"]:
            tables_status = Status("tables_unresolved")
        incomplete: Status | None = None
        active_incomplete = sum(1 for t in tables if t.get("statuses"))
        inactive_incomplete = sum(1 for t in inactive_tables if t.get("statuses"))
        if active_incomplete or inactive_incomplete:
            incomplete = Status(
                "tables_incomplete",
                {"active": active_incomplete, "inactive": inactive_incomplete},
            )
        if unsupported_row_format is not None:
            # The file format itself is in the header; this adds the
            # decoder's own concrete diagnosis -- say *why*, not just
            # *that* something didn't decode.
            pc_tables = tables + inactive_tables
            gaps = {
                t["name"]: t["unsupported_columns"]
                for t in pc_tables
                if t.get("unsupported_columns")
            }
            reasons: list[Status] = list(pre_cluster_status or [])
            if gaps:
                reasons.append(Status(
                    "pre_cluster_undecoded_columns",
                    {"columns": sum(len(v) for v in gaps.values()), "tables": len(gaps)},
                ))
            if incomplete is not None:
                reasons.append(incomplete)
            if reasons:
                row_data = Status("pre_cluster_partial", {"reasons": reasons})
            else:
                row_data = Status("pre_cluster_decoded")
        else:
            # Same principle for format >=10: schema/class names may
            # have resolved from Group.m_table_names while the
            # Cluster/ClusterTree structure itself didn't -- say why,
            # not just leave "tables" silently empty.
            cluster_gaps = {
                t["name"]: t["unsupported_columns"]
                for t in tables + inactive_tables
                if t.get("unsupported_columns")
            }
            cluster_reasons: list[Status] = list(cluster_status or [])
            if cluster_gaps:
                cluster_reasons.append(Status(
                    "cluster_undecoded_columns",
                    {
                        "columns": sum(len(v) for v in cluster_gaps.values()),
                        "tables": len(cluster_gaps),
                    },
                ))
            if incomplete is not None:
                cluster_reasons.append(incomplete)
            if cluster_reasons:
                row_data = cluster_reasons
    else:
        header_status = Status("header_not_detected")

    return RealmResult(
        header=header_info,
        active_index=active_idx,
        top_refs=top_refs,
        schema=schema,
        tables=tables,
        removed_tables=removed_tables,
        inactive_schema=inactive_schema,
        inactive_tables=inactive_tables,
        inactive_removed_tables=inactive_removed_tables,
        inactive_ref_index=inactive_ref_idx if header_info else None,
        streaming_form=streaming_form,
        unsupported_row_format=unsupported_row_format,
        cluster_status=cluster_status,
        pre_cluster_status=pre_cluster_status,
        freed_blocks=freed_blocks,
        free_list_statuses=free_list_statuses,
        streaming=streaming,
        tables_status=tables_status,
        row_data=row_data,
        header_status=header_status,
    )
