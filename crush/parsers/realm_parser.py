# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Realm database parser: reads the file (decrypting it when a key is
given), decodes it through crush.formats.realm and turns the package's
status codes into Crush's ParseIssues ("realm.<code>",
crush.core.realm_issues)."""
from __future__ import annotations

from typing import Any

from crush.core.byte_strings import scan_strings
from crush.core.issues import ParseIssue
from crush.core.realm_issues import to_issues
from crush.core.vfs import VFS, VFSNode
from crush.formats.realm import REALM_HEADER_SIZE, REALM_MNEMONIC, read_realm
from crush.parsers.base import AbstractParser, ParseResult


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
        return len(peek_bytes) >= REALM_HEADER_SIZE and peek_bytes[16:20] == REALM_MNEMONIC

    # Cap for the hex-preview panel; full file is read separately for structure analysis
    _HEX_PREVIEW_BYTES = 1024 * 256  # 256 KB

    def parse(self, node: VFSNode, vfs: VFS, password: str | None = None) -> ParseResult:
        # Read the full file so columns near the end of large Realm files are not missed.
        # A separate 256 KB slice is kept for the HexViewer tab.
        with vfs.open(node) as src:
            full_data = src.read()

        decryption: list[ParseIssue] = []
        if password is not None:
            # Explicit "Open as Realm DB (Encrypted)…" path only -- the normal
            # open flow never passes a password, since a header that doesn't
            # decode is equally consistent with "encrypted" and "corrupt/
            # non-standard", and only the explicit action means the caller
            # actually has a key to try (see WrongPasswordError below for the
            # retry loop that action drives).
            from crush.core.realm_crypto import decrypt_realm_file, parse_hex_key

            key = parse_hex_key(password)
            full_data, decryption = decrypt_realm_file(full_data, key)
            # No page went through the HMAC check, so the key was never
            # tested: asking for it again can't help. Parse on; "Decryption"
            # and "Header" say what happened.
            key_untested = any(i.code == "realm.no_page_decrypted" for i in decryption)
            if not key_untested and (
                len(full_data) < REALM_HEADER_SIZE or full_data[16:20] != REALM_MNEMONIC
            ):
                from crush.core.passwords import WrongPasswordError

                raise WrongPasswordError(
                    "Decrypted data doesn't look like a Realm file (wrong key?)"
                )

        # Not node.size: after decryption full_data is the plaintext buffer,
        # shorter than the on-disk encrypted file (metadata pages stripped
        # out) -- every offset in the result is into the buffer that's
        # actually being read, not the physical file size.
        file_size = len(full_data)

        preview = full_data[: self._HEX_PREVIEW_BYTES]

        result = read_realm(full_data)
        header_info = result.header
        freed_blocks = result.freed_blocks
        # Each block's text runs by byte_strings.scan_strings, the rule
        # every Strings view uses, in block order. An entry with a status
        # names no block in the file: no bytes, so no strings.
        for entry in freed_blocks:
            if entry["status"] is not None:
                entry["status"] = to_issues(entry["status"])
                continue
            entry["strings"] = [hit.value for hit in scan_strings(entry["bytes"])]
        for table in result.tables + result.inactive_tables:
            table["statuses"] = to_issues(table.get("statuses") or [])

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
            "top_refs": result.top_refs,
            "schema": result.schema,
            "tables": result.tables,
            "inactive_schema": result.inactive_schema,
            "inactive_tables": result.inactive_tables,
            "inactive_ref_index": result.inactive_ref_index,
            # The Strings tab scans __realm_file_bytes when opened (see
            # crush/core/realm_strings.py); this says whether those bytes
            # are the decrypted file.
            "decrypted": password is not None,
            "freed_blocks": freed_blocks,
            "unsupported_row_format": result.unsupported_row_format,
            "streaming_form": result.streaming_form,
            "cluster_reason": to_issues(result.cluster_status),
        }

        meta: dict[str, Any] = {
            "Format": "Realm Database",
            "File size": f"{node.size:,} B",
        }
        if password is not None:
            meta["Encrypted"] = ParseIssue("realm.encrypted_key_supplied")
            meta["Decrypted size"] = f"{file_size:,} B"
            if decryption:
                meta["Decryption"] = decryption
        if header_info:
            meta["Header mnemonic"] = header_info.get("Mnemonic", "?")
            meta["File format"] = (
                f"{header_info['File format (top ref 0)']}/"
                f"{header_info['File format (top ref 1)']}"
            )
            meta["Active top ref"] = str(result.active_index)
            if result.streaming is not None:
                meta["Streaming form"] = to_issues(result.streaming)
            if result.schema:
                meta["Tables found"] = str(sum(1 for name in result.schema if name is not None))
            elif result.tables_status is not None:
                meta["Tables found"] = to_issues(result.tables_status)
            if result.removed_tables:
                # Slots of deleted classes (active snapshot, like "Tables found").
                meta["Removed tables"] = str(len(result.removed_tables))
            if result.row_data is not None:
                meta["Row data"] = to_issues(result.row_data)
            if result.free_list_statuses:
                meta["Free list"] = to_issues(result.free_list_statuses)
        else:
            meta["Header"] = to_issues(result.header_status)
            if password is None:
                # With a key, opening it as encrypted is what was just done.
                meta["Possibly Encrypted"] = ParseIssue("realm.try_encrypted")

        text_parts: list[str] = []
        for t in result.tables:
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
