# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Crush's side of the IndexedDB decoders (crush/formats/indexeddb).

Wires the self-contained decoders into Crush: the decompressors Crush has
(vendored ccl_simplesnappy, backports.zstd / compression.zstd), the blob
folder as the evidence source holds it (never the examiner's disk for a
path inside an archive or image), and status codes turned into ParseIssues
("indexeddb." + code; texts in crush/core/issues.py).
"""
from __future__ import annotations

import io
import logging
from typing import Any

from crush.core.issues import ParseIssue
from crush.core.sql_ident import quote_ident
from crush.core.vfs import VFS, VFSNode, find_node
from crush.formats.indexeddb import detect
from crush.formats.indexeddb.chromium_leveldb import LevelDBRecord, build_source
from crush.formats.indexeddb.model import IndexedDBSource
from crush.formats.indexeddb.status import Status
from crush.third_party.ccl_simplesnappy import ccl_simplesnappy

_logger = logging.getLogger(__name__)

CHROMIUM_COMPARATOR = "idb_cmp1"

# The backends' display names (Properties panel, view titles).
BACKEND_LABELS = {
    "chromium_leveldb": "Chromium, LevelDB",
    "chromium_sqlite": "Chromium, SQLite",
    "firefox": "Firefox",
    "webkit": "WebKit",
}

# Status params that are a code word, shown as a sentence of their own.
_REASON_PARAMS = {"reason"}


def snappy_decompress(data: bytes) -> bytes:
    """Raw (unframed) Snappy, as Chromium's IndexedDB writes it."""
    return ccl_simplesnappy.decompress(io.BytesIO(data))


def to_issue(status: Status) -> ParseIssue:
    """A decoder status as Crush's ParseIssue."""
    params: dict[str, Any] = {}
    detail: str = ""
    for key, value in status.params.items():
        if key == "detail":
            detail = str(value)
        elif key in _REASON_PARAMS and isinstance(value, str):
            params[key] = ParseIssue(f"indexeddb.reason.{value}")
        else:
            params[key] = value
    if status.code == "decode.nesting_too_deep":
        return ParseIssue("common.nesting_limit")
    return ParseIssue(f"indexeddb.{status.code}", params, detail=detail)


def issues(statuses: list[Status]) -> list[ParseIssue]:
    return [to_issue(s) for s in statuses]


class VfsBlobStore:
    """A blob folder in the evidence source (a VFS directory node)."""

    def __init__(self, vfs: VFS, folder: VFSNode) -> None:
        self._vfs = vfs
        self._nodes: dict[str, VFSNode] = {}
        self.last_error: str | None = None  # why the last read() returned None
        pending = [(folder, "")]
        while pending:
            node, prefix = pending.pop()
            for child in node.children:
                rel = f"{prefix}{child.name}"
                if child.is_dir:
                    pending.append((child, rel + "/"))
                else:
                    self._nodes[rel] = child

    def files(self) -> list[tuple[str, int]]:
        return sorted((rel, int(n.size or 0)) for rel, n in self._nodes.items())

    def read(self, relpath: str) -> bytes | None:
        """The file's bytes, or None; then last_error says why."""
        self.last_error = None
        node = self._nodes.get(relpath)
        if node is None:
            self.last_error = "not in the blob folder"
            return None
        try:
            return self._vfs.read(node)
        except Exception as exc:  # noqa: BLE001 -- the caller reports it as unreadable
            _logger.debug("Could not read blob file %s: %s", relpath, exc)
            self.last_error = str(exc) or type(exc).__name__
            return None


class AbsentBlobStore:
    """The blob folder's parent is in the source and the folder isn't: every
    file is known to be absent (not_found), unlike a source that doesn't
    reach that far (no store at all: not_available)."""

    def files(self) -> list[tuple[str, int]]:
        return []

    last_error: str | None = "the blob folder isn't in the source"

    def read(self, relpath: str) -> bytes | None:  # noqa: ARG002
        return None


def chromium_blob_folder(node: VFSNode, vfs: VFS) -> tuple[VfsBlobStore | AbsentBlobStore | None, str, str]:
    """Chromium's blob folder for the LevelDB folder *node*: the folder next
    to it whose name ends in ".blob" instead of ".leveldb"
    (content/browser/indexed_db/file_path_util.cc, kBlobExtension) -- in the
    source only. Returns (store, status code, path looked for)."""
    name = node.name
    if not name.endswith(".leveldb"):
        return None, "blob_folder_name_unknown", ""
    folder_name = name[: -len(".leveldb")] + ".blob"
    node_path = node.path.replace("\\", "/").rstrip("/")
    parent_path = (node_path.rsplit("/", 1)[0] or "/") if "/" in node_path else ""
    target = f"{parent_path.rstrip('/')}/{folder_name}"
    folder = find_node(vfs, target)
    if folder is not None and folder.is_dir:
        return VfsBlobStore(vfs, folder), "blob_folder_found", target
    parent = find_node(vfs, parent_path) if parent_path else None
    if parent is not None and parent.is_dir:
        return AbsentBlobStore(), "blob_folder_not_found", target
    return None, "blob_folder_not_available", target


def detect_sqlite(conn: Any) -> ParseIssue | None:
    """The IndexedDB status of an SQLite database by its schema (never its
    file name): None when it has nothing of an IndexedDB backend."""
    tables: dict[str, list[str]] = {}
    for (name,) in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall():
        rows = conn.execute(f"PRAGMA table_info({quote_ident(str(name))})").fetchall()
        tables[str(name)] = [str(r[1]) for r in rows]
    detection = detect.detect_sqlite(tables)
    if not detection.detected:
        partial = detection.status()
        if partial is None:
            return None
        return to_issue(Status(partial.code, {
            **partial.params, "backend": BACKEND_LABELS[str(partial.params["backend"])]}))
    backend = str(detection.backend)
    label = BACKEND_LABELS[backend]
    try:
        row = conn.execute(detect.VERSION_QUERIES[backend]).fetchone()
        version: Any = row[0] if row else None
    except Exception as exc:  # noqa: BLE001 -- reported, the view stays
        return ParseIssue("indexeddb.detect.version_unreadable", {"backend": label, "value": str(exc)})
    vstatus = detect.version_status(backend, version)
    if vstatus is not None:
        return to_issue(Status(vstatus.code, {**vstatus.params, "backend": label}))
    # Stage 1: detected; the values of the SQLite backends aren't decoded yet.
    return ParseIssue("indexeddb.backend.decoding_not_supported_yet", {"backend": label, "layout": detection.layout})


def from_leveldb(
    records: list[dict[str, Any]], node: VFSNode, vfs: VFS
) -> tuple[IndexedDBSource, ParseIssue, VfsBlobStore | AbsentBlobStore | None]:
    """The IndexedDB model of a Chromium LevelDB (comparator idb_cmp1) from
    the LevelDB parser's records, with its blob folder looked up in the source.
    The blob store (None without a blob folder) lets the views open the files."""
    store, folder_status, folder_path = chromium_blob_folder(node, vfs)
    inputs = []
    for r in records:
        location = r.get("location") or {}
        in_file = location.get("in_file") or {}
        batch = None
        if in_file.get("batch_header"):
            batch = (r.get("file"), in_file["batch_header"][0][0])
        inputs.append(LevelDBRecord(
            r.get("user_key_bytes") or b"",
            None if r.get("state") == "Deleted" else (r.get("value_bytes") or b""),
            r.get("seq"),
            {"file": r.get("file"), "offset": r.get("offset"), "leveldb_state": r.get("state")},
            batch,
        ))
    source = build_source(inputs, store, snappy_decompress)
    source.facts["blob_folder"] = {"status": folder_status, "path": folder_path}
    status = ParseIssue("indexeddb.detected", {
        "backend": BACKEND_LABELS["chromium_leveldb"],
        "databases": sum(1 for d in source.databases if d.state == "current"),
        # versions, not LevelDB records: copies of one version count once
        "records": len({(r.raw_key, r.source.get("seq")) for r in source.records if r.state == "current"}),
    })
    return source, status, store
