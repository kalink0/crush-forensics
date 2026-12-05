"""plist parser — handles both binary and XML plist files."""
from __future__ import annotations

from dataclasses import dataclass
from io import BytesIO
import json
import logging
import plistlib
from typing import Any, cast

from crush.core.derived_bytes import DerivedBytes, expand_derived
from crush.core.issues import ParseIssue, exception_detail
from crush.core.magic import BPLIST_MAGIC, looks_like_plist_xml, xml_plist_body
from crush.core.vfs import VFS, VFSNode
from crush.parsers.base import AbstractParser, ParseResult
from crush.parsers.bplist_offsets import bplist_offsets
from crush.parsers.coredata_store import CORE_DATA_MODEL_FORMAT
from crush.parsers.nska_archive import (
    Resolution,
    archive_stats,
    is_keyed_archive,
    resolve_keyed_archive,
    root_class,
    unconvertible_dates,
)
from crush.third_party.ccl_bplist import load as bplist_load

# Kind of a plist decoded from bytes inside another (DerivedBytes.kind).
_KIND_ARCHIVE = "NSKeyedArchiver"
_KIND_PLIST = "plist"


class PlistParser(AbstractParser):
    SUPPORTED_EXTENSIONS = [".plist", ".sfl", ".archive"]
    DISPLAY_NAME = "Property list (plist)"
    # parse() sets ccl_bplist's module-global object converter, as do
    # crush/core/ios_keybag.py (a different converter) and
    # crush/core/formatters.py. Off the UI thread this is only safe because
    # busy_call's dialog is ApplicationModal: nothing else can start a
    # bplist decode meanwhile. Running any of those in the background too
    # would race.
    PARSE_OFF_UI_THREAD = True

    def can_parse(self, path: str, peek_bytes: bytes) -> bool:
        return peek_bytes[:6] == BPLIST_MAGIC or looks_like_plist_xml(peek_bytes)

    def parse(self, node: VFSNode, vfs: VFS) -> ParseResult:
        try:
            raw = vfs.read(node)
            reading = read_plist(raw)
            data = reading.data
            text_index: str | None = None
            raw_text: str | bytes = raw if reading.xml else ""
            status = reading.status
            fmt = reading.format
            resolved = reading.resolution is not None and reading.resolution.resolved
            if resolved:
                try:
                    # Built from the resolved tree inside this try: a
                    # failure there is a failed resolve too, not a failed
                    # plist (which would fall back to hex, counts and the
                    # Stored archive tab lost).
                    if not reading.xml:
                        raw_text = _text_tab(data)
                    text_index = _flatten_text(data)
                except Exception as exc:
                    resolved = False
                    data = _decode_embedded(reading.loaded)
                    fmt = failed_format(reading.xml)
                    status = ParseIssue("plist.nska_failed", detail=exception_detail(exc))
                    raw_text = raw if reading.xml else ""
            if reading.resolution is not None and reading.resolution.error is not None:
                logging.getLogger(__name__).warning(
                    "NSKeyedArchiver deserialization failed for %s: %s",
                    node.path, reading.resolution.error,
                )
            if not raw_text:
                raw_text = _text_tab(data)
            meta: dict[str, Any] = {"Format": fmt, "File size": f"{node.size:,} B"}
            if status is not None:
                meta["Status"] = status
            hints: dict[str, Any] = {"raw_text": raw_text}
            if status is not None:
                hints["status"] = status
            if not reading.xml:
                # Where each value of the stored structure is in the file:
                # the Decoded tree (when it is that structure) and the Stored
                # archive tab get Show Hex.
                offsets = bplist_offsets(raw, reading.loaded)
                if offsets.issue is not None:
                    meta["Hex offsets"] = offsets.issue
                elif offsets.ranges:
                    hints["raw_bytes"] = raw
                    hints["byte_ranges"] = offsets.ranges
                    hints["path_for_offset"] = offsets.index
            if reading.keyed:
                meta.update(_archive_metadata(reading.loaded, resolved=resolved))
                # The archive as stored, in its own tab for every keyed
                # archive -- also where Decoded shows the same (resolving
                # wasn't possible or failed), so it's always found in one place.
                hints["archive"] = reading.loaded
                hints["resolved"] = resolved
            is_model = reading.keyed and _add_coredata_model(reading.loaded, meta, hints)
            if is_model:
                # The file's format is the model; how the plist is stored
                # (binary/XML, resolved or not) keeps its own row, so the
                # Format row and the format knowledge name the same format.
                meta = {"Format": CORE_DATA_MODEL_FORMAT, "Plist format": fmt, **{
                    k: v for k, v in meta.items() if k != "Format"
                }}
            return ParseResult(
                viewer_type="tree_text",
                data=data,
                metadata=meta,
                text_index=text_index if text_index is not None else _flatten_text(data),
                viewer_hints=hints,
                # A compiled Core Data model: its own format knowledge applies.
                format_short_name=CORE_DATA_MODEL_FORMAT if is_model else None,
            )
        except Exception as exc:
            logging.getLogger(__name__).warning("Plist parse error for %s: %s", node.path, exc)
            try:
                raw_bytes = vfs.read(node)
            except Exception:
                raw_bytes = b""
            return ParseResult(
                viewer_type="hex",
                data=raw_bytes,
                metadata={
                    "Parse error": ParseIssue("plist.parse_failed", detail=exception_detail(exc)),
                    "Format": ParseIssue("plist.format_parse_failed"),
                    "File size": f"{node.size:,} B",
                },
            )


@dataclass
class PlistReading:
    """A plist read the one way the parser and the BLOB Inspector read it.

    *loaded*: as stored, never changed (for an NSKeyedArchiver archive, the
    Stored archive tab). *data*: what Decoded shows -- the resolved tree, or
    *loaded* when the archive wasn't resolved -- with each plist embedded in
    a bytes value decoded next to it (DerivedBytes). *status*: why an
    archive wasn't resolved; None otherwise."""

    xml: bool
    loaded: Any
    data: Any
    format: str | ParseIssue
    status: ParseIssue | list[ParseIssue] | None
    keyed: bool
    resolution: Resolution | None = None  # for a keyed archive


def read_plist(raw: bytes) -> PlistReading:
    """*raw* read as a plist (binary or XML), an NSKeyedArchiver archive
    resolved; raises with the reason if it isn't a plist."""
    xml = raw[:6] != BPLIST_MAGIC
    if not xml:
        loaded = cast(Any, bplist_load)(BytesIO(raw))
    elif looks_like_plist_xml(raw):
        # Loaded from where the XML starts (a BOM + whitespace before it,
        # no declaration); the bytes themselves stay as stored.
        loaded = plistlib.loads(xml_plist_body(raw), fmt=plistlib.FMT_XML)
    else:
        loaded = plistlib.loads(raw)  # plistlib's own detection (e.g. UTF-16)
    if not is_keyed_archive(loaded):
        return PlistReading(
            xml=xml, loaded=loaded, data=_decode_embedded(loaded),
            format="XML" if xml else "binary", status=None, keyed=False,
        )
    resolution = resolve_keyed_archive(loaded, xml=xml)
    status: ParseIssue | list[ParseIssue] | None
    if resolution.unresolvable:
        issues = list(resolution.unresolvable)
        status = issues[0] if len(issues) == 1 else issues
        fmt: str | ParseIssue = ParseIssue(
            "plist.format_nska_xml" if xml else "plist.format_nska_unresolved"
        )
        data = _decode_embedded(loaded)
    elif resolution.error is not None:
        status = ParseIssue("plist.nska_failed", detail=resolution.error)
        fmt = failed_format(xml)
        data = _decode_embedded(loaded)
    else:
        status = None
        fmt = "XML (NSKeyedArchiver)" if xml else "binary (NSKeyedArchiver)"
        data = _decode_embedded(resolution.tree)
    return PlistReading(
        xml=xml, loaded=loaded, data=data, format=fmt, status=status, keyed=True,
        resolution=resolution,
    )


def _add_coredata_model(archive: Any, meta: dict[str, Any], hints: dict[str, Any]) -> bool:
    """A compiled Core Data model (.mom), recognised by its content: a keyed
    archive whose root object is an NSManagedObjectModel, whatever the file
    is called. Adds the Core Data Model view next to the plist views, read
    from the archive as read_plist() loaded it. Returns whether it is one."""
    if root_class(archive) != "NSManagedObjectModel":
        return False
    from crush.parsers.coredata_store import ModelSource, parse_model_archive

    try:
        model, issues = parse_model_archive(archive)
    except Exception as exc:  # noqa: BLE001 -- the plist views stay
        meta["Core Data model"] = ParseIssue("coredata.mom_incomplete", {
            "issues": ParseIssue("common.library_error", detail=exception_detail(exc)),
        })
        return True
    if model is None:
        meta["Core Data model"] = ParseIssue("coredata.mom_incomplete", {"issues": issues})
        return True
    meta["Core Data model"] = ParseIssue("coredata.mom_model", {"entities": len(model.entities)})
    if issues:
        meta["Core Data model issues"] = ParseIssue("coredata.mom_incomplete", {"issues": issues})
    hints["coredata_model"] = ModelSource(model, issues)
    return True


def failed_format(xml: bool) -> ParseIssue:
    """Format of an archive whose resolving raised."""
    return ParseIssue("plist.format_nska_xml_failed" if xml else "plist.format_nska_failed")


# Why an embedded archive wasn't resolved, worded for its place in the
# tree: there the stored object table isn't shown, Inspect BLOB shows it.
_EMBEDDED_UNRESOLVABLE = {
    "plist.nska_missing_refs": "plist.embedded_nska_missing_refs",
    "plist.nska_cycle": "plist.embedded_nska_cycle",
}


def _embedded(value: bytes) -> DerivedBytes | None:
    """*value* with the plist it holds decoded next to it; None when its
    bytes don't start like a plist. A plist that can't be read, or an
    archive that can't be resolved, gets the reason as its decoded form."""
    if value[:6] != BPLIST_MAGIC and not looks_like_plist_xml(value):
        return None
    try:
        reading = read_plist(value)
    except Exception as exc:
        return DerivedBytes(value, _KIND_PLIST, ParseIssue("plist.embedded_failed", detail=exception_detail(exc)))
    if not reading.keyed:
        return DerivedBytes(value, _KIND_PLIST, reading.data)
    resolution = reading.resolution
    if resolution is not None and resolution.unresolvable:
        issues = [
            ParseIssue(_EMBEDDED_UNRESOLVABLE[issue.code], issue.params)
            for issue in resolution.unresolvable
        ]
        return DerivedBytes(value, _KIND_ARCHIVE, issues[0] if len(issues) == 1 else issues)
    if resolution is not None and resolution.error is not None:
        return DerivedBytes(value, _KIND_ARCHIVE, ParseIssue(
            "plist.embedded_nska_failed", detail=resolution.error
        ))
    return DerivedBytes(value, _KIND_ARCHIVE, reading.data, resolved_archive=True)


def _decode_embedded(data: Any) -> Any:
    """*data* with every bytes value that holds a plist (binary or XML,
    archive or not) decoded next to it, recursively: each embedded plist is
    shorter than the one holding it, so this ends without a depth limit.
    *data* itself is left as it is: a container with such a value inside is
    returned as a new one, any other as it was."""
    if isinstance(data, DerivedBytes):
        return data
    if isinstance(data, bytes):
        return _embedded(data) or data
    if isinstance(data, dict):
        changed = {}
        for key, value in data.items():
            decoded = _decode_embedded(value)
            if decoded is not value:
                changed[key] = decoded
        if not changed:
            return data
        return {key: changed[key] if key in changed else value for key, value in data.items()}
    if isinstance(data, list):
        items = [_decode_embedded(value) for value in data]
        if all(new is old for new, old in zip(items, data)):
            return data
        return items
    return data


def _text_tab(data: Any) -> str:
    """Binary plists have no source text of their own: a readable form of
    the decoded structure for the Text tab."""
    return json.dumps(expand_derived(data), indent=2, ensure_ascii=False, default=str)


def _archive_metadata(archive: dict[str, Any], *, resolved: bool) -> dict[str, Any]:
    """Object-graph counts of an NSKeyedArchiver archive, every row shown
    even when 0 (it was checked). See crush/parsers/nska_archive.py."""
    stats = archive_stats(archive)
    if stats is None:
        return {"Objects": ParseIssue("plist.nska_no_graph")}
    meta: dict[str, Any] = {
        "Root class": root_class(archive),
        "Objects": f"{stats.objects:,}",
        "Shared objects": ParseIssue(
            "plist.nska_shared", {"count": stats.shared, "classes": stats.shared_classes}
        ),
        "Unreachable objects": f"{stats.unreachable:,}",
        "Missing references": f"{stats.missing_references:,}",
        "Top keys": ", ".join(stats.top_keys) or ParseIssue("plist.nska_top_empty"),
    }
    if resolved:
        # Only a resolved tree converts dates; unresolved, all is as stored.
        meta["NSDate kept as stored"] = ParseIssue(
            "plist.nska_dates_kept", {"count": unconvertible_dates(archive) or 0}
        )
    return meta


def _flatten_text(obj: Any, max_chars: int = 4000) -> str:
    parts: list[str] = []
    _walk(obj, parts, max_chars)
    return " ".join(parts)


def _walk(obj: Any, parts: list[str], limit: int) -> None:
    if len(" ".join(parts)) >= limit:
        return
    if isinstance(obj, str):
        parts.append(obj)
    elif isinstance(obj, dict):
        for k, v in obj.items():
            parts.append(str(k))
            _walk(v, parts, limit)
    elif isinstance(obj, (list, tuple)):
        for item in obj:
            _walk(item, parts, limit)
    elif isinstance(obj, DerivedBytes):
        _walk(obj.derived, parts, limit)
