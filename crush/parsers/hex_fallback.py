"""Hex fallback — catches anything unrecognised and shows raw bytes."""
from __future__ import annotations

from typing import Any

from crush.core.issues import ParseIssue
from crush.core.vfs import VFS, VFSNode
from crush.parsers.base import AbstractParser, ParseResult

# Parsers that never claim a file from its content, and how to reach them
# instead ("Open as" menu entry); see _parser_support.
_OPEN_AS_ONLY = {
    "ProtobufParser": "Protobuf", "FlatBuffersParser": "FlatBuffers", "MMKVParser": "MMKV",
}


class HexFallbackParser(AbstractParser):
    DISPLAY_NAME = "Hex viewer (fallback)"
    PARSE_OFF_UI_THREAD = True
    CATCH_ALL = True

    def can_parse(self, path: str, peek_bytes: bytes) -> bool:
        return True  # Always matches -- the registry asks it last

    def parse(self, node: VFSNode, vfs: VFS) -> ParseResult:
        try:
            raw = vfs.read(node)
        except Exception as exc:
            return ParseResult(
                viewer_type="hex",
                data=b"",
                metadata={
                    "Read error": ParseIssue("hexfallback.read_error", detail=str(exc)),
                    "File size": f"{node.size:,} B",
                    "Extension": node.extension or "(none)",
                },
            )

        meta: dict[str, Any] = {
            "File size": f"{node.size:,} B",
            "Extension": node.extension or "(none)",
        }

        # Identify the format even though we can't parse it. The row is
        # always there: identified, not identified, or why that failed.
        try:
            from crush.core.format_db import FormatDatabase
            db = FormatDatabase.get()
            # The whole file is at hand: match every signature, also the
            # ones deep in it (ISO 9660 at byte 32,769, Btrfs at 65,600 ...).
            matches = db.top_matches(raw[:db.signature_reach()])
        except Exception as exc:
            meta["Format (identified)"] = ParseIssue("hexfallback.identify_failed", detail=str(exc))
            matches = []
        else:
            if not matches:
                meta["Format (identified)"] = ParseIssue("hexfallback.not_identified")
            elif len(matches) > 1:
                meta["Format (identified)"] = ParseIssue(
                    "entry.format_not_singled_out",
                    {"candidates": ", ".join(m.name for m in matches)},
                )
        fmt = matches[0] if len(matches) == 1 else None
        if fmt:
            meta["Format (identified)"] = fmt.name
            if fmt.category:
                meta["Category"] = fmt.category_text()
            if fmt.platforms:
                meta["Platforms"] = fmt.platforms.replace(",", ", ")
            if fmt.forensic_relevance:
                meta["Forensic relevance"] = fmt.relevance_text()
            if fmt.links:
                meta["Reference"] = "\n".join(url for _label, url in fmt.links)
            meta["Parser support"] = _parser_support(fmt.parser_class, raw[:4])

        return ParseResult(viewer_type="hex", data=raw, metadata=meta)


# Chromium Blockfile index and block file magics (disk_format.h,
# disk_format_base.h): files read only as part of their cache folder.
_BLOCKFILE_MAGICS = (b"\xc3\xca\x03\xc1", b"\xc3\xca\x04\xc1")


def _parser_support(parser_class: str | None, head: bytes = b"") -> ParseIssue:
    """What "supported" means for a file that ended up here anyway: a
    content-detected parser didn't match it, or the format is reached
    another way (Open as, as a source, as a folder, in Multi-Log Studio)."""
    if not parser_class:
        return ParseIssue("hexfallback.parser_none")
    if parser_class in _OPEN_AS_ONLY:
        return ParseIssue("hexfallback.parser_open_as", {"name": _OPEN_AS_ONLY[parser_class]})
    if parser_class.endswith("VFS"):
        return ParseIssue("hexfallback.parser_source")
    if parser_class == "LeveldbParser":
        return ParseIssue("hexfallback.parser_folder")
    if parser_class == "ChromiumCacheParser" and head in _BLOCKFILE_MAGICS:
        return ParseIssue("hexfallback.parser_folder_chromium_cache")
    if parser_class == "UnifiedLogConverter":
        return ParseIssue("hexfallback.parser_logs")
    return ParseIssue("hexfallback.parser_mismatch")
