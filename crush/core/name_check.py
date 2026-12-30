# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""What a file's name says next to what its content is.

Two notices, both facts the registry and formats.db establish:

* "Opened by name": no parser recognised the content, and the parser was
  chosen by the file's extension (ParserRegistry pass 2).
* "Name and content": formats.db lists the extension only for formats the
  file's first bytes rule out.

The first bytes rule a format out when every signature formats.db gives it
lies at a known offset and none of them is there -- not even its general
part, a shorter signature formats.db lists at the same offset that it
begins with (an ISO base media file's "ftyp" for M4A's "ftypM4A ": an .m4a
file may carry another brand). A format without such signatures (JSON,
plain-text logs; WebM behind the EBML header it shares with Matroska; AFF4
inside a ZIP) can't be ruled out, so its extensions always fit. Where no
signature at all is in the first bytes, the formats of the parser that took
the file stand for the content.

The notice names the content's format by the signatures that single it out
(top_matches), else by the parser that took it; "not recognised" when no
signature is there and only the hex view took the file. An extension
formats.db doesn't list, or none at all, gets no notice: apps name their
files freely. Nor does a generic extension (.dat, .bin, ...: formats.db's
generic_extensions), which claims no format, or an empty file, which has
no content to disagree with.
"""
from __future__ import annotations

from typing import TYPE_CHECKING

from crush.core.issues import ParseIssue

if TYPE_CHECKING:
    from crush.core.format_db import FormatDatabase, FormatMatch
    from crush.core.registry import ParserChoice

OPENED_BY_NAME = "Opened by name"
NAME_AND_CONTENT = "Name and content"


def _names(formats: list[FormatMatch]) -> str:
    return ", ".join(f.name for f in formats)


def _present_signatures(peek: bytes, db: FormatDatabase) -> set[tuple[int, bytes]]:
    """Every formats.db signature at a known offset that *peek* holds."""
    return {
        (offset, pattern)
        for fmt in db.all_formats()
        for offset, pattern, _ in fmt.magic
        if offset is not None and pattern and peek[offset:offset + len(pattern)] == pattern
    }


def _not_ruled_out(fmt: FormatMatch, present: set[tuple[int, bytes]]) -> bool:
    return any(
        offset is not None and any(o == offset and pattern.startswith(s) for o, s in present)
        for offset, pattern, _ in fmt.magic
    )


def name_notices(
    extension: str, peek: bytes, choice: ParserChoice, db: FormatDatabase,
) -> dict[str, ParseIssue]:
    """The notices for a file with *extension* (lowercase, with the dot;
    "" without one) whose first bytes are *peek*, opened by *choice*."""
    notices: dict[str, ParseIssue] = {}
    parser = choice.parser
    parser_class = (
        type(parser).__name__ if parser is not None and not parser.CATCH_ALL else None
    )
    own = db.parser_formats(parser_class) if parser_class else []

    if choice.by_name and parser is not None:
        by_ext = [f for f in own if choice.by_name in f.extensions]
        notices[OPENED_BY_NAME] = ParseIssue(
            "entry.opened_by_name",
            {"format": _names(by_ext) or parser.DISPLAY_NAME, "ext": choice.by_name},
        )

    if not extension or not peek:
        return notices  # no content: nothing for the name to disagree with
    if db.is_generic_extension(extension):
        return notices  # .dat, .bin, ...: the name claims no format
    named = db.by_extension(extension)
    if not named or any(not f.signature_in_header() for f in named):
        return notices
    present = _present_signatures(peek, db)
    if present:
        if any(_not_ruled_out(f, present) for f in named):
            return notices
    elif any(extension in f.extensions for f in own):
        return notices

    shown = db.top_matches(peek) or own
    if shown:
        notices[NAME_AND_CONTENT] = ParseIssue(
            "entry.name_other_format",
            {"named": _names(named), "ext": extension, "content": _names(shown)},
        )
    elif parser_class is None:
        notices[NAME_AND_CONTENT] = ParseIssue(
            "entry.name_content_unrecognised", {"named": _names(named), "ext": extension},
        )
    # A parser took the content but formats.db names no format for it:
    # nothing to compare the name with.
    return notices
