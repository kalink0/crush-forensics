# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Whether a file was opened by its name alone.

"Opened by name" is a fact the registry establishes: no parser recognised
the file's content, and the parser was chosen by its extension
(ParserRegistry pass 2, NAME_ONLY_EXTENSIONS). The notice names the format
formats.db lists that extension for, else the parser's display name.
"""
from __future__ import annotations

from typing import TYPE_CHECKING

from crush.core.issues import ParseIssue

if TYPE_CHECKING:
    from crush.core.format_db import FormatDatabase
    from crush.core.registry import ParserChoice

OPENED_BY_NAME = "Opened by name"


def name_notices(choice: ParserChoice, db: FormatDatabase) -> dict[str, ParseIssue]:
    """The "Opened by name" notice for a file opened by *choice*, or none."""
    parser = choice.parser
    if not choice.by_name or parser is None or parser.CATCH_ALL:
        return {}
    by_ext = [
        f for f in db.parser_formats(type(parser).__name__) if choice.by_name in f.extensions
    ]
    label = ", ".join(f.name for f in by_ext) or parser.DISPLAY_NAME
    return {
        OPENED_BY_NAME: ParseIssue("entry.opened_by_name", {"format": label, "ext": choice.by_name}),
    }
