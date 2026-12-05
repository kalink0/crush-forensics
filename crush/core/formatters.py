# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Pure formatting/parsing helpers (non-Qt) for viewers and parsers."""
from __future__ import annotations

from typing import Any


def pretty_json(text: str) -> str | None:
    try:
        import json
        return json.dumps(json.loads(text), indent=2, ensure_ascii=False)
    except Exception:
        return None


def plist_text(blob: bytes) -> str:
    """The plist in *blob* as text, read as the plist parser reads it (an
    NSKeyedArchiver archive resolved, embedded plists decoded); raises with
    the parser's reason if it isn't one."""
    from crush.core.derived_bytes import expand_derived
    from crush.core.issues import ParseIssue, render_value
    from crush.parsers.plist_parser import read_plist

    reading = read_plist(blob)
    resolution = reading.resolution
    if resolution is None or resolution.resolved:
        return pretty_object(expand_derived(reading.data))
    # Shown as stored -- and said so, instead of passing the unresolved
    # object table off as the decoded archive.
    if resolution.error is not None:
        issues = [ParseIssue("plist.nska_failed_text", detail=resolution.error)]
    else:
        issues = [ParseIssue(f"{issue.code}_text", issue.params) for issue in resolution.unresolvable]
    notes = "\n".join(f"# {render_value(issue, localized=True)}" for issue in issues)
    return f"{notes}\n\n{pretty_object(expand_derived(reading.data))}"


def try_plist_text(blob: bytes) -> str | None:
    try:
        return plist_text(blob)
    except Exception:
        return None


def xml_text(blob: bytes) -> str:
    """The XML in *blob*, pretty-printed; raises with the parser's reason if
    it isn't XML. The whole document: the DOCTYPE (with the entities it
    declares, as entity references stay unresolved) and comments or
    processing instructions around the root element included."""
    from lxml import etree

    from crush.core.xml_read import xml_reader

    root = etree.fromstring(blob, xml_reader())
    return etree.tostring(root.getroottree(), pretty_print=True, encoding="unicode")


def try_xml_text(blob: bytes) -> str | None:
    try:
        return xml_text(blob)
    except Exception:
        return None


def pretty_object(obj: Any) -> str:
    try:
        import pprint
        return pprint.pformat(obj, width=120)
    except Exception:
        return str(obj)


_NAMED_ESCAPES = {"\\": "\\\\", "\n": "\\n", "\r": "\\r", "\t": "\\t"}


def escape_control_chars(text: str) -> str:
    """*text* on one line: control characters (Unicode Cc) and line /
    paragraph separators written as escapes (\\n, \\t, \\x0e, \\u2028), and a
    backslash as \\\\ so an escape in the output always means one character
    of *text*. Every other character -- emoji joiners included -- stays."""
    import unicodedata

    out: list[str] = []
    for ch in text:
        named = _NAMED_ESCAPES.get(ch)
        if named is not None:
            out.append(named)
        elif unicodedata.category(ch) in ("Cc", "Zl", "Zp"):
            code = ord(ch)
            out.append(f"\\x{code:02x}" if code < 0x100 else f"\\u{code:04x}")
        else:
            out.append(ch)
    return "".join(out)


def bytes_to_hexview(b: bytes, width: int = 16, max_bytes: int = -1) -> str:
    """Hex + ASCII dump of *b*, all of it unless the caller passes *max_bytes*
    (then the caller has to say the dump is cut)."""
    if max_bytes > -1:
        b = b[:max_bytes]
    offset = 0
    lines: list[str] = []
    while offset < len(b):
        chunk = b[offset:offset + width]
        ascii_part = "".join(chr(x) if 0x20 <= x < 0x7F else "." for x in chunk)
        hex_part = " ".join(f"{x:02x}" for x in chunk).ljust(width * 3 - 1)
        lines.append(f"{offset:08x}: {hex_part}  {ascii_part}")
        offset += width
    return "\n".join(lines)
