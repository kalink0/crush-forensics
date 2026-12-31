# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""ABX (Android Binary XML) parser -- the decoding is crush/formats/abx
(see its README.md); this module parses the XML it reconstructs into a
nested dict for the tree viewer and turns its status codes into Crush's
ParseIssues (to_issues).

For the tree's Show Hex pane, the decoder also says where each element and
comment it wrote is in the file (AbxNode). Those are paired with the parsed
XML's nodes in document order -- the same count, kinds and names, or no
ranges at all -- and each tree row gets the bytes it was decoded from:
_byte_ranges().
"""
from __future__ import annotations

from typing import Any

from crush.core.issues import ParseIssue, exception_detail
from crush.core.vfs import VFS, VFSNode
from crush.core.xml_read import is_library_limit, xml_reader
from crush.formats.abx import AbxDecodeResult, AbxNode, ByteRange, Status, decode_abx
from crush.parsers.base import AbstractParser, ParseResult

_MAGIC = b"ABX\x00"


Path = tuple[str, ...]
ByteRangesByPath = dict[Path, dict[str, Any]]


def to_issues(statuses: list[Status]) -> list[ParseIssue]:
    """Crush's ParseIssue for every decoder Status: code "x" becomes
    "abx.x"; params and detail stay as they are."""
    return [ParseIssue(f"abx.{st.code}", dict(st.params), detail=st.detail) for st in statuses]


class AbxParser(AbstractParser):
    SUPPORTED_EXTENSIONS = [".xml"]   # ABX files keep the .xml extension on Android
    DISPLAY_NAME = "Android Binary XML (ABX)"

    def can_parse(self, path: str, peek_bytes: bytes) -> bool:
        return peek_bytes[:4] == _MAGIC

    def parse(self, node: VFSNode, vfs: VFS) -> ParseResult:
        raw = vfs.read(node)
        try:
            decoded = decode_abx(raw)
            xml_str = decoded.xml
            display_xml_str = xml_str
            ranges: ByteRangesByPath = {}
            offsets_issue: ParseIssue | None = None
            try:
                root = _parse_xml(xml_str)
                tree = _element_to_dict(root)
                ranges, offsets_issue = _byte_ranges(root, decoded)
                # decode_abx emits one continuous line with no whitespace
                # between elements; re-indent for the "Reconstructed XML"
                # pane so it wraps into readable lines instead of one very
                # long unbroken one.
                display_xml_str = _pretty_print(root, fallback=xml_str)
            except Exception as exc:
                tree = {
                    "error": ParseIssue("abx.xml_library_limit", detail=str(exc))
                    if is_library_limit(exc)
                    else ParseIssue("abx.xml_failed", detail=exception_detail(exc)),
                    "hint": ParseIssue("abx.xml_failed_hint"),
                }
                offsets_issue = ParseIssue("abx.offsets_unavailable")
            meta: dict[str, Any] = {
                "Format": "Android Binary XML (ABX)",
                "File size": f"{node.size:,} B",
            }
            if decoded.warnings:
                meta["Warnings"] = to_issues(decoded.warnings)
            if offsets_issue is not None:
                meta["Hex offsets"] = offsets_issue
            return ParseResult(
                viewer_type="abx",
                data={"tree": tree, "xml_str": display_xml_str, "raw": raw, "ranges": ranges},
                metadata=meta,
                text_index=display_xml_str[:4000],
            )
        except Exception as exc:
            # Fallback: show error in tree viewer
            return ParseResult(
                viewer_type="tree",
                data={
                    "error": ParseIssue("abx.parse_failed", detail=exception_detail(exc)),
                    "hint": ParseIssue("abx.parse_failed_hint"),
                },
                metadata={
                    "Format": ParseIssue("abx.format_parse_failed"),
                    "File size": f"{node.size:,} B",
                },
            )


def _parse_xml(xml_str: str) -> Any:
    from lxml import etree

    return etree.fromstring(xml_str.encode("utf-8", errors="replace"), xml_reader())


def _pretty_print(root: Any, fallback: str) -> str:
    from lxml import etree

    try:
        # lxml refuses xml_declaration=True with encoding="unicode", so
        # serialize to utf-8 bytes (gets the real declaration) and decode.
        return etree.tostring(
            root, pretty_print=True, xml_declaration=True, encoding="utf-8"
        ).decode("utf-8")
    except Exception:
        return fallback


def _element_to_dict(el: Any) -> dict[str, Any]:
    """*el* as a tree node, as the XML parser builds one: "@text" is its
    text up to its first child, each child's "@tail" the text between that
    child and the next."""
    result: dict[str, Any] = {"@tag": _tag_text(el)}
    if el.attrib:
        result["@attribs"] = dict(el.attrib)
    if el.text and el.text.strip():
        result["@text"] = el.text.strip()
    children: list[dict[str, Any]] = []
    map_entries: dict[str, list[Any]] = {}
    for child in el:
        child_dict = _element_to_dict(child)
        if child.tail and child.tail.strip():
            child_dict["@tail"] = child.tail.strip()
        children.append(child_dict)

        name_attr = _get_attrib(child, "name")
        if name_attr is not None:
            value: Any | None = _get_attrib(child, "value")
            if value is None:
                if child.text and child.text.strip():
                    value = child.text.strip()
                elif len(child):
                    value = child_dict
                else:
                    value = ""
            map_entries.setdefault(name_attr, []).append(value)

    if children:
        result["@children"] = children
    if map_entries:
        normalized_map = {
            key: values[0] if len(values) == 1 else values
            for key, values in map_entries.items()
        }
        if _local_tag(el) == "map":
            result.update(normalized_map)
        else:
            result["@map"] = normalized_map
    return result


def _tag_text(el: Any) -> str:
    """The "@tag" of a tree node: an element's tag, or for the other nodes
    lxml lists among an element's children what they are, as XML writes
    them -- not lxml's factory function, whose repr has a memory address."""
    tag = el.tag
    if isinstance(tag, str):
        return tag
    from lxml import etree

    if tag is etree.Comment:
        return "#comment"
    if tag is etree.ProcessingInstruction:
        return f"?{el.target}"
    if tag is etree.Entity:
        return f"&{el.name};"
    return str(tag)


def _local_tag(el: Any) -> str:
    tag = str(getattr(el, "tag", ""))
    if "}" in tag:
        return tag.rsplit("}", 1)[-1]
    return tag


def _get_attrib(el: Any, name: str) -> str | None:
    for key, value in getattr(el, "attrib", {}).items():
        if key == name or key.endswith(f"}}{name}"):
            return str(value)
    return None


# -- Byte ranges for the tree's Show Hex pane ----------------------------------

def _byte_ranges(
    root: Any, decoded: AbxDecodeResult,
) -> tuple[ByteRangesByPath, ParseIssue | None]:
    """TreeViewer byte_ranges_by_path for _element_to_dict(*root*): the
    tree's paths, as its keys build them, to where their content is in the
    file. When the parsed XML and the decoder's nodes don't line up, no
    ranges and the ParseIssue that says where."""
    from lxml import etree

    parsed = list(root.iter())
    nodes = decoded.nodes
    if decoded.wrapper is not None and root.tag == decoded.wrapper:
        parsed = parsed[1:]  # the decoder's wrapper around several roots: not in the file
    else:
        # A comment before or after the single root (the truncation marker
        # included) is outside the root's subtree, and outside the tree.
        nodes = [n for n in nodes if not (n.top_level and n.kind == "comment")]
    pairs: dict[Any, AbxNode] = {}
    for index, (el, node) in enumerate(zip(parsed, nodes)):
        parsed_comment = el.tag is etree.Comment
        if parsed_comment != (node.kind == "comment") or (
            node.kind == "element" and _local_tag(el) != node.name.rsplit(":", 1)[-1]
        ):
            # A comment named "#comment", as the tree's "@tag" rows name it,
            # so the message needs no words of its own to translate.
            return {}, ParseIssue("abx.offsets_mismatch", {
                "index": index + 1,
                "parsed": "#comment" if parsed_comment else f"<{_local_tag(el)}>",
                "decoded": "#comment" if node.kind == "comment" else f"<{node.name}>",
            })
        pairs[el] = node
    if len(parsed) != len(nodes):
        return {}, ParseIssue("abx.offsets_count", {
            "parsed": len(parsed), "decoded": len(nodes),
        })
    ranges: ByteRangesByPath = {}
    _fill_ranges(root, (), pairs, ranges)
    return ranges, None


def _put(ranges: ByteRangesByPath, path: Path, rngs: list[ByteRange]) -> None:
    if path and rngs:
        ranges[path] = {
            "byte_range": (min(s for s, _ in rngs), max(e for _, e in rngs)),
            "highlight_ranges": list(rngs),
        }


def _attr_ranges(el: Any, node: AbxNode) -> dict[str, ByteRange]:
    """el.attrib's keys to their ATTRIBUTE tokens. Namespace declarations
    (xmlns, xmlns:x) are stored as attributes but aren't in el.attrib."""
    stored = [(n, r) for n, r in node.attrs if n != "xmlns" and not n.startswith("xmlns:")]
    keys = [str(k) for k in el.attrib]
    if len(stored) != len(keys) or any(
        k.rsplit("}", 1)[-1] != n.rsplit(":", 1)[-1] for k, (n, _) in zip(keys, stored)
    ):
        return {}
    return {k: r for k, (_, r) in zip(keys, stored)}


def _text_ranges(node: AbxNode) -> list[ByteRange]:
    # A comment's text is the comment.
    return [node.start] if node.kind == "comment" else list(node.text)


def _put_tail(child: Any, path: Path, pairs: dict[Any, AbxNode], ranges: ByteRangesByPath) -> None:
    """The "@tail" row of *child* (shown at *path*): the text tokens after it."""
    node = pairs.get(child)
    if node is not None and child.tail and child.tail.strip():
        _put(ranges, path + ("@tail",), node.tail)


def _fill_ranges(el: Any, path: Path, pairs: dict[Any, AbxNode], ranges: ByteRangesByPath) -> None:
    """The ranges of _element_to_dict(*el*)'s rows, it shown at *path*."""
    node = pairs.get(el)
    if node is not None:
        _put(ranges, path, [node.span])
        _put(ranges, path + ("@tag",), [node.start] + ([node.end] if node.end else []))
        attrs = _attr_ranges(el, node)
        if attrs:
            _put(ranges, path + ("@attribs",), list(attrs.values()))
            for key, rng in attrs.items():
                _put(ranges, path + ("@attribs", key), [rng])
        if el.text and el.text.strip():
            _put(ranges, path + ("@text",), _text_ranges(node))
    children = list(el)
    spans = [pairs[c].span for c in children if c in pairs]
    if spans:
        _put(ranges, path + ("@children",), spans)
    entries: dict[str, list[Any]] = {}
    for i, child in enumerate(children):
        _fill_ranges(child, path + ("@children", str(i)), pairs, ranges)
        _put_tail(child, path + ("@children", str(i)), pairs, ranges)
        name = _get_attrib(child, "name")
        if name is not None:
            entries.setdefault(name, []).append(child)
    # The map entries _element_to_dict adds next to (or, for <map>, in
    # place of) "@children": each child's value attribute, its text, or the
    # child itself.
    base = path if _local_tag(el) == "map" else path + ("@map",)
    all_entries: list[ByteRange] = []
    for name, kids in entries.items():
        group: list[ByteRange] = []  # every value of a name listed more than once
        for j, child in enumerate(kids):
            entry_path = base + (name,) if len(kids) == 1 else base + (name, str(j))
            child_node = pairs.get(child)
            if child_node is None:
                continue
            value_key = next(
                (str(k) for k in child.attrib if k == "value" or str(k).endswith("}value")), None,
            )
            entry: list[ByteRange]
            if value_key is not None:
                value_rng = _attr_ranges(child, child_node).get(value_key)
                entry = [value_rng] if value_rng else []
            elif child.text and child.text.strip():
                entry = _text_ranges(child_node)
            else:
                entry = [child_node.span]
                if len(child):
                    _fill_ranges(child, entry_path, pairs, ranges)
                    _put_tail(child, entry_path, pairs, ranges)
            _put(ranges, entry_path, entry)
            group += entry
        if len(kids) > 1:
            _put(ranges, base + (name,), group)
        all_entries += group
    if base != path:
        _put(ranges, base, all_entries)  # the "@map" row: every entry it lists
