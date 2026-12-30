"""Parser registry.

A file's parser is chosen by its content, in three passes:

1. Content: the first parser, in registration order, whose can_parse /
   can_parse_node recognises the bytes. Those look at bytes only.
2. Name, only when no parser recognised the content: the first parser
   whose NAME_ONLY_EXTENSIONS hold the file's extension -- formats whose
   valid files can lack any signature.
3. The catch-all (hex view).

This module is the one place where a file name takes part in the choice.
"""
from __future__ import annotations
from typing import TYPE_CHECKING, NamedTuple

if TYPE_CHECKING:
    from crush.parsers.base import AbstractParser
    from crush.core.vfs import VFS, VFSNode


class ParserChoice(NamedTuple):
    """The parser for a file and how it was chosen: *by_name* is the
    extension that chose it in pass 2 (its content wasn't recognised), else
    ""."""

    parser: "AbstractParser | None"
    by_name: str = ""


class ParserRegistry:
    _parsers: list["AbstractParser"] = []

    @classmethod
    def register(cls, parser: "AbstractParser") -> None:
        cls._parsers.append(parser)

    @staticmethod
    def _content_match(p: "AbstractParser", node: "VFSNode", vfs: "VFS", peek: bytes) -> bool:
        if p.can_parse(node.path, peek):
            return True
        # A format recognised by more than the peek (Hive: the whole
        # first frame) reads it through the VFS itself.
        can_node = getattr(p, "can_parse_node", None)
        return bool(callable(can_node) and can_node(node, vfs))

    @classmethod
    def _specific(cls) -> list["AbstractParser"]:
        return [p for p in cls._parsers if not p.CATCH_ALL]

    @classmethod
    def _name_matches(cls, node: "VFSNode") -> list["AbstractParser"]:
        ext = node.extension
        if not ext:
            return []
        return [p for p in cls._specific() if ext in p.NAME_ONLY_EXTENSIONS]

    @classmethod
    def candidates(cls, node: "VFSNode", vfs: "VFS") -> list["AbstractParser"]:
        """Every parser that takes *node* ("Open With"), in the order
        choose() asks them: those that recognise its content, then those its
        name alone allows, then the catch-all."""
        if node.is_dir:
            # A folder format is recognised by its files: can_parse_dir gets
            # the VFS to read their bytes.
            parsers: list["AbstractParser"] = []
            for p in cls._parsers:
                can_dir = getattr(p, "can_parse_dir", None)
                if callable(can_dir) and can_dir(node, vfs):
                    parsers.append(p)
            return parsers
        peek = vfs.peek(node, 256)
        found = [p for p in cls._specific() if cls._content_match(p, node, vfs, peek)]
        found.extend(p for p in cls._name_matches(node) if p not in found)
        found.extend(p for p in cls._parsers if p.CATCH_ALL)
        return found

    @classmethod
    def choose(cls, node: "VFSNode", vfs: "VFS") -> ParserChoice:
        """The parser for *node* (see the module docstring). A parser
        registered later -- and its can_parse_node, which may read more than
        the peek -- is only asked when no earlier parser took the content."""
        if node.is_dir:
            found = cls.candidates(node, vfs)
            return ParserChoice(found[0] if found else None)
        peek = vfs.peek(node, 256)
        for p in cls._specific():
            if cls._content_match(p, node, vfs, peek):
                return ParserChoice(p)
        by_name = cls._name_matches(node)
        if by_name:
            return ParserChoice(by_name[0], node.extension)
        catch_all = next((p for p in cls._parsers if p.CATCH_ALL), None)
        return ParserChoice(catch_all)

    @classmethod
    def best(cls, node: "VFSNode", vfs: "VFS") -> "AbstractParser | None":
        """The parser choose() picks for *node*."""
        return cls.choose(node, vfs).parser
