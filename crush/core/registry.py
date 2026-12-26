"""Parser registry."""
from __future__ import annotations
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from crush.parsers.base import AbstractParser
    from crush.core.vfs import VFS, VFSNode


class ParserRegistry:
    _parsers: list["AbstractParser"] = []

    @classmethod
    def register(cls, parser: "AbstractParser") -> None:
        cls._parsers.append(parser)

    @classmethod
    def candidates(cls, node: "VFSNode", vfs: "VFS") -> list["AbstractParser"]:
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
        found: list["AbstractParser"] = []
        for p in cls._parsers:
            if p.can_parse(node.path, peek):
                found.append(p)
                continue
            # A format recognised by more than the peek (Hive: the whole
            # first frame) reads it through the VFS itself.
            can_node = getattr(p, "can_parse_node", None)
            if callable(can_node) and can_node(node, vfs):
                found.append(p)
        return found

    @classmethod
    def best(cls, node: "VFSNode", vfs: "VFS") -> "AbstractParser | None":
        """The first parser, in registration order, that takes *node*: the
        same choice as candidates()[0], but a parser registered later -- and
        its can_parse_node, which may read more than the peek -- is only
        asked when no earlier parser took the file."""
        if node.is_dir:
            candidates = cls.candidates(node, vfs)
            return candidates[0] if candidates else None
        peek = vfs.peek(node, 256)
        for p in cls._parsers:
            if p.can_parse(node.path, peek):
                return p
            can_node = getattr(p, "can_parse_node", None)
            if callable(can_node) and can_node(node, vfs):
                return p
        return None
