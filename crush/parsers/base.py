"""Abstract parser base — all format parsers implement this interface."""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Literal

from crush.core.vfs import VFS, VFSNode

ViewerType = Literal[
    "table",
    "tree",
    "tree_text",
    "hex",
    "text",
    "media",
    "image",
    "abx",
    "log",
    "multi_log",
    "protobuf",
    "flatbuffers",
    "realm",
    "leveldb",
    "pdf",
    "mmkv",
    "hive",
    "chromium_cache",
]


@dataclass
class ParseResult:
    """Result returned by every parser."""
    viewer_type: ViewerType
    data: Any                          # Passed directly to the matching viewer widget
    sub_nodes: list[VFSNode] = field(default_factory=list)   # Enables cascading
    metadata: dict[str, Any] = field(default_factory=dict)   # Shown in properties panel
    text_index: str = ""               # Plaintext for the search index
    viewer_hints: dict[str, Any] = field(default_factory=dict)  # Kwargs forwarded to viewer constructor
    # The specific format the parser found, when it is more specific than
    # what the parser and the first bytes give (a Core Data store is an
    # SQLite file): the formats.db short_name whose knowledge applies.
    format_short_name: str | None = None


class AbstractParser(ABC):
    """Base class for all Crush parsers.

    To add support for a new data type:
    1. Subclass AbstractParser in crush/parsers/your_parser.py
    2. Set SUPPORTED_EXTENSIONS, DISPLAY_NAME
    3. Implement can_parse() and parse()
    4. Register in crush/parsers/__init__.py
    """

    # The usual extensions of the format (search filters, docs). They don't
    # choose the parser: can_parse looks at the content only.
    SUPPORTED_EXTENSIONS: list[str] = []
    # Extensions that open the file with this parser when no parser
    # recognised its content -- only for formats whose valid files can lack
    # any signature. The registry reads them; the analyst is told when a
    # file was opened this way.
    NAME_ONLY_EXTENSIONS: tuple[str, ...] = ()
    # True on the parser that takes any file (the hex view): the registry
    # asks it last, after content and name.
    CATCH_ALL: bool = False
    SUPPORTED_MIME_TYPES: list[str] = []
    DISPLAY_NAME: str = ""

    # Set True on a parser whose parse() accepts an optional `password`
    # kwarg for content that's encrypted at the file level (as opposed to
    # a whole VFS source being password-protected, handled separately via
    # crush.core.passwords at the VFS layer). The UI only passes `password`
    # to parsers that declare this, so it stays opt-in per format and the
    # base parse() signature doesn't force every parser to accept it.
    SUPPORTS_PASSWORD: bool = False

    # Set True on a parser whose parse() only reads bytes and builds plain
    # Python data -- no Qt objects, no thread-bound handles (sqlite
    # connections, open files kept in the result). The UI then runs it on a
    # background thread behind a "please wait" dialog for a large file,
    # instead of freezing the window while it parses.
    PARSE_OFF_UI_THREAD: bool = False

    @abstractmethod
    def can_parse(self, path: str, peek_bytes: bytes) -> bool:
        """Return True if the file's content is this parser's format.

        By the bytes only, never by *path*: evidence files are renamed,
        carved and exported without extensions. A format whose valid files
        can lack a signature lists its extensions in NAME_ONLY_EXTENSIONS
        instead. peek_bytes holds the file's first bytes (256 from the
        registry).
        """
        ...

    @abstractmethod
    def parse(self, node: VFSNode, vfs: VFS) -> ParseResult:
        """Parse the file and return a ParseResult.

        Implementations that set SUPPORTS_PASSWORD = True should additionally
        accept an optional `password: str | None = None` kwarg, and raise
        crush.core.passwords.WrongPasswordError if it fails to unlock the
        content (crush.core.passwords.PasswordRequiredError is for the VFS
        layer's whole-source case and does not apply here — a per-file
        "Open as <Format> (Encrypted)…" action always prompts before
        calling parse(), so there is no password=None-but-needed case to
        signal).
        """
        ...
