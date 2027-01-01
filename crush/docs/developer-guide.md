# Crush — Developer Guide: Implementing Parsers and Viewers

This guide explains how to add support for a new file format to Crush.
Every format needs two things: a **parser** that reads the raw bytes and returns structured data,
and a **viewer** (or reuse of an existing one) that displays that data as a Qt widget.

---

## Architecture Overview

```
VFS (ZIP / TAR / directory / file)
       │
       ▼
ParserRegistry.best(node, vfs)          ← picks first matching parser
       │
       ▼
AbstractParser.parse(node, vfs)         ← calls the format's decoder package (crush/formats/<name>/)
       │  returns
       ▼
ParseResult(viewer_type, data, metadata, text_index)
       │
       ▼
ViewerRegistry.get(viewer_type)         ← factory lambda
       │
       ▼
QWidget (viewer shown in tab)
```

The parser and viewer are **decoupled**: the parser decides which viewer string to use, and the
viewer receives the opaque `data` object. You can reuse any existing viewer type if its expected
`data` shape matches what your parser produces.

---

## Where the code goes: decoder package and Crush parser

For a new format, the code is split in two, so that the decoder can be embedded in other tools
unchanged:

1. **Decoder package** `crush/formats/<name>/` reads the format:
   - a small public API in `__init__.py`: bytes or a file in, a plain result out;
   - its own `status.py` with `Status(code, params, detail)` and `to_json()`, modelled on the
     existing ones. Each package has its own; there is no shared module;
   - no import of `crush.*` outside its own package and no Qt
     (`crush/tests/test_formats_boundary.py` checks every module under `crush/formats/`).
     Vendored libraries (`crush/third_party/`) and optional ones are passed in by the caller,
     and a missing one gives a status, not an `ImportError`;
   - the forensic rules below apply inside the decoder, not only in Crush: a status instead
     of empty output, byte locations or raw bytes kept, heuristics marked, text the decoder
     writes itself marked as such;
   - `README.md`: what it reads and from which spec or sources, a short Python usage example,
     every status code with its params, what it doesn't cover, and the license (Apache-2.0);
   - a command line (`__main__.py`) is optional, only where it costs almost nothing.
2. **Crush parser** `crush/parsers/<name>_parser.py` calls the decoder, turns its statuses into
   `ParseIssue`s (`<name>.<code>`) in **one** function, and builds the `ParseResult`. Message
   templates and their translations stay in `crush/core/issues.py`.

Examples:

- [`crush/formats/abx/`](../formats/abx/README.md) is the smallest, with a command line. Its
  parser, `crush/parsers/abx_parser.py`, maps statuses in `to_issues()`.
- [`crush/formats/hive/`](../formats/hive/README.md) has a command line; `to_issues()` is in
  `crush/parsers/hive_parser.py`.
- [`crush/formats/protobuf/`](../formats/protobuf/README.md) has a command line; `to_issue()` is in
  `crush/parsers/protobuf_parser.py`, which also marks the candidate labels for translation.
- [`crush/formats/flatbuffers/`](../formats/flatbuffers/README.md) has a command line and needs
  another package: the caller passes in the Protobuf package's scalar readings (without them a
  status says what is missing). `to_issues()` is in `crush/parsers/flatbuffers_parser.py`; the
  bundled `flatc` stays in `crush/parsers/flatbuffers_schema.py`.
- [`crush/formats/sqlite/`](../formats/sqlite/README.md) has a command line; it never opens a
  database through sqlite3 itself, the caller passes in its connection. Crush's facades
  (`crush/core/sqlite_wal.py`, `sqlite_states.py`, `sqlite_journal.py`, `sqlite_freelist.py`,
  `sqlite_freeblocks.py`, `sqlite_unallocated.py`) map statuses in the one `to_issues()` in
  `crush/core/sqlite_wal.py`.
- [`crush/formats/realm/`](../formats/realm/README.md) has a command line and decrypts encrypted
  files (`cryptography` only for that). `to_issues()` is in `crush/core/realm_issues.py`; the
  facade `crush/core/realm_crypto.py` turns key errors into `WrongPasswordError`.
- [`crush/formats/indexeddb/`](../formats/indexeddb/README.md) has no command line; the caller
  passes in the decompressors. The mapping is `to_issue()` in `crush/parsers/indexeddb_bridge.py`.

Where the rule applies:

- Wherever Crush decodes the bytes itself. A parser that only hands the file to a third-party
  library (e.g. images via Pillow) has no decoder to put in a package.
- Most parsers in `crush/parsers/` still decode inside the parser. They move to packages step
  by step; don't copy one as the pattern for a new format. Extending such a parser doesn't
  require moving it first.

---

## Step 1 — Write the Parser

Create `crush/parsers/myformat_parser.py`. It calls the decoder package
`crush/formats/myformat/` (see above) and maps its statuses:

```python
from __future__ import annotations

from crush.core.issues import ParseIssue
from crush.core.vfs import VFS, VFSNode
from crush.formats.myformat import Status, decode_myformat
from crush.parsers.base import AbstractParser, ParseResult


def to_issues(statuses: list[Status]) -> list[ParseIssue]:
    """The one place where decoder statuses become ParseIssues."""
    return [ParseIssue(f"myformat.{st.code}", dict(st.params), detail=st.detail) for st in statuses]


class MyFormatParser(AbstractParser):
    SUPPORTED_EXTENSIONS = [".myfmt", ".mf"]
    DISPLAY_NAME = "My Format"           # shown in the Properties panel and Format Reference

    def can_parse(self, path: str, peek_bytes: bytes) -> bool:
        # Prefer magic-byte sniffing — extensions lie.
        # peek_bytes is the first 64 bytes of the file.
        return peek_bytes[:4] == b"MYFM"

    def parse(self, node: VFSNode, vfs: VFS) -> ParseResult:
        raw = vfs.read(node)             # full file bytes; use vfs.open(node) for streaming
        decoded = decode_myformat(raw)   # the decoding happens in the package
        data = decoded.records
        metadata = {
            "Format": "My Format",
            "File size": f"{node.size:,} B",
            "Records": str(len(data)),
        }
        if decoded.statuses:
            metadata["Status"] = to_issues(decoded.statuses)

        return ParseResult(
            viewer_type="tree",          # which viewer to use — see Viewer Types below
            data=data,                   # passed as-is to the viewer
            metadata=metadata,
            text_index=" ".join(str(v) for v in data),   # plaintext for the filter search
        )
```

### `can_parse` rules

- **Magic bytes are authoritative** — always check `peek_bytes` when the format has a magic
  signature. Use `_ext_match(path)` as a secondary fallback only.
- Keep it fast — `can_parse` is called for every file during type indexing.
- Return `False` if uncertain; `HexFallbackParser` catches everything else.

### `parse` rules

- Use `vfs.read(node)` for small files. For large files use `vfs.open(node)` which returns an
  `IO[bytes]` stream.
- Wrap parsing in a broad `except Exception` and return a `ParseResult` with an error marker
  in `data` rather than letting the exception propagate — a crash in one parser should not
  abort the whole application.
- Populate `text_index` with a reasonable amount of extracted text (a few KB max) so the
  filesystem panel's filter works across content.

### Decoding internal structure: no shape-based guessing

Once a format is identified (`can_parse` has already decided that), decode its **internal**
structure — field types, record boundaries, row counts — deterministically from a spec-defined
tag, type byte, or schema. Never infer a field's type or meaning from what the bytes *look
like*: byte-length heuristics, magic-number thresholds not present in the actual format
documentation, try-this-then-that cascades used to *determine* structure, or "assume the most
plausible shape is right." This is how the Realm parser silently misread rows as tree
bookkeeping data for years — it guessed a column's shape instead of reading its declared type —
until it was rewritten from scratch against the real Realm Core source (see the CHANGELOG entry
for details). A parser audit that fixed the same failure pattern across the rest of
`crush/parsers/` is documented in the CHANGELOG too.

- Use a heuristic only when there genuinely is no declared type to dispatch from — an
  undocumented/reverse-engineered format, or a value the format itself doesn't tag (e.g.
  protobuf's wire-type-2 length-delimited fields, which are legitimately ambiguous between
  string/bytes/nested-message at the wire level).
- When a heuristic is unavoidable, it must never be presented as an authoritative decoded
  value. The reference pattern is `crush/formats/protobuf/interp.py` / the Protobuf Viewer: instead of silently
  picking one interpretation, it computes and shows *every* plausible reading side by side
  (dimmed "interpretations" rows), so nothing is hidden and nothing is asserted as fact.
  Apply the same shape to new heuristics — prefer showing all candidates. If only one value can
  be shown (e.g. a single rendered table cell), label it as inferred/possible and keep the raw
  bytes reachable alongside it.
- A heuristic used purely as **post-corruption recovery** (the spec-driven read already failed,
  e.g. a damaged file) is a different, more tolerable case than guessing on well-formed data —
  but still mark the recovered value as estimated in the UI/metadata rather than showing it like
  a normal, certain result.
- Genuine top-level format-detection heuristics (deciding *which* parser/branch applies to an
  already-unidentified blob, e.g. file-type sniffing) are out of scope for this rule — they're
  inherently probabilistic by nature of the problem. This rule is about decoding structure
  *within* a format that's already been identified.

For a new format, these rules belong in its decoder package, so a tool that embeds it gets the
same decoding.

### Never let unsupported content render as silent empty/zero

If a parser can't decode something (unsupported version, unimplemented structure variant), say
so explicitly — never let it degrade to an empty/zero result, which is indistinguishable from a
genuinely empty file. Check supported boundaries explicitly rather than falling through to a
happy-path default. For a new format, the decoder package reports this itself with a `Status`;
the parser maps it.

Split the signal: the plain fact (e.g. an int/bool) goes in `data` for any consumer to check;
the human-readable *why* goes in `metadata` (parser-owned, see conventions below). A viewer
should build its own generic message from the fact alone, not reproduce the parser's reasoning
or import its internals.

### Say *why* with a `ParseIssue`, not a sentence

Status, reasons and notes about what a result does not contain are `ParseIssue` objects
(`crush/core/issues.py`), never free text written by the parser:

```python
from crush.core.issues import ParseIssue

meta["Status"] = ParseIssue("myformat.bad_header", {"offset": off}, detail=str(exc))
```

- `code`: stable, `<parser>.<reason>`. Tests and callers check the code, never the wording.
- `params`: the facts (offsets, counts, names). A param may itself be a `ParseIssue` or a list
  of them (rendered joined with `; `).
- `detail`: the library's own message (json, lxml, sqlite3 …), verbatim. Never shortened,
  never translated. Leave it out of a template only where the library's wording would
  mislead the analyst (comment why); it stays on the issue and gets logged.
- Add the English template to `MESSAGES` in `issues.py`, marked for translation with its code
  repeated as the third argument. A test fails for any code used in the source tree without
  a template, and for a template the translation tools can't extract:

  ```python
  "myformat.bad_header": QT_TRANSLATE_NOOP(
      "ParseIssue",
      "Header at offset {offset:,} is not valid: "
      "{detail}",                       # adjacent literals, no extra ( ) around them
      "myformat.bad_header",
  ),
  ```

Inside a decoder package, the same rules apply to its `Status`: a stable code, the facts as
`params`, the library's own message verbatim as `detail`, never a sentence. Its codes have no
parser prefix; the parser's mapping function turns each `Status` into a `ParseIssue`
(`myformat.<code>`), and the template goes into `MESSAGES` under that code.

`str(issue)` renders the English sentence, so an issue works anywhere a string value did
(Properties panel, status bar, exports). Keeping the sentence out of the parser lets the UI
translate it later without touching any parser. When a helper can fail for several reasons,
return `(result, issue)` instead of a bare `None`, so the concrete cause reaches the caller.
Where a decoder already reports failure by raising, raise `ParseIssueError(issue)` (a
`ValueError`) and turn the caught exception back into an issue with
`issue_from_exception(exc)`; any other exception becomes `common.library_error` with the
library's message as `detail`.

A check that could not run is never reported as a negative finding: "could not be checked:
<reason>" is a different result from "not present". Where a negative result only covers part
of the format (e.g. only document-level PDF JavaScript), its template says what was checked.

### Directory-based formats (e.g. LevelDB)

If the format is detected from a directory rather than a single file, skip `can_parse` and
implement `can_parse_dir` instead:

```python
def can_parse(self, path: str, peek_bytes: bytes) -> bool:
    return False                         # never matches files

def can_parse_dir(self, node: VFSNode, vfs: VFS | None = None) -> bool:
    # Recognise the folder by its files' bytes; names are hints at most.
    if vfs is None:
        return False
    return any(
        not child.is_dir and vfs.peek(child, len(MY_MAGIC)) == MY_MAGIC
        for child in node.children
    )
```

`ParserRegistry.candidates` checks for a `can_parse_dir` attribute and calls it with the node
and its VFS when the node is a directory (see `crush/parsers/chromium_cache_parser.py`).

---

## Step 2 — Register the Parser

Open `crush/parsers/__init__.py` and add your parser **before** `HexFallbackParser`:

```python
from crush.parsers.myformat_parser import MyFormatParser

ParserRegistry.register(MyFormatParser())
ParserRegistry.register(HexFallbackParser())   # must remain last
```

Registration order is priority order — if two parsers both return `True` for the same file,
the first one registered wins.

---

## Step 3 — Choose or Create a Viewer

### Reuse an existing viewer type

If your parsed `data` matches one of the shapes below, you can use an existing viewer without
writing any UI code.

| `viewer_type` | Expected `data` type | When to use |
|---|---|---|
| `"tree"` | any `dict`, `list`, or nested combination | key-value data, plists, JSON-like structures |
| `"table"` | `dict[str, {"columns": list[str], "rows": list[list], "truncated": bool}]` | tabular data with multiple named tables; also supports `"__db_path"` key for live SQL |
| `"hex"` | `bytes` | raw binary with no higher-level structure |
| `"text"` | `str` | plain or structured text, log lines |
| `"image"` | `bytes` | raw image bytes (JPEG, PNG, GIF, HEIC, …) |
| `"abx"` | `bytes` | Android Binary XML raw bytes |
| `"protobuf"` | `bytes` | raw Protobuf bytes for schema-less wire decode |

Example — reusing `"tree"` for a simple key-value format:

```python
return ParseResult(
    viewer_type="tree",
    data={"version": 3, "records": [{"id": 1, "name": "foo"}, ...]},
    ...
)
```

### Write a new viewer

If none of the existing types fit, create `crush/viewers/myformat_viewer.py`:

```python
from __future__ import annotations
from typing import Any

from PySide6.QtWidgets import QWidget, QVBoxLayout, QLabel


class MyFormatViewer(QWidget):
    def __init__(self, data: Any, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._data = data
        self._build_ui()
        self._load()

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        # build toolbar, table, splitter, etc.

    def _load(self) -> None:
        # populate the UI from self._data
        pass
```

If the viewer contains widgets that hand bytes on — the BLOB Inspector (`Inspect BLOB…`), a
nested `TableViewer`'s *Open as new tab* — declare
`open_bytes_with_format_requested = Signal(bytes, str, object, dict)` on the viewer class. The
main window connects it for the viewer it shows, and nested widgets reach it through
`crush/viewers/open_bytes.py` (`request_open_bytes()` walks up to the first connected viewer), so
they don't forward the signal themselves. Without it, the inspector's *Open in new tab* is
disabled and says why.

Then register the viewer in `crush/viewers/__init__.py` inside `_register_builtin_viewers()`:

```python
from crush.viewers.myformat_viewer import MyFormatViewer
ViewerRegistry.register("myformat", lambda r, n, v, p: MyFormatViewer(r.data, p))
```

And add the new type string to the `ViewerType` literal in `crush/parsers/base.py`:

```python
ViewerType = Literal[
    "table", "tree", "hex", "text", "media", "image",
    "abx", "log", "multi_log", "protobuf", "realm", "leveldb",
    "myformat",     # ← add here
]
```

### Slow work belongs off the UI thread

If `_load()` (or any handler triggered by a button/tab-switch) walks a whole
file/every page/every record, its cost scales with evidence size — fine on
a small fixture, a multi-second freeze on a real 14 MB+ file, and the OS
will flag the window as unresponsive on top of that. Wrap it with
`crush.ui.busy_dialog.run_with_busy_dialog()` instead of calling it
directly: it runs the work on a background thread and shows a "please
wait" dialog while the UI thread keeps pumping events. See
`TableViewer._load_freeblocks()`/`_populate_freeblocks_table()` in
`crush/viewers/table_viewer.py` for the pattern — split the work into a
plain-Python "fetch" function (no Qt widgets touched, safe off-thread) and
a "populate" function that builds the actual model/items (must stay on the
UI thread; called back via `on_done`). Cheap/cached calls don't need this —
only wrap the case that can actually be slow.

When the surrounding code is straight-line and restructuring it around a
callback isn't worth it, `busy_call(owner, text, fn)` in the same module runs
*fn* on a background thread behind the same dialog and returns its result
(it spins a nested event loop, and raises `RuntimeError` if *fn* failed).
Use it only for work that is safe off the UI thread — plain byte reading,
hashing, scanning — never for anything that creates Qt objects or returns
thread-bound handles such as sqlite connections. Copying a VFS member to
disk has its own dialog with progress and Cancel:
`crush.ui.extract_dialog.copy_node_with_progress()`.

A parser whose `parse()` meets the same rule (bytes in, plain Python data
out) sets `PARSE_OFF_UI_THREAD = True`; opening a file over 8 MiB with it
then runs `parse()` through `busy_call` (JSON, XML, plist and the hex
fallback do). A tree built from that data is still made on the UI thread,
so `TreeViewer` builds rows only when their parent is first expanded.

Python's automatic garbage collector is off in Crush: `crush/ui/gc_guard.py`
collects from a timer on the UI thread instead. Left automatic, a collection
triggered by a worker's allocations destroys Qt objects held in unreachable
cycles (a closed window, a replaced model) on that worker, and the process
crashes. Don't call `gc.enable()` or `gc.collect()` from a worker thread.
Garbage outside cycles is still freed by reference counting at once; cycles
wait until a generation is due and the GUI thread is back in its event loop
-- one more reason to keep long work off it.
The test suite does the same (`crush/tests/conftest.py`): installed once a
test has made the QApplication, and what is due collected after each test.

---

## VFS API

Parsers must never touch the real filesystem directly — always go through `vfs`:

| Method | Returns | Use when |
|---|---|---|
| `vfs.read(node)` | `bytes` | file fits comfortably in memory |
| `vfs.open(node)` | `IO[bytes]` (context manager) | large file or streaming needed |
| `vfs.peek(node, n)` | `bytes` | sniff only the first `n` bytes |

`vfs.peek()` must be cheap: the file tree calls it for every visible row (on the UI thread, for type detection). A backend where reaching a member is expensive — a compressed tar, where it means decompressing everything before it — has to answer `peek()` from data gathered while building the tree (see `TarVFS._HEAD_CACHE_BYTES`), never by seeking into the archive.

`vfs.open()` is streaming: members above `crush.core.vfs_stream.STREAM_THRESHOLD`
(64 MiB) come back as a real stream, smaller ones as `BytesIO`. Never build
`open()` as `BytesIO(self.read(node))` in a new VFS backend — that
decompresses the whole member into RAM, which is what used to take Crush
down on a multi-GB `.tar` inside a `.zip`. `read()` is the "I need it all"
call and can't avoid loading everything; prefer `open()`/`peek()` wherever
only part of a file is needed. `vfs_stream.py` has the building blocks
(`LockedStream`, `IterStream`, `copy_stream`).

### Temporary files

Never call `tempfile.mkdtemp()`/`mkstemp()`/`NamedTemporaryFile()` directly —
use `crush.core.tempdir` (`mkdtemp`, `mkstemp`, `named_temporary_file`,
`temporary_directory`, `spool_file`). It honours the user's
*Tools → Temp Directory…* setting, which matters because the OS default is
often a RAM-backed tmpfs. For anything large, call
`tempdir.check_space(needed)` first (the UI wrapper is
`extract_dialog.confirm_temp_space()`).

`VFSNode` fields of interest:

| Field | Type | Description |
|---|---|---|
| `node.path` | `str` | full virtual path (e.g. `/var/mobile/Library/SMS/sms.db`) |
| `node.name` | `str` | file name only |
| `node.size` | `int` | file size in bytes |
| `node.is_dir` | `bool` | True for directories |
| `node.children` | `list[VFSNode]` | direct children (directories only) |
| `node.modified` | `float \| None` | mtime as Unix timestamp (UTC); `None` when the source gives none — `0.0` is 1970-01-01 00:00:00 UTC (`accessed`, `changed`, `birth` alike) |

---

## `ParseResult` Fields

```python
@dataclass
class ParseResult:
    viewer_type: ViewerType             # selects the viewer
    data: Any                           # passed directly to the viewer widget
    sub_nodes: list[VFSNode] = []       # additional nodes to expose (artifact chaining)
    metadata: dict[str, Any] = {}       # shown in the Properties panel
    text_index: str = ""                # text for the filesystem filter search
```

**`metadata` conventions** — use the following key names for consistency with existing parsers:

| Key | Example value |
|---|---|
| `"Format"` | `"SQLite Database"` |
| `"File size"` | `"1,234,567 B"` |
| `"Tables"` | `"12"` |
| `"Records"` | `"4,512"` |
| `"Version"` | `"3"` |
| `"Error"` | `"Unexpected EOF at offset 0x200"` |

---

## Translatable UI text

The UI is translated with Qt Linguist; English is the source language. Catalogs live in
`crush/i18n/` and are maintained with `scripts/i18n.py` (`update`, `release`, `pseudo`).

- Wrap UI text in `translate("<Context>", "Text")` (`from crush.ui.i18n import translate`,
  imported under exactly that name — lupdate finds the calls by it) with an explicit context,
  usually the class name. Don't use `self.tr()`: in PySide it looks the text up under the
  runtime class name, so in a subclass the translation is silently not found.
- Only literal strings are extracted. Put values in placeholders and fill them after
  translating: `translate("Ctx", "{count:,} rows").format(count=n)`, never an f-string inside
  `translate()`. A multi-line text is adjacent string literals without extra parentheses.
  Numbers keep their English grouping (`{count:,}` → 12,345), the same as in exports.
- Translate when the text is shown, not at import: a module-level constant is evaluated
  before the translation is loaded. Mark such texts with `QT_TRANSLATE_NOOP("Ctx", "Text")`
  and call `translate("Ctx", value)` where they are displayed.
- A text that doubles as a key (a set element, a dict key, a metadata label) stays English;
  translate only its display.
- File dialog filters: translate the description, keep the pattern out of the text:
  `translate("Ctx", "Log files") + " (*.log)"`.
- `crush/tests/test_i18n_coverage.py` checks every converted module: text passed to a Qt
  display call (or one of Crush's own display helpers) must go through `translate()`, and
  lupdate must extract every `translate()` call. A deliberate exception — markup only, a
  technical value, a file pattern — is marked on its line with `# i18n: keep -- <reason>`.
- Don't branch on displayed text (`currentText() == "Hex"`); keep a stable value in
  `itemData`/a constant.
- Not translated: exports (CSV/JSON/reports), the log, timestamps (ISO/UTC), `detail` texts
  from libraries, spec terms that are values (PRAGMA values, SQLCipher parameters, log levels).
- Parsers never produce UI sentences (see `ParseIssue` above); the UI shows an issue with
  `render(issue, localized=True)` (an exception carrying one: `i18n.exception_text(exc)`),
  while `str(issue)` stays English for exports and the log.
- A metadata key (`meta["Records"]`) is an English label and stays English in code and
  lookups; add every new key to `crush/core/metadata_labels.py` (a test fails otherwise) —
  the Properties panel shows it translated. Field names a file format's spec defines (PDF
  document-info keys, XMP, media tags) are not listed and stay as they are.
- Crush's own words inside a data view (headers, status values, notes) go through
  `crush/viewers/generated_text.py` (`Gen`, `set_headers`, ...): shown translated, while CSV
  export and copy write the English original. File data is never translated.
- Format knowledge in `crush/data/build_formats_db.py` (forensic relevance, magic-byte
  descriptions) is written as `QT_TRANSLATE_NOOP("FormatKnowledge", text, <format name>)`;
  formats.db itself stays English. Such a text reaches the UI as a `CatalogText`
  (`fmt.relevance_text()`), which `str()` keeps English and the UI shows translated — or in
  the English original, if the analyst chose that. Put the line
  `#: Format knowledge: optional, doesn't count towards the 90 % for View → Language`
  (`build_formats_db.KNOWLEDGE_NOTE`) right above each such call — Qt Linguist shows it to
  translators; a test fails without it. Format knowledge texts don't count towards the 90 %
  a language needs to be offered under View → Language; `python scripts/i18n.py check` and
  `release` print their share separately, next to the app texts and the website texts.
- Check with the pseudo locale: `python scripts/i18n.py pseudo`, then
  `python -m crush --language pseudo`. Every text still in plain English isn't translatable
  yet; a missing closing `]` means the text is cut off.
- Changing an English text (even only a placeholder's name) sends its translations back to
  English until they are redone — change wording when it's wrong, not in passing. A new
  recurring term (a format name, a spec term, a feature name) goes into
  `crush/i18n/glossary.csv` (then run `python scripts/i18n.py update`, which also writes
  the phrase book `glossary.qph`). Translators download the catalogs from GitHub, so after
  changing texts run `update` and commit the catalogs — at the latest before a release. How
  translators work: [TRANSLATING.md](../../TRANSLATING.md).

## The Feature Reference

The Feature Reference (what each part of Crush does) is kept as one file per section in
`crush/docs/reference/en/` (an H2, or one viewer under "Viewer Tabs"); `en/index.md`
holds the title and the section order. Edit it there, then run
`python scripts/reference.py build`: it regenerates `crush/docs/feature-reference.md`, the
single searchable page the README links to (a test fails while it is out of date). Link
to another section as `other-section.md` or `other-section.md#heading`; build turns these
into anchors on the single page. `python scripts/reference.py check` checks every link.

The Feature Reference is not translated for now. `scripts/reference.py stamp` / `status`
and `crush/docs/reference/<lang>/` folders are ready for when that changes; it would
never count towards the 90 % a language needs to be offered under View → Language (that
is the app texts of the application's catalog alone — not its format knowledge texts or
website texts).

## Forensic tests and their coverage page

A forensic check is a test marked `@pytest.mark.forensic(category=..., subject=...,
desc=...)` (mostly in `crush/tests/test_forensic.py`). `category` is one of the report's
categories, `subject` what the check is about — both from `crush/tests/forensic_report.py`
(`CATEGORY_ORDER`, `SUBJECT_GROUPS`); an unknown one stops the test run. `desc` says what
the check verifies, in one sentence.

`python scripts/forensic_coverage.py build` regenerates
`crush/docs/forensic-test-coverage.md` from these markers: per subject and category, which
checks exist and where there are none (a test fails while it is out of date).
`crush/tests/test_forensic_coverage.py` holds `SUBJECT_GROUPS` against the code: a new
parser, source type (VFS) or disk-image filesystem needs a subject there, and shows up on
the page as "not tested" until it has checks. A category that can't apply to a subject goes
in `NOT_APPLICABLE`, with the reason.

## Real-world corpus tests

Some parsers are also checked against real-world files that are kept outside this repository,
since some third-party files may not be redistributed. These tests are opt-in: they're skipped
unless `CRUSH_TEST_CORPUS` points at a corpus root, for example a checkout of
[Public-Test-Data](https://github.com/Gear-I/Public-Test-Data), with one folder per format:

```powershell
$env:CRUSH_TEST_CORPUS = "C:\path\to\Public-Test-Data"
python -m pytest crush/tests/test_ese_corpus.py crush/tests/test_abx_corpus.py -v
```

- A root that doesn't exist stops the run, so a typo isn't mistaken for "nothing to test".
- A root without a format's folder skips that format's tests.
- `CRUSH_<FORMAT>_CORPUS` (e.g. `CRUSH_ESE_CORPUS`) points at one format's folder instead,
  and takes precedence.
- An entry with a file that isn't there (a local-only file not downloaded) is skipped, naming
  it; a file whose SHA-256 doesn't match fails.
- A malformed entry (no file, a path outside the corpus, a duplicate `id`) stops the run.

Each format folder holds a `manifest.json`:

```json
{"manifest_version": 1, "files": [
  {"id": "go-ese-srudb",
   "file": {"path": "files/local/go-ese-srudb/SRUDB.dat.gz",
            "sha256": "<of the decompressed bytes>", "compressed_as": "gzip"},
   "reference": {"tool": "dissect.database 1.1", "tables": {"MSysObjects": 241}}}
]}
```

An artifact that is more than one file — a database with its `-wal` and `-shm`, a LevelDB
folder — lists them as `parts` instead of `file`:

```json
{"manifest_version": 1, "files": [
  {"id": "chrome-history",
   "parts": [{"path": "files/redist/chrome-history/History", "sha256": "..."},
             {"path": "files/redist/chrome-history/History-wal", "sha256": "..."}]},
  {"id": "chrome-local-storage", "open": ".",
   "parts": [{"path": "files/redist/ls/leveldb/CURRENT", "sha256": "..."},
             {"path": "files/redist/ls/leveldb/000003.log", "sha256": "..."}]}
]}
```

The parts keep their layout below the folder they have in common. `open` names what a test
opens, relative to that folder: a file, or `.` for the folder itself. It defaults to the first
part.

`crush/tests/test_hive_corpus.py` reads a `hive/` folder; an entry may carry
`"expect": {"encrypted": true}` for a box whose CRCs are seeded with its key.

Paths are relative to the manifest, and `compressed_as` is optional (`.gz` is dropped from a
gzip-compressed part's name). The rest of an entry
is the reference data that the format's checks compare against, ideally produced by another
tool. A corpus holds no real case or personal data. It records each source's terms, and it
never commits files that may not be redistributed.

To add a format, give the corpus a `<format>/` folder and write
`crush/tests/test_<format>_corpus.py` on the shared helper, `crush/tests/corpus.py`. The helper
reads the manifest, makes one test per entry named by its `id`, and loads and checks the files:

```python
from crush.tests.corpus import corpus

CORPUS = corpus("myformat")
pytestmark = CORPUS.mark            # skipped when there is no corpus

@CORPUS.each_entry
def test_counts_match_reference(entry):
    raw = CORPUS.load(entry)        # one file: decompressed, SHA-256 checked
    ...

@CORPUS.each_entry
def test_opens(entry, tmp_path):
    path = CORPUS.materialize(entry, tmp_path)   # every part, checked, in its layout
    ...                                          # the file or folder to open
```

`CORPUS.load_parts(entry)` gives every part's bytes by name instead, for a test that reads
them from memory.

---

## Checklist

- [ ] `crush/formats/myformat/` — public API in `__init__.py`, `status.py`, `README.md` (sources, usage example, every status code with its params, what isn't covered, license)
- [ ] `crush/tests/test_formats_boundary.py` passes (no Crush import outside the package, no Qt)
- [ ] The parser maps the decoder's statuses to `ParseIssue`s in one function
- [ ] `crush/parsers/myformat_parser.py` — subclass `AbstractParser`, implement `can_parse` and `parse`
- [ ] Every failure/unsupported path reports a `ParseIssue` with its code in `crush/core/issues.py`
- [ ] `crush/parsers/__init__.py` — `ParserRegistry.register(MyFormatParser())` before `HexFallbackParser`
- [ ] `crush/viewers/myformat_viewer.py` — subclass `QWidget` (only if reusing an existing viewer type is not possible)
- [ ] `crush/viewers/__init__.py` — `ViewerRegistry.register("myformat", ...)` (only for new viewer types)
- [ ] `crush/parsers/base.py` — extend `ViewerType` literal (only for new viewer types)
- [ ] `crush/docs/format-support.md` — document the new format in the support matrix
- [ ] `crush/tests/forensic_report.py` — a subject for the new format in `SUBJECT_GROUPS` (+ its mapping in `crush/tests/test_forensic_coverage.py`); then `python scripts/forensic_coverage.py build`. The forensic checks themselves are added by the maintainers.

---

## Key Files at a Glance

| File | Role |
|---|---|
| `crush/formats/<name>/` | decoder packages: no Crush or Qt imports, own `status.py` and `README.md` |
| `crush/formats/abx/` | smallest decoder package example (its parser: `crush/parsers/abx_parser.py`) |
| `crush/tests/test_formats_boundary.py` | checks that no module under `crush/formats/` imports Crush outside its own package, or Qt |
| `crush/parsers/base.py` | `AbstractParser`, `ParseResult`, `ViewerType` |
| `crush/parsers/__init__.py` | parser registration (priority order) |
| `crush/core/registry.py` | `ParserRegistry` — `register`, `best`, `candidates` |
| `crush/core/vfs.py` | `VFSNode`, `VFS` ABC, `DirectoryVFS`, `ZipVFS`, `TarVFS`, `AndroidBackupVFS`, `ITunesBackupVFS`, `RawImageVFS`, `LogicalEvidenceVFS`, `UFDRVFS`, `BytesVFS` |
| `crush/core/logical_evidence.py` | EnCase L01 / FTK Imager AD1 adapter backing `LogicalEvidenceVFS` — opens a set (also AD-encrypted) with `ewfprobe`, builds the tree from its entry list, recorded hashes and times per entry |
| `crush/core/raw_image.py` | Raw disk image / EWF adapter backing `RawImageVFS` — volume tree, unallocated-gap synthesis, deleted-file recovery, EWF verify; wraps `crush/third_party/{qnxprobe,ewfprobe}` |
| `crush/core/mounted.py` | Sources built from other VFSes' trees (`_MountVFS`, `delegate()` to a node's own VFS): a ZIP folder with every iTunes backup in it opened in place; `ZipWithITunesBackupVFS` (a ZIP opened with its backup) |
| `crush/core/ufd.py` | Cellebrite UFD (INI) and UFDX (XML) parsing; `UFDVFS`/`UFDXVFS` on `_MountVFS`, each dump a ZIP folder |
| `crush/core/ufdr.py` | Cellebrite UFDR (10.x) adapter backing `UFDRVFS` — extracts + parses the embedded `pg_dump` database via `pgdumplib`, builds the device filesystem tree from `Nodes` (Type 10 derived items beside their file), resolves a node to its physical bytes in the outer ZIP; decrypts protected containers through `ufdr_crypto` |
| `crush/core/ufdr_crypto.py` | Cellebrite UFDR file-level Protection — encryption-footer parse, PBKDF2 key derivation, per-member AES-256-CBC decrypt and a seekable `DecryptingReader` |
| `crush/core/split_zip.py` | PKWARE split (segmented) ZIP sets — segment discovery, and a reassembled single-disk stream (central directory rewritten to absolute offsets) that stdlib `zipfile` can read; used by `ZipVFS`/`UFDRVFS` via their `segments=` argument |
| `crush/core/ios_keybag.py` | Apple backup KeyBag parsing + `Manifest.db`/per-file decrypt (iOS 10.2+) |
| `crush/core/android_backup_crypto.py` | Android `adb backup` master-key unwrap + payload decrypt (PBKDF2/AES-256) |
| `crush/core/passwords.py` | `PasswordRequiredError`, `WrongPasswordError` — shared contract for any password-protected source/parser |
| `crush/viewers/__init__.py` | viewer factory registration |
| `crush/core/viewer_registry.py` | `ViewerRegistry` — `register`, `get` |
| `crush/ui/viewer_factory.py` | `make_viewer()` — wires `ParseResult` to a viewer widget |
| `crush/parsers/json_parser.py` | simplest real parser example |
| `crush/parsers/leveldb_parser.py` | directory-based parser example |
| `crush/parsers/chromium_cache_parser.py` | directory-based parser recognised by content; details read on selection |
| `crush/viewers/tree_viewer.py` | generic tree viewer (good UI pattern to follow) |
