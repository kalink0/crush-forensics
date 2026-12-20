# SPDX-License-Identifier: Apache-2.0
"""External tools the analyst configures, to send selected evidence to.

A tool is a program plus its arguments, stored as a list; no shell runs.
The analyst types them as one text (split_arguments: spaces separate,
"..." keeps together). Two placeholders say where the paths go; they are
filled in after the split, so a path with spaces stays one argument:

- ``{path}``: one start per selected entry; the placeholder may sit inside an
  argument (``--input={path}``) and may appear more than once.
- ``{paths}``: one start for every selected entry; the argument must be the
  placeholder alone, and it becomes one argument per path (each preceded by
  the tool's *per_path_argument* when one is set, e.g. ``--add-source``).

A tool may name files to collect: fnmatch patterns (``*.pf``, ``SYSTEM``)
matched against an entry's name only, ignoring case (collect_matches). A
selected folder then goes to the tool as a copy of only the files under it
whose name matches, under their path from the evidence.

Crush starts the tool and doesn't wait for it or read its result. No Qt here:
the definitions are stored as JSON by the UI (crush/ui/external_tools_dialog.py)
and launched by crush/ui/main_window.py.
"""
from __future__ import annotations

import fnmatch
import json
import os
import shutil
import subprocess
import sys
from collections.abc import Sequence
from dataclasses import asdict, dataclass, field
from pathlib import Path

PATH_PLACEHOLDER = "{path}"
PATHS_PLACEHOLDER = "{paths}"

SETTINGS_KEY = "external_tools"


@dataclass(frozen=True)
class ExternalTool:
    """One configured tool."""

    name: str
    executable: str
    arguments: tuple[str, ...] = field(default_factory=tuple)
    accepts_files: bool = True
    accepts_folders: bool = False
    per_path_argument: str = ""
    always_copy: bool = False
    # Copies go under their path from the root of their source (the folders
    # above them rebuilt), for programs that find files by their path.
    keep_evidence_path: bool = False
    # Name patterns: a selected folder goes as a copy of only the files
    # under it whose name matches one (collect_matches); empty = the whole
    # folder. Files selected directly are not filtered.
    collect: tuple[str, ...] = field(default_factory=tuple)

    @property
    def one_start_per_entry(self) -> bool:
        """True for ``{path}`` (a start per entry), False for ``{paths}``."""
        return not any(arg == PATHS_PLACEHOLDER for arg in self.arguments)

    def accepts(self, *, has_files: bool, has_folders: bool) -> bool:
        """Whether a selection with files and/or folders can go to this tool;
        a mixed selection only to a tool that takes both."""
        if not has_files and not has_folders:
            return False
        return (self.accepts_files or not has_files) and (
            self.accepts_folders or not has_folders
        )

    @property
    def rebuilds_evidence_path(self) -> bool:
        """Copies go under their path from the evidence: when the analyst
        asks for it, and always with files to collect -- same-named files
        from different folders (config/SYSTEM, RegBack/SYSTEM) would clash
        otherwise, and the tool couldn't tell them apart."""
        return self.keep_evidence_path or bool(self.collect)


def collect_matches(name: str, pattern: str) -> bool:
    """*name* (an entry's name as stored in the evidence) matches the
    fnmatch *pattern* (``*``, ``?``, ``[...]``), ignoring case on every
    platform: names on NTFS/FAT evidence vary in case, and a same-named
    file too many is better than one missed."""
    return fnmatch.fnmatchcase(name.casefold(), pattern.casefold())


def matching_patterns(name: str, patterns: Sequence[str]) -> list[str]:
    """The *patterns* that *name* matches (collect_matches), in their order."""
    return [p for p in patterns if collect_matches(name, p)]


# Why a tool can't be saved; the UI words them.
NO_NAME = "no_name"
NO_PROGRAM = "no_program"
NO_TYPE = "no_type"
NO_PLACEHOLDER = "no_placeholder"
BOTH_PLACEHOLDERS = "both_placeholders"
PATHS_NOT_ALONE = "paths_not_alone"
PER_PATH_WITHOUT_PATHS = "per_path_without_paths"
DUPLICATE_NAME = "duplicate_name"
# A pattern is matched against a name only, so one holding a path separator
# would match nothing.
COLLECT_PATH_PATTERN = "collect_path_pattern"
# Patterns apply to folders only, so a tool that takes no folders never
# uses them.
COLLECT_WITHOUT_FOLDERS = "collect_without_folders"


def validate(tool: ExternalTool) -> list[str]:
    """Why *tool* can't be saved (the codes above); empty when it can."""
    problems: list[str] = []
    if not tool.name.strip():
        problems.append(NO_NAME)
    if not tool.executable.strip():
        problems.append(NO_PROGRAM)
    if not tool.accepts_files and not tool.accepts_folders:
        problems.append(NO_TYPE)
    has_path = any(PATH_PLACEHOLDER in arg for arg in tool.arguments)
    has_paths = any(PATHS_PLACEHOLDER in arg for arg in tool.arguments)
    if not has_path and not has_paths:
        problems.append(NO_PLACEHOLDER)
    elif has_path and has_paths:
        problems.append(BOTH_PLACEHOLDERS)
    if any(PATHS_PLACEHOLDER in arg and arg != PATHS_PLACEHOLDER for arg in tool.arguments):
        problems.append(PATHS_NOT_ALONE)
    if tool.per_path_argument and not has_paths:
        problems.append(PER_PATH_WITHOUT_PATHS)
    if any("/" in p or "\\" in p for p in tool.collect):
        problems.append(COLLECT_PATH_PATTERN)
    if tool.collect and not tool.accepts_folders:
        problems.append(COLLECT_WITHOUT_FOLDERS)
    return problems


def validate_all(tools: Sequence[ExternalTool]) -> list[tuple[int, str]]:
    """validate() for every tool as (index, code), plus DUPLICATE_NAME for a
    name used before (the menu shows tools by name)."""
    problems: list[tuple[int, str]] = []
    seen: set[str] = set()
    for index, tool in enumerate(tools):
        problems.extend((index, code) for code in validate(tool))
        key = tool.name.strip().casefold()
        if key and key in seen:
            problems.append((index, DUPLICATE_NAME))
        seen.add(key)
    return problems


def split_arguments(text: str) -> tuple[list[str], bool]:
    """The arguments typed in *text*, and whether a quote was left open.

    Spaces, tabs and line breaks separate arguments; "..." keeps spaces
    together (the quotes themselves are dropped, "" is an empty argument).
    A backslash is an ordinary character, so Windows paths work as typed,
    on every platform. An open quote runs to the end of the text."""
    args: list[str] = []
    current: list[str] = []
    in_token = False
    quoted = False
    for char in text:
        if char == '"':
            quoted = not quoted
            in_token = True
        elif char.isspace() and not quoted:
            if in_token:
                args.append("".join(current))
                current = []
                in_token = False
        else:
            current.append(char)
            in_token = True
    if in_token:
        args.append("".join(current))
    return args, quoted


def join_arguments(arguments: Sequence[str]) -> str:
    """*arguments* as one line split_arguments reads back the same: an
    argument that is empty or holds whitespace in quotes."""
    return " ".join(
        f'"{arg}"' if arg == "" or any(c.isspace() for c in arg) else arg
        for arg in arguments
    )


def _tool_dict(tool: ExternalTool) -> dict[str, object]:
    return {**asdict(tool), "arguments": list(tool.arguments), "collect": list(tool.collect)}


def to_json(tools: Sequence[ExternalTool]) -> str:
    return json.dumps([_tool_dict(tool) for tool in tools], ensure_ascii=False)


def from_json(text: str) -> tuple[list[ExternalTool], list[tuple[int, str]]]:
    """The tools stored in *text*, and (entry number, reason) for every entry
    that couldn't be read -- entry 0 when the whole text can't be -- so
    nothing is dropped without one. Empty text = no tools."""
    if not text.strip():
        return [], []
    try:
        raw = json.loads(text)
    except ValueError as exc:
        return [], [(0, str(exc))]
    if not isinstance(raw, list):
        return [], [(0, "not a list")]
    return _tools_from_list(raw)


# A file of tools to pass on (Export…/Import… in the dialog): the stored
# list, marked so a file of something else isn't read as one.
FILE_FORMAT = "crush-external-tools"
FILE_VERSION = 1


def export_json(tools: Sequence[ExternalTool]) -> str:
    """*tools* as the text of a tools file."""
    return json.dumps(
        {
            "format": FILE_FORMAT,
            "version": FILE_VERSION,
            "tools": [_tool_dict(tool) for tool in tools],
        },
        ensure_ascii=False,
        indent=2,
    ) + "\n"


def import_json(text: str) -> tuple[list[ExternalTool], list[tuple[int, str]]]:
    """The tools in a tools file's *text*, and (entry number, reason) for
    every entry that couldn't be read -- entry 0 when the file isn't a tools
    file this Crush reads at all."""
    try:
        raw = json.loads(text)
    except ValueError as exc:
        return [], [(0, str(exc))]
    if not isinstance(raw, dict) or raw.get("format") != FILE_FORMAT:
        return [], [(0, "not a Crush external tools file")]
    version = raw.get("version")
    if not isinstance(version, int) or version > FILE_VERSION:
        return [], [(0, f"version {version!r}; this Crush reads version {FILE_VERSION}")]
    tools = raw.get("tools")
    if not isinstance(tools, list):
        return [], [(0, "no list of tools")]
    return _tools_from_list(tools)


def _tools_from_list(raw: list[object]) -> tuple[list[ExternalTool], list[tuple[int, str]]]:
    tools: list[ExternalTool] = []
    problems: list[tuple[int, str]] = []
    for index, item in enumerate(raw, 1):
        try:
            if not isinstance(item, dict):
                raise TypeError("not an object")
            arguments = item.get("arguments", [])
            if not isinstance(arguments, list) or not all(isinstance(a, str) for a in arguments):
                raise TypeError("arguments are not a list of text")
            collect = item.get("collect", [])
            if not isinstance(collect, list) or not all(isinstance(p, str) for p in collect):
                raise TypeError("collect is not a list of text")
            tool = ExternalTool(
                name=_text(item, "name"),
                executable=_text(item, "executable"),
                arguments=tuple(arguments),
                accepts_files=_flag(item, "accepts_files", True),
                accepts_folders=_flag(item, "accepts_folders", False),
                per_path_argument=_text(item, "per_path_argument", ""),
                always_copy=_flag(item, "always_copy", False),
                keep_evidence_path=_flag(item, "keep_evidence_path", False),
                # As the dialog reads its lines: spaces around a pattern
                # dropped (a hand-written "SYSTEM " would match no file),
                # a blank pattern dropped (it names no file).
                collect=tuple(p.strip() for p in collect if p.strip()),
            )
        except (TypeError, KeyError) as exc:
            problems.append((index, str(exc)))
            continue
        tools.append(tool)
    return tools, problems


def _text(item: dict[str, object], key: str, default: str | None = None) -> str:
    value = item.get(key, default)
    if not isinstance(value, str):
        raise TypeError(f"{key} is not text")
    return value


def _flag(item: dict[str, object], key: str, default: bool) -> bool:
    value = item.get(key, default)
    if not isinstance(value, bool):
        raise TypeError(f"{key} is not true/false")
    return value


def resolve_executable(executable: str) -> Path:
    """The program to start: a path as given, or a bare name looked up on
    PATH. A macOS app bundle (a folder ending in .app) counts as a program.

    Raises FileNotFoundError with the reason when there is none."""
    text = executable.strip()
    path = Path(text).expanduser()
    if path.is_absolute() or os.sep in text or (os.altsep and os.altsep in text):
        if _is_app_bundle(path) or path.is_file():
            return path
        raise FileNotFoundError(f"The program does not exist: {path}")
    found = shutil.which(text)
    if found is None:
        raise FileNotFoundError(f"The program was not found on PATH: {text}")
    return Path(found)


def _is_app_bundle(path: Path) -> bool:
    return sys.platform == "darwin" and path.suffix.lower() == ".app" and path.is_dir()


def build_commands(
    tool: ExternalTool, program: Path, paths: Sequence[Path]
) -> list[list[str]]:
    """The command line(s) that start *tool* for *paths*, in their order:
    one per path with ``{path}``, one for all with ``{paths}``."""
    if tool.one_start_per_entry:
        groups = [[p] for p in paths]
    else:
        groups = [list(paths)]
    commands: list[list[str]] = []
    for group in groups:
        args: list[str] = []
        for arg in tool.arguments:
            if arg == PATHS_PLACEHOLDER:
                for p in group:
                    if tool.per_path_argument:
                        args.append(tool.per_path_argument)
                    args.append(str(p))
            elif PATH_PLACEHOLDER in arg:
                args.append(arg.replace(PATH_PLACEHOLDER, str(group[0])))
            else:
                args.append(arg)
        if _is_app_bundle(program):
            # -n: a new instance, so the arguments reach it even when the
            # app is already running (open drops --args otherwise).
            commands.append(["open", "-n", "-a", str(program), "--args", *args])
        else:
            commands.append([str(program), *args])
    return commands


def program_environment() -> dict[str, str] | None:
    """The environment for a program that isn't Crush's own (the analyst's
    tool, the chosen or default app); None = Crush's own unchanged.

    On Linux the AppImage's library path is left out: the program would
    load Crush's bundled libraries instead of its own, and fail."""
    if not sys.platform.startswith("linux"):
        return None
    return {k: v for k, v in os.environ.items() if k not in ("LD_LIBRARY_PATH", "LD_PRELOAD")}


def launch(command: Sequence[str], output: Path | None = None) -> subprocess.Popen[bytes]:
    """Start *command*, a program that isn't Crush's own, without waiting
    for it; the process.

    With *output*, everything the program prints (stdout and stderr) is
    written to that file, and it reads no input (a prompt would wait
    unseen). A file, not a pipe: the program keeps running and writing
    when Crush closes."""
    if output is None:
        return subprocess.Popen(list(command), env=program_environment(), close_fds=True)
    with output.open("wb") as sink:
        return subprocess.Popen(
            list(command), env=program_environment(), close_fds=True,
            stdin=subprocess.DEVNULL, stdout=sink, stderr=subprocess.STDOUT,
        )
