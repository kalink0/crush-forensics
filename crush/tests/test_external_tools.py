# SPDX-License-Identifier: Apache-2.0
"""Tests for the analyst-configured external tools (crush/core/external_tools.py)."""
from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

from crush.core import external_tools as et
from crush.core.external_tools import ExternalTool


def _tool(**kw: object) -> ExternalTool:
    base: dict[str, object] = {
        "name": "T", "executable": "/bin/t", "arguments": ("{path}",),
    }
    base.update(kw)
    return ExternalTool(**base)  # type: ignore[arg-type]


# -- validation -------------------------------------------------------------

def test_valid_tool_has_no_problems() -> None:
    assert et.validate(_tool()) == []
    assert et.validate(_tool(arguments=("--in={path}", "-o", "/out"))) == []
    assert et.validate(_tool(arguments=("-x", "{paths}"), per_path_argument="--add")) == []


def test_missing_placeholder_is_refused() -> None:
    assert et.validate(_tool(arguments=("-json",))) == [et.NO_PLACEHOLDER]


def test_both_placeholders_are_refused() -> None:
    assert et.validate(_tool(arguments=("{path}", "{paths}"))) == [et.BOTH_PLACEHOLDERS]


def test_paths_inside_an_argument_is_refused() -> None:
    assert et.validate(_tool(arguments=("--in={paths}",))) == [et.PATHS_NOT_ALONE]


def test_per_path_argument_without_paths_is_refused() -> None:
    assert et.validate(_tool(per_path_argument="--add")) == [et.PER_PATH_WITHOUT_PATHS]


def test_name_program_and_type_are_required() -> None:
    problems = et.validate(
        _tool(name=" ", executable="", accepts_files=False, accepts_folders=False)
    )
    assert problems == [et.NO_NAME, et.NO_PROGRAM, et.NO_TYPE]


def test_duplicate_names_are_refused_case_insensitive() -> None:
    problems = et.validate_all([_tool(name="ExifTool"), _tool(name="exiftool")])
    assert problems == [(1, et.DUPLICATE_NAME)]


@pytest.mark.parametrize("pattern", ["Windows/Prefetch/*.pf", "config\\SYSTEM"])
def test_a_collect_pattern_with_a_path_is_refused(pattern: str) -> None:
    tool = _tool(accepts_folders=True, collect=("*.evtx", pattern))
    assert et.validate(tool) == [et.COLLECT_PATH_PATTERN]


def test_collect_patterns_need_a_tool_that_takes_folders() -> None:
    assert et.validate(_tool(collect=("*.pf",))) == [et.COLLECT_WITHOUT_FOLDERS]
    assert et.validate(_tool(accepts_folders=True, collect=("*.pf",))) == []


# -- files to collect -------------------------------------------------------

@pytest.mark.parametrize(
    ("name", "pattern", "expected"),
    [
        ("ntuser.dat", "NTUSER.DAT", True),
        ("SYSTEM", "system", True),
        ("CMD.EXE-1A2B3C4D.pf", "*.PF", True),
        ("$MFT", "$MFT", True),
        ("$MFTMirr", "$MFT", False),
        ("SYSTEM.LOG1", "SYSTEM", False),
        ("SYSTEM (2)", "SYSTEM", False),  # a number Crush added is part of the name
        ("a.evtx", "?.evtx", True),
        ("ab.evtx", "?.evtx", False),
        ("SAM", "[ST]AM", True),
        ("RAM", "[ST]AM", False),
    ],
)
def test_collect_matches_names_ignoring_case(name: str, pattern: str, expected: bool) -> None:
    assert et.collect_matches(name, pattern) is expected


def test_matching_patterns_names_every_pattern_that_matches() -> None:
    assert et.matching_patterns("Security.evtx", ["*.pf", "*.EVTX", "Sec*"]) == ["*.EVTX", "Sec*"]


def test_collect_always_rebuilds_the_path() -> None:
    assert not _tool().rebuilds_evidence_path
    assert _tool(keep_evidence_path=True).rebuilds_evidence_path
    assert _tool(accepts_folders=True, collect=("*.pf",)).rebuilds_evidence_path


# -- selection matching -----------------------------------------------------

@pytest.mark.parametrize(
    ("files", "folders", "has_files", "has_folders", "expected"),
    [
        (True, False, True, False, True),
        (True, False, False, True, False),
        (True, False, True, True, False),
        (False, True, False, True, True),
        (True, True, True, True, True),
        (True, True, False, False, False),
    ],
)
def test_accepts(
    files: bool, folders: bool, has_files: bool, has_folders: bool, expected: bool
) -> None:
    tool = _tool(accepts_files=files, accepts_folders=folders)
    assert tool.accepts(has_files=has_files, has_folders=has_folders) is expected


# -- command lines ------------------------------------------------------------

def test_path_gives_one_start_per_entry_in_order(tmp_path: Path) -> None:
    tool = _tool(arguments=("-json", "{path}"))
    a, b = tmp_path / "a", tmp_path / "b"
    assert et.build_commands(tool, Path("/bin/t"), [a, b]) == [
        [str(Path("/bin/t")), "-json", str(a)],
        [str(Path("/bin/t")), "-json", str(b)],
    ]


def test_path_inside_argument_and_repeated(tmp_path: Path) -> None:
    tool = _tool(arguments=("--in={path}", "{path}"))
    a = tmp_path / "a"
    cmd = et.build_commands(tool, Path("/bin/t"), [a])[0]
    assert cmd[1:] == [f"--in={a}", str(a)]


def test_paths_gives_one_start_with_every_path(tmp_path: Path) -> None:
    tool = _tool(arguments=("scan", "{paths}", "-r"))
    a, b, c = (tmp_path / n for n in "abc")
    assert et.build_commands(tool, Path("/bin/t"), [a, b, c]) == [
        [str(Path("/bin/t")), "scan", str(a), str(b), str(c), "-r"],
    ]


def test_paths_with_argument_before_each_path(tmp_path: Path) -> None:
    tool = _tool(arguments=("{paths}",), per_path_argument="--add-source")
    a, b = tmp_path / "a", tmp_path / "b"
    cmd = et.build_commands(tool, Path("/bin/t"), [a, b])[0]
    assert cmd[1:] == ["--add-source", str(a), "--add-source", str(b)]


def test_paths_with_spaces_and_braces_stay_one_argument(tmp_path: Path) -> None:
    tool = _tool(arguments=("{x}", "{path}"))
    odd = tmp_path / "my file {1}.db"
    cmd = et.build_commands(tool, Path("/bin/t"), [odd])[0]
    assert cmd[1:] == ["{x}", str(odd)]


@pytest.mark.skipif(sys.platform != "darwin", reason="app bundles are macOS only")
def test_app_bundle_starts_via_open(tmp_path: Path) -> None:
    app = tmp_path / "Viewer.app"
    app.mkdir()
    cmd = et.build_commands(_tool(), app, [tmp_path / "a"])[0]
    assert cmd[:5] == ["open", "-n", "-a", str(app), "--args"]


# -- program lookup -------------------------------------------------------------

def test_resolve_existing_path(tmp_path: Path) -> None:
    exe = tmp_path / "tool"
    exe.write_bytes(b"")
    assert et.resolve_executable(str(exe)) == exe


def test_resolve_missing_path_raises_with_reason(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError, match="does not exist"):
        et.resolve_executable(str(tmp_path / "missing"))


def test_resolve_bare_name_on_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    exe = tmp_path / ("mytool.exe" if sys.platform == "win32" else "mytool")
    exe.write_bytes(b"")
    exe.chmod(0o755)
    monkeypatch.setenv("PATH", str(tmp_path))
    assert et.resolve_executable("mytool").resolve() == exe.resolve()


def test_resolve_bare_name_not_on_path(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("PATH", str(tmp_path))
    with pytest.raises(FileNotFoundError, match="not found on PATH"):
        et.resolve_executable("no-such-tool-xyz")


# -- storage ------------------------------------------------------------------

def test_json_round_trip() -> None:
    tools = [
        _tool(name="ExifTool", arguments=("-json", "{paths}"), accepts_folders=True),
        _tool(name="Peach", arguments=("{paths}",), per_path_argument="--add-source",
              always_copy=True, keep_evidence_path=True),
        _tool(name="Corrobora", accepts_folders=True, collect=("*.pf", "SYSTEM", "$MFT")),
    ]
    loaded, problems = et.from_json(et.to_json(tools))
    assert problems == []
    assert loaded == tools
    loaded, problems = et.import_json(et.export_json(tools))
    assert problems == [] and loaded == tools


def test_a_missing_collect_key_is_no_patterns() -> None:
    tools, problems = et.from_json('[{"name": "A", "executable": "/a", "arguments": ["{path}"]}]')
    assert problems == [] and tools[0].collect == ()


def test_collect_patterns_are_read_as_the_dialog_reads_its_lines() -> None:
    text = ('[{"name": "A", "executable": "/a", "arguments": ["{path}"], '
            '"collect": ["*.pf", "", "  ", "SYSTEM ", " $MFT"]}]')
    tools, problems = et.from_json(text)
    assert problems == [] and tools[0].collect == ("*.pf", "SYSTEM", "$MFT")


@pytest.mark.parametrize("collect", ['"*.pf"', '["*.pf", 3]', "{}"])
def test_collect_that_isnt_a_list_of_text_is_an_entry_problem(collect: str) -> None:
    text = (f'[{{"name": "A", "executable": "/a", "arguments": ["{{path}}"], '
            f'"collect": {collect}}}]')
    tools, problems = et.from_json(text)
    assert tools == [] and problems == [(1, "collect is not a list of text")]


def test_empty_settings_are_no_tools() -> None:
    assert et.from_json("") == ([], [])


def test_unreadable_settings_say_why() -> None:
    tools, problems = et.from_json("{not json")
    assert tools == [] and len(problems) == 1 and problems[0][0] == 0


def test_unreadable_entry_is_reported_and_the_rest_kept() -> None:
    text = '[{"name": "A", "executable": "/a", "arguments": ["{path}"]}, ' \
           '{"name": "B", "executable": 5}]'
    tools, problems = et.from_json(text)
    assert [t.name for t in tools] == ["A"]
    assert len(problems) == 1 and problems[0][0] == 2


# -- launch ---------------------------------------------------------------------

def test_launch_leaves_out_appimage_library_path(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict[str, object] = {}

    class _P:
        pid = 42

    def fake_popen(cmd: list[str], **kw: object) -> _P:
        seen["cmd"] = cmd
        seen["env"] = kw.get("env")
        return _P()

    monkeypatch.setattr(et.subprocess, "Popen", fake_popen)
    monkeypatch.setenv("LD_LIBRARY_PATH", "/tmp/.mount_crush/lib")
    assert et.launch(["/bin/t", "x"]).pid == 42
    assert seen["cmd"] == ["/bin/t", "x"]
    if sys.platform.startswith("linux"):
        env = seen["env"]
        assert isinstance(env, dict)
        assert "LD_LIBRARY_PATH" not in env
        assert env.get("PATH") == os.environ.get("PATH")


# -- typed arguments ------------------------------------------------------------

@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("-t fs -i {path} -o /cases/out", ["-t", "fs", "-i", "{path}", "-o", "/cases/out"]),
        ("-t\nfs\n-i\n{path}", ["-t", "fs", "-i", "{path}"]),  # one per line still works
        ('-o "/cases/my case/out"', ["-o", "/cases/my case/out"]),
        ('--out="/a b"', ["--out=/a b"]),  # quoted part joins its argument
        ('-x "" -y', ["-x", "", "-y"]),  # "" is an empty argument
        (r"-o C:\Cases\out", ["-o", r"C:\Cases\out"]),  # backslash as typed
        ("  -a \t  -b  \n", ["-a", "-b"]),
        ("", []),
    ],
)
def test_split_arguments(text: str, expected: list[str]) -> None:
    assert et.split_arguments(text) == (expected, False)


def test_split_arguments_reports_an_open_quote() -> None:
    assert et.split_arguments('-o "/cases/my case') == (["-o", "/cases/my case"], True)


def test_join_arguments_reads_back_the_same() -> None:
    args = ["-t", "fs", "/cases/my case/out", "", r"C:\Program Files\x", "{path}"]
    text = et.join_arguments(args)
    assert text == r'-t fs "/cases/my case/out" "" "C:\Program Files\x" {path}'
    assert et.split_arguments(text) == (args, False)


def test_launch_writes_everything_printed_to_the_output_file(tmp_path: Path) -> None:
    import sys as _sys

    output = tmp_path / "out.txt"
    script = "import sys; print('to stdout'); print('to stderr', file=sys.stderr); sys.exit(3)"
    process = et.launch([_sys.executable, "-c", script], output)
    assert process.wait(timeout=30) == 3
    text = output.read_text()
    assert "to stdout" in text and "to stderr" in text


# -- tools files (Export…/Import…) ------------------------------------------------

def test_tools_file_round_trip() -> None:
    tools = [_tool(name="A", keep_evidence_path=True), _tool(name="B", executable="")]
    assert et.import_json(et.export_json(tools)) == (tools, [])


@pytest.mark.parametrize(
    "text",
    ["[]", '{"tools": []}', '{"format": "something-else", "version": 1, "tools": []}', "{bad"],
)
def test_a_file_that_isnt_a_tools_file_says_so(text: str) -> None:
    tools, problems = et.import_json(text)
    assert tools == [] and len(problems) == 1 and problems[0][0] == 0


def test_a_newer_tools_file_says_which_version() -> None:
    text = '{"format": "crush-external-tools", "version": 99, "tools": []}'
    tools, problems = et.import_json(text)
    assert tools == [] and "99" in problems[0][1]


def test_the_example_files_in_the_repo_import_and_only_need_a_program() -> None:
    folder = Path(__file__).resolve().parents[2] / "examples" / "external-tools"
    files = sorted(folder.glob("*.crush-tools.json"))
    assert files
    for file in files:
        tools, problems = et.import_json(file.read_text(encoding="utf-8"))
        assert tools and problems == [], file.name
        for tool in tools:
            assert et.validate(tool) == [et.NO_PROGRAM], (file.name, tool.name)
