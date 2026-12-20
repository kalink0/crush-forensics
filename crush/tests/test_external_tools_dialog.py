# SPDX-License-Identifier: Apache-2.0
"""Tools → External Tools…: editing, and refusing to save a tool with a problem."""
from __future__ import annotations

from typing import Any

import pytest

from crush.core import external_tools as et
from crush.core.external_tools import ExternalTool
from crush.ui import external_tools_dialog as dlg_mod
from crush.ui.external_tools_dialog import ExternalToolsDialog, problem_text


def _warnings(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    seen: list[str] = []
    monkeypatch.setattr(
        dlg_mod.PlainMessageBox, "warning",
        staticmethod(lambda _parent, _title, text, *a, **k: seen.append(text)),
    )
    return seen


def test_add_and_edit_a_tool(qapp: Any, widgets: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    warnings = _warnings(monkeypatch)
    dialog = widgets(ExternalToolsDialog(None, []))
    dialog._add()
    dialog._name.setText("ExifTool")
    dialog._program.setText("exiftool")
    dialog._arguments.setPlainText("-json\n\n{paths}\n")
    dialog._per_path.setText("")
    dialog._accepts_both.setChecked(True)
    dialog._save()
    assert warnings == []
    assert dialog.result() == dialog.DialogCode.Accepted
    assert dialog.tools() == [
        ExternalTool(
            name="ExifTool", executable="exiftool", arguments=("-json", "{paths}"),
            accepts_files=True, accepts_folders=True,
        )
    ]


def test_arguments_in_one_line_or_one_per_line(qapp: Any, widgets: Any) -> None:
    # A program name without a separator: the preview shows the program as
    # a path, which Windows writes with backslashes.
    dialog = widgets(ExternalToolsDialog(None, [ExternalTool("T", "tool", ("{path}",))]))
    dialog._arguments.setPlainText('-t fs -i {path} -o "/cases/my case/out"')
    expected = ("-t", "fs", "-i", "{path}", "-o", "/cases/my case/out")
    assert dialog.tools()[0].arguments == expected
    dialog._arguments.setPlainText('-t\nfs\n-i\n{path}\n-o\n"/cases/my case/out"')
    assert dialog.tools()[0].arguments == expected
    assert dialog._preview.text().splitlines()[1] == (
        'tool -t fs -i [entry 1] -o "/cases/my case/out"'
    )


def test_stored_arguments_are_shown_as_one_line(qapp: Any, widgets: Any) -> None:
    tool = ExternalTool("T", "/t", ("-o", "/cases/my case", "{path}"))
    dialog = widgets(ExternalToolsDialog(None, [tool]))
    assert dialog._arguments.toPlainText() == '-o "/cases/my case" {path}'


def test_open_quote_is_not_saved_and_survives_switching_tools(
    qapp: Any, widgets: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    warnings = _warnings(monkeypatch)
    tools = [ExternalTool("A", "/a", ("{path}",)), ExternalTool("B", "/b", ("{path}",))]
    dialog = widgets(ExternalToolsDialog(None, tools))
    dialog._arguments.setPlainText('{path} -o "/cases/my case')
    assert "not closed" in dialog._problems.text()
    assert dialog._preview.text() == "—"
    dialog._list.setCurrentRow(1)
    dialog._list.setCurrentRow(0)
    assert dialog._arguments.toPlainText() == '{path} -o "/cases/my case'
    dialog._save()
    assert dialog.result() != dialog.DialogCode.Accepted
    assert "A: " in warnings[0] and "not closed" in warnings[0]


def test_tool_without_placeholder_is_not_saved_and_says_why(
    qapp: Any, widgets: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    warnings = _warnings(monkeypatch)
    dialog = widgets(ExternalToolsDialog(None, [ExternalTool("T", "/t", ("-json",))]))
    dialog._save()
    assert dialog.result() != dialog.DialogCode.Accepted
    assert len(warnings) == 1
    assert problem_text(et.NO_PLACEHOLDER) in warnings[0]


def test_duplicate_name_is_not_saved(
    qapp: Any, widgets: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    warnings = _warnings(monkeypatch)
    tools = [ExternalTool("A", "/a", ("{path}",)), ExternalTool("a", "/b", ("{path}",))]
    dialog = widgets(ExternalToolsDialog(None, tools))
    dialog._save()
    assert problem_text(et.DUPLICATE_NAME) in warnings[0]
    assert dialog._list.currentRow() == 1


def test_every_problem_code_has_its_own_text() -> None:
    codes = [
        et.NO_NAME, et.NO_PROGRAM, et.NO_TYPE, et.NO_PLACEHOLDER, et.BOTH_PLACEHOLDERS,
        et.PATHS_NOT_ALONE, et.PER_PATH_WITHOUT_PATHS, et.DUPLICATE_NAME,
        et.COLLECT_PATH_PATTERN, et.COLLECT_WITHOUT_FOLDERS,
    ]
    texts = [problem_text(code) for code in codes]
    assert all(text != code for text, code in zip(texts, codes))
    assert len(set(texts)) == len(codes)


def test_remove_and_reorder(qapp: Any, widgets: Any) -> None:
    tools = [ExternalTool(n, "/x", ("{path}",)) for n in ("A", "B", "C")]
    dialog = widgets(ExternalToolsDialog(None, tools))
    dialog._list.setCurrentRow(2)
    dialog._move(-1)
    assert [t.name for t in dialog.tools()] == ["A", "C", "B"]
    assert dialog._list.item(1).text() == "C"
    dialog._remove()
    assert [t.name for t in dialog.tools()] == ["A", "B"]


def test_load_problems_are_shown(qapp: Any, widgets: Any) -> None:
    from PySide6.QtWidgets import QLabel

    dialog = widgets(ExternalToolsDialog(None, [], ["Stored external tool 2 can't be read: x"]))
    labels = [w.text() for w in dialog.findChildren(QLabel)]
    assert any("Stored external tool 2" in text for text in labels)


def test_empty_dialog_says_how_to_start(qapp: Any, widgets: Any) -> None:
    dialog = widgets(ExternalToolsDialog(None, []))
    assert dialog._stack.currentWidget() is dialog._empty_label
    assert "Add" in dialog._empty_label.text()
    assert not dialog._remove_button.isEnabled()
    dialog._add()
    assert dialog._stack.currentWidget() is dialog._form_widget


def test_preview_shows_one_start_per_entry_with_path(qapp: Any, widgets: Any) -> None:
    tool = ExternalTool("T", "my tool", ("-r", "--in={path}"))
    dialog = widgets(ExternalToolsDialog(None, [tool]))
    lines = dialog._preview.text().splitlines()
    # The program's space is quoted; the example entries' aren't.
    assert lines[1:] == ['"my tool" -r --in=[entry 1]', '"my tool" -r --in=[entry 2]']
    assert "once per selected entry" in dialog._effect.text()


def test_preview_shows_one_start_for_all_with_paths(qapp: Any, widgets: Any) -> None:
    dialog = widgets(ExternalToolsDialog(None, [ExternalTool(
        "T", "peach", ("{paths}",), accepts_files=False, accepts_folders=True,
        per_path_argument="--add-source",
    )]))
    assert dialog._preview.text().splitlines()[1:] == [
        "peach --add-source [folder 1] --add-source [folder 2]"
    ]
    assert "once for all selected entries" in dialog._effect.text()


def test_preview_and_problems_follow_the_typing(qapp: Any, widgets: Any) -> None:
    dialog = widgets(ExternalToolsDialog(None, [ExternalTool("T", "/t", ("{path}",))]))
    assert dialog._problems.isHidden()
    dialog._arguments.setPlainText("-json")
    assert dialog._preview.text() == "—"
    assert problem_text(et.NO_PLACEHOLDER) in dialog._problems.text()
    assert not dialog._problems.isHidden()
    assert dialog._effect.isHidden()


def test_insert_buttons(qapp: Any, widgets: Any) -> None:
    dialog = widgets(ExternalToolsDialog(None, [ExternalTool("T", "/t", ("{path}",))]))
    dialog._arguments.setPlainText("--in=")
    cursor = dialog._arguments.textCursor()
    cursor.movePosition(cursor.MoveOperation.End)
    dialog._arguments.setTextCursor(cursor)
    dialog._insert_path_placeholder()
    assert dialog.tools()[0].arguments == ("--in={path}",)

    dialog._arguments.setPlainText("-r")
    cursor = dialog._arguments.textCursor()
    cursor.movePosition(cursor.MoveOperation.End)
    dialog._arguments.setTextCursor(cursor)
    dialog._insert_paths_placeholder()  # an argument of its own, never inside one
    assert dialog._arguments.toPlainText() == "-r {paths}"
    assert dialog.tools()[0].arguments == ("-r", "{paths}")


def test_duplicate_name_is_shown_while_typing(qapp: Any, widgets: Any) -> None:
    tools = [ExternalTool("A", "/a", ("{path}",)), ExternalTool("B", "/b", ("{path}",))]
    dialog = widgets(ExternalToolsDialog(None, tools))
    dialog._list.setCurrentRow(1)
    dialog._name.setText("a")
    assert problem_text(et.DUPLICATE_NAME) in dialog._problems.text()


def test_accepts_is_one_choice_of_three_by_click(qapp: Any, widgets: Any) -> None:
    from PySide6.QtCore import Qt
    from PySide6.QtTest import QTest

    dialog = widgets(ExternalToolsDialog(None, [ExternalTool("T", "/t", ("{path}",))]))
    dialog.show()
    assert dialog._accepts_files.isChecked()
    for button, expected in (
        (dialog._accepts_folders, (False, True)),
        (dialog._accepts_both, (True, True)),
        (dialog._accepts_files, (True, False)),
        (dialog._accepts_folders, (False, True)),
    ):
        QTest.mouseClick(button, Qt.MouseButton.LeftButton)
        tool = dialog.tools()[0]
        assert (tool.accepts_files, tool.accepts_folders) == expected
        assert sum(b.isChecked() for b in dialog._accepts.buttons()) == 1


def test_stored_tool_without_a_type_asks_for_one(qapp: Any, widgets: Any) -> None:
    tool = ExternalTool("T", "/t", ("{path}",), accepts_files=False, accepts_folders=False)
    dialog = widgets(ExternalToolsDialog(None, [tool]))
    assert not any(b.isChecked() for b in dialog._accepts.buttons())
    assert problem_text(et.NO_TYPE) in dialog._problems.text()
    dialog._accepts_both.setChecked(True)
    assert dialog.tools()[0].accepts_files and dialog.tools()[0].accepts_folders


def test_argument_before_each_path_can_always_be_typed(qapp: Any, widgets: Any) -> None:
    from PySide6.QtTest import QTest

    dialog = widgets(ExternalToolsDialog(None, [ExternalTool("T", "/t", ("{path}",))]))
    dialog.show()
    assert dialog._per_path.isEnabled()
    QTest.keyClicks(dialog._per_path, "--add-source")
    assert dialog.tools()[0].per_path_argument == "--add-source"
    # With {path} it does nothing, and the dialog says so.
    assert problem_text(et.PER_PATH_WITHOUT_PATHS) in dialog._problems.text()
    dialog._arguments.setPlainText("{paths}")
    assert dialog._problems.isHidden()


def test_rebuild_path_option_is_stored(qapp: Any, widgets: Any) -> None:
    dialog = widgets(ExternalToolsDialog(None, [ExternalTool("T", "/t", ("{path}",))]))
    assert not dialog._keep_path.isChecked()
    dialog._keep_path.setChecked(True)
    assert dialog.tools()[0].keep_evidence_path


def test_files_to_collect_one_pattern_per_line(qapp: Any, widgets: Any) -> None:
    tool = ExternalTool("T", "/t", ("{path}",), accepts_folders=True)
    dialog = widgets(ExternalToolsDialog(None, [tool]))
    dialog._collect.setPlainText("*.pf\n\n  *.evtx  \nNTUSER.DAT\n")
    assert dialog.tools()[0].collect == ("*.pf", "*.evtx", "NTUSER.DAT")
    assert dialog._problems.isHidden()


def test_stored_files_to_collect_are_shown(qapp: Any, widgets: Any) -> None:
    tool = ExternalTool("T", "/t", ("{path}",), accepts_folders=True, collect=("*.pf", "$MFT"))
    dialog = widgets(ExternalToolsDialog(None, [tool]))
    assert dialog._collect.toPlainText() == "*.pf\n$MFT"


def test_files_to_collect_force_the_rebuilt_path_and_keep_the_own_choice(
    qapp: Any, widgets: Any,
) -> None:
    tool = ExternalTool("T", "/t", ("{path}",), accepts_folders=True)
    dialog = widgets(ExternalToolsDialog(None, [tool]))
    assert dialog._keep_path.isEnabled() and not dialog._keep_path.isChecked()
    dialog._collect.setPlainText("*.pf")
    assert dialog._keep_path.isChecked() and not dialog._keep_path.isEnabled()
    assert "files to collect" in dialog._keep_path.toolTip()
    assert not dialog.tools()[0].keep_evidence_path  # the analyst's own choice, unchanged
    dialog._collect.setPlainText("")
    assert dialog._keep_path.isEnabled() and not dialog._keep_path.isChecked()


@pytest.mark.parametrize(
    ("accepts_folders", "patterns", "code"),
    [
        (True, "Windows/Prefetch/*.pf", et.COLLECT_PATH_PATTERN),
        (False, "*.pf", et.COLLECT_WITHOUT_FOLDERS),
    ],
)
def test_files_to_collect_problems_are_shown_and_not_saved(
    qapp: Any, widgets: Any, monkeypatch: pytest.MonkeyPatch,
    accepts_folders: bool, patterns: str, code: str,
) -> None:
    warnings = _warnings(monkeypatch)
    tool = ExternalTool("T", "/t", ("{path}",), accepts_folders=accepts_folders)
    dialog = widgets(ExternalToolsDialog(None, [tool]))
    dialog._collect.setPlainText(patterns)
    assert problem_text(code) in dialog._problems.text()
    dialog._save()
    assert dialog.result() != dialog.DialogCode.Accepted
    assert problem_text(code) in warnings[0]


# -- Export…/Import… -----------------------------------------------------------------


def _save_to(monkeypatch: pytest.MonkeyPatch, path: Any) -> None:
    monkeypatch.setattr(
        dlg_mod.QFileDialog, "getSaveFileName", staticmethod(lambda *a, **k: (str(path), ""))
    )


def _open_from(monkeypatch: pytest.MonkeyPatch, path: Any) -> None:
    monkeypatch.setattr(
        dlg_mod.QFileDialog, "getOpenFileName", staticmethod(lambda *a, **k: (str(path), ""))
    )


_THREE = [ExternalTool(n, "/x", ("{path}",)) for n in ("A", "B", "C")]


def test_export_all_and_selected(
    qapp: Any, widgets: Any, monkeypatch: pytest.MonkeyPatch, tmp_path: Any
) -> None:
    dialog = widgets(ExternalToolsDialog(None, _THREE))
    _save_to(monkeypatch, tmp_path / "all.json")
    dialog._export(selected_only=False)
    assert et.import_json((tmp_path / "all.json").read_text()) == (_THREE, [])

    dialog._list.clearSelection()
    dialog._list.item(0).setSelected(True)
    dialog._list.item(2).setSelected(True)
    _save_to(monkeypatch, tmp_path / "some.json")
    dialog._export(selected_only=True)
    assert et.import_json((tmp_path / "some.json").read_text()) == ([_THREE[0], _THREE[2]], [])


def test_a_tool_with_a_problem_can_be_exported(
    qapp: Any, widgets: Any, monkeypatch: pytest.MonkeyPatch, tmp_path: Any
) -> None:
    example = ExternalTool("Example", "", ("{path}",))  # program left for the reader
    dialog = widgets(ExternalToolsDialog(None, [example]))
    _save_to(monkeypatch, tmp_path / "x.json")
    dialog._export(selected_only=False)
    assert et.import_json((tmp_path / "x.json").read_text()) == ([example], [])


def test_import_adds_the_tools_until_save(
    qapp: Any, widgets: Any, monkeypatch: pytest.MonkeyPatch, tmp_path: Any
) -> None:
    file = tmp_path / "t.json"
    file.write_text(et.export_json([ExternalTool("D", "/d", ("-r", "{path}"))]))
    dialog = widgets(ExternalToolsDialog(None, _THREE))
    _open_from(monkeypatch, file)
    dialog._import()
    assert [t.name for t in dialog.tools()] == ["A", "B", "C", "D"]
    assert dialog._list.currentRow() == 3 and dialog._arguments.toPlainText() == "-r {path}"


@pytest.mark.parametrize(
    ("choice", "names", "c_program"),
    [(True, ["A", "B", "C"], "/new"), (False, ["A", "B", "C", "C (2)"], "/x"), (None, ["A", "B", "C"], "/x")],
)
def test_import_asks_about_a_name_the_list_has(
    qapp: Any, widgets: Any, monkeypatch: pytest.MonkeyPatch, tmp_path: Any,
    choice: bool | None, names: list[str], c_program: str,
) -> None:
    file = tmp_path / "t.json"
    file.write_text(et.export_json([ExternalTool("c", "/new", ("{path}",))]))
    dialog = widgets(ExternalToolsDialog(None, _THREE))
    asked: list[list[str]] = []
    monkeypatch.setattr(dialog, "_ask_replace", lambda clashes: asked.append(clashes) or choice)
    _open_from(monkeypatch, file)
    dialog._import()
    assert asked == [["c"]]
    got = [t.name for t in dialog.tools()]
    if choice is True:
        assert got == ["A", "B", "c"] and dialog.tools()[2].executable == "/new"
    else:
        assert [n.casefold() for n in got] == [n.casefold() for n in names]
        assert dialog.tools()[2].executable == c_program


def test_import_of_a_foreign_file_says_why(
    qapp: Any, widgets: Any, monkeypatch: pytest.MonkeyPatch, tmp_path: Any
) -> None:
    warnings = _warnings(monkeypatch)
    file = tmp_path / "t.json"
    file.write_text('{"something": "else"}')
    dialog = widgets(ExternalToolsDialog(None, _THREE))
    _open_from(monkeypatch, file)
    dialog._import()
    assert len(dialog.tools()) == 3
    assert len(warnings) == 1 and "not a Crush external tools file" in warnings[0]
