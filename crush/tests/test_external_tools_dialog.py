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


def test_argument_lines_are_kept_as_typed(qapp: Any, widgets: Any) -> None:
    dialog = widgets(ExternalToolsDialog(None, [ExternalTool("T", "/t", ("{path}",))]))
    dialog._arguments.setPlainText(" -x \n{path}")
    assert dialog.tools()[0].arguments == (" -x ", "{path}")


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
    dialog._insert_paths_placeholder()  # on its own line, never inside one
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
