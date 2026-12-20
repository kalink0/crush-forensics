# SPDX-License-Identifier: Apache-2.0
"""Tools → External Tools…: the analyst's own tools that selected entries
can be sent to (crush.core.external_tools). While a tool is edited, the
dialog shows the command line it would start and what is still missing;
a tool can't be saved while it has a problem."""
from __future__ import annotations

import dataclasses
from collections.abc import Sequence
from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtGui import QFontDatabase
from PySide6.QtWidgets import (
    QCheckBox,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFormLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QAbstractItemView,
    QListWidget,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QRadioButton,
    QButtonGroup,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from crush.core import external_tools as et
from crush.core.external_tools import ExternalTool
from crush.ui.i18n import translate
from crush.ui.plain_text import PlainMessageBox


def problem_text(code: str) -> str:
    """The analyst-facing reason for a crush.core.external_tools code."""
    texts = {
        et.NO_NAME: translate("ExternalToolsDialog", "The tool needs a name."),
        et.NO_PROGRAM: translate("ExternalToolsDialog", "The tool needs a program to start."),
        et.NO_TYPE: translate(
            "ExternalToolsDialog", "The tool has to accept files, folders or both."
        ),
        et.NO_PLACEHOLDER: translate(
            "ExternalToolsDialog",
            "The arguments need {path} or {paths}, so the tool gets the selected entries.",
        ),
        et.BOTH_PLACEHOLDERS: translate(
            "ExternalToolsDialog", "Use either {path} or {paths} in the arguments, not both."
        ),
        et.PATHS_NOT_ALONE: translate(
            "ExternalToolsDialog", "{paths} has to stand alone, with a space before and after it."
        ),
        et.PER_PATH_WITHOUT_PATHS: translate(
            "ExternalToolsDialog", "An argument before each path is only used with {paths}."
        ),
        et.DUPLICATE_NAME: translate("ExternalToolsDialog", "Another tool has the same name."),
        et.COLLECT_PATH_PATTERN: translate(
            "ExternalToolsDialog",
            "Files to collect are matched against file names only; "
            "remove the / or \\ from the patterns.",
        ),
        et.COLLECT_WITHOUT_FOLDERS: translate(
            "ExternalToolsDialog",
            "Files to collect apply to folders only; let the tool accept folders "
            "or remove the patterns.",
        ),
    }
    return texts.get(code, code)


def _open_quote_text() -> str:
    return translate(
        "ExternalToolsDialog", 'A quote (") in the arguments is not closed.'
    )


def load_problem_text(index: int, reason: str) -> str:
    """The analyst-facing text for a crush.core.external_tools.from_json
    problem (entry 0 = the whole setting)."""
    if index == 0:
        return translate(
            "ExternalToolsDialog", "The stored external tools can't be read: {reason}"
        ).format(reason=reason)
    return translate(
        "ExternalToolsDialog", "Stored external tool {number} can't be read: {reason}"
    ).format(number=index, reason=reason)


def _shown_argument(arg: str, examples: Sequence[str] = ()) -> str:
    """An argument as the preview shows it: in quotes when it is empty or
    holds whitespace, so where one argument ends stays visible -- except
    the example entries standing in for real paths."""
    own = arg
    for example in examples:
        own = own.replace(example, "")
    if arg == "" or any(c.isspace() for c in own):
        return f'"{arg}"'
    return arg


class ExternalToolsDialog(QDialog):
    """Edit *tools*; tools() has the result once accepted. *load_problems*
    (from from_json, already worded) are shown at the top: those entries
    aren't in the list and are replaced when the dialog is saved."""

    def __init__(
        self,
        parent: QWidget | None,
        tools: Sequence[ExternalTool],
        load_problems: Sequence[str] = (),
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle(translate("ExternalToolsDialog", "External Tools"))
        self.resize(860, 560)
        self._tools: list[ExternalTool] = list(tools)
        # The arguments as typed, per tool: kept as text so an open quote
        # isn't lost when another tool is shown.
        self._texts: list[str] = [et.join_arguments(t.arguments) for t in self._tools]
        self._loading = False

        layout = QVBoxLayout(self)
        if load_problems:
            warning = QLabel("\n".join(load_problems))
            warning.setTextFormat(Qt.TextFormat.PlainText)
            warning.setWordWrap(True)
            layout.addWidget(warning)

        body = QHBoxLayout()
        layout.addLayout(body, 1)

        left = QVBoxLayout()
        self._list = QListWidget()
        left.addWidget(self._list, 1)
        buttons = QHBoxLayout()
        self._add_button = QPushButton(translate("ExternalToolsDialog", "Add"))
        self._remove_button = QPushButton(translate("ExternalToolsDialog", "Remove"))
        self._up_button = QPushButton(translate("ExternalToolsDialog", "Up"))
        self._down_button = QPushButton(translate("ExternalToolsDialog", "Down"))
        for button in (self._add_button, self._remove_button, self._up_button, self._down_button):
            buttons.addWidget(button)
        left.addLayout(buttons)
        # Several tools can be selected, for Export Selected…; the form
        # shows the current one.
        self._list.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        files = QHBoxLayout()
        self._import_button = QPushButton(translate("ExternalToolsDialog", "Import…"))
        self._export_all_button = QPushButton(translate("ExternalToolsDialog", "Export All…"))
        self._export_selected_button = QPushButton(
            translate("ExternalToolsDialog", "Export Selected…")
        )
        for button in (self._import_button, self._export_all_button, self._export_selected_button):
            files.addWidget(button)
        left.addLayout(files)
        body.addLayout(left, 1)

        # The form, or -- with no tool yet -- a line saying how to start.
        self._stack = QStackedWidget()
        self._empty_label = QLabel(
            translate(
                "ExternalToolsDialog",
                "No external tools yet. Click Add to set up a program that selected "
                "files and folders can be sent to.",
            )
        )
        self._empty_label.setTextFormat(Qt.TextFormat.PlainText)
        self._empty_label.setWordWrap(True)
        self._empty_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._stack.addWidget(self._empty_label)
        self._form_widget = QWidget()
        self._stack.addWidget(self._form_widget)
        body.addWidget(self._stack, 2)

        form = QFormLayout(self._form_widget)
        self._name = QLineEdit()
        form.addRow(translate("ExternalToolsDialog", "Name:"), self._name)

        program_row = QHBoxLayout()
        self._program = QLineEdit()
        self._program.setPlaceholderText(
            translate("ExternalToolsDialog", "Full path, or a program name on PATH")
        )
        self._browse = QPushButton(translate("ExternalToolsDialog", "Browse…"))
        program_row.addWidget(self._program, 1)
        program_row.addWidget(self._browse)
        form.addRow(translate("ExternalToolsDialog", "Program:"), program_row)

        # Files, folders or both: one choice of three, so "neither" can't be
        # chosen.
        types = QHBoxLayout()
        self._accepts_files = QRadioButton(translate("ExternalToolsDialog", "Files"))
        self._accepts_folders = QRadioButton(translate("ExternalToolsDialog", "Folders"))
        self._accepts_both = QRadioButton(translate("ExternalToolsDialog", "Files and folders"))
        self._accepts = QButtonGroup(self)
        for button in (self._accepts_files, self._accepts_folders, self._accepts_both):
            self._accepts.addButton(button)
            types.addWidget(button)
        types.addStretch(1)
        form.addRow(translate("ExternalToolsDialog", "Accepts:"), types)

        self._arguments = QPlainTextEdit()
        self._arguments.setTabChangesFocus(True)
        self._arguments.setPlaceholderText(
            translate(
                "ExternalToolsDialog",
                'e.g. -t fs -i {path} -o "/cases/my case/out" (spaces separate arguments, '
                '"..." keeps them together)',
            )
        )
        form.addRow(translate("ExternalToolsDialog", "Arguments:"), self._arguments)

        insert_row = QHBoxLayout()
        self._insert_path = QPushButton(translate("ExternalToolsDialog", "Insert {path}"))
        self._insert_path.setToolTip(
            translate("ExternalToolsDialog", "Starts the program once per selected entry")
        )
        self._insert_paths = QPushButton(translate("ExternalToolsDialog", "Insert {paths}"))
        self._insert_paths.setToolTip(
            translate(
                "ExternalToolsDialog",
                "Starts the program once for all selected entries, one argument per path",
            )
        )
        insert_row.addWidget(self._insert_path)
        insert_row.addWidget(self._insert_paths)
        insert_row.addStretch(1)
        form.addRow("", insert_row)
        self._effect = QLabel()
        self._effect.setTextFormat(Qt.TextFormat.PlainText)
        self._effect.setWordWrap(True)
        form.addRow("", self._effect)

        self._per_path = QLineEdit()
        self._per_path.setPlaceholderText(translate("ExternalToolsDialog", "e.g. --add-source"))
        form.addRow(
            translate("ExternalToolsDialog", "Argument before each path:"), self._per_path
        )

        self._preview = QLabel()
        self._preview.setTextFormat(Qt.TextFormat.PlainText)
        self._preview.setWordWrap(True)
        self._preview.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self._preview.setFont(QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont))
        form.addRow(translate("ExternalToolsDialog", "Starts:"), self._preview)

        self._problems = QLabel()
        self._problems.setTextFormat(Qt.TextFormat.PlainText)
        self._problems.setWordWrap(True)
        # Bold, not a colour: it has to read in every theme.
        bold = self._problems.font()
        bold.setBold(True)
        self._problems.setFont(bold)
        form.addRow("", self._problems)

        self._always_copy = QCheckBox(
            translate("ExternalToolsDialog", "Always work on a copy")
        )
        self._always_copy.setToolTip(
            translate(
                "ExternalToolsDialog",
                "Entries from a folder on disk are copied first too, so the tool never "
                "gets the original files. Entries from archives and images are always copied.",
            )
        )
        form.addRow("", self._always_copy)
        self._keep_path = QCheckBox(
            translate("ExternalToolsDialog", "Rebuild the path from the evidence")
        )
        self._keep_path_tip = translate(
            "ExternalToolsDialog",
            "Copies go under their path from the root of their source, with the folders "
            "above them, for programs that find files by their path. Off: each copy goes "
            "at the top of its own folder.",
        )
        self._keep_path.setToolTip(self._keep_path_tip)
        form.addRow("", self._keep_path)

        self._collect = QPlainTextEdit()
        self._collect.setTabChangesFocus(True)
        self._collect.setPlaceholderText(
            translate(
                "ExternalToolsDialog",
                "One file name pattern per line, e.g. *.evtx or NTUSER.DAT "
                "(empty: a selected folder goes whole)",
            )
        )
        self._collect.setToolTip(
            translate(
                "ExternalToolsDialog",
                "A selected folder goes to the tool as a copy of only the files under it "
                "whose name matches a pattern (* any text, ? one character, [...] one of "
                "these). Case is ignored. Files are picked by name, not by content: a "
                "renamed file is missed, a same-named file from elsewhere comes along. "
                "Files selected directly are not filtered.",
            )
        )
        form.addRow(translate("ExternalToolsDialog", "Files to collect:"), self._collect)

        box = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Save | QDialogButtonBox.StandardButton.Cancel
        )
        box.accepted.connect(self._save)
        box.rejected.connect(self.reject)
        layout.addWidget(box)

        self._add_button.clicked.connect(self._add)
        self._remove_button.clicked.connect(self._remove)
        self._up_button.clicked.connect(lambda: self._move(-1))
        self._down_button.clicked.connect(lambda: self._move(1))
        self._import_button.clicked.connect(self._import)
        self._export_all_button.clicked.connect(lambda: self._export(selected_only=False))
        self._export_selected_button.clicked.connect(lambda: self._export(selected_only=True))
        self._browse.clicked.connect(self._choose_program)
        self._insert_path.clicked.connect(self._insert_path_placeholder)
        self._insert_paths.clicked.connect(self._insert_paths_placeholder)
        self._list.currentRowChanged.connect(self._show_tool)
        for edit in (self._name, self._program, self._per_path):
            edit.textChanged.connect(self._store_form)
        self._arguments.textChanged.connect(self._store_form)
        self._collect.textChanged.connect(self._store_form)
        # Only the newly chosen button: the one switched off in between
        # would store "neither" for a moment.
        self._accepts.buttonToggled.connect(
            lambda _button, checked: checked and self._store_form()
        )
        self._always_copy.toggled.connect(self._store_form)
        self._keep_path.toggled.connect(self._store_form)

        for tool in self._tools:
            self._list.addItem(tool.name)
        self._list.setCurrentRow(0 if self._tools else -1)
        self._show_tool(self._list.currentRow())

    def tools(self) -> list[ExternalTool]:
        return list(self._tools)

    # -- files ------------------------------------------------------------

    def _export(self, *, selected_only: bool) -> None:
        """Write all tools, or the selected ones, to a tools file -- as they
        are, problems included (an example to pass on may leave its program
        for the reader to fill in)."""
        rows = (
            sorted(self._list.row(item) for item in self._list.selectedItems())
            if selected_only else list(range(len(self._tools)))
        )
        if not rows:
            PlainMessageBox.information(
                self, translate("ExternalToolsDialog", "Export"),
                translate("ExternalToolsDialog", "No tool is selected."),
            )
            return
        path, _ = QFileDialog.getSaveFileName(
            self, translate("ExternalToolsDialog", "Export external tools"),
            "external-tools.crush-tools.json",
            translate("ExternalToolsDialog", "Crush external tools") + " (*.json)",
        )
        if not path:
            return
        try:
            Path(path).write_text(
                et.export_json([self._tools[row] for row in rows]), encoding="utf-8"
            )
        except OSError as exc:
            PlainMessageBox.warning(
                self, translate("ExternalToolsDialog", "Export"),
                translate("ExternalToolsDialog", "The file could not be written:\n{reason}").format(
                    reason=str(exc)
                ),
            )

    def _import(self) -> None:
        """Add the tools of a tools file to the list; they are kept with
        Save, like any edit. A name the list already has: replace that tool
        or keep both, as the analyst chooses."""
        path, _ = QFileDialog.getOpenFileName(
            self, translate("ExternalToolsDialog", "Import external tools"), "",
            translate("ExternalToolsDialog", "Crush external tools") + " (*.json)",
        )
        if not path:
            return
        try:
            text = Path(path).read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            PlainMessageBox.warning(
                self, translate("ExternalToolsDialog", "Import"),
                translate("ExternalToolsDialog", "The file could not be read:\n{reason}").format(
                    reason=str(exc)
                ),
            )
            return
        tools, problems = et.import_json(text)
        if problems:
            PlainMessageBox.warning(
                self, translate("ExternalToolsDialog", "Import"),
                "\n".join(load_problem_text(index, reason) for index, reason in problems),
            )
        if not tools:
            return
        existing = {t.name.strip().casefold(): row for row, t in enumerate(self._tools)}
        clashes = [t.name for t in tools if t.name.strip().casefold() in existing]
        replace = False
        if clashes:
            choice = self._ask_replace(clashes)
            if choice is None:
                return
            replace = choice
        first_row: int | None = None
        for tool in tools:
            key = tool.name.strip().casefold()
            if replace and key in existing:
                row = existing[key]
                self._tools[row] = tool
                self._texts[row] = et.join_arguments(tool.arguments)
                item = self._list.item(row)
                if item is not None:
                    item.setText(tool.name)
            else:
                tool = self._free_name(tool)
                self._tools.append(tool)
                self._texts.append(et.join_arguments(tool.arguments))
                self._list.addItem(tool.name)
                row = len(self._tools) - 1
                existing[tool.name.strip().casefold()] = row
            if first_row is None:
                first_row = row
        if first_row is not None:
            self._list.setCurrentRow(first_row)
            self._show_tool(first_row)

    def _ask_replace(self, names: list[str]) -> bool | None:
        """True to replace the tools of these *names*, False to keep both,
        None to import nothing."""
        box = PlainMessageBox(self)
        box.setIcon(QMessageBox.Icon.Question)
        box.setWindowTitle(translate("ExternalToolsDialog", "Import"))
        box.setText(
            translate(
                "ExternalToolsDialog", "The list already has tools with these names:"
            ) + "\n\n" + "\n".join(names)
        )
        replace = box.addButton(
            translate("ExternalToolsDialog", "Replace"), QMessageBox.ButtonRole.AcceptRole
        )
        keep = box.addButton(
            translate("ExternalToolsDialog", "Keep Both"), QMessageBox.ButtonRole.AcceptRole
        )
        box.addButton(QMessageBox.StandardButton.Cancel)
        box.exec()
        clicked = box.clickedButton()
        if clicked is replace:
            return True
        if clicked is keep:
            return False
        return None

    def _free_name(self, tool: ExternalTool) -> ExternalTool:
        """*tool*, renamed `name (2)`, `name (3)` ... when the list has its name."""
        taken = {t.name.strip().casefold() for t in self._tools}
        base = tool.name.strip()
        name, n = base, 2
        while name.casefold() in taken:
            name = f"{base} ({n})"
            n += 1
        return tool if name == base else dataclasses.replace(tool, name=name)

    # -- list -------------------------------------------------------------

    def _add(self) -> None:
        self._tools.append(
            ExternalTool(
                name=translate("ExternalToolsDialog", "New tool"),
                executable="",
                arguments=(et.PATH_PLACEHOLDER,),
            )
        )
        self._texts.append(et.PATH_PLACEHOLDER)
        self._list.addItem(self._tools[-1].name)
        self._list.setCurrentRow(len(self._tools) - 1)
        self._name.setFocus()
        self._name.selectAll()

    def _remove(self) -> None:
        row = self._list.currentRow()
        if row < 0:
            return
        del self._tools[row]
        del self._texts[row]
        self._list.takeItem(row)
        self._show_tool(self._list.currentRow())

    def _move(self, step: int) -> None:
        row = self._list.currentRow()
        target = row + step
        if row < 0 or not 0 <= target < len(self._tools):
            return
        self._tools[row], self._tools[target] = self._tools[target], self._tools[row]
        self._texts[row], self._texts[target] = self._texts[target], self._texts[row]
        item = self._list.takeItem(row)
        self._list.insertItem(target, item)
        self._list.setCurrentRow(target)

    # -- form -------------------------------------------------------------

    def _show_tool(self, row: int) -> None:
        has_tool = 0 <= row < len(self._tools)
        self._stack.setCurrentWidget(self._form_widget if has_tool else self._empty_label)
        self._remove_button.setEnabled(has_tool)
        self._up_button.setEnabled(has_tool and row > 0)
        self._down_button.setEnabled(has_tool and row < len(self._tools) - 1)
        tool = self._tools[row] if has_tool else ExternalTool(name="", executable="")
        self._loading = True
        try:
            self._name.setText(tool.name)
            self._program.setText(tool.executable)
            self._arguments.setPlainText(self._texts[row] if has_tool else "")
            self._per_path.setText(tool.per_path_argument)
            self._show_accepts(tool)
            self._always_copy.setChecked(tool.always_copy)
            self._keep_path.setChecked(tool.keep_evidence_path)
            self._collect.setPlainText("\n".join(tool.collect))
        finally:
            self._loading = False
        self._refresh_feedback()

    def _store_form(self) -> None:
        row = self._list.currentRow()
        if self._loading or not 0 <= row < len(self._tools):
            return
        self._texts[row] = self._arguments.toPlainText()
        arguments, _open_quote = et.split_arguments(self._texts[row])
        collect = tuple(
            line.strip() for line in self._collect.toPlainText().splitlines() if line.strip()
        )
        # While patterns force the checkbox on, it shows that, not the
        # analyst's own choice, which is kept for when they're removed.
        keep_path = (
            self._tools[row].keep_evidence_path if not self._keep_path.isEnabled()
            else self._keep_path.isChecked()
        )
        self._tools[row] = ExternalTool(
            name=self._name.text(),
            executable=self._program.text(),
            arguments=tuple(arguments),
            accepts_files=self._accepts_files.isChecked() or self._accepts_both.isChecked(),
            accepts_folders=self._accepts_folders.isChecked() or self._accepts_both.isChecked(),
            per_path_argument=self._per_path.text(),
            always_copy=self._always_copy.isChecked(),
            keep_evidence_path=keep_path,
            collect=collect,
        )
        item = self._list.item(row)
        if item is not None:
            item.setText(self._name.text())
        self._refresh_feedback()

    def _refresh_feedback(self) -> None:
        """What the placeholder in use does, the command line(s) the tool
        would start for two selected entries, and what is still missing."""
        row = self._list.currentRow()
        if not 0 <= row < len(self._tools):
            return
        tool = self._tools[row]
        uses_paths = any(et.PATHS_PLACEHOLDER in arg for arg in tool.arguments)
        uses_path = any(et.PATH_PLACEHOLDER in arg for arg in tool.arguments)

        if uses_paths and not uses_path:
            effect = translate(
                "ExternalToolsDialog",
                "{paths}: the program is started once for all selected entries, "
                "one argument per path.",
            )
        elif uses_path and not uses_paths:
            effect = translate(
                "ExternalToolsDialog",
                "{path}: the program is started once per selected entry.",
            )
        else:
            effect = ""
        self._effect.setText(effect)
        self._effect.setVisible(bool(effect))
        self._show_keep_path(tool)

        problems = et.validate(tool)
        open_quote = et.split_arguments(self._texts[row])[1]
        others = {
            t.name.strip().casefold() for i, t in enumerate(self._tools) if i != row
        }
        if tool.name.strip() and tool.name.strip().casefold() in others:
            problems.append(et.DUPLICATE_NAME)
        texts = [problem_text(code) for code in problems]
        if open_quote:
            texts.insert(0, _open_quote_text())
        self._problems.setText(
            "\n".join([translate("ExternalToolsDialog", "Can't be saved yet:")] + texts)
        )
        self._problems.setVisible(bool(texts))

        placeholders = {et.NO_PLACEHOLDER, et.BOTH_PLACEHOLDERS, et.PATHS_NOT_ALONE}
        if open_quote or placeholders & set(problems):
            self._preview.setText("—")
            return
        if tool.accepts_folders and not tool.accepts_files:
            examples = [translate("ExternalToolsDialog", "[folder {number}]").format(number=n)
                        for n in (1, 2)]
        else:
            examples = [translate("ExternalToolsDialog", "[entry {number}]").format(number=n)
                        for n in (1, 2)]
        no_program = translate("ExternalToolsDialog", "[program name]")
        program = tool.executable.strip() or no_program
        example_paths = [Path(e) for e in examples]
        shown_examples = [str(p) for p in example_paths] + [no_program]
        commands = et.build_commands(tool, Path(program), example_paths)
        lines = [
            " ".join(_shown_argument(a, shown_examples) for a in command) for command in commands
        ]
        self._preview.setText(
            translate("ExternalToolsDialog", "For two selected entries:") + "\n" + "\n".join(lines)
        )

    def _show_keep_path(self, tool: ExternalTool) -> None:
        """With files to collect the path is always rebuilt
        (ExternalTool.rebuilds_evidence_path): the checkbox is then ticked
        and can't be changed, and its tooltip says why."""
        forced = bool(tool.collect)
        self._keep_path.blockSignals(True)
        try:
            self._keep_path.setEnabled(not forced)
            self._keep_path.setChecked(tool.rebuilds_evidence_path)
        finally:
            self._keep_path.blockSignals(False)
        self._keep_path.setToolTip(
            translate(
                "ExternalToolsDialog",
                "Always on while the tool has files to collect: same-named files from "
                "different folders would clash otherwise, and the tool couldn't tell them apart.",
            ) if forced else self._keep_path_tip
        )

    def _show_accepts(self, tool: ExternalTool) -> None:
        """Tick the choice for *tool*; none for a stored tool that takes
        neither (only by editing the settings by hand), so the problem line
        asks for one."""
        if tool.accepts_files and tool.accepts_folders:
            self._accepts_both.setChecked(True)
        elif tool.accepts_files:
            self._accepts_files.setChecked(True)
        elif tool.accepts_folders:
            self._accepts_folders.setChecked(True)
        else:
            self._accepts.setExclusive(False)
            for button in self._accepts.buttons():
                button.setChecked(False)
            self._accepts.setExclusive(True)

    def _insert_path_placeholder(self) -> None:
        """{path} at the cursor: it can sit inside an argument."""
        self._arguments.textCursor().insertText(et.PATH_PLACEHOLDER)
        self._arguments.setFocus()

    def _insert_paths_placeholder(self) -> None:
        """{paths} at the cursor as an argument of its own (it must stand
        alone): a space is added where it would touch other text."""
        cursor = self._arguments.textCursor()
        text = self._arguments.toPlainText()
        at = cursor.position()
        before = " " if at > 0 and not text[at - 1].isspace() else ""
        after = " " if at < len(text) and not text[at].isspace() else ""
        cursor.insertText(before + et.PATHS_PLACEHOLDER + after)
        self._arguments.setTextCursor(cursor)
        self._arguments.setFocus()

    def _choose_program(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self, translate("ExternalToolsDialog", "Choose program"), self._program.text()
        )
        if path:
            self._program.setText(path)

    # -- save -------------------------------------------------------------

    def _save(self) -> None:
        no_name = translate("ExternalToolsDialog", "(no name)")
        found: list[tuple[int, str]] = [
            (index, _open_quote_text())
            for index, text in enumerate(self._texts)
            if et.split_arguments(text)[1]
        ]
        found += [(index, problem_text(code)) for index, code in et.validate_all(self._tools)]
        if found:
            found.sort(key=lambda item: item[0])
            lines = [f"{self._tools[index].name or no_name}: {text}" for index, text in found]
            PlainMessageBox.warning(
                self,
                translate("ExternalToolsDialog", "External Tools"),
                translate("ExternalToolsDialog", "The tools can't be saved yet:")
                + "\n\n" + "\n".join(lines),
            )
            self._list.setCurrentRow(found[0][0])
            return
        self.accept()
