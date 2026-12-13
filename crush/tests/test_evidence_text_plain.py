# SPDX-License-Identifier: Apache-2.0
"""Text from the evidence that looks like HTML is shown as stored in labels,
message boxes, tooltips and progress dialogs, not read as markup
(crush/ui/plain_text.py and the places that use it)."""
from __future__ import annotations

import ast
from pathlib import Path
from typing import IO, Any

import pytest
from PySide6.QtCore import Qt
from PySide6.QtGui import QTextDocument
from PySide6.QtWidgets import QApplication, QLabel, QMessageBox, QProgressDialog, QWidget

from crush.core.vfs import VFS, VFSNode
from crush.ui import extract_dialog
from crush.ui.elided_label import ElidedLabel
from crush.ui.format_info_dialog import FormatInfoDialog
from crush.ui.loading_dialog import LoadingDialog
from crush.ui.main_window import _RecentFileButton
from crush.ui.plain_text import PlainMessageBox, plain_label, plain_tooltip
from crush.viewers.multi_log_viewer import FolderDiscoveryDialog

MARKUP = "<b>Acme</b> &lt;1&gt;"
_ROOT = Path(__file__).resolve().parents[1]


def _rendered(rich: str) -> str:
    """What Qt shows for rich text *rich*."""
    doc = QTextDocument()
    doc.setHtml(rich)
    return doc.toPlainText()


def _labels(widget: QWidget) -> list[QLabel]:
    return [w for w in widget.findChildren(QLabel) if w.text()]


# -- the helpers ---------------------------------------------------------------

@pytest.mark.parametrize("text", [MARKUP, f"line 1\n{MARKUP}\n  indented", "<br><table>"])
def test_plain_tooltip_shows_the_text_literally(qapp: QApplication, text: str) -> None:
    assert _rendered(plain_tooltip(text)) == text


def test_plain_tooltip_of_nothing_is_no_tooltip() -> None:
    assert plain_tooltip("") == ""


def test_plain_label_is_plain_text(qapp: QApplication, widgets) -> None:  # noqa: ANN001
    label = widgets(plain_label(MARKUP))
    assert (label.text(), label.textFormat()) == (MARKUP, Qt.TextFormat.PlainText)


@pytest.mark.parametrize("helper", ["warning", "information", "critical", "question"])
def test_message_box_helpers_show_text_as_stored(
    qapp: QApplication, monkeypatch: pytest.MonkeyPatch, helper: str,
) -> None:
    seen: list[tuple[str, Qt.TextFormat]] = []

    def fake_exec(box: QMessageBox) -> int:
        seen.extend((lbl.text(), lbl.textFormat()) for lbl in _labels(box))
        box.buttons()[0].click()
        return 0

    monkeypatch.setattr(QMessageBox, "exec", fake_exec)
    answer = getattr(PlainMessageBox, helper)(None, "Title", f"Could not read {MARKUP}")
    assert (f"Could not read {MARKUP}", Qt.TextFormat.PlainText) in seen
    assert answer != QMessageBox.StandardButton.NoButton  # the clicked button is returned


def test_message_box_instance_text_and_informative_text_are_plain(
    qapp: QApplication, widgets,  # noqa: ANN001
) -> None:
    box = widgets(PlainMessageBox())
    box.setText(MARKUP)
    box.setInformativeText(f"names:\n{MARKUP}")
    assert {(lbl.text(), lbl.textFormat()) for lbl in _labels(box)} >= {
        (MARKUP, Qt.TextFormat.PlainText),
        (f"names:\n{MARKUP}", Qt.TextFormat.PlainText),
    }


def test_no_message_box_reads_its_text_as_markup() -> None:
    """Every message box in the UI goes through PlainMessageBox: a raw
    QMessageBox guesses rich text from file names and paths it shows."""
    raw: list[str] = []
    for root in ("ui", "viewers"):
        for path in sorted((_ROOT / root).rglob("*.py")):
            if path.name == "plain_text.py":
                continue
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                if not isinstance(node, ast.Call):
                    continue
                func = node.func
                is_static = (
                    isinstance(func, ast.Attribute)
                    and isinstance(func.value, ast.Name) and func.value.id == "QMessageBox"
                    and func.attr in {"warning", "information", "critical", "question", "about"}
                )
                is_instance = isinstance(func, ast.Name) and func.id == "QMessageBox"
                if is_static or is_instance:
                    raw.append(f"{path.relative_to(_ROOT)}:{node.lineno}")
    assert raw == []


# -- labels --------------------------------------------------------------------

def test_elided_label_text_and_tooltip_as_stored(qapp: QApplication, widgets) -> None:  # noqa: ANN001
    label = widgets(ElidedLabel(f"Entity {MARKUP}"))
    assert label.textFormat() == Qt.TextFormat.PlainText
    assert label.text() == f"Entity {MARKUP}"
    assert _rendered(label.toolTip()) == f"Entity {MARKUP}"


def test_wait_dialog_names_the_file_as_stored(qapp: QApplication, widgets) -> None:  # noqa: ANN001
    dialog = widgets(LoadingDialog(f"Loading {MARKUP}…"))
    (label,) = [lbl for lbl in _labels(dialog) if MARKUP in lbl.text()]
    assert label.textFormat() == Qt.TextFormat.PlainText


# -- labels that mix Crush's own markup with evidence text ---------------------

def test_format_info_header_shows_the_file_name_as_stored(
    qapp: QApplication, widgets,  # noqa: ANN001
) -> None:
    node = VFSNode(name=MARKUP, path=f"/{MARKUP}", is_dir=False)
    dialog = widgets(FormatInfoDialog(node, None))
    (header,) = [lbl for lbl in _labels(dialog) if lbl.text() == MARKUP]
    assert header.textFormat() == Qt.TextFormat.PlainText
    assert header.font().bold()


def test_recent_file_shows_name_folder_and_tooltip_as_stored(
    qapp: QApplication, widgets,  # noqa: ANN001
) -> None:
    # No "/" inside the markup: it would split the path.
    path = "/cases/<b>Acme &amp;/x <i>y.db"
    button = widgets(_RecentFileButton(path))
    shown = {lbl.text(): lbl for lbl in _labels(button)}
    assert shown["x <i>y.db"].font().bold()
    assert str(Path(path).parent) in shown  # the OS's separators, as the button shows it
    assert all(lbl.textFormat() == Qt.TextFormat.PlainText for lbl in shown.values())
    assert _rendered(button.toolTip()) == path


def test_folder_discovery_names_the_folder_as_stored(
    qapp: QApplication, widgets,  # noqa: ANN001
) -> None:
    dialog = widgets(FolderDiscoveryDialog(MARKUP, []))
    header = next(lbl for lbl in _labels(dialog) if "Acme" in lbl.text())
    assert MARKUP in _rendered(header.text())


# -- progress dialog -----------------------------------------------------------

def test_extract_progress_names_the_file_as_stored(
    qapp: QApplication, widgets, monkeypatch: pytest.MonkeyPatch, tmp_path: Path,  # noqa: ANN001
) -> None:
    seen: list[tuple[str, Qt.TextFormat]] = []

    class _Recording(QProgressDialog):
        def setWindowTitle(self, title: str) -> None:  # noqa: N802 -- Qt's name
            seen.extend((lbl.text(), lbl.textFormat()) for lbl in self.findChildren(QLabel))
            super().setWindowTitle(title)

    class _Broken(VFS):
        def root(self) -> VFSNode:
            return VFSNode(name="r", path="/", is_dir=True)

        def read(self, node: VFSNode) -> bytes:
            raise OSError("boom")

        def open(self, node: VFSNode) -> IO[bytes]:
            raise OSError("boom")

        def file_count(self, node: VFSNode) -> int:
            return 1

        def total_size(self, node: VFSNode) -> int:
            return 0

    monkeypatch.setattr(extract_dialog, "QProgressDialog", _Recording)
    node = VFSNode(name=MARKUP, path=f"/{MARKUP}", is_dir=False, size=10)
    extract_dialog.copy_node_with_progress(
        widgets(QWidget()), _Broken(), node, tmp_path / "x.bin", title="Test"
    )
    assert (f"Extracting {MARKUP}", Qt.TextFormat.PlainText) in seen


# -- tooltips at their call sites ----------------------------------------------

def test_tree_tooltip_shows_the_name_as_stored(qapp: QApplication, widgets) -> None:  # noqa: ANN001
    from crush.core.session import Session
    from crush.ui.fs_panel import FilesystemPanel

    panel = widgets(FilesystemPanel(Session()))
    row: Any = panel._node_to_row_shallow(
        VFSNode(name=MARKUP, path=f"/{MARKUP}", is_dir=False), None,  # type: ignore[arg-type]
    )
    assert _rendered(row[0].toolTip()) == MARKUP


def test_analyzer_row_warning_tooltip_shows_the_warning_as_stored(qapp: QApplication) -> None:
    from crush.viewers.analyzer_result_viewer import _AnalyzerResultModel

    warning = f"Could not read {MARKUP}"
    model = _AnalyzerResultModel(
        [{"key": "a", "label": "A"}], [{"a": 1, "_row_warning": warning}, {"a": 2}],
    )
    tip = Qt.ItemDataRole.ToolTipRole
    assert _rendered(model.data(model.index(0, 0), tip)) == warning
    assert model.data(model.index(1, 0), tip) is None  # no warning: no tooltip


def test_log_filter_chip_tooltip_shows_the_value_as_stored(
    qapp: QApplication, widgets, tmp_path: Path,  # noqa: ANN001
) -> None:
    from PySide6.QtWidgets import QPushButton

    from crush.core.vfs import DirectoryVFS
    from crush.viewers.multi_log_viewer import MultiLogViewer

    (tmp_path / "x.log").write_bytes(b"2024-07-16 18:35:04 hello\n")
    vfs = DirectoryVFS(tmp_path)
    node = next(c for c in vfs.root().children if c.name == "x.log")
    viewer = widgets(MultiLogViewer(node, vfs))
    for worker in viewer._workers.values():
        worker.wait(10_000)
    qapp.processEvents()

    viewer._model.set_column_filter("message", MARKUP)
    viewer._refresh_col_filter_bar()
    layout = viewer._col_filter_chip_layout
    chips = [layout.itemAt(i).widget() for i in range(layout.count())]
    (chip,) = [c for c in chips if isinstance(c, QPushButton)]
    assert _rendered(chip.toolTip()) == f"Remove filter: message = {MARKUP!r}"
    viewer.close()
