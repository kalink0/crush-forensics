# SPDX-License-Identifier: Apache-2.0
"""The filesystem panel's context menu: "Send to ▸" (Peach and the analyst's
external tools), "Open With ▸" and "Multi-Log Studio ▸"."""
from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from PySide6.QtWidgets import QMenu

from crush.core.external_tools import ExternalTool
from crush.core.session import Session
from crush.core.vfs import DirectoryVFS, VFSNode
from crush.ui import fs_panel
from crush.ui.fs_panel import FilesystemPanel

_shown: list[QMenu] = []
_choose: list[str] = []


class _Menu(QMenu):  # QMenu.exec itself can't be patched in PySide6
    def exec(self, *_a: Any) -> Any:  # type: ignore[override]
        _shown.append(self)
        if not _choose:
            return None
        return _find(self, _choose[0])


def _find(menu: QMenu, path: str) -> Any:
    """The action at "Top/Sub/Item" in *menu*."""
    *subs, last = path.split("/")
    for title in subs:
        menu = next(a.menu() for a in menu.actions() if a.text() == title)
    return next(a for a in menu.actions() if a.text() == last)


def _texts(menu: QMenu, title: str | None = None) -> list[str]:
    if title is not None:
        menu = next(a.menu() for a in menu.actions() if a.text() == title)
    return [a.text() for a in menu.actions() if not a.isSeparator()]


@pytest.fixture
def panel(qapp: Any, widgets: Any, monkeypatch: pytest.MonkeyPatch) -> FilesystemPanel:
    _shown.clear()
    _choose.clear()
    monkeypatch.setattr(fs_panel, "QMenu", _Menu)
    return widgets(FilesystemPanel(Session()))


@pytest.fixture
def source(tmp_path: Path) -> DirectoryVFS:
    (tmp_path / "a.db").write_bytes(b"a")
    (tmp_path / "b.db").write_bytes(b"b")
    (tmp_path / "logs").mkdir()
    return DirectoryVFS(tmp_path)


def _node(vfs: DirectoryVFS, name: str) -> VFSNode:
    return next(c for c in vfs.root().children if c.name == name)


_FILE_TOOL = ExternalTool("DB Browser", "/x", ("{path}",))
_ALL_TOOL = ExternalTool("Exif & Co", "/x", ("{paths}",), accepts_folders=True)
_DIR_TOOL = ExternalTool("Folder only", "/x", ("{path}",), accepts_files=False,
                         accepts_folders=True)


def test_file_menu_groups_open_with_send_to_and_multi_log(
    panel: FilesystemPanel, source: DirectoryVFS
) -> None:
    panel.external_tools = lambda: ([_FILE_TOOL, _ALL_TOOL, _DIR_TOOL], False)
    panel._show_context_menu(_node(source, "a.db"), source, None)
    menu = _shown[-1]
    top = _texts(menu)
    for gone in ("Send to Peach", "Open External (Default)", "Open External (Choose App…)",
                 "Open in Multi-Log Studio", "Add to Multi-Log Studio"):
        assert gone not in top
    assert _texts(menu, "Multi-Log Studio") == ["Open in Multi-Log Studio",
                                                "Add to Multi-Log Studio"]
    assert _texts(menu, "Open With") == ["Default App", "Choose App…"]
    # The tool name as typed ("&" kept), folder-only tool left out.
    assert _texts(menu, "Send to") == ["Peach", "DB Browser", "Exif && Co",
                                       "Configure External Tools…"]
    send_to = next(a.menu() for a in menu.actions() if a.text() == "Send to")
    assert any(a.text() == "Exif && Co" for a in send_to.actions())


def test_folder_menu_sends_logs_and_biome_to_peach(
    panel: FilesystemPanel, source: DirectoryVFS
) -> None:
    panel.external_tools = lambda: ([_FILE_TOOL, _DIR_TOOL], False)
    panel._show_context_menu(_node(source, "logs"), source, None)
    menu = _shown[-1]
    assert "Run Analyzer…" in _texts(menu)
    assert "Open With" not in _texts(menu)
    assert _texts(menu, "Send to") == ["Peach (Logs)…", "Peach (Biome Streams)…",
                                       "Folder only", "Configure External Tools…"]


@pytest.mark.parametrize(
    ("label", "mode"),
    [("Send to/Peach (Logs)…", "send_to_peach_folder"),
     ("Send to/Peach (Biome Streams)…", "send_to_peach_biome")],
)
def test_folder_peach_entries_still_reach_the_main_window(
    panel: FilesystemPanel, source: DirectoryVFS, label: str, mode: str
) -> None:
    got: list[str] = []
    panel.open_requested.connect(lambda _n, _v, m: got.append(m))
    _choose.append(label)
    panel._show_context_menu(_node(source, "logs"), source, None)
    assert got == [mode]


def test_file_entries_still_reach_the_main_window(
    panel: FilesystemPanel, source: DirectoryVFS
) -> None:
    modes: list[str] = []
    external: list[str] = []
    panel.open_requested.connect(lambda _n, _v, m: modes.append(m))
    panel.open_external_requested.connect(lambda _n, _v, m: external.append(m))
    node = _node(source, "a.db")
    for label in ("Send to/Peach", "Multi-Log Studio/Open in Multi-Log Studio",
                  "Multi-Log Studio/Add to Multi-Log Studio",
                  "Open With/Default App", "Open With/Choose App…"):
        _choose[:] = [label]
        panel._show_context_menu(node, source, None)
    assert modes == ["send_to_peach", "multi_log", "multi_log_add"]
    assert external == ["default", "choose"]


def test_choosing_a_tool_sends_the_entry(panel: FilesystemPanel, source: DirectoryVFS) -> None:
    panel.external_tools = lambda: ([_FILE_TOOL], False)
    sent: list[Any] = []
    panel.send_to_external_tool_requested.connect(lambda t, e: sent.append((t, e)))
    node = _node(source, "a.db")
    _choose.append("Send to/DB Browser")
    panel._show_context_menu(node, source, None)
    assert sent == [(_FILE_TOOL, [(node, source)])]


def test_configure_entry_asks_the_main_window(
    panel: FilesystemPanel, source: DirectoryVFS
) -> None:
    asked: list[bool] = []
    panel.configure_external_tools_requested.connect(lambda: asked.append(True))
    _choose.append("Send to/Configure External Tools…")
    panel._show_context_menu(_node(source, "a.db"), source, None)
    assert asked == [True]


def test_no_matching_tool_and_unreadable_tools_are_said(
    panel: FilesystemPanel, source: DirectoryVFS
) -> None:
    panel.external_tools = lambda: ([_DIR_TOOL], True)
    panel._show_context_menu(_node(source, "a.db"), source, None)
    send_to = next(a.menu() for a in _shown[-1].actions() if a.text() == "Send to")
    lines = {a.text(): a.isEnabled() for a in send_to.actions() if not a.isSeparator()}
    assert lines["No external tool takes this selection"] is False
    assert lines["Some stored external tools can't be read"] is False
    assert lines["Configure External Tools…"] is True


def test_batch_menu_counts_starts_and_offers_mixed_selection_to_both_tools(
    panel: FilesystemPanel, source: DirectoryVFS
) -> None:
    panel.external_tools = lambda: ([_FILE_TOOL, _ALL_TOOL, _DIR_TOOL], False)
    a, b = (_node(source, "a.db"), source), (_node(source, "b.db"), source)
    logs = (_node(source, "logs"), source)

    menu, _ = panel._tree_batch_menu([a, b], [a, b], True)  # type: ignore[misc]
    assert _texts(menu, "Send to") == ["Peach (2 files)", "DB Browser (2 starts)",
                                       "Exif && Co", "Configure External Tools…"]

    menu, actions = panel._tree_batch_menu([a], [logs, a], True)  # type: ignore[misc]
    assert _texts(menu, "Send to") == ["Exif && Co", "Configure External Tools…"]
    sent: list[Any] = []
    panel.send_to_external_tool_requested.connect(lambda t, e: sent.append((t, e)))
    actions[_find(menu, "Send to/Exif && Co")]()
    assert sent == [(_ALL_TOOL, [logs, a])]


def test_search_batch_menu_offers_the_tools(
    panel: FilesystemPanel, source: DirectoryVFS
) -> None:
    panel.external_tools = lambda: ([_FILE_TOOL], False)
    files = [(_node(source, n), source, f"/{n}") for n in ("a.db", "b.db")]
    menu, _ = panel._search_batch_menu(  # type: ignore[misc]
        files, [(n, v) for n, v, _ in files], lambda: files
    )
    assert _texts(menu, "Send to") == ["DB Browser (2 starts)", "Configure External Tools…"]


def test_selection_comes_in_the_trees_order_not_the_click_order(
    qapp: Any, qtbot: Any, widgets: Any, tmp_path: Path,
) -> None:
    from PySide6.QtCore import QItemSelectionModel

    from crush.ui.fs_panel import _ROLE_NODE

    for name in ("a.db", "b.db", "c.db"):
        (tmp_path / name).write_bytes(b"x")
    vfs = DirectoryVFS(tmp_path)
    panel = widgets(FilesystemPanel(Session()))
    panel.load_vfs(vfs)
    root = panel._model.item(0, 0)
    panel._ensure_children_loaded(root, root.data(_ROLE_NODE), vfs)
    def children() -> dict[str, Any]:
        return {root.child(r, 0).text(): root.child(r, 0) for r in range(root.rowCount())}

    qtbot.waitUntil(lambda: {"a.db", "b.db", "c.db"} <= set(children()), timeout=5_000)
    by_name = children()
    for name in ("c.db", "a.db", "b.db"):  # clicked in this order
        panel._tree.selectionModel().select(
            panel._proxy.mapFromSource(by_name[name].index()),
            QItemSelectionModel.SelectionFlag.Select | QItemSelectionModel.SelectionFlag.Rows,
        )
    shown = [panel._proxy.mapFromSource(by_name[n].index()).row() for n in ("a.db", "b.db", "c.db")]
    names = [node.name for node, _ in panel._collect_tree_selected_entries()]
    assert names == sorted(names, key=lambda n: shown[["a.db", "b.db", "c.db"].index(n)])
    items = panel._collect_tree_selected_source_items()  # same order, with the root
    assert [item[0].name for item in items] == names
    assert {item[2] for item in items} == {tmp_path.name}
    # The panel goes at the end of the test: no indexing thread may outlive it.
    qtbot.waitUntil(lambda: "Indexing types" not in panel._activities, timeout=10_000)


def test_the_menu_hands_over_each_entrys_path_from_the_root(
    panel: FilesystemPanel, source: DirectoryVFS
) -> None:
    panel.external_tools = lambda: ([_FILE_TOOL], False)
    sent: list[Any] = []
    panel.send_to_external_tool_requested.connect(lambda t, e, items: sent.append(items))
    node = _node(source, "a.db")
    _choose.append("Send to/DB Browser")
    panel._show_context_menu(node, source, None)
    [items] = sent
    # Without the tree's chain (zip_item_for), the entry stands at the top
    # of its source, as for "Export to ZIP…".
    [(item_node, item_vfs, _root, folders)] = items()
    assert item_node is node and item_vfs is source and folders == []
