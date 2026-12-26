# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Hive viewer and key dialog: what is shown, filtered, copied and marked.
Behaviour only -- no layout assertions."""
from __future__ import annotations

import gzip
from pathlib import Path

from PySide6.QtCore import QModelIndex
from PySide6.QtWidgets import QTabWidget

from crush.parsers.hive_parser import read_box
from crush.ui.hive_key_dialog import HiveKeyDialog
from crush.viewers.generated_text import COPY_TEXT_ROLE
from crush.viewers.hive_viewer import _COL, HiveFramesWidget, HiveViewer

HIVE = Path(__file__).parent / "fixtures" / "hive"


def _result(name: str, key: bytes | None = None):
    data = (HIVE / name).read_bytes()
    if name.endswith(".gz"):
        data = gzip.decompress(data)
    return read_box(data, key, len(data))


def _frames(name: str, widgets) -> HiveFramesWidget:  # noqa: ANN001
    result = _result(name)
    return widgets(HiveFramesWidget(result.data["records"], result.data["__hive_file_bytes"]))


def _tab_titles(viewer: HiveViewer) -> list[str]:
    tabs = viewer.findChild(QTabWidget)
    return [tabs.tabText(i) for i in range(tabs.count())]


def test_tabs(qapp, widgets) -> None:  # noqa: ANN001
    viewer = widgets(HiveViewer(_result("ce_types.hive").data))
    assert _tab_titles(viewer) == ["Overview", "Frames (37)"]
    damaged = widgets(HiveViewer(_result("ce_crc_mid.hive").data))
    assert _tab_titles(damaged) == ["Overview", "Frames (2)", "Recovered (3)"]
    truncated = widgets(HiveViewer(_result("ce_damaged_tail.hive").data))
    assert _tab_titles(truncated)[-1] == "Recovered"


def test_state_filter_and_search(qapp, widgets) -> None:  # noqa: ANN001
    w = _frames("ce_overwrite_delete.hive", widgets)
    assert w.visible_frame_count() == 10
    w._apply_state("Deleted")
    assert w.visible_frame_count() == 2
    w._apply_state("Live")
    assert w.visible_frame_count() == 3
    w._apply_state(None)
    w._apply_text("int key")
    assert w.visible_frame_count() == 1


def test_value_rows_are_built_on_expand(qapp, widgets) -> None:  # noqa: ANN001
    w = _frames("ce_custom.hive", widgets)
    model = w._model
    index = model.index(0, 0)  # contact
    assert model.hasChildren(index)
    assert model.rowCount(index) == 0
    model.fetchMore(index)
    labels = [model.item(0, 0).child(r, 0).text() for r in range(model.rowCount(index))]
    assert labels == ["field 0", "field 1", "field 2", "field 3", "field 4", "field 5", "field 7"]


def test_clicked_byte_selects_the_field(qapp, widgets) -> None:  # noqa: ANN001
    w = _frames("ce_custom.hive", widgets)
    rec = w._records[0]
    field0 = rec["value"]["children"][0]["node"]  # "Alice"
    w._split.hex_viewer.byteOffsetFocused.emit(field0["start"] + 3)
    entry = w.current_entry()
    assert entry is not None
    assert entry.node is field0
    assert w._value_field.text() == "Alice"


def test_long_value_cell_is_a_preview_full_value_elsewhere(qapp, widgets) -> None:  # noqa: ANN001
    w = _frames("ce_large_frame.hive.gz", widgets)
    cell = w._model.item(1, _COL["Value"])
    full = cell.data(COPY_TEXT_ROLE)
    assert len(full) == 1536 * 1024 * 3 - 1
    assert len(cell.text()) < 400 and "chars total" in cell.text()
    w._tree.setCurrentIndex(w._model.index(1, 0))
    assert w._value_field.text() == full


def test_note_column_says_why(qapp, widgets) -> None:  # noqa: ANN001
    w = _frames("ce_custom.hive", widgets)
    row = next(i for i, r in enumerate(w._records) if r["key_text"] == "raw_blob")
    assert "no hive_generator-style reading" in w._model.item(row, _COL["Note"]).text()
    plain = _frames("ce2170_isolated_encrypted.hive", widgets)
    assert "may be encrypted" in plain._model.item(0, _COL["Note"]).text()


def test_csv_export(qapp, widgets, tmp_path: Path) -> None:  # noqa: ANN001
    result = _result("ce_encrypted.hive", bytes(range(32)))
    w = widgets(HiveFramesWidget(result.data["records"], result.data["__hive_file_bytes"]))
    w._apply_state("Live")
    out = tmp_path / "frames.csv"
    w.write_csv(str(out))
    lines = out.read_text(encoding="utf-8").splitlines()
    live = [r for r in result.data["records"] if r["state"] == "Live"]
    assert len(lines) == 1 + len(live)
    assert lines[0].endswith("CRC seed,Stored value (hex),Decrypted value (hex)")
    first = live[0]
    assert first["value_raw"].hex() in lines[1]
    assert first["value_plain"].hex() in lines[1]


def test_recovered_rows_are_marked(qapp, widgets) -> None:  # noqa: ANN001
    result = _result("ce_crc_mid.hive")
    w = widgets(HiveFramesWidget(result.data["recovered"], result.data["__hive_file_bytes"], state_filter=False))
    states = {w._model.item(r, _COL["State"]).text() for r in range(w._model.rowCount(QModelIndex()))}
    assert states == {"Recovered"}


def test_unverified_frames_have_their_own_marked_tab(qapp, widgets) -> None:  # noqa: ANN001
    result = _result("ce_encrypted.hive")
    viewer = widgets(HiveViewer(result.data))
    titles = _tab_titles(viewer)
    assert "Unverified, no key (8)" in titles
    assert titles[1] == "Frames"  # the live view holds no frame
    w = widgets(HiveFramesWidget(result.data["unverified"], result.data["__hive_file_bytes"], state_filter=False))
    model = w._model
    for row in range(model.rowCount(QModelIndex())):
        assert model.item(row, _COL["State"]).text() == "Unverified"
        assert model.item(row, _COL["State"]).background().color().alpha() > 0
        assert "Unverified" in model.item(row, _COL["Note"]).text()
        assert model.item(row, _COL["Value"]).text() == ""


def test_empty_file_view(qapp, widgets) -> None:  # noqa: ANN001
    viewer = widgets(HiveViewer(_result("ce_empty.hive").data))
    assert _tab_titles(viewer) == ["Overview", "Frames"]


def test_key_dialog_accepts_hex_and_base64(qapp, widgets) -> None:  # noqa: ANN001
    key = bytes(range(32))
    dialog = widgets(HiveKeyDialog())
    dialog._key_edit.setText(key.hex())
    assert dialog.key_bytes() == key
    dialog._key_edit.setText("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=")
    assert dialog.key_bytes() == key
    dialog._key_edit.setText("secret passphrase")
    assert dialog.key_bytes() is None
    retry = widgets(HiveKeyDialog(wrong_reason="wrong"))
    assert retry.windowTitle() == "Incorrect Key"
