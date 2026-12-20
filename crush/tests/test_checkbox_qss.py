"""The checkbox/radio indicator stylesheet keeps the checked state visible.

The indicator fill is the only thing that shows a box is ticked (the QSS
draws no tick glyph), so every state that matters must render differently.
"""

from __future__ import annotations

import pytest
from PySide6.QtGui import QImage
from PySide6.QtWidgets import QAbstractButton, QCheckBox, QRadioButton

from crush.ui.main_window import MainWindow

STATIC_THEMES = ["_light_palette", "_dark_palette", "_geek_palette",
                 "_purple_palette", "_ocean_palette"]


def _render(qapp, widgets, cls: type[QAbstractButton], qss: str,  # noqa: ANN001
            checked: bool, enabled: bool) -> QImage:
    button = widgets(cls())
    button.setStyleSheet(qss)
    button.setChecked(checked)
    button.setEnabled(enabled)
    button.resize(button.sizeHint())
    return button.grab().toImage()


@pytest.mark.parametrize("cls", [QCheckBox, QRadioButton])
@pytest.mark.parametrize("theme", STATIC_THEMES)
def test_disabled_checked_differs_from_disabled_unchecked(
        qapp, widgets, theme: str, cls: type[QAbstractButton]) -> None:  # noqa: ANN001
    # The palette builders don't touch instance state.
    pal = getattr(MainWindow, theme)(None)
    qss = MainWindow._checkbox_qss(pal)
    ticked = _render(qapp, widgets, cls, qss, checked=True, enabled=False)
    empty = _render(qapp, widgets, cls, qss, checked=False, enabled=False)
    assert ticked != empty
