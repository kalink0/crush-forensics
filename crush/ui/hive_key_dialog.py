# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Hive encryption key dialog.

A Hive key (HiveAesCipher) is always 32 raw bytes; apps keep it as hex or
base64 text (flutter_secure_storage commonly holds it base64-encoded). The
two can't be confused for a 32-byte key: 64 hex digits decode as base64 to
48 bytes, and base64 of 32 bytes is 44 characters, not 64 hex digits.
"""
from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QDialog,
    QDialogButtonBox,
    QFormLayout,
    QLabel,
    QLineEdit,
    QVBoxLayout,
    QWidget,
)

from crush.parsers.hive_parser import parse_key_text
from crush.ui.i18n import translate


class HiveKeyDialog(QDialog):
    """Prompt for a Hive AES key. Call exec(); on Accepted, read .key_bytes()
    (None when the text is neither 32 bytes of hex nor of base64)."""

    def __init__(self, parent: QWidget | None = None, wrong_reason: str | None = None) -> None:
        # wrong_reason: None on the first prompt, else why the previous key
        # was rejected ("" if no reason was given).
        super().__init__(parent)
        self.setWindowTitle(
            translate("HiveKeyDialog", "Incorrect Key")
            if wrong_reason is not None
            else translate("HiveKeyDialog", "Hive Encryption Key")
        )
        root = QVBoxLayout(self)
        if wrong_reason is not None:
            retry = translate("HiveKeyDialog", "Incorrect key. Try again:")
            warn = QLabel(
                f"{wrong_reason}\n\n{retry}"  # i18n: keep -- layout of translated parts
                if wrong_reason
                else retry
            )
            warn.setTextFormat(Qt.TextFormat.PlainText)
            warn.setStyleSheet("color: #b33;")
            warn.setWordWrap(True)
            root.addWidget(warn)

        info = QLabel(translate(
            "HiveKeyDialog", "32-byte key as 64 hex digits or as base64 (44 characters)."
        ))
        info.setWordWrap(True)
        root.addWidget(info)

        form = QFormLayout()
        self._key_edit = QLineEdit()
        self._key_edit.setPlaceholderText(translate("HiveKeyDialog", "hex or base64"))
        # Wide enough for a whole 64-digit hex key; it also keeps the dialog
        # from opening so narrow that the wrapped text above can't be read.
        self._key_edit.setMinimumWidth(
            self._key_edit.fontMetrics().horizontalAdvance("0" * 70)
        )
        form.addRow(translate("HiveKeyDialog", "Key:"), self._key_edit)
        root.addLayout(form)

        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        root.addWidget(buttons)

    def key_text(self) -> str:
        return self._key_edit.text().strip()

    def key_bytes(self) -> bytes | None:
        text = self.key_text()
        return parse_key_text(text) if text else None
