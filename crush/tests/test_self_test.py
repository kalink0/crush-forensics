# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Tests for the packaged build's self-test (crush/self_test.py).

The checks themselves run in the build workflows, inside the build.
"""
from __future__ import annotations

import pytest

from crush.self_test import forbidden_files


@pytest.mark.parametrize(
    "name",
    [
        "PySide6/Qt/plugins/platforminputcontexts/libqtvirtualkeyboardplugin.so",
        "libQt6VirtualKeyboardQml.so.6",
        "PySide6\\Qt6VirtualKeyboard.dll",
        "Frameworks/PySide6/Qt/lib/QtVirtualKeyboard.framework",
        "PySide6/Qt/lib/libQt6WebEngineCore.so.6",
        "libreadline.so.8",
        "python3.11/lib-dynload/readline.cpython-311-x86_64-linux-gnu.so",
        "libmysqlclient.so.21",
    ],
)
def test_forbidden_file_is_reported(name: str) -> None:
    (found,) = forbidden_files(["crush", name])
    assert found.startswith(name)


def test_allowed_files_pass() -> None:
    assert forbidden_files([
        "PySide6/Qt/plugins/platforminputcontexts/libibusplatforminputcontextplugin.so",
        "PySide6/Qt/plugins/platforminputcontexts/libcomposeplatforminputcontextplugin.so",
        "libQt6Quick.so.6",
        "libQt6Qml.so.6",
    ]) == []
