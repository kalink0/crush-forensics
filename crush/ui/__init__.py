# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import subprocess
import sys


def open_url(url: str) -> None:
    """Open *url* with the system default handler.

    On Linux, QDesktopServices.openUrl spawns xdg-open with the AppImage-modified
    LD_LIBRARY_PATH, which causes it to fail silently.  Use xdg-open directly with
    a cleaned environment instead.
    """
    if sys.platform.startswith("linux"):
        from crush.core.external_tools import program_environment

        env = program_environment()
        try:
            subprocess.Popen(
                ["xdg-open", url],
                env=env,
                close_fds=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            return
        except Exception:
            pass
    from PySide6.QtCore import QUrl
    from PySide6.QtGui import QDesktopServices
    QDesktopServices.openUrl(QUrl(url))
