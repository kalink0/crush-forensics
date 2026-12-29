# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Self-test of a packaged Crush build.

    crush --internal-self-test CRUSH_TESTS_FIXTURES_DIR

Runs inside the build, because only there it shows whether the bundled
modules, libraries and plugins load. Started by
scripts/smoke_test_frozen_build.py; not meant for users. Prints one JSON
object per check and exits 1 when one fails.

From source, everything but the checks on the bundle's own files runs.
"""
from __future__ import annotations

import importlib.util
import json
import os
import shutil
import sys
import tempfile
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any

INTERNAL_SELF_TEST_SENTINEL = "--internal-self-test"

# Parts of file names a build must not contain, and why.
FORBIDDEN_FILES = {
    "virtualkeyboard": "Qt Virtual Keyboard is GPL-3.0",
    "webengine": "Qt WebEngine is unused (about 200 MB)",
    "readline": "GNU Readline is GPL-3.0",
    "mysqlclient": "the MySQL client library is GPL-2.0",
    "qt6pdf": "QtPdf is unused",
    "qtpdf": "QtPdf is unused",
    "qpdf.": "QtPdf is unused",
    "libgst": "Qt plays through FFmpeg, not GStreamer",
    "ucrtbase": "part of Windows",
    "api-ms-win-": "part of Windows",
}

# Modules crush.spec excludes.
EXCLUDED_MODULES = ("readline", "setuptools", "wheel", "unittest", "pdb", "doctest")


def forbidden_files(names: Iterable[str]) -> list[str]:
    """The entries of *names* (relative paths) no build may contain."""
    return sorted(
        f"{name} ({reason})"
        for name in names
        for part, reason in FORBIDDEN_FILES.items()
        if part in name.replace("\\", "/").rsplit("/", 1)[-1].lower()
    )


def _bundle_root() -> Path | None:
    """The folder holding the build's files; None when run from source."""
    if not getattr(sys, "frozen", False):
        return None
    root = Path(sys._MEIPASS)  # type: ignore[attr-defined]
    # macOS: <app>/Contents/Frameworks; Resources is its sibling.
    return root.parent if root.parent.name == "Contents" else root


def _bundle_names(root: Path) -> list[str]:
    names = []
    for folder, dirs, files in os.walk(root):
        names += [os.path.relpath(os.path.join(folder, n), root) for n in dirs + files]
    return names


def _expect(condition: bool, detail: object) -> None:
    if not condition:
        raise AssertionError(str(detail))


class _Checks:
    def __init__(self, fixtures: Path, tmp: Path) -> None:
        self.fixtures = fixtures
        self.tmp = tmp

    # --- the bundle ---

    def bundle_files(self) -> str:
        root = _bundle_root()
        if root is None:
            return "skipped: not a packaged build"
        names = _bundle_names(root)
        found = forbidden_files(names)
        _expect(not found, found)
        return f"{len(names)} entries"

    def excluded_modules(self) -> str:
        if _bundle_root() is None:
            return "skipped: not a packaged build"
        present = [name for name in EXCLUDED_MODULES if importlib.util.find_spec(name)]
        _expect(not present, present)
        return "none present"

    def licenses(self) -> str:
        """The build holds its license documents and SOURCES.md."""
        from crush.core import build_licenses

        folder = build_licenses.licenses_folder()
        if folder is None:
            _expect(_bundle_root() is None, "no license documents")
            return "skipped: not a packaged build"
        starts = {
            "LICENSE": "Apache License",
            "GPL-3.0.txt": "GNU GENERAL PUBLIC LICENSE",
            "README.txt": "Crush - licenses of this build",
            "THIRD_PARTY_LICENSES.txt": "THIRD-PARTY LICENSES",
            "SOURCES.md": "# Source code of the Crush builds",
        }
        for name, start in starts.items():
            text = (folder / name).read_text(encoding="utf-8")
            _expect(text.lstrip().startswith(start), name)
        names = [c["name"] for c in build_licenses.load_components(folder)]
        _expect({"Python", "peach", "pillow"} <= set(names), names)
        return f"{len(names)} packages and tools"

    def import_all(self) -> str:
        """Every crush module the build holds imports."""
        import pkgutil

        import crush

        count, failed = 0, []
        for info in pkgutil.walk_packages(crush.__path__, "crush."):
            if info.name.startswith("crush.tests") or info.name.endswith(".__main__"):
                continue
            count += 1
            try:
                importlib.import_module(info.name)
            except Exception as exc:
                failed.append(f"{info.name}: {exc!r}")
        _expect(not failed and count > 100, failed or f"only {count} modules")
        return f"{count} modules"

    # --- libraries ---

    def proto_schema(self) -> str:
        from crush.parsers.protobuf_schema import load_descriptor_set

        path = self.tmp / "event.proto"
        path.write_text(
            'syntax = "proto3"; import "google/protobuf/timestamp.proto";'
            " message Event { google.protobuf.Timestamp at = 1; }",
            encoding="utf-8",
        )
        names = load_descriptor_set(path)["message_names"]
        _expect(names == ["Event", "google.protobuf.Timestamp"], names)
        return ", ".join(names)

    def image(self, name: str, expected_format: str) -> str:
        from crush.core.pil_plugins import open_image

        image = open_image((self.fixtures / "selftest" / name).read_bytes())
        image.load()
        _expect((image.format, image.size) == (expected_format, (64, 48)),
                (image.format, image.size))
        return f"{image.format} {image.size[0]}x{image.size[1]}"

    def image_viewer(self) -> str:
        """The image viewer shows every format Crush decodes."""
        import io

        import PIL.Image
        from PySide6.QtGui import QImageReader

        from crush.core.pil_plugins import DECODED_FORMATS
        from crush.viewers.image_viewer import ImageViewer

        stored = {"HEIF": "image.heic", "AVIF": "image.avif", "JXL": "image.jxl"}
        for name in DECODED_FORMATS:
            if name in stored:
                data = (self.fixtures / "selftest" / stored[name]).read_bytes()
            else:
                buffer = io.BytesIO()
                PIL.Image.new("RGB", (64, 48), "red").save(buffer, name)
                data = buffer.getvalue()
            image = ImageViewer(data).decoded_image()
            _expect(image is not None and (image.width(), image.height()) == (64, 48), name)
        qt = " ".join(bytes(f.data()).decode() for f in QImageReader.supportedImageFormats())
        return f"{', '.join(DECODED_FORMATS)}; Qt reads: {qt}"

    def pdf_viewer(self) -> str:
        import io

        import PIL.Image

        from crush.viewers.pdf_viewer import _PdfPagesView

        buffer = io.BytesIO()
        PIL.Image.new("RGB", (64, 48), "red").save(buffer, "PDF")
        pixmap = _PdfPagesView(buffer.getvalue(), None)._render_current_page()
        assert pixmap is not None, "no page"
        colour = pixmap.toImage().pixelColor(pixmap.width() // 2, pixmap.height() // 2)
        _expect(colour.red() > 240 and colour.blue() < 15, colour.name())
        return f"page of {pixmap.width()}x{pixmap.height()}"

    def parser(self, name: str, parser_name: str) -> str:
        from crush.core.registry import ParserRegistry
        from crush.core.vfs import DirectoryVFS

        importlib.import_module("crush.parsers")
        folder = self.tmp / f"parse-{name}"
        folder.mkdir()
        shutil.copyfile(self.fixtures / name, folder / name)
        vfs = DirectoryVFS(folder)
        node = next(child for child in vfs.root().children if child.name == name)
        parser = ParserRegistry.best(node, vfs)
        _expect(type(parser).__name__ == parser_name, type(parser).__name__)
        assert parser is not None
        return type(parser.parse(node, vfs)).__name__

    def sqlcipher(self) -> str:
        import sqlcipher3

        path = str(self.tmp / "cipher.db")
        for statement in ("CREATE TABLE t(a)", "INSERT INTO t VALUES (7)", "SELECT a FROM t"):
            connection = sqlcipher3.connect(path)
            connection.execute("PRAGMA key = 'x'")
            row = connection.execute(statement).fetchone()
            connection.commit()
            connection.close()
        _expect(row == (7,), row)
        return "written and read back"

    def encrypted_image(self) -> str:
        """AD encryption: pycryptodomex, through cffi (needs pycparser)."""
        from Cryptodome.Util import _raw_api

        from crush.third_party.ewfprobe import ewfprobe

        path = self.fixtures / "acquisition" / "ftk-ad-e01.E01"
        with ewfprobe.open_ewf(str(path), password="ewfprobe-ad-test") as image:
            _expect(len(image.read(4096)) == 4096, "short read")
        _expect(_raw_api.backend == "cffi", _raw_api.backend)
        return "decrypted (cffi)"

    # --- Qt ---

    def input_plugins(self) -> str:
        from PySide6.QtCore import QLibraryInfo, QPluginLoader

        plugins = Path(QLibraryInfo.path(QLibraryInfo.LibraryPath.PluginsPath))
        loaded = []
        for folder in ("platforminputcontexts", "multimedia"):
            for path in sorted((plugins / folder).glob("*")):
                if path.suffix not in (".so", ".dll", ".dylib"):
                    continue
                loader = QPluginLoader(str(path))
                _expect(loader.load() or _bundle_root() is None, loader.errorString())
                loaded.append(path.stem)
        _expect(any("ffmpeg" in name for name in loaded), loaded)
        if sys.platform.startswith("linux"):
            for wanted in ("ibus", "compose"):
                _expect(any(wanted in name for name in loaded), f"{wanted} missing: {loaded}")
        return ", ".join(loaded)

    def text_input(self) -> str:
        from PySide6.QtCore import QEvent, Qt
        from PySide6.QtGui import QInputMethodEvent, QKeyEvent
        from PySide6.QtWidgets import QApplication, QLineEdit

        edit = QLineEdit()
        edit.show()
        for char in "aZ9ß":
            for kind in (QEvent.Type.KeyPress, QEvent.Type.KeyRelease):
                QApplication.sendEvent(
                    edit, QKeyEvent(kind, 0, Qt.KeyboardModifier.NoModifier, char)
                )
        commit = QInputMethodEvent()
        commit.setCommitString("é日")
        QApplication.sendEvent(edit, commit)
        _expect(edit.text() == "aZ9ßé日", edit.text())
        return "keys and input method"

    def play(self, name: str, video: bool) -> str:
        from PySide6.QtCore import QEventLoop, QTimer, QUrl
        from PySide6.QtMultimedia import QMediaPlayer, QVideoSink

        player, sink, loop = QMediaPlayer(), QVideoSink(), QEventLoop()
        seen: dict[str, Any] = {"frames": 0, "position": 0, "errors": []}

        def on_frame(frame: Any) -> None:
            seen["frames"] += frame.isValid()

        def on_position(position: int) -> None:
            seen["position"] = max(seen["position"], position)

        def on_status(status: QMediaPlayer.MediaStatus) -> None:
            if status == QMediaPlayer.MediaStatus.EndOfMedia:
                loop.quit()

        def on_error(_error: object, text: str) -> None:
            seen["errors"].append(text)
            loop.quit()

        sink.videoFrameChanged.connect(on_frame)
        player.positionChanged.connect(on_position)
        player.mediaStatusChanged.connect(on_status)
        player.errorOccurred.connect(on_error)
        player.setVideoSink(sink)
        player.setSource(QUrl.fromLocalFile(str(self.fixtures / "selftest" / name)))
        player.play()
        QTimer.singleShot(30_000, loop.quit)
        loop.exec()
        player.stop()
        _expect(not seen["errors"] and seen["position"] >= 900, seen)
        _expect(seen["frames"] >= 5 if video else True, seen)
        return f"{player.duration()} ms, {seen['frames']} frames"

    def pcm_audio(self, name: str, samples: int) -> str:
        """The audio the media viewer decodes itself (OGG, AMR); *samples*
        is the length the file states."""
        from crush.viewers.media_viewer import _decode_audio_pcm

        result = _decode_audio_pcm((self.fixtures / "selftest" / name).read_bytes())
        if isinstance(result, str):
            raise AssertionError(result)
        pcm, rate, channels = result
        _expect(len(pcm) == samples * channels * 2, (len(pcm), rate, channels))
        return f"{len(pcm)} bytes, {rate} Hz, {channels} ch"


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        print("Usage: crush --internal-self-test CRUSH_TESTS_FIXTURES_DIR", file=sys.stderr)
        return 2

    from PySide6.QtWidgets import QApplication

    app = QApplication(sys.argv[:1])
    failed = 0
    with tempfile.TemporaryDirectory(prefix="crush-self-test-", ignore_cleanup_errors=True) as tmp:
        c = _Checks(Path(argv[0]), Path(tmp))
        checks: list[tuple[str, Callable[[], str]]] = [
            ("no forbidden files", c.bundle_files),
            ("excluded modules", c.excluded_modules),
            ("license documents", c.licenses),
            ("import all modules", c.import_all),
            (".proto schema", c.proto_schema),
            ("PNG", lambda: c.image("image.png", "PNG")),
            ("HEIC", lambda: c.image("image.heic", "HEIF")),
            ("AVIF", lambda: c.image("image.avif", "AVIF")),
            ("JPEG XL", lambda: c.image("image.jxl", "JXL")),
            ("image viewer", c.image_viewer),
            ("PDF viewer", c.pdf_viewer),
            ("SQLite", lambda: c.parser("minimal.sqlite", "SQLiteParser")),
            ("SEGB", lambda: c.parser("minimal.segb2", "SegbParser")),
            ("SQLCipher", c.sqlcipher),
            ("encrypted E01", c.encrypted_image),
            ("Qt plugins", c.input_plugins),
            ("text input", c.text_input),
            ("play H.264/AAC", lambda: c.play("h264.mp4", True)),
            ("play HEVC/AAC", lambda: c.play("hevc.mp4", True)),
            ("play MP3", lambda: c.play("audio.mp3", False)),
            ("decode AMR", lambda: c.pcm_audio("audio.amr", 16_160)),
            ("decode OGG Vorbis", lambda: c.pcm_audio("vorbis.ogg", 88_200)),
            ("decode OGG Opus", lambda: c.pcm_audio("opus.ogg", 96_000)),
        ]
        for name, check in checks:
            try:
                result = {"check": name, "ok": True, "detail": check()}
            except Exception as exc:
                failed += 1
                result = {"check": name, "ok": False, "detail": f"{type(exc).__name__}: {exc}"}
            print(json.dumps(result), flush=True)
        print(json.dumps({"checks": len(checks), "failed": failed}), flush=True)
    del app
    return 1 if failed else 0
