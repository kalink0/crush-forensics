# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Register built-in viewers."""
from __future__ import annotations

from crush.core.viewer_registry import ViewerRegistry


def _register_builtin_viewers() -> None:
    from crush.viewers.table_viewer import TableViewer
    from crush.viewers.tree_viewer import TreeViewer
    from crush.viewers.tree_text_viewer import TreeTextViewer
    from crush.viewers.hex_viewer import HexViewer
    from crush.viewers.text_viewer import TextView
    from crush.viewers.image_viewer import ImageViewer
    from crush.viewers.abx_viewer import AbxViewer
    from crush.viewers.protobuf_viewer import ProtobufViewer
    from crush.viewers.flatbuffers_viewer import FlatBuffersViewer
    from crush.viewers.realm_viewer import RealmViewer
    from crush.viewers.leveldb_viewer import LevelDbViewer
    from crush.viewers.mmkv_viewer import MMKVViewer
    from crush.viewers.chromium_cache_viewer import ChromiumCacheViewer
    from crush.viewers.hive_viewer import HiveViewer

    ViewerRegistry.register(
        "table",
        lambda r, n, v, p: TableViewer(r.data, p, source_name=n.name, **r.viewer_hints),
    )
    ViewerRegistry.register("tree", lambda r, n, v, p: TreeViewer(r.data, p))
    ViewerRegistry.register(
        "tree_text", lambda r, n, v, p: TreeTextViewer(r.data, p, **r.viewer_hints)
    )
    ViewerRegistry.register("hex", lambda r, n, v, p: HexViewer(r.data, p))
    ViewerRegistry.register("text", lambda r, n, v, p: TextView(r.data, p))
    ViewerRegistry.register("image", lambda r, n, v, p: ImageViewer(r.data, p))
    ViewerRegistry.register("abx", lambda r, n, v, p: AbxViewer(r.data, p))
    ViewerRegistry.register("protobuf", lambda r, n, v, p: ProtobufViewer(r.data, p))
    ViewerRegistry.register("flatbuffers", lambda r, n, v, p: FlatBuffersViewer(r.data, p))
    ViewerRegistry.register("realm", lambda r, n, v, p: RealmViewer(r.data, p))
    ViewerRegistry.register("leveldb", lambda r, n, v, p: LevelDbViewer(r.data, p))
    ViewerRegistry.register("mmkv", lambda r, n, v, p: MMKVViewer(r.data, p))
    ViewerRegistry.register("chromium_cache", lambda r, n, v, p: ChromiumCacheViewer(r.data, p))
    ViewerRegistry.register("hive", lambda r, n, v, p: HiveViewer(r.data, p))

    from crush.viewers.multi_log_viewer import MultiLogViewer
    # p is always the owning MainWindow (see viewer_factory.make_viewer's one
    # caller) -- pass its window id through so this viewer's background
    # workers can be attributed to it, same as the explicit "Open as Multi-
    # Log Studio" path in MainWindow._open_multi_log_window.
    ViewerRegistry.register(
        "multi_log",
        lambda r, n, v, p: MultiLogViewer(n, v, p, window_id=getattr(p, "_window_id", None)),
    )

    try:
        from crush.viewers.media_viewer import MediaViewer
        ViewerRegistry.register("media", lambda r, n, v, p: MediaViewer(r.data, p))
    except ImportError:
        pass

    try:
        from crush.viewers.pdf_viewer import PDFViewer
        ViewerRegistry.register("pdf", lambda r, n, v, p: PDFViewer(r.data, p, **r.viewer_hints))
    except ImportError:
        pass


_register_builtin_viewers()
