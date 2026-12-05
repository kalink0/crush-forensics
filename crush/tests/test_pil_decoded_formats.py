# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Pillow opens image bytes only as the formats the image parser recognises."""
from __future__ import annotations

import io

from PIL import Image


def _saved(fmt: str, **kwargs) -> bytes:  # noqa: ANN003
    out = io.BytesIO()
    Image.new("RGB", (4, 4), "red").save(out, fmt, **kwargs)
    return out.getvalue()


def test_pillow_refuses_formats_outside_the_list_and_says_what_it_tried(qapp) -> None:
    from crush.viewers.image_viewer import _pillow_decode

    pixmap, reason = _pillow_decode(_saved("ICO"))
    assert pixmap is None
    assert "Not decodable as any of:" in reason
    assert "JPEG" in reason and "JPEG XL" in reason


def test_pillow_still_decodes_listed_formats(qapp) -> None:
    from crush.viewers.image_viewer import _pillow_decode

    pixmap, reason = _pillow_decode(_saved("WEBP"))
    assert reason == ""
    assert pixmap is not None and pixmap.width() == 4


def test_mpo_frames_are_counted_through_the_jpeg_entry() -> None:
    from crush.parsers.image_parser import _frame_count

    mpo = _saved("MPO", save_all=True, append_images=[Image.new("RGB", (4, 4))])
    assert _frame_count(mpo) == 2
