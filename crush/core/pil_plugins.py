# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Optional Pillow plugins for HEIF/HEIC/AVIF and JPEG XL, registered once,
and the one way Crush opens image bytes with Pillow.

Shared by the image parser (frame count) and the image viewer (decode), so
both see the same set of decodable formats.
"""
from __future__ import annotations

import io
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from PIL.Image import Image

# Pillow format IDs Crush decodes: the formats the image parser recognises
# by signature (JPEG also covers MPO, which Pillow opens through the JPEG
# plugin). Pillow ships openers for many more formats; those are not tried.
DECODED_FORMATS: tuple[str, ...] = (
    "JPEG", "PNG", "GIF", "BMP", "TIFF", "WEBP", "HEIF", "AVIF", "JXL",
)

# The same formats as named to the analyst.
DECODED_FORMAT_NAMES: tuple[str, ...] = (
    "JPEG", "PNG", "GIF", "BMP", "TIFF", "WebP", "HEIF/HEIC", "AVIF", "JPEG XL",
)

_missing: list[str] | None = None


def ensure_pil_plugins() -> list[str]:
    """Register the optional plugins (once) and return the names of the
    ones that are not installed."""
    global _missing
    if _missing is not None:
        return _missing
    missing: list[str] = []
    try:
        import pillow_heif
        pillow_heif.register_heif_opener()
    except ImportError:
        missing.append("pillow-heif")
    try:
        import pillow_jxl  # noqa: F401
    except ImportError:
        missing.append("pillow-jxl-plugin")
    _missing = missing
    return missing


def open_image(data: bytes) -> Image:
    """Open *data* with Pillow, trying only DECODED_FORMATS. Raises
    PIL.UnidentifiedImageError when none of them accepts the bytes."""
    import PIL.Image

    ensure_pil_plugins()
    return PIL.Image.open(io.BytesIO(data), formats=DECODED_FORMATS)
