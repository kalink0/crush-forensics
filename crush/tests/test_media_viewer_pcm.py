# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Tests for the audio the media viewer decodes itself (_decode_audio_pcm)."""
from __future__ import annotations

import io
import struct
import wave
from pathlib import Path

import pytest

pytest.importorskip("av")

from crush.viewers.media_viewer import _decode_audio_pcm  # noqa: E402

_FIXTURES = Path(__file__).parent / "fixtures" / "selftest"


# Sample counts as the files state them: AMR-NB has 160 samples per frame
# (101 frames of 32 bytes after the 6-byte header); an OGG stream's last page
# holds the end position, for Opus including the pre-skip (96312 - 312).
@pytest.mark.parametrize(
    ("name", "rate", "samples"),
    [
        ("audio.amr", 8000, 101 * 160),
        ("vorbis.ogg", 44100, 88200),
        ("opus.ogg", 48000, 96312 - 312),
    ],
)
def test_pcm_is_as_long_as_the_file_says(name: str, rate: int, samples: int) -> None:
    result = _decode_audio_pcm((_FIXTURES / name).read_bytes())
    assert isinstance(result, tuple), result
    pcm, got_rate, channels = result
    assert (got_rate, channels, len(pcm)) == (rate, 1, samples * 2)


@pytest.mark.parametrize("channels", [1, 2])
@pytest.mark.parametrize("samples", [1, 333, 5001])
def test_pcm_holds_the_stored_samples_only(channels: int, samples: int) -> None:
    """Lossless input comes back byte for byte, nothing between the frames."""
    stored = b"".join(
        struct.pack("<h", (i * 37) % 20000 + 1) for i in range(samples * channels)
    )
    file = io.BytesIO()
    with wave.open(file, "wb") as out:
        out.setnchannels(channels)
        out.setsampwidth(2)
        out.setframerate(8000)
        out.writeframes(stored)
    assert _decode_audio_pcm(file.getvalue()) == (stored, 8000, channels)
