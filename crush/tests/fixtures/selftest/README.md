# Files for the packaged build's self-test

Used by `crush/self_test.py`, which the build workflows run inside each release build.
All synthetic: ffmpeg's `testsrc` picture and `sine` tone.

| File | Written by |
|---|---|
| `h264.mp4` | ffmpeg 9.1: 320x240, 10 fps, 2 s, libx264 + AAC |
| `hevc.mp4` | the same picture and sound, libx265 (`hvc1`) + AAC |
| `audio.mp3`, `audio.amr`, `vorbis.ogg`, `opus.ogg` | ffmpeg 9.1: 2 s sine, libmp3lame / libopencore_amrnb / libvorbis / libopus |
| `image.png` | ffmpeg 9.1: 64x48 `testsrc` frame, source of the images below |
| `image.heic` | `heif-enc -q 60` (libheif 1.23.7) |
| `image.jxl` | `cjxl` 0.13.0 |
| `image.avif` | Pillow 13.0.0 |
