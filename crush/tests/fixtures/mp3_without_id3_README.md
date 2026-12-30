# mp3_without_id3.mp3

MPEG-1 Layer III audio without an ID3v2 tag: the file begins with a bare frame sync
(`FF FB`), so nothing in its content identifies it. Used by
`crush/tests/test_parser_choice.py` (opened by its `.mp3` name alone).

Made from `selftest/audio.mp3` (ffmpeg 9.1, 2 s sine, libmp3lame) by dropping its
45-byte ID3v2 tag (10-byte header + 35-byte body, size from the header's syncsafe
integer); the frames are unchanged:

```python
src = open("crush/tests/fixtures/selftest/audio.mp3", "rb").read()
size = (src[6] << 21) | (src[7] << 14) | (src[8] << 7) | src[9]
open("crush/tests/fixtures/mp3_without_id3.mp3", "wb").write(src[10 + size:])
```
