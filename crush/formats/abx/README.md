# ABX decoder

Reads ABX (Android Binary XML), the binary form of XML Android uses for
many system files from Android 12 on (for example
`/data/system/packages.xml` and the files under
`/data/system/users/<n>/`), and rebuilds it as XML text. Pure Python,
standard library only.

## Sources

Written from the AOSP sources, not from another reader:

- `frameworks/libs/modules-utils`: `java/com/android/modules/utils/BinaryXmlSerializer.java`,
  `BinaryXmlPullParser.java`, `FastDataInput.java`, `FastDataOutput.java`,
  `ModifiedUtf8.java`
- `frameworks/base`: `core/java/android/util/Xml.java`,
  `core/java/com/android/internal/util/ArtBinaryXmlPullParser.java`,
  `ArtBinaryXmlSerializer.java`, `ArtFastDataInput.java`,
  `ArtFastDataOutput.java`, `core/jni/android_util_CharsetUtils.cpp`
- `art`: `runtime/jni/jni_internal.cc` (`NewStringUTF`),
  `libdexfile/dex/utf.cc`, `utf-inl.h`

## Format

The file starts with the magic `ABX\0` (`41 42 58 00`, protocol version 0).
Then come tokens: one byte each, the token type in the low nibble and the
value type in the high nibble, followed by the value. Numbers are big-endian.

| Token types | Value types |
|---|---|
| `START_DOCUMENT` 0, `END_DOCUMENT` 1, `START_TAG` 2, `END_TAG` 3, `TEXT` 4, `CDSECT` 5, `ENTITY_REF` 6, `IGNORABLE_WHITESPACE` 7, `PROCESSING_INSTRUCTION` 8, `COMMENT` 9, `DOCDECL` 10, `ATTRIBUTE` 15 | `NULL` 1, `STRING` 2 (uint16 length + modified UTF-8), `STRING_INTERNED` 3 (uint16 index into the strings read so far; `FFFF` = a new string follows), `BYTES_HEX` 4 and `BYTES_BASE64` 5 (uint16 length + bytes), `INT` 6, `INT_HEX` 7 (int32), `LONG` 8, `LONG_HEX` 9 (int64), `FLOAT` 10 (float32), `DOUBLE` 11 (float64), `BOOLEAN_TRUE` 12, `BOOLEAN_FALSE` 13 |

A `START_TAG` is followed by its `ATTRIBUTE` tokens (interned name, then the
value of the token's value type).

## What is read, and how

Every token type and every value type above. Decoding stops at
`END_DOCUMENT` or the end of the file. When a token can't be read (a value
past the end of the file, an unknown value type, an interned-string index
that wasn't defined), decoding stops there with status `truncated`; the XML
up to there is kept and closed with a marker (see below).

### Strings

Strings are modified UTF-8 as `java.io.DataInput.readUTF` specifies: one,
two and three-byte sequences, U+0000 as `C0 80`, a supplementary character
as two three-byte surrogates (combined into one character). In addition, a
four-byte UTF-8 sequence for U+10000 to U+10FFFF is read as that character:
Android's platform serializer (`ArtFastDataOutput`, through JNI
`GetStringUTFRegion`) writes supplementary characters that way.

Invalid sequences are replaced with U+FFFD (status `invalid_utf8`, once per
file, with the count and the offset of the first one): a continuation byte
that isn't `10xxxxxx`, a sequence cut off by the string's end (one U+FFFD
for the lead byte and the continuation bytes before the cut), a byte that
can't start a sequence (`80`–`BF`, `F5`–`FF`), a four-byte sequence outside
U+10000 to U+10FFFF, and a surrogate without its partner. The string's
original bytes are in the file at the range of its node (attribute, text or
start-tag token).

Android has two readers, and they treat these cases differently:

- `ArtFastDataInput` (used by `Xml.newBinaryPullParser()`, the platform's
  reader) decodes with JNI `NewStringUTF`. It reads four-byte sequences,
  doesn't check continuation bytes, puts `?` for a sequence cut off by the
  string's end, keeps a lone surrogate in the string, and ends the string at
  a `00` byte.
- `com.android.modules.utils.FastDataInput` decodes with `ModifiedUtf8.decode`.
  It throws `UTFDataFormatException` on a bad continuation byte, a cut-off
  sequence and a byte that can't start a sequence (including the lead byte
  of a four-byte sequence), reads `00` as U+0000, and keeps a lone surrogate
  in the string.

## Text the decoder writes

The XML contains text that isn't in the file. Each piece, and how a caller
can tell:

| Text | When | Marked by |
|---|---|---|
| `<?xml version="1.0" encoding="utf-8"?>` and a newline | always, at the start | — (`XML_DECLARATION`) |
| `<abx-root>` … `</abx-root>` | around several top-level elements, so the XML has one root | `result.wrapper == "abx-root"`, status `multiple_roots`; no node |
| `<!--ENTITY_REF: …-->`, `<!--PROCESSING_INSTRUCTION: …-->`, `<!--DOCDECL: …-->` | for those tokens; `…` is the token's value | node of kind `comment` with origin `decoder`, status `unsupported_token` |
| `<!--ABX-DECODE-TRUNCATED at offset N: M bytes not decoded (error)-->` | where decoding stopped | node of kind `comment` with origin `decoder`, status `truncated` |
| `>` / `/>` closing a start tag; `</name>` from the `END_TAG` token's name | always | — |

Every element and every `COMMENT` token is a node with origin `file`.

### Values as text

| Value | Written as | Status |
|---|---|---|
| `INT`, `LONG` | decimal | — |
| `INT_HEX`, `LONG_HEX` | lowercase hex without `0x`; negative with `-` (`-10` for −16) | — |
| `DOUBLE` | Python `str()` of the value | — |
| `FLOAT` | the float32 widened to float64, as Python `str()` writes it (`1.1f` → `1.100000023841858`) | — |
| `BYTES_HEX` | lowercase hex | — |
| `BYTES_BASE64` | Base64 | — |
| `BOOLEAN_TRUE` / `BOOLEAN_FALSE` | `true` / `false` | — |
| `NULL` | empty | — |
| `&`, `<`, `>`, `"`, `'` in names, values, text and comments | XML entities | — |
| control characters XML 1.0 forbids (`00`–`08`, `0B`, `0C`, `0E`–`1F`) | `\xNN` | `control_chars`, once per file |
| invalid modified UTF-8 | U+FFFD | `invalid_utf8`, once per file |
| an empty start-tag name | `unknown` | `empty_start_tag` |
| `IGNORABLE_WHITESPACE` tokens | left out | — |
| a `CDSECT` token | `<![CDATA[…]]>` (control characters as above, no entities) | — |

## API

```python
from crush.formats import abx

result = abx.decode_abx(data)              # bytes in
result.xml                                 # the reconstructed XML (str)
result.warnings                            # list of abx.Status
result.wrapper                             # "abx-root" or None
for node in result.nodes:                  # elements and comments, document order
    node.kind, node.origin, node.name, node.start, node.end, node.attrs
```

- `decode_abx(data: bytes) -> AbxDecodeResult`
- `AbxDecodeResult`: `xml`, `warnings` (`Status` list), `nodes`
  (`AbxNode` list), `wrapper`.
- `AbxNode`: `kind` (`"element"` / `"comment"`), `origin` (`"file"` /
  `"decoder"`), `name` (the tag name as stored, `""` for a comment), `start`
  (the `START_TAG` token, or the whole comment token), `end` (the `END_TAG`
  token, or `None`), `attrs` (`(name, range)` per `ATTRIBUTE` token, file
  order), `text` (`TEXT`/`CDSECT` tokens before the first child node), `tail`
  (`TEXT`/`CDSECT` tokens after the node, up to the parent's next child node
  or end tag), `has_child`, `top_level` (outside every element), `span`.
  Ranges are half-open file offsets `(start, end)`.
- Constants: `PROTOCOL_MAGIC_VERSION_0`, the token and value types above
  (`START_TAG`, `ATTRIBUTE`, `TYPE_STRING`, …), `ORIGIN_FILE`,
  `ORIGIN_DECODER`, `WRAPPER_ELEMENT`, `XML_DECLARATION`.

## Statuses

Every status is a `Status` (`status.py`): `code`, `params` (plain JSON
values), `detail` (the error message where decoding stopped). Codes are
stable; the decoder never returns text meant for display.

| Code | Params | Meaning |
|---|---|---|
| `no_magic` | | the file doesn't start with `ABX\0`; nothing decoded, `xml` is empty |
| `truncated` | `offset`, `remaining`, `total`, detail | decoding stopped at the token at `offset`; `remaining` of `total` bytes not decoded |
| `empty_start_tag` | | a start tag with an empty name, written as `unknown` |
| `unsupported_token` | `token` | an `ENTITY_REF`, `PROCESSING_INSTRUCTION` or `DOCDECL` token, written as a comment |
| `dangling_attribute` | | an `ATTRIBUTE` token outside a start tag; read and left out |
| `unknown_token` | `token` | a token type not listed above; its value read and left out |
| `control_chars` | | control characters written as `\xNN` (once per file) |
| `invalid_utf8` | `count`, `offset` | `count` invalid sequences in the file's strings, each written as U+FFFD; `offset` is the file offset of the first (once per file) |
| `multiple_roots` | `count` | `count` top-level elements, wrapped in `<abx-root>` |

## Command line

```
python -m crush.formats.abx FILE [--json]
```

- Without `--json`: the XML on stdout, exactly `result.xml` as UTF-8; every
  status on stderr, one per line (code, params as JSON, detail in
  parentheses).
- `--json`: `file`, `xml`, `wrapper`, `statuses` (each `code`, `params`,
  `detail` where set) and `nodes`: every node in document order with `kind`,
  `origin`, `name`, `start`, `end`, `attrs` (`name`, `range`), `text`,
  `tail`, `has_child`, `top_level`. Nothing is left out or shortened.
- Exit code 0 when the file was read, also when a status says it isn't ABX
  or decoding stopped. 1 when the file can't be read, 2 for wrong arguments.

## Dependencies

Standard library only.

## License

Apache-2.0.
