## What is Crush?

Crush is a digital forensic analysis workbench. It opens archives (ZIP, TAR, 7z), iOS and Android backups, raw and forensic disk images (E01 and others), logical evidence (L01, AD1), Cellebrite UFD/UFDX and UFDR extractions, folders and single files, and lets you look inside them with format-aware viewers, without extracting anything first. It is built for examiners who need to look inside a specific file or source, from the archive down to the hex, not run a full processing pipeline.

Its viewers cover the formats found on phones, computers and in browsers: SQLite (with WAL history, earlier database states, freed space, SQLCipher, Core Data), ESE (SRUM, Windows Search, WebCache), LevelDB and IndexedDB, Realm, MMKV, Hive, plists, ABX, SEGB, Protobuf, FlatBuffers, JSON, XML, the Chromium disk cache, logs, images, audio and video, PDF, and hex and text for everything else.

### How Crush treats evidence

- **Recognised by content.** A file's format is identified by its bytes, not its name. When the content isn't recognised and only the extension decides, the Properties panel says so. The built-in format database names the format, its platform, its forensic relevance and its specification, also for formats without a viewer.
- **Read-only.** Evidence is read in place and nothing is written next to it. Working copies (e.g. a SQLite database with its `-wal`) go to Crush's temp folder and are removed when their tab or source closes.
- **Unsupported is said.** A format, version or structure Crush can't decode is reported with the reason; an empty view is never the only signal.
- **Raw stays raw.** Where Crush shows the raw bytes, they are the bytes as stored. Bytes derived from them (e.g. decompressed) are shown separately and labelled, and a reading that rests on a heuristic is marked as one, with every candidate.
- **Checked every release.** Every release runs a forensic test suite on Linux, macOS and Windows (source immutability, no side-effect files, read-only media, known output, completeness, reproducibility) and attaches its result.

### How this reference is organised

1. **Opening evidence**: the sources Crush opens and how ([Opening Evidence](opening-evidence.md), disk images, logical evidence, Cellebrite exports).
2. **The interface**: the window, themes, the [Filesystem Panel](filesystem-panel.md) and its context menu.
3. **Viewers**: one section per viewer under [Viewer Tabs](viewer-tabs.md).
4. **Tools**: the [Properties Panel](properties-panel.md), [Format Reference](format-reference.md), [Value Inspector](value-inspector.md), BLOB Inspector, [External Tools](external-tools.md) and Run Analyzer.
5. **Getting data out**: [Exporting Files](exporting-files.md) and [Integrity Mode](integrity-mode.md).

What each parser decodes and where its limits are: [Format Support & Parser Limitations](https://github.com/kalink0/crush-forensics/blob/main/crush/docs/format-support.md).

---
