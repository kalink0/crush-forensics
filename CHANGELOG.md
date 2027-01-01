# Changelog

All notable changes to Crush will be documented in this file.

## Unreleased

### Security

- A UFD or UFDX can no longer open or hash files outside its own folder: a dump, hash or extraction it names by an absolute, drive or network path, or with `..`, is not looked up and says so. ([@ucsurf](https://github.com/ucsurf), [GHSA-q5wp-v94x-jgj7](https://github.com/kalink0/crush-forensics/security/advisories/GHSA-q5wp-v94x-jgj7))

### New Features

- Added to the LevelDB and SQLite viewers -> Support for IndexedDB databases of Chromium (LevelDB and SQLite), Firefox and WebKit: databases, stores, indexes and records with decoded keys and values, blobs and files, and older versions from the WAL and freed space.
- Added to parsers and viewers -> Support for Hive boxes (Dart/Flutter): every frame with its state, values by their declared type, encrypted boxes with the key, and frames after a damaged spot listed as recovered.
- Added to the SQLite viewer -> Support for stepping through the database states a WAL gives and querying them, with tables a checkpoint made unrecoverable refused.
- Added to the context menu -> Support for sending selected files and folders to programs the analyst sets up (**Tools → External Tools…**, **Send to**), with tool setups to import and export; entries from archives and images are copied first, a tool can collect only files of given names from a selected folder, and each run's exit code is logged. An example setup for Corrobora is included. ([@Gear-I](https://github.com/Gear-I), [#251](https://github.com/kalink0/crush-forensics/pull/251), [#266](https://github.com/kalink0/crush-forensics/pull/266))
- Added to the release builds -> Support for Linux aarch64 (ARM64) as an AppImage. ([@Lazza](https://github.com/Lazza), [#267](https://github.com/kalink0/crush-forensics/issues/267))
- Added to images -> Support for EXIF in PNG, WebP and JPEG XL and for PNG `zTXt`/`iTXt` text; the `EXIF` row counts several EXIF blocks and names where a file's structure ends early. ([@Gear-I](https://github.com/Gear-I), [#240](https://github.com/kalink0/crush-forensics/pull/240), [#241](https://github.com/kalink0/crush-forensics/pull/241))
- Added to the Media viewer -> Support for AIFF/AIFF-C and CAF audio, recognised by content.
- Added to text views and the **Value:** bar of tree views -> Support for word wrap, switched on with **Wrap lines** in the text view's toolbar or **Wrap** next to the Value field. ([@charpy4n6](https://github.com/charpy4n6), [#254](https://github.com/kalink0/crush-forensics/pull/254))
- Added to the Properties panel -> Support for narrow docks: long values such as paths and hashes wrap, a value that doesn't fit beside its label goes under it and the **Open Format Info…** / **Compute Hash…** buttons stack; copying gives the value as stored. ([@charpy4n6](https://github.com/charpy4n6), [#255](https://github.com/kalink0/crush-forensics/pull/255))
- Added to the Properties panel and status bar -> Support for saying when a file was opened by its extension alone because its content was not recognised.
- Added to the format database -> Support for naming Nano (XNO) node `data.ldb`/`wallets.ldb` files as LMDB environments. ([@dhyabi2](https://github.com/dhyabi2), [#264](https://github.com/kalink0/crush-forensics/pull/264))

### Changed

- The release binaries are now distributed under GPL-3.0-or-later, because they contain GPL libraries (x264, x265 and others); the source code stays Apache-2.0. Every build holds the license texts of the packages it bundles (**Help → About → Licenses**), and `SOURCES.md` links their source code.
- The Linux AppImage names its architecture: `crush-linux-x86_64-<version>.AppImage` and `crush-linux-aarch64-<version>.AppImage`.
- The Linux AppImage is about half the size: it no longer bundles Qt modules Crush doesn't use (WebEngine, Designer, Charts, SQL drivers and others). No build bundles Qt's Virtual Keyboard anymore.
- The tree's context menu groups hand-offs in submenus: **Send to** (Peach and external tools), **Open With** (was **Open External**) and, for a file, **Multi-Log Studio**.
- Bundled [peach-forensics](https://github.com/kalink0/peach-forensics) updated to v0.12.0 (from v0.11.0).

### Bug Fixes

- Fixed an iTunes backup inside a ZIP showing one member's content under another member's name; a file the ZIP holds more than once says which copy is shown.
- Fixed a file opening in the viewer its name suggests whatever its content: an ESE database or an MP4 named `.jpg`, a PDF named like an image, audio or video file, an XML document named `.plist`; the content decides.
- Fixed JSON starting with a UTF-8 byte order mark not being recognised and not being read.
- Fixed names, paths, values and messages from the evidence that look like HTML being shown as formatted text in the Properties panel, dialogs, message boxes, tooltips and viewer status lines; they are shown as stored. ([@Gear-I](https://github.com/Gear-I), [#242](https://github.com/kalink0/crush-forensics/pull/242))
- Fixed copying changing what is shown: text views, the **Value:** field and other text panes changed Windows line endings, lone CRs, non-breaking spaces and line separators, and **Ctrl+C** in lists, tables and trees copied a shortened preview (in the SQLite viewer's Core Data pane, the grid's selected rows). The copy is now the value as shown, character for character. ([#257](https://github.com/kalink0/crush-forensics/issues/257))
- Fixed **Copy Hex**, **Copy ASCII** and **Copy All** in the hex viewer copying only the shown page of a larger file; **Copy Hex** and **Copy ASCII** now copy the selection, and **Copy All** is removed. ([#256](https://github.com/kalink0/crush-forensics/issues/256))
- Fixed the window freezing for seconds or minutes when a selected row, cell or value of tens of KB has its bytes highlighted in the hex pane.
- Fixed temporary copies of evidence staying in the temp directory; they are removed when their tab or source closes, and at the latest when Crush exits.
- Fixed the SQLite viewer's WAL Frames, WAL history and rollback journal rows showing a record under the table its page belongs to now; a page freed or reused since keeps the table it belonged to when the record was written.
- Fixed the SQLite viewer reading only the first segment of a rollback journal that holds several, so its pre-rollback state mixed pages from before and after the interrupted transaction and its journal rows missed records.
- Fixed the SQLite viewer's WAL history, WAL Frames, Freelist Recovery, Freeblocks, journal rows and Show Hex leaving out WITHOUT ROWID tables; they now cover them like rowid tables.
- Fixed the SQLite viewer's WAL history, WAL Frames and pre-rollback state showing values of tables with generated columns under the wrong columns; such records, and any record that doesn't fit its table's columns, are now shown as stored.
- Fixed text that isn't valid UTF-8 showing with replacement characters (�) in the SQLite viewer's WAL Frames, WAL history, Freelist Recovery and rollback journal rows; it is shown as its stored bytes, as in the table grid.
- Fixed the SQL bar, views, Summary and DB Info failing for an SQLCipher database opened with its password or key.
- Fixed the SQLite viewer's Freeblocks, Unallocated Space and Rollback Journal tabs leaving out page 1, where the remains of deleted schema entries such as a dropped table's `CREATE TABLE` are kept.
- Fixed Show Hex marking bytes beyond the page for a freeblock that runs past its page end in the SQLite viewer's Freeblocks and Rollback Journal tabs.
- Fixed nullable Boolean and OldDateTime columns in Realm files of file format 9 and earlier showing an extra first value, which shifted every row's value by one and showed nulls as values. ([@jsibitoye](https://github.com/jsibitoye), [#248](https://github.com/kalink0/crush-forensics/pull/248))
- Fixed the Realm viewer leaving out free-list entries that point outside the file or have no matching size; they are listed with the reason in Freed Data and File Structure.
- Fixed an encrypted Realm file that ends inside a page reading as complete; the bytes after the last whole page are named in the Properties panel.
- Fixed the Realm viewer reading arrays that hold only zeros as empty, which showed free-list versions as missing with a false length mismatch and some strings and binaries with the wrong null state; and fixed values lost without a note where the file ends inside an array: the table or free list now says so, and row keys that are not in the file stay empty instead of being guessed.
- Fixed the Realm viewer showing some values wrong: timestamps without their nanoseconds, text that isn't valid UTF-8 with replacement characters (now its stored bytes), empty lists and Decimal128 zeros as null, and in damaged files undecodable columns as null, unreadable row keys as 0 and strings with broken offsets as almost all stored text; these now show a marker and a note.
- Fixed an encrypted Realm file without a whole data page asking for the key again as if it were wrong; it opens and says that the key could not be checked.
- Fixed Realm tables showing under the name of the next table, and the deleted class's slot as a failed table, after a class was deleted from the database; the Properties panel now counts the deleted class under "Removed tables".
- Fixed Realm column names with non-ASCII characters showing as `col_N`, and spaces at the start or end of a column name being removed.
- Fixed the `C2PA` row of a JPEG, PNG or GIF and the `EXIF` row of a JPEG saying "Not present" when the file ends before its end marker (they now name the offset where the scan stopped), and EXIF in a JPEG not being found when fill bytes stand before a marker.
- Fixed OGG, Opus and AMR audio in the Media viewer playing with short silences between its frames (an AMR recording lasted 20 % longer than stored), the Pause button not pausing it, and seeking in it stopping playback.
- Fixed loading a `.proto` schema in the Protobuf viewer and the BLOB Inspector failing in the release builds, and schemas that import `google/protobuf/*.proto` failing everywhere; a compiler that can't be loaded is now reported with its reason.
- Fixed Format Info saying a file's format is unknown when the Properties panel names it (e.g. JSON).
- Fixed long tab titles in the LevelDB, Realm, MMKV and Chromium Cache viewers being cut off; the tab bar scrolls instead.
- Fixed **Open With → Choose App…** (was **Open External (Choose App…)**) in the Linux AppImage starting the chosen app with Crush's bundled libraries, which could make it fail to start.
- Fixed a ticked checkbox or radio button looking unticked when it is disabled. ([@Gear-I](https://github.com/Gear-I), [#252](https://github.com/kalink0/crush-forensics/issues/252))
- Fixed ABX strings with invalid characters showing U+FFFD with no notice, and emoji and other characters outside the Basic Multilingual Plane showing as four U+FFFD; such characters are now shown, and the Properties panel says how many invalid sequences there are and where the first one is.
- Fixed an ABX file that ends inside a string or byte value showing the bytes up to the end as the whole value with no notice; the Properties panel now gives the offset where decoding stopped.
- Fixed the Protobuf, SEGB and FlatBuffers timestamp candidates for Chrome/WebKit microseconds, Cocoa and Unix doubles showing whole seconds only, and small integers in 8-byte fields showing a Cocoa timestamp candidate; the candidates now show every digit the value holds.

## v0.27.1 - 2026-12-23

### Security

- An iTunes/Finder backup can no longer show files from outside the backup as its content: a `fileID` that is not a SHA-1 hash (such as an absolute path, a path with `../` or a network share) is not looked up and says so, and a symbolic link or junction in place of a stored file is shown with its target instead of followed. ([@S-Venky-06](https://github.com/S-Venky-06), [GHSA-8qpf-cxfh-9rr8](https://github.com/kalink0/crush-forensics/security/advisories/GHSA-8qpf-cxfh-9rr8))
- A Windows junction in an opened folder is shown as a link with its target instead of being opened as a folder, as symbolic links already were.

## v0.27.0 - 2026-12-05

**Focus: ESE database support; hex provenance for ABX and binary plists; export into ZIP archives; Italian translation; bundled qnxprobe updated to v1.88.**

### New Features

- Added to the user interface -> Support for Italian. ([@geckosit](https://github.com/geckosit), [#225](https://github.com/kalink0/crush-forensics/issues/225))
- Added a parser for ESE (Extensible Storage Engine / JET Blue) databases such as SRUM `SRUDB.dat`, `Windows.edb`, `WebCacheV01.dat` and `ntds.dit`: every table in the Table Viewer with each record's state (Live or Deleted) and page, values decoded by their declared column types and codepages, multi-valued, long and compressed values, a [Schema] table and a SQLite copy for SQL. Show Hex highlights the bytes of a row or cell, and a clicked byte selects its cell. ([@Gear-I](https://github.com/Gear-I), [#210](https://github.com/kalink0/crush-forensics/pull/210), [#212](https://github.com/kalink0/crush-forensics/pull/212), [#213](https://github.com/kalink0/crush-forensics/pull/213), [#214](https://github.com/kalink0/crush-forensics/pull/214))
- Added to ABX files -> Support for the tree's Show Hex pane over the file: an element, its tag, each attribute, its text and each `<map>` entry highlight the tokens they were decoded from, and a clicked byte selects its row. ([@Gear-I](https://github.com/Gear-I), [#216](https://github.com/kalink0/crush-forensics/pull/216))
- Added to binary plists -> Support for the Tree Viewer's Show Hex pane on the trees of the stored structure (Decoded, unless it is a resolved NSKeyedArchiver archive, and Stored archive): a row highlights its object's bytes, a dictionary entry its key too, and a clicked byte selects its row. ([@Gear-I](https://github.com/Gear-I), [#220](https://github.com/kalink0/crush-forensics/pull/220))
- Added to raw disk images -> Support for what the reader reports beyond the listing: per-file notes on the content (e.g. exFAT ValidDataLength, FAT copies that disagree, APFS previous size, NTFS records read despite a failed check), the volume's state and post-listing checks, why a name's inode can't be read, exFAT orphan entries in `$Orphaned` and YAFFS objects no listing reaches in `$Unreached`.
- Added to exports -> Support for exporting files and folders into a ZIP archive (**Export to ZIP…**, also for several entries), new or added to an existing one, with a choice of structure, compression, AES-256 password and split parts. Lists beside the archive record the hashes, the renamed, replaced and unreadable files, the sources and where each entry's time comes from. ([@BrunoFischerGermany](https://github.com/BrunoFischerGermany), [#209](https://github.com/kalink0/crush-forensics/pull/209))
- Added to integrity mode -> Support for a list of every time the evidence stores for each exported file (`crush-export-evidence-times.txt`), for folder and ZIP exports.

### Changed

- Ctrl+W closes the current tab instead of the window; with no tab open it asks first. *File → Close Window* still closes the window. ([@jensstigaard](https://github.com/jensstigaard), [#223](https://github.com/kalink0/crush-forensics/pull/223))
- Text, hex and log views use Consolas, or the system's monospace font where it isn't installed, instead of Courier New. ([@jensstigaard](https://github.com/jensstigaard), [#224](https://github.com/kalink0/crush-forensics/pull/224))
- Bundled [qnxprobe](https://github.com/abrignoni/qnxprobe) updated to v1.88 (from v1.87). In raw disk images, a deleted NTFS or FAT32 file whose clusters can't be tied to it is listed as not recoverable; a recoverable deleted FAT/exFAT file says its content is unverified, as these filesystems don't record cluster reuse; an fscrypt-encrypted ext4/F2FS file reads as its stored ciphertext and says so; a file whose block map or run list no longer reaches part of it is refused with that reason.
- Requires Pillow 13.0, pypdf 6.21.4 and brotli 1.2.1 (fixes for decoder flaws reachable from evidence files) and cryptography 50.0 (48.0.1 on Intel macOS); release and nightly builds install from a hashed lock file. On Windows, python-magic-bin replaces python-magic, which could load Git's libmagic from PATH and hang.
- Images go to Pillow only as the formats Crush recognises (JPEG, PNG, GIF, BMP, TIFF, WebP, HEIF/HEIC, AVIF, JPEG XL); bytes none of them accepts say which formats were tried.
- An entity reference in an XML file is shown as written (`&name;`), with the value its DTD declares next to it, instead of replaced by that value.
- A Chromium cache entry's derived body stops at 512 MiB and says so; **Decode completely** decodes all of it. RAW is unchanged.
- The Table Viewer's CSV export writes every row, not only those the grid shows, with the search filter and timestamp formats applied; a BLOB cell holds its complete bytes as Base64 instead of `<BLOB n B>`.

### Bug Fixes

- Copies for an external tool (Send to Peach, Send Biome Streams to Peach, Run Analyzer) check the temp directory's free space first, can be cancelled, say why they failed, are logged and, in integrity mode, hashed as Open External's are, and leave nothing behind when they fail. ([@Gear-I](https://github.com/Gear-I), [#229](https://github.com/kalink0/crush-forensics/pull/229))
- A comment, processing instruction or entity reference in an XML or ABX file is shown in the tree as `#comment`, `?target` or `&name;` instead of an internal name with a memory address (`<cyfunction Comment at 0x…>`). ([@Gear-I](https://github.com/Gear-I), [#217](https://github.com/kalink0/crush-forensics/pull/217))
- Type indexing no longer stays paused for the rest of the session when a window is closed right after scrolling a table in it.
- A name with `..` (or, on Windows, `\`, a drive or a root) in an archive member or a PDF attachment can no longer lead outside the target folder: when the member is opened as LevelDB, Unified Log or MMKV or sent to Peach or Run Analyzer, or the attachment is saved.
- A folder export no longer loses files whose names are equal once made Windows-safe or differ only in case (they are numbered and listed in `crush-export-renames.txt`); on Windows its hash list writes paths with `/` instead of `\`.
- A SQLite table, view or index whose name holds `]` shows its own rows and columns instead of those of another table; a view with more than 10,000 rows says that only the first ones are shown.
- Selecting a Chromium cache entry whose small body decodes to gigabytes no longer freezes Crush or fills its memory.
- Text after a child element in an XML or ABX file is shown in the tree (as `@tail`) instead of being left out; XML past a limit of the XML library (256 levels, a 10 MB text node) or nested deeper than Crush can follow is reported as that limit instead of as malformed.
- ATX textures from iOS 18 and 26 whose header gives an unlisted pixel-format pair next to the ASTC 4x4 GL format, or whose payload is stored in raster order, now decode instead of showing "image decode unavailable". ([@abrignoni](https://github.com/abrignoni), [#205](https://github.com/kalink0/crush-forensics/pull/205))

## v0.26.0 - 2026-11-23

**Focus: Compute Hash for files and folders; cancelling opening, unlocking, exports and type indexing; iOS container folders by their identifier; KTX textures in more formats; bundled qnxprobe v1.87 and ewfprobe v0.17.3 add ASIF images, L01 SHA-1 verification and a stricter Verify Acquisition Hash.**

### New Features

- Added to opening sources, unlocking volumes, exports and `.logarchive` export -> Support for cancelling: a cancelled source is not opened, a cancelled export keeps what it wrote marked as incomplete in `crush-export-cancelled.txt`, and a cancelled hash in integrity mode is logged while the data still opens.
- Added to the type indexing -> Support for stopping and resuming it from the status bar; the status bar says how far it got.
- Added to raw disk images -> Support for the Accessed, Changed and Birth times of ext2/3/4, APFS, HFS+ and Btrfs entries in the Properties panel, and HFS+'s Backup date where set.
- Added to the filesystem panel -> Support for showing iOS container folders (any folder holding a `.com.apple.mobile_container_manager.metadata.plist`: app data, app groups, extensions, app bundles, system groups and system containers) by the identifier of their owner in that plist (`MCMMetadataIdentifier`) instead of their GUID, in italics with the GUID in the tooltip; the name filter finds them by either. Toggled under View → Show iOS Container Identifiers (on by default). ([@jensstigaard](https://github.com/jensstigaard), [#196](https://github.com/kalink0/crush-forensics/pull/196))
- Added to the Properties panel -> Support for the identifier of an iOS container folder, or the reason its metadata plist gives none.
- Added to the Filesystem and Properties panels -> Support for hashing files and folders with MD5, SHA-1 and/or SHA-256 (Compute Hash), shown in the Properties panel while the source is open and searchable with the filter's `hash:` token.
- Added to Verify Acquisition Hash -> Support for every finding of the image reader: files whose content wasn't collected, unreadable files and chunks, chunk tables failing their checksum, segments of another acquisition and AD1 bytes its item tree doesn't reach, in a full report instead of "Could not verify" for L01, AD1 and ASIF.
- Added to disk image hints -> Support for ASIF (Apple Sparse Image Format): named by its type, recognised inside archives and images, and by the name `.asif`.

### Changed

- KTX textures in more pixel formats now decode to an image instead of showing as text: ASTC at every block size (previously only 4x4), ETC1/ETC2/EAC, PVRTC 1, BC1/BC3/BC4/BC5/BC7, and uncompressed 8-bit RGBA/BGRA/RGB/BGR/luminance/alpha. New dependency: [texture2ddecoder](https://github.com/K0lb3/texture2ddecoder). KTX files are now also matched by the Image type filter in the filesystem and search panels. ([@jensstigaard](https://github.com/jensstigaard), [#197](https://github.com/kalink0/crush-forensics/pull/197))
- A LevelDB table block that can't be read, decompressed or read to its end is skipped and named with its offset and whether its stored checksum matches; the blocks after it are still read, as LevelDB reads on.
- Bundled [ccl_leveldb](https://github.com/cclgroupltd/ccl_chromium_reader) updated to v0.6 (from v0.4), with [ccl_simplesnappy](https://github.com/cclgroupltd/ccl_simplesnappy) bundled from its own repository.
- Bundled [qnxprobe](https://github.com/abrignoni/qnxprobe) updated to v1.87 (from v1.75) and [ewfprobe](https://github.com/abrignoni/ewfprobe) to v0.17.3 (from v0.15.0). ([@abrignoni](https://github.com/abrignoni), [#195](https://github.com/kalink0/crush-forensics/pull/195), [#200](https://github.com/kalink0/crush-forensics/pull/200))
- Bundled [mmkv-parser](https://github.com/abrignoni/mmkv-parser) updated to v1.3.0 (from v1.1.0).
- An MMKV store with an AES vector that doesn't read as plaintext is reported as encrypted or damaged, as the two can't be told apart without the key.

### Bug Fixes

- A QNX6 volume with 8, 16 or 32 KiB blocks in a raw disk image listed no files; it now lists them.
- A QNX6 volume whose superblocks were written before any clock was set (ctime and atime outside 1995 to 2050) was left out of a raw disk image; it is now read when its checksum holds.
- An extended partition of a raw disk image is no longer listed as a QNX6 volume of its own when its last logical volume ends where it ends.
- An MMKV store whose `.crc` holds an AES vector but whose recorded data size is 0, as MMKV leaves a store it clears, is no longer reported as AES-encrypted, or as decrypted when a key is given; it opens empty with its encryption shown as unknown.
- A plaintext MMKV store whose `.crc` holds an AES vector, opened with a key, is read as plaintext with the key reported as ignored, instead of failing as a wrong key.
- Floating panels (Filesystem, Properties, Log) can be resized by dragging their edges and corners; the resize border was a few pixels wide and hard to hit. ([@jensstigaard](https://github.com/jensstigaard), [#198](https://github.com/kalink0/crush-forensics/pull/198))
- Opening a folder that no viewer recognises by its files, such as Android WebView's `HTTP Cache` (which holds the caches `Cache_Data` and `Code Cache/js`), shows a warning instead of only a status bar message.
- A KTX texture whose data is shorter than its declared dimensions need is no longer passed to the decoder, which would read past the end of the data; the reason is shown instead. ([@jensstigaard](https://github.com/jensstigaard), [#197](https://github.com/kalink0/crush-forensics/pull/197))
- A KTX texture whose width or height isn't a multiple of its block size (ASTC, and PVRTC 2bpp below its minimum size) is no longer decoded scrambled.
- In integrity mode, an entry with no content read or stored (e.g. a FIFO or device file) is no longer logged and listed in `crush-export-hashes.txt` with the SHA-256 of empty data; it is marked as not hashed.

## v0.25.0 - 2026-11-07

**Focus: Chromium Disk Cache, FlatBuffers and Core Data stores; protected and split UFDR reports; bundled peach updated to v0.11.0.**

### New Features

- Added to translations -> Support for offering a language under View → Language from 90 % of its app texts, with format knowledge texts optional and marked as such in Qt Linguist; `scripts/i18n.py check` and `release` show app, format knowledge and website texts separately.
- Added to parsers and viewers -> Support for Chromium Disk Cache folders (Simple and Blockfile): HTTP, WebView, Cronet, CacheStorage and Code Cache with headers, times, certificates, bodies and index records without entry files; GPU/shader caches open with their content not decoded.
- Added to the Chromium Disk Cache parser -> Support for HTTP cache keys from before Chromium 95; a key that is only a URL shows its URL and is marked as HTTP cache or CacheStorage (heuristic).
- Added to parsers, viewers and the BLOB Inspector -> Support for FlatBuffers, schema-less with every reading marked as a heuristic, or decoded with a `.fbs` or `.bfbs` schema.
- Added to the Media Viewer -> Support for C2PA Content Credentials and the XMP Digital Source Type in MP4/MOV/M4A/3GP, WAV/AVI, MP3 and FLAC with an ID3v2 tag, and Ogg.
- Added to the Image Viewer's C2PA detection -> Support for BigTIFF and a C2PA tag in any IFD of a TIFF's main chain.
- Added to the SQLite viewer -> Support for Core Data stores (entities, relationships, model, persistent history, primary keys, external data).
- Added to plists -> Support for compiled Core Data models (`.mom`).
- Added to Cellebrite UFDR -> Support for protected (encrypted) reports: one protected without a password opens directly, one protected with a password prompts for it; a wrong password is reported rather than showing an empty or garbled tree.
- Added to ZIP archives and Cellebrite UFDR -> Support for split (segmented) sets (`.z01`, `.z02`, … and the final `.zip`/`.ufdr`), opened from any part; a missing part is named rather than giving a partial tree.

### Changed

- The `C2PA` row names where a scan stopped and lists unevaluated C2PA data under `C2PA scan notes`; several Manifest Stores are shown numbered.
- Bundled [peach](https://github.com/kalink0/peach-forensics) updated to v0.11.0 (from v0.10.0), with a translatable interface (German included) and 53 AUL rules. See its [release notes](https://github.com/kalink0/peach-forensics/releases/tag/v0.11.0).

### Bug Fixes

- For an opened LevelDB folder, **Open Format Info…** opens again and the Properties panel shows the format's platforms and relevance.
- An SQLite database in an archive, backup or disk image no longer reads a `-wal` or `-journal` file from the same path on the examiner's own computer as its companion.
- The macOS app is no longer reported as damaged: Qt's bundled developer tools made its signature invalid. ([@CyberMike81](https://github.com/CyberMike81), [#182](https://github.com/kalink0/crush-forensics/pull/182))
- A binary file whose first byte happens to be `<`, `{` or `[` no longer opens as a broken XML or JSON document; an XML file with a UTF-8 BOM now opens as XML.
- A 7z archive opened with a wrong password is always reported as such, rather than occasionally failing with "Already at end of stream".

## v0.24.0 - 2026-10-26

**Focus: German as the first translation; NSKeyedArchiver resolution extended to all $top keys, XML archives and embedded plists; the BLOB Inspector shows Protobuf in the Protobuf viewer's tree; SQLite WAL frames used only when SQLite would use them; qnxprobe v1.75 / ewfprobe v0.15 with macOS compressed files and more robust image handling.**

### New Features

- Added to the user interface -> Support for German. ([@BrunoFischerGermany](https://github.com/BrunoFischerGermany), [#170](https://github.com/kalink0/crush-forensics/pull/170))
- Added to View → Language -> Support for restarting Crush right away to apply the chosen language.
- Added to the Format Reference site -> Support for German, with any text not yet translated shown in English and marked.
- Added to the Format Reference -> Support for links to the matching [4n6 Notes](https://4n6.be-binary.de/) pages. ([#175](https://github.com/kalink0/crush-forensics/pull/175))
- Added to raw disk images -> Support for macOS compressed files on APFS and HFS+ (zlib, LZVN, LZFSE and stored), read as macOS reads them. A file compressed with LZBITMAP is listed and refused with the reason. ([@abrignoni](https://github.com/abrignoni), [#172](https://github.com/kalink0/crush-forensics/pull/172))
- Added to raw disk images -> Support for naming acquisition chunks whose stored data ran out, which are read with zeros, on the source and in Verify Acquisition Hash. ([@abrignoni](https://github.com/abrignoni), [#172](https://github.com/kalink0/crush-forensics/pull/172))
- Added to the BLOB Inspector -> Support for showing Protobuf, schema decodes included, in the Protobuf viewer's tree, with its text and JSON export for Copy and Export.
- Added to the Protobuf viewer and BLOB Inspector -> Support for showing a field that reads both as a nested message and as text as two candidates, marked as a heuristic.
- Added to plists -> Support for resolving NSKeyedArchiver archives in XML form.
- Added to plists -> Support for resolving every `$top` key of an NSKeyedArchiver archive, not only `root`.
- Added to plists -> Support for `NSUUID` values as UUID strings.
- Added to plists and the BLOB Inspector -> Support for plists embedded in bytes values, decoded in a child row next to the bytes.
- Added to plists -> Support for XML plists with a BOM or whitespace before the XML, or without an XML declaration.

### Bug Fixes

- Fixed floating panels (Filesystem, Properties, Log) that could not be moved on Wayland; undock them by double-clicking the title bar.
- Fixed Copy Selected Hex/ASCII in hex panes copying the wrong rows or nothing when a selection starts or ends mid-row, and Search Selected taking one byte too many.
- Fixed control characters in Protobuf strings breaking rows and indentation in the Protobuf viewer and BLOB Inspector.
- Fixed the Protobuf JSON export holding only the first 64 bytes of a nested message's raw bytes.
- Fixed one `NSDate` outside the date range, or NaN, leaving a whole NSKeyedArchiver archive unresolved.
- Fixed an XML plist with a UTF-8 BOM being identified as an XML document in the format information.
- Fixed the BLOB Inspector's plist text reporting a recursion or index error instead of the cycle or missing reference in an NSKeyedArchiver archive.
- Fixed HFS+ file names holding `:` in raw disk images being read as a folder path (`a:b.txt` showed as `a/b.txt`). ([@abrignoni](https://github.com/abrignoni), [#176](https://github.com/kalink0/crush-forensics/pull/176))
- Fixed an E01 or L01 chunk table that fails its checksum being read as stored, which could put another chunk's data in its place; its table2 copy is read instead. ([@abrignoni](https://github.com/abrignoni), [#176](https://github.com/kalink0/crush-forensics/pull/176))
- Fixed a VHDX whose log updated disk data being read without the update, and a QCOW reading a file of its backing file's name outside its folder ahead of the one beside it. ([@abrignoni](https://github.com/abrignoni), [#176](https://github.com/kalink0/crush-forensics/pull/176))
- Fixed a split raw image whose segments are not one size being joined, which reads every byte after a cut segment at the wrong offset; it is now refused, naming the segments. ([@abrignoni](https://github.com/abrignoni), [#176](https://github.com/kalink0/crush-forensics/pull/176))
- Fixed SQLite WAL frames of an unfinished transaction, or frames SQLite does not read because a checksum fails, being used as a page's current content by the hex sync and the freelist, freeblock and unallocated scans; such frames are now marked Uncommitted or Invalid with the reason.
- Fixed a hex click on a WAL-history row in a SQLite table always selecting the first record of its frame.

### Changed

- The SQLite WAL Frames tab lists one row per decoded record, with its rowid, instead of one row per frame.
- View → Language lists each language by its own name only, e.g. "Deutsch".
- Bundled [qnxprobe](https://github.com/abrignoni/qnxprobe) updated to v1.75 (from v1.72) and [ewfprobe](https://github.com/abrignoni/ewfprobe) to v0.15.0 (from v0.13.0).

## v0.23.0 - 2026-10-17

**Focus: LevelDB read the way LevelDB reads it (decimal file numbers, the MANIFEST that CURRENT names, each file on its own, damaged `.log` parts skipped and named) and its records located in their file; strings with offset and region in SQLite and Realm; every candidate reading of a SEGB payload; SQLite columns decoded as the Value Inspector's timestamp formats; the BLOB Inspector opens, exports and copies its result; exports that continue and list what failed; qnxprobe v1.72 with XFS, Btrfs, ReFS, LVM2 and LUKS, its reads checked against the recorded size; bundled peach updated to v0.10.0.**

### New Features

- Added to the BLOB Inspector -> Support for every image format Crush recognises in files, shown in the Image Viewer with the image's metadata.
- Added to the BLOB Inspector -> Support for opening the decoded bytes in a new tab, with their source and decode pipeline in the Properties panel.
- Added to the BLOB Inspector -> Support for exporting the decoded bytes or a rendered image, with a sidecar JSON of source, steps and SHA-256 hashes.
- Added to the BLOB Inspector -> Support for copying the decoded bytes as hex, Base64 or a Python literal.
- Added to raw disk images -> Support for QNX EFS partitions inside a raw flash image, in either byte order. ([@abrignoni](https://github.com/abrignoni), [#151](https://github.com/kalink0/crush-forensics/pull/151))
- Added to raw disk images -> Support for deleted-file recovery on QNX EFS, into `$Recovered`. ([@abrignoni](https://github.com/abrignoni), [#151](https://github.com/kalink0/crush-forensics/pull/151))
- Added to raw disk images -> Support for FAT16 and FAT12 volumes, with deleted-file recovery into `$Recovered`. ([@abrignoni](https://github.com/abrignoni), [#156](https://github.com/kalink0/crush-forensics/pull/156))
- Added to raw disk images -> Support for Windows CE transaction-safe FAT (TFAT16 and TFAT32), read as FAT16 and FAT32. ([@abrignoni](https://github.com/abrignoni), [#156](https://github.com/kalink0/crush-forensics/pull/156))
- Added to raw disk images -> Support for the logical volumes of an LVM2 volume group: linear (one or several segments), striped, and RAID1 or mirror. ([@abrignoni](https://github.com/abrignoni), [#160](https://github.com/kalink0/crush-forensics/pull/160))
- Added to raw disk images -> Support for XFS, Btrfs and ReFS 3.x volumes, with ReFS alternate data streams. ([@abrignoni](https://github.com/abrignoni), [#163](https://github.com/kalink0/crush-forensics/pull/163))
- Added to raw disk images -> Support for LVM2 RAID4, RAID5, RAID6 and RAID10 logical volumes held in one image, with each volume's layout. ([@abrignoni](https://github.com/abrignoni), [#163](https://github.com/kalink0/crush-forensics/pull/163))
- Added to raw disk images -> Support for showing how many damaged structures were skipped while listing an XFS, Btrfs or ReFS volume, and the first of them. ([@abrignoni](https://github.com/abrignoni), [#163](https://github.com/kalink0/crush-forensics/pull/163))
- Added to raw disk images -> Support for unlocking BitLocker volumes, encrypted APFS volumes and LUKS1/LUKS2 containers inside the image with a password, recovery password, passphrase or startup key file.
- Added to raw disk images -> Support for showing what the reader reports on each volume: its place in the image, encryption, an LVM2 volume's layout and the copy a RAID1 or mirror volume is read from.
- Added to raw disk images -> Support for listing an LVM2 physical volume's free extents as readable regions of their own.
- Added to the loading dialog -> Support for showing which step a disk image load is in, including the volume search.
- Added to the loading dialog -> Support for a running count of the entries listed for every source type, and the volume a disk image is reading.
- Added to the Filesystem panel -> Support for showing the progress of the background type indexing (files done of total).
- Added to the Filesystem panel -> Support for Name and Path columns that widen to fit their content within the panel.
- Added to the Realm viewer -> Support for each string's offset and the region it sits in (array of the active or the previous snapshot, freed block, file header) in the Strings tab, linked to the Hex pane.
- Added to the SEGB viewer -> Support for showing the selected record's payload with every candidate reading of each field.
- Added to the SEGB viewer -> Support for marking the columns Crush computes as derived, explained in the header tooltip.
- Added to the Protobuf viewer and BLOB Inspector -> Support for Unix millisecond, Unix microsecond and Windows FILETIME timestamp candidates.
- Added to the Protobuf viewer and BLOB Inspector -> Support for a string candidate on a field shown as a nested message.
- Added to the MMKV viewer -> Support for record counts on the state filter buttons.
- Added to the LevelDB viewer -> Support for showing the selected record's key, value and tag in its file, and a compressed block's record in the decompressed block.
- Added to the SQLite Table viewer -> Support for a Strings view of the database, -wal and -journal files, with each string's page and region.
- Added to the SQLite Table viewer -> Support for decoding a column as Cocoa nanoseconds. ([@byteofthepython](https://github.com/byteofthepython), [#158](https://github.com/kalink0/crush-forensics/issues/158))
- Added to the SQLite Table viewer -> Support for decoding a column as the other Value Inspector timestamp formats except GPS, including BLOB formats (SYSTEMTIME, BCD, UUID v1).
- Added to the SQLite Table viewer -> Support for copying a decoded timestamp column as a plain-SQLite expression for use in queries.

### Bug Fixes

- Fixed a stored time of 1970-01-01 00:00:00 UTC showing as missing; a gzip header's MTIME of 0, which the format defines as no time stamp, now says so.
- Fixed files whose signature lies beyond their first 2,048 bytes (ISO 9660, Btrfs, QNX6, LUKS2, Volume Shadow Copy and others) not being identified in the Properties panel and Format Info, and, for a file opened as hex, beyond its first 512 bytes.
- Fixed renamed audio and video files (MP4, MOV, M4A, 3GP, WAV, AVI, FLAC, Matroska/WebM, WMA/WMV, MP3 with an ID3v2 tag) not opening in the Media viewer.
- Fixed a PNG's tEXt chunks (e.g. Creation Time, Author, Comment) missing from the Properties panel, which said they were read.
- Fixed a file or recovered deleted file on a raw disk image reading shorter or longer than its recorded size without an error when the reader gave no reason; reading it now fails and says how many bytes came back.
- Fixed a recovered FAT32, FAT16 or FAT12 file showing as recovered with its content intact when it is read on the assumption that it was stored in one run; it now says so.
- Fixed an export stopping at the first file that couldn't be read and leaving that file's partial copy under its name; the export now goes on, and `crush-export-failed.txt` lists each file not exported with the reason.
- Fixed one member of a Linux md RAID array opened on its own being read as the filesystem found inside it; it is now named as a RAID member and not walked. ([@abrignoni](https://github.com/abrignoni), [#163](https://github.com/kalink0/crush-forensics/pull/163))
- Fixed rare crashes while file types are indexed or other work runs in the background.
- Fixed the SQLite Table viewer's timestamp decoding dropping sub-second digits, and the Value Inspector rounding them.
- Fixed the Hex pane's search field shrinking to a few characters next to a table or tree and in narrow tabs.
- Fixed the filter field of the SQLite Table, Tree and Protobuf viewers sitting above the Hex pane instead of above the rows it filters.
- Fixed the BLOB Inspector's zlib and lzfse steps dropping bytes after the end of the stream without saying so, where the gzip step failed on them.
- Fixed the BLOB Inspector's Base64 and hex decoding skipping invalid characters instead of failing.
- Fixed the BLOB Inspector showing failed steps, interpretations and unreadable pasted input without the reason.
- Fixed the BLOB Inspector showing cut-off JSON and JSON with escaped quotes as confirmed JSON; escaped JSON is now its own marked reading.
- Fixed pasted text in the BLOB Inspector losing its leading and trailing whitespace.
- Fixed the BLOB Inspector's pipeline opening too narrow to reach a step's last entry, and many steps being squeezed instead of scrolling.
- Fixed the BLOB Inspector not saying when Protobuf fields at the nesting limit (depth 100) were shown as string/bytes instead of being tried as nested messages.
- Fixed Open as new tab doing nothing in tables inside the Realm viewer.
- Fixed an empty file on an exFAT raw disk image reading as one cluster of the volume's own bytes; it now reads as no bytes. ([@abrignoni](https://github.com/abrignoni), [#149](https://github.com/kalink0/crush-forensics/pull/149))
- Fixed a FAT32 or exFAT file on a raw disk image reading short, without an error, when its cluster chain ends before its recorded size; reading it now says how many clusters the chain holds and how many the size needs. ([@abrignoni](https://github.com/abrignoni), [#149](https://github.com/kalink0/crush-forensics/pull/149))
- Fixed Run Analyzer offering no analyzer modules in the AppImage, macOS and Windows builds.
- Fixed the Hex pane highlighting only the first five byte ranges of a selection; a SQLite row or value spanning overflow pages lost its column highlight, and a repeated Protobuf field lost the highlight of its later occurrences. Every piece is now highlighted; in SQLite tables all pieces of a row or value share one colour.
- Fixed a LevelDB database with one unreadable data file showing none of its records; each file is now read on its own, and one that can't be read is listed with the reason and its path in the evidence. A data file with an upper-case extension (e.g. `.LOG`) is now read too.
- Fixed LevelDB file numbers being read as hexadecimal: from file 10 on, the Overview named files that don't exist and the Files tab showed no level, size or key range, or another file's. File names with more than six digits are now read too.
- Fixed LevelDB taking the highest-numbered MANIFEST as the current one instead of the one CURRENT names.
- Fixed LevelDB's Overview listing a file on the level a later MANIFEST edit had deleted it from, and leaving out an empty MANIFEST.
- Fixed zero padding after the last record of a LevelDB `.log` file stopping its read with an error that gave no reason; it now ends the block, as LevelDB reads it.
- Fixed LevelDB's Files tab showing a key range as text or as hex without saying which, and an empty key as its sequence/type bytes.
- Fixed a LevelDB block compressed with anything but Snappy failing with a Snappy error; the unsupported compression type is now named.
- Fixed a RocksDB database, which uses LevelDB's file names, being read as LevelDB and partly misread; it is now recognised by its contents and reported as not supported.
- Fixed a LevelDB MANIFEST tag LevelDB doesn't define being read past silently; reading that MANIFEST now stops there and says where.
- Fixed a damaged part of a LevelDB `.log` ending the read of the whole file; it is now skipped and named, and the records after it are read, as LevelDB reads on.
- Fixed a LevelDB key range shorter than an internal key's tag showing in the Files tab without a note.
- Fixed LevelDB `.log` records and MANIFEST edits whose stored checksum doesn't match showing as ordinary ones; they are now marked.
- Fixed the Offset of LevelDB `.log` records in a batch spanning more than one log block pointing a few bytes before the record.
- Fixed running a selected statement in the SQL editor of the SQLite and Realm viewers being rejected as not a SELECT.
- Fixed an NSKeyedArchiver archive failing to resolve as a whole when an NSDictionary in it has an object as key; that dictionary now stays as stored.
- Fixed an unresolved NSKeyedArchiver archive being shown under Decoded without saying so outside the Properties panel.
- Fixed the Properties panel not showing a tab's file again when the already active tab is clicked, and changing the order of its rows after a tab switch.
- Fixed LevelDB's text columns sorting `<binary N B>` values as text instead of by size.

### Changed

- Tools → Paste & Decode… is now called Tools → BLOB Inspector…, the inspector it opens.
- Bundled [qnxprobe](https://github.com/abrignoni/qnxprobe) updated to v1.72 (from v1.57) and [ewfprobe](https://github.com/abrignoni/ewfprobe) to v0.13.0 (from v0.12.0). ([@abrignoni](https://github.com/abrignoni), [#149](https://github.com/kalink0/crush-forensics/pull/149), [#151](https://github.com/kalink0/crush-forensics/pull/151), [#153](https://github.com/kalink0/crush-forensics/pull/153), [#156](https://github.com/kalink0/crush-forensics/pull/156), [#160](https://github.com/kalink0/crush-forensics/pull/160), [#163](https://github.com/kalink0/crush-forensics/pull/163), [#167](https://github.com/kalink0/crush-forensics/pull/167))
- Bundled [ccl_simplesnappy](https://github.com/cclgroupltd/ccl_simplesnappy) updated to v0.4 (from v0.1).
- Bundled [peach](https://github.com/kalink0/peach-forensics) updated to v0.10.0 (from v0.9.2), with SEGB v1 Biome files and bounded memory use on large AUL loads. See its [release notes](https://github.com/kalink0/peach-forensics/releases/tag/v0.10.0).
- The SEGB viewer's columns now follow the order of the fields' bytes in the record.
- The Realm viewer's Strings tab now lists every text run by the SQLite Strings view's rule (adjustable minimum length, nothing merged or trimmed) instead of unique runs of 20 characters or more, and its Freed Data previews the strings of every freed block, also one holding an array.


## v0.22.0 - 2026-10-08

**Focus: EnCase L01 and FTK Imager AD1 logical evidence; Cellebrite UFD/UFDX and UFDR refinements; qnxprobe 1.57 / ewfprobe 0.12 with AFF4, Apple disk images, virtual disks and encrypted containers; ZIP, FAT and archive times as stored; the format database as an online reference; drop zones and source replacement prompts; bundled peach updated to v0.9.2.**

### New Features

- Added to the forensic audit report -> Support for viewing every release's report in the browser on GitHub Pages, with a release history and a README badge.
- Added to GitHub Pages -> Support for the format database as an online reference.
- Added to raw disk images -> Support for NTFS files compressed by the Windows overlay filter (WOF) with XPRESS. ([@abrignoni](https://github.com/abrignoni), [#138](https://github.com/kalink0/crush-forensics/pull/138))
- Added to raw disk images -> Support for U-Boot environments and Belkin NVRAM stores in flash dumps. ([@abrignoni](https://github.com/abrignoni), [#138](https://github.com/kalink0/crush-forensics/pull/138))
- Added to Open Disk Image… -> Support for AFF4, Apple disk images and VHD, VHDX, VMDK and QCOW virtual disks. ([@abrignoni](https://github.com/abrignoni), [#138](https://github.com/kalink0/crush-forensics/pull/138))
- Added to Open Disk Image… -> Support for encrypted containers, opened with a password or a private key. ([#138](https://github.com/kalink0/crush-forensics/pull/138))
- Added to Verify Acquisition Hash -> Support for the container's own checksums. ([#138](https://github.com/kalink0/crush-forensics/pull/138))
- Added to ZIP archives -> Support for the times in a member's extra fields and local header, each shown with where it is stored.
- Added to opening evidence -> Support for EnCase L01 and FTK Imager AD1 logical evidence, also AD-encrypted, with each file's recorded hashes.
- Added to Verify Acquisition Hash -> Support for logical evidence, including every file's recorded hash.
- Added to Cellebrite UFDR -> Support for the items Cellebrite derived from a file, such as decrypted app databases.
- Added to Cellebrite UFDR -> Support for showing how many of a folder's extraction files the UFDR holds.
- Added to opening evidence -> Support for Cellebrite UFD and UFDX, including an iTunes backup in a dump opened with the recorded BackupPassword. ([@jensstigaard](https://github.com/jensstigaard), [#137](https://github.com/kalink0/crush-forensics/issues/137))
- Added to Verify Acquisition Hash -> Support for the file hashes a UFD records.
- Added to drag & drop -> Support for opening a disk image, on its own zone over the window.

### Bug Fixes

- Fixed a ZIP with a member's invalid DOS date opening as a single file. ([#139](https://github.com/kalink0/crush-forensics/issues/139))
- Fixed ZIP member times depending on the analysis machine's time zone. ([#139](https://github.com/kalink0/crush-forensics/issues/139))
- Fixed FAT/exFAT entries in disk images showing no times.
- Fixed archive folders with no record of their own showing a member's time, and 7z entries with no stored time showing the previous entry's.
- Fixed an online-only NTFS cloud placeholder reading as zeros. ([@abrignoni](https://github.com/abrignoni), [#138](https://github.com/kalink0/crush-forensics/pull/138))
- Fixed an NTFS-compressed file reading short when a compression unit ends early. ([@abrignoni](https://github.com/abrignoni), [#138](https://github.com/kalink0/crush-forensics/pull/138))
- Fixed a locked BitLocker volume showing as an empty FAT32 volume. ([@abrignoni](https://github.com/abrignoni), [#138](https://github.com/kalink0/crush-forensics/pull/138))
- Fixed UFDR files listed twice under one path showing as a single file.
- Fixed empty UFDR files, and files whose content is stored under another category, showing as not located.
- Fixed a ZIP opened as an iTunes backup leaving out everything the ZIP holds beside the backup.
- Fixed opening a file whose content can't be read (double-click, Open as Text, Open as Hex) failing without saying why.
- Fixed a source replaced by opening a folder, archive or disk image staying open until its window closed.
- Fixed the filter's search results still listing the previous source after it was replaced.
- Fixed a password entered for one of several sources opened at once being tried on another, and the disk image warning's source being reported as another one.

### Changed

- The forensic audit report and the GitHub Pages site come in a dark and a light theme, following the browser's setting, with a toggle.
- Open Disk Image… names FTK Imager AD1 as logical evidence. ([@abrignoni](https://github.com/abrignoni), [#138](https://github.com/kalink0/crush-forensics/pull/138))
- An opened container names the files its disk is read from and what decrypted it. ([#138](https://github.com/kalink0/crush-forensics/pull/138))
- Opening a container normally points at Open Disk Image… or asks to open it as one. ([#138](https://github.com/kalink0/crush-forensics/pull/138))
- A hint that the opened file opens otherwise (as a disk image, a ZIP, an archive) is shown as a banner above it, with a button to open it that way, not only in the status bar.
- Verify Acquisition Hash shows each hash and check in a block of its own, the computed value green when it matches and red when it doesn't.
- Opening a Cellebrite UFDR and indexing its file types is faster.
- An iTunes backup in a ZIP is extracted without the rest of the ZIP.
- Open Disk Image… picks one file; the other parts of a set are joined from it as before.
- Of several folders, archives, backups or disk images opened at once, each after the first opens in a new window instead of replacing the one before.
- Opening a folder, archive, backup or disk image in a window that shows a source asks first whether to replace it, open it in a new window, or cancel.
- The Properties panel shows each timestamp kind once, every value with its time zone and below it where it is stored.
- Bundled [qnxprobe](https://github.com/abrignoni/qnxprobe) updated to v1.57 and [ewfprobe](https://github.com/abrignoni/ewfprobe) to v0.12.0. ([@abrignoni](https://github.com/abrignoni), [#138](https://github.com/kalink0/crush-forensics/pull/138))
- Bundled [peach](https://github.com/kalink0/peach-forensics) updated to v0.9.2; Windows builds no longer need the Visual C++ Redistributable. See its [release notes](https://github.com/kalink0/peach-forensics/releases/tag/v0.9.2).

## v0.21.0 - 2026-09-30

**Focus: Forensic integrity audit report attached to every release; Cellebrite UFDR filesystem browsing; SQLite rollback journals; flash filesystems (SquashFS, JFFS2, UBI/UBIFS, YAFFS) with deleted-file recovery, and SMART, EWF2 and AFF acquisitions; NSKeyedArchiver stored-archive view; a translatable user interface; many values, entries and errors that were cut or dropped without notice now shown or stated; bundled peach updated to v0.9.1.**

### New Features

- Cellebrite UFDR (Physical Analyzer report/delivery container, 10.x) support: browse the original device's file/folder tree, decoded from the container's embedded PostgreSQL dump rather than its own internal, type-bucketed storage layout, with Cellebrite's own recorded MD5/SHA-256 shown in the Properties panel. Filesystem browsing only — Cellebrite's other forensic tables (contacts, calls, chats, etc.) are not decoded. Encrypted UFDR containers and split/segmented exports aren't supported yet.
- **SQLite rollback-journal (`-journal`) support** — the legacy (pre-WAL) companion file, previously invisible to the SQLite parser and shown as raw hex when opened on its own. A valid, fully-checksummed journal is now rolled back automatically (in memory only, never touching any file) so the table grid shows the correct current state by default, same as `-wal`; a "Show pre-rollback state" toggle and a new "Rollback Journal" tab expose every recovered entry — including deleted rows — with full hex provenance.
- Opening a `-journal` or `-wal` file directly (no companion database in the same open) now shows a structured record view instead of falling back to hex.
- Added to the command line -> Support for `--language CODE` to try a UI translation for one session.
- Added to the user interface -> Support for translations with Qt Linguist; no language ships yet, contributions are welcome (see [TRANSLATING.md](TRANSLATING.md)).
- Added to raw disk images -> Support for SquashFS, JFFS2, UBI/UBIFS and YAFFS1/YAFFS2, including bare flash dumps without a partition table.
- Added to raw disk images -> Support for deleted-file recovery on YAFFS2, JFFS2 and UBIFS, into `$Recovered` with each file's original folder.
- Added to raw disk images -> Support for GPT disks with 4096-byte sectors (4Kn drives, UFS storage).
- Added to raw disk images -> Support for SMART (`.s01`), EWF2 (`.Ex01`) and AFF/AFD acquisitions.
- Added to raw disk images -> Support for NTFS alternate data streams, listed and readable beside their files.
- Every release now carries a forensic integrity audit report (`crush-forensic-audit.html` + `.json`): the forensic test suite runs fresh on the release commit on Linux, macOS and Windows, and the result is attached and summarised in the release notes, even on failure. Each check links to its test code at that commit.
- Added to the documentation -> Support for a forensic test coverage page: which checks exist per source, filesystem, file format and tool, and where there are none.
- Added to the Plist viewer and BLOB Inspector -> Support for NSKeyedArchiver archive structure: a Stored archive tab showing the archive as stored, its root class, and counts of shared, unreachable and missing objects.
- Added to the Tree Viewer -> Support for a blob's bytes as hex in the Value field and in Copy value.

### Bug Fixes

- Fixed the search panel's Modified column showing the examiner's local time without saying so, and leaving pre-1970 or unreadable times blank; it now shows UTC, marked as such, and an out-of-range value as the raw number.
- Fixed the Properties panel and Multi-Log Studio failing on Windows for a time before 1970 or far in the future; such times now show the same on every OS.
- Fixed an EWF acquisition without a recognised filesystem opening as the `.E01` file's own bytes instead of the acquired disk; it now opens with the disk as one unrecognised region, readable and verifiable.
- Fixed Verify EWF Hash… not reporting chunks that fail their own checksum.
- Fixed Open External, Open in New Window and Send to Peach copying a file whose name holds a character Windows doesn't allow (e.g. `:`) under that name, which on Windows failed or wrote into a stream of another file; the temp copy now gets the same replacements as an export.
- Fixed the Format Reference listing EWF under its own category "disk image" instead of "disk_image" with the other disk image formats.
- Fixed the window freezing ("not responding") when expanding a folder of a large 7z archive: type detection extracted every entry whole just to read its first bytes. It now reads only each entry's head, one solid block at a time in the background, and gives way to files being opened. Opening a file from a 7z, a compressed TAR (`.tar.gz`/`.bz2`/`.xz`) or a large `.gz` decompresses it once behind a "please wait" dialog instead of on the UI thread.
- Fixed the text viewer's search stopping after 5,000 hits: later hits weren't highlighted, listed or reachable with Up/Down; every hit is now counted and reachable.
- Fixed the BLOB Inspector silently cutting its hex view at 200,000 bytes and decoded text at 500,000 characters; the hex view now pages through the whole blob.
- Fixed a raw disk image opening only as hex unless named `.img`/`.dd`/`.raw` (e.g. `.bin` or no extension): opened via Open Disk Image…, images are now recognised by partition table or filesystem, whatever they're called, and one that can't be read as an image says why instead of silently falling back to hex.
- Fixed opening any file that isn't an archive reading it whole into memory until its first newline byte (the Android-backup check), which for a disk image starting with zeros could take several GB of RAM.
- Fixed "Open as Hex" (and the Hex tab) silently showing only the first 256 KB of every file while the status line reported that cut size as the file's total; the whole file is now loaded.
- Fixed the window freezing for minutes (and the type indexing taking as long) when browsing a large `.tar.gz`/`.tar.xz`/`.tar.bz2`: the tree's type detection peeked into each file, and reaching a member of a compressed tar means decompressing everything before it. The first bytes of every file are now kept during the one pass that builds the tree, so peeking never touches the archive again.
- Fixed Crush running out of memory (and taking the whole system down) when opening a member of an archive or disk image that is itself large, e.g. a multi-GB `.tar` inside a `.zip`: ZIP, TAR, 7z, gzip, Android/iTunes backup and raw-image/EWF members are now streamed in bounded memory instead of being decompressed whole into RAM, for the Hex tab, hashing, export and Open in New Window.
- Fixed the MMKV Hex pane showing only the isolated value instead of the whole file with the entry highlighted whenever an unencrypted store had a `.crc` next to it (an all-zero AES vector was mistaken for an encrypted one). Also fixed the Overview tab saying "Encrypted: yes" for a store proven to be plaintext, and "MMKV (Encrypted)…" claiming "decrypted" when the key was ignored.
- Fixed the Table Viewer's "Decode column as timestamp" silently doing nothing for numbers stored as text (e.g. `'1713884690406'` in a `TEXT` column) while still showing the format in the column header. Such values are now decoded too, and cells that can't be decoded are marked with the reason instead of looking decoded. Addresses [#104](https://github.com/kalink0/crush-forensics/issues/104).
- Fixed invalid JSON showing only its first 500 characters instead of the part around the error; non-UTF-8 JSON is now flagged.
- Fixed password and key prompts hiding why the previous attempt was rejected (e.g. a Realm key of the wrong length read as "Incorrect key"); the reason is now shown above the retry prompt.
- Fixed a SQLite `-wal`/`-shm`/`-journal` companion that exists but can't be read being skipped silently; it's now listed under "Companion files not loaded" with the error.
- Fixed the Properties panel showing SQLite's default journal mode (e.g. `delete`) as if the file recorded it; it now shows only what the header stores: WAL or rollback journal.
- Fixed Syslog (RFC 3164) timestamps getting the analysis machine's current year; a missing year (Syslog, logcat) is now shown as `????`.
- Fixed log timestamps with a UTC offset (e.g. `+02:00`) being dropped, and zone-less times being shown and converted as if they were UTC; they're now marked "(no zone)" and never converted.
- Fixed Multi-Log Studio's "Copy message" and "Copy selection (TSV)" copying only the first line of a multi-line message plus "[n more lines]"; the full text is copied.
- Fixed guessed log levels (Syslog, generic and plain-text logs have no level field) looking like recorded ones; they're now shown as "(guessed)" with the keywords found.
- Fixed Multi-Log Studio's format detection looking only at the first 40 lines and never saying it guessed: all lines are scored, the ⓘ next to a source shows every candidate's score, and **Format → Re-parse … as** overrides it.
- Fixed EXIF altitudes below sea level being shown as positive; an EXIF rational with denominator 0 (e.g. in GPS coordinates) is now shown as invalid instead of 0.
- Fixed EXIF entries past the 512th per directory or 8th array value, and PDF `/Info`/XMP values past 200 characters, being dropped without notice.
- Fixed PDF JavaScript, signature and attachment checks that failed reporting "Not present", "None" or "0 file(s)"; they now say they couldn't be checked, and why.
- Fixed the image `Format` row showing the file extension; it's now taken from the content.
- Fixed images, audio/video and PDF revisions that can't be decoded, played or rendered not saying why (Visual Diff said the page doesn't exist).
- Fixed invalid XML showing only its first 500 characters instead of the part around the error.
- Fixed MMKV reporting a `.crc` meta file that exists but can't be read, or is too short, as "not found".
- Fixed SEGB silently leaving out every record after one that couldn't be read, and payloads decoded only partly looking complete.
- Fixed LevelDB MANIFEST, CURRENT and LOG files that couldn't be read being left out of the Overview without notice.
- Fixed ABX warnings after the third, LevelDB key ranges past 256 characters, and protobuf messages nested deeper than 6 levels being cut without notice.
- Fixed Biome stream discovery reading every file in full just to check its first bytes.
- Fixed Multi-Log Studio hitting database errors in the background when closed while a sort was still running.
- Fixed ZIP, 7z and TAR (plain, bzip2, xz) archives only opening as browsable trees when named `.zip`/`.7z`/`.tar…`; they're now recognised by content, e.g. a ZIP inside a ZIP named `.bin`, `.apk` or `.docx`, and a renamed UFDR opens as a UFDR.
- Fixed a file named like an archive or backup (`.zip`, `.7z`, `.ab`, …) that isn't one failing to open; it now opens as a single file and the status bar says why.
- Fixed TAR archives and Android backups dropping the leading dot of file names (`.bashrc` shown as `bashrc`).
- Fixed archives holding several entries under the same name (TAR appends, ZIP, 7z) showing only one of them — and in ZIP the first one's size with the last one's content; every entry is now shown, numbered in archive order.
- Fixed symbolic links appearing as empty files (TAR, iTunes backups), as ordinary files (ZIP, 7z) or not at all (disk images), and being followed in folders, where a link to a parent folder never finished loading and a broken link stopped the folder from opening; links now show as links with their target and are never followed.
- Fixed a single folder without read permission stopping a whole folder from opening, and FIFOs in an opened folder blocking reads.
- Fixed block devices and sockets in disk images being treated as directories.
- Fixed disk images showing a directory that couldn't be listed as empty, leaving out entries whose metadata couldn't be read, and showing no `$Recovered` folder when deleted files couldn't be enumerated; each now carries an entry status.
- Fixed encrypted iTunes backups showing a file's ciphertext as its content, without notice, when its file key couldn't be read.
- Fixed UFDR trees leaving out Nodes rows with an unreadable type, and a path collision or a `database.json` device missing from the dump only being logged; they're now shown as entry statuses.
- Fixed SQLite Freelist Recovery and Freeblocks showing "No … found" when the file or a page couldn't be read, and a freelist or freeblock chain that stopped early, or cells that couldn't be decoded (also in WAL history and the Rollback Journal), leaving no trace; a status line above the table now says so.
- Fixed SQLite overflow values larger than 10,000 overflow pages being cut short in WAL Frames, Freelist Recovery and File Structure, and File Structure cutting cell values at 120 characters.
- Fixed an NSKeyedArchiver plist that references a missing object, or whose objects refer to each other in a cycle, opening as hex with "Parse error"; it now opens unresolved and says why.
- Fixed the plist tree showing an empty `$class` row above the fields of a resolved NSKeyedArchiver object.
- Fixed JSON, XML, plist and other tree views hiding keys named `$class`, `$classes` or `$classname` and taking the Type from them; only a tree resolved from an NSKeyedArchiver archive folds them into its Type column.
- Fixed the Value field of the Tree, Protobuf and Analyzer result views cutting values past 32,767 characters without notice, and MMKV's showing only the table's shortened preview; it now holds the whole value.
- Fixed large XML, JSON and plist files (e.g. a 15 MB XML) freezing the window for tens of seconds when opened. Addresses [#127](https://github.com/kalink0/crush-forensics/issues/127).
- Fixed the Linux AppImage not starting on systems without `libfuse2` installed (e.g. a fresh Ubuntu 24.04).
- Fixed v0.20.0 builds bundling unifiedlog_iterator v0.6.0 although its release notes said v0.7.0 (the About dialog showed the real v0.6.0); builds now bundle v0.7.0.

### Changed

- Opening a folder or single file says once when Crush can't keep the evidence files' access times unchanged (on Linux, files not owned by the current user can't be read with `O_NOATIME`); a disk image's directory-depth loop guard is now marked on the directory it stopped at.
- A ZIP that follows leading data (self-extracting executable, ZIP appended to an image) is noted in the status bar; **Open in New Window** opens it as a ZIP.
- Files that fall back to the hex view always say whether their format was identified, and how Crush supports it (Open as, Open in New Window, as a LevelDB folder, Multi-Log Studio) instead of a bare "Supported". SEGB payload rendering is marked as heuristic.
- Images always show an `EXIF` and `XMP` status row (present, not present, not checked for this format, or why parsing failed), a `Frames` row when only the first of several is shown, and a `Block order` row marking the ATX Morton-orientation choice as a heuristic with both scores. PDFs list pages whose text extraction failed and say why a revision chain stopped early.
- Opening a file that could exhaust free memory (Open, or any Open as… mode) now asks first: open anyway (only offered while it can plausibly fit), open in a new window (unless the file is known to hold nothing to browse), export, or cancel. Large reads, hashes and hex searches run behind a wait dialog so the window stays responsive.
- "Open in New Window" (and Open External) on an archive member now shows a progress dialog with Cancel while the member is extracted, and checks free space first, warning before filling RAM-backed storage such as a tmpfs `/tmp`.
- Bundled [qnxprobe](https://github.com/abrignoni/qnxprobe) updated to v1.38 (from v1.29) and [ewfprobe](https://github.com/abrignoni/ewfprobe) to v0.2.0.
- Bundled [peach](https://github.com/kalink0/peach-forensics) updated to v0.9.1 (from v0.8.0): Remote Desktop / Terminal Services rules for EVTX and corrected AUL rules, see its [v0.9.0 release notes](https://github.com/kalink0/peach-forensics/releases/tag/v0.9.0).
- **Verify EWF Hash…** is now **Verify Acquisition Hash…** and also covers SMART, EWF2 and AFF acquisitions.
- Disk images are opened only via File → Open disk image…, the start screen, `--image PATH` or right-click → Open Disk Image in New Window; a normal open, drag & drop or Open in New Window no longer probes a file for one. Open Recent reopens an image the way it was opened.
- GPT partition tables are only used when their header and entry CRCs are valid (UEFI 2.10), falling back to the backup header.
- The former "Log Temp Directory" setting is now Tools → Temp Directory… and applies to every temporary file Crush creates, not just log conversion (existing values carry over).

## v0.20.0 - 2026-09-18

**Focus: Raw disk image and EWF acquisition support; Run Analyzer (crush-analyze integration for curated forensic analyzer modules); continued embedded Hex pane rollout (SEGB/Biome, Realm File Structure, MMKV); Hex Viewer hex/decimal offset toggle and go-to-offset; C2PA and XMP AI-provenance detection for images; bundled peach updated to v0.8.0.**

### New Features

- Raw disk image (`.img`/`.dd`/split `.001`) and EWF (`.E01`) support, with the following filesystems: NTFS, FAT32, exFAT, ext2/3/4, F2FS, HFS+, APFS, QNX6, QNX4, ETFS, EFS, QNX IFS. Built on [abrignoni/qnxprobe](https://github.com/abrignoni/qnxprobe) and [abrignoni/ewfprobe](https://github.com/abrignoni/ewfprobe) (both MIT). Addresses [#4](https://github.com/kalink0/crush-forensics/issues/4).
- Unallocated space outside partition boundaries is shown as a file, openable in Hex View.
- NTFS, FAT32, and exFAT have deleted-file support (recovered from the MFT/FAT).
- EWF hash verification against the acquisition's own stored hash.
- **Run Analyzer**: right-click a directory to run a small, curated analyzer module (ported from [iLEAPP](https://github.com/abrignoni/iLEAPP)/[aLEAPP](https://github.com/abrignoni/aLEAPP) by Alexis Brignoni) against it, via the new sibling project [crush-analyze](https://github.com/kalink0/crush-analyze). Three modules so far: "Installed Applications" for iOS and two independent Android sources.
- SEGB/Biome Viewer's table now has the embedded Show Hex byte-provenance pane, for both v1 and v2 files.
- Realm DB Viewer has a new File Structure tab, showing the file's physical array/reference-graph layout (Group top array, free list, per-table Spec/row storage) with the same Show Hex byte-provenance as the Tables tab — covers both the modern Cluster format and legacy pre-Cluster files (format < 10).
- MMKV Viewer's embedded hex pane now shows the actual store file with the selected entry's real on-disk bytes highlighted, instead of just that entry's own bytes in isolation — including for AES-encrypted stores, where the highlighted bytes are the genuine ciphertext.
- Hex Viewer's offset gutter can now be toggled between hex and decimal, and a new Go to offset control (with an optional length to highlight a range) jumps straight to a byte position — available everywhere Crush shows a hex pane except the BLOB Inspector, which has its own separate hex rendering. Addresses [#97](https://github.com/kalink0/crush-forensics/issues/97), reported by [@JamesHabben](https://github.com/JamesHabben).
- Image Viewer now detects embedded C2PA (Content Credentials) manifests — JPEG, PNG, GIF, WebP, TIFF, HEIC/HEIF/AVIF, and box-form JPEG XL, matching EXIF's format coverage — showing the generator software, claimed actions with their software agent(s), the IPTC Digital Source Type (the actual "AI-generated/-edited" signal, shown as its official IPTC name), ingredients (prior assets in the provenance chain), and the claim signature's leaf certificate identity in the Properties panel — structure only, not a cryptographic trust verification. Every format's embedding layout (JUMBF box structure, JPEG APP11 fragmentation, GIF Application Extension, RIFF/WebP chunk, TIFF tag, BMFF `uuid` box) was verified against real sample files and the reference implementation published by the C2PA org, not just the written spec. A second, independent path reads the IPTC Digital Source Type directly from XMP when present — container-agnostic, so it also catches images some tools (e.g. Google/Gemini) mark this way without embedding a full C2PA manifest at all. Addresses [#92](https://github.com/kalink0/crush-forensics/issues/92), reported by [@JamesHabben](https://github.com/JamesHabben).

### Bug Fixes

- Fixed the SQLite parser losing an entire table's rows whenever a single `TEXT`-affinity value wasn't valid UTF-8 (SQLite is dynamically typed, so this can happen with data a native, non-Python writer produced) — every other row in that table, including unrelated ones with no problem at all, disappeared behind a single `(error)` placeholder. A lenient `text_factory` now falls back to the exact original bytes for just that one value (shown via the table viewer's existing BLOB handling) instead of failing the whole table.

### Documentation

- README's raw disk image feature entry now states clearly what it isn't: no file carving, no journal analysis, no VSC/APFS snapshots, no RAID/LVM assembly, and no deleted-file recovery outside NTFS/FAT32/exFAT.

### Changed

- Bumped bundled unifiedlog_iterator from v0.6.0 to v0.7.0: adds lzbitmap decompression support and initial GoldenGate/iOS 27 support, fills in previously-missing `euid`/`library_uuid`/`process` details on Statedump and Simpledump entries, and fixes a bug where a Statedump entry with a plaintext (non-binary) plist was fed to the binary-plist parser regardless.
- Bumped bundled peach from v0.7.0 to v0.8.0: adds a Tag row "excl." toggle (writes a `NOT tag=<value>` term with one click instead of typing it by hand) and updates AUL to `macos-unifiedlogs` 0.7.0 (lzbitmap decompression, initial iOS 27/macOS "GoldenGate" tracev3 support, an upstream Statedump plist-parsing fix). See peach's own [release notes](https://github.com/kalink0/peach-forensics/releases/tag/v0.8.0) for the full list.

## v0.19.0 - 2026-09-13

**Focus: Embedded, bidirectional Hex pane — a general byte-provenance feature, now covering Protobuf, Plist/XML Tree, SQLite Table (including WAL Frames, WAL history, Freeblocks, Unallocated Space) and File Structure, and Realm DB viewers, with more viewers planned; Khronos KTX 1.1 texture support; Biome/SEGB improvements; bundled peach updated to v0.7.0.**

### New Features

- Khronos KTX 1.1 textures (`.ktx`) are now parsed and decoded. Crush already read Apple's AAPL/ATX container, which shares the `.ktx` extension, but not the Khronos one. Across 26 iOS extractions the difference matters most for Safari tab thumbnails (`Library/Safari/Thumbnails`), which were KTX 1.1 in every case and ATX in none, so they did not decode at all before; application snapshots use both containers depending on the release. An ASTC 4x4 payload is decoded to an image, and Apple's LZFSE-compressed variant (flagged by a `Compression_APPLE` key/value entry and carrying an `LZFS` marker ahead of the compressed block) is decompressed first. Dimensions, byte order, pixel format and the key/value entries are shown in the Properties panel. Other pixel formats are reported as metadata with a warning rather than decoded into a wrong image. No new dependencies: it reuses the `astc_decomp_faster` and `pyliblzfse` decoders the ATX reader already uses. ([@abrignoni](https://github.com/abrignoni), [#93](https://github.com/kalink0/crush-forensics/pull/93), closes [#91](https://github.com/kalink0/crush-forensics/issues/91))
- Protobuf Viewer (schema-based and schema-less) and the Plist/XML Tree Viewer now have an optional embedded Hex pane (**Show Hex**), bidirectionally synced with the decoded tree: selecting a field highlights its exact byte range in the hex view, and clicking a byte selects the matching field. ([@JamesHabben](https://github.com/JamesHabben), [#83](https://github.com/kalink0/crush-forensics/pull/83))
- SQLite Table Viewer now has the same **Show Hex** pane, extended to per-cell precision: selecting a cell highlights its row and that specific column's on-disk bytes; a row whose current version is only in a not-yet-checkpointed `-wal` frame switches the pane to that file instead of the base file's stale bytes.
- Realm DB Table Viewer's **Show Hex** pane now highlights real bytes in the actual `.realm` file (both modern and legacy on-disk formats), not a synthetic SQLite copy used only for querying.
- SQLite Table Viewer's WAL Frames tab now has a Content column, decoding each frame's page into its actual row values (with real column names when the page maps to a known table) instead of only frame/page/status metadata.
- SQLite Table Viewer's WAL Frames tab now supports the embedded Show Hex pane too: selecting a frame highlights its exact header+page bytes in the `-wal` file, and clicking a byte in that range selects the matching frame back. A superseded/uncommitted row injected into a normal table's own view by the "Show WAL history" toggle gets the same treatment, at full cell/column precision (not just the whole frame), since it has no rowid a CellLocator could resolve either. Freeblocks and Unallocated Space rows now support it too, at exact cell precision (each row already knows its own on-disk offset and size).
- SQLite Table Viewer now has a File Structure tab, showing the database file's physical page/cell/header layout (allocation status, cell pointers, freeblocks, unallocated space) with the same Show Hex byte-provenance as table cells — selecting a structure item highlights its exact bytes across base/WAL files and vice versa. Pages load their row/column detail on first expand rather than all at once, so opening a database with many rows stays responsive. ([@JamesHabben](https://github.com/JamesHabben), [#86](https://github.com/kalink0/crush-forensics/pull/86))
- SEGB/Biome Viewer's Properties panel now shows the file's Biome stream name, derived from its path. Right-clicking any folder now offers **Send Biome Streams to Peach…**, which recursively finds SEGB files by content (not by directory-naming convention, so it works under any Biome root — macOS or iOS), confirms via a checklist, then hands the selected files to peach as one source with their original directory structure preserved — the first step toward a Biome tagging rule pack in peach itself.

### Bug Fixes

- Fixed **Send Biome Streams to Peach…** always handing the new source off as AUL instead of Biome — the materialized temp folder was named `crush-biome-XXXXX`, which doesn't match the `.../biome/streams` path shape peach's source-kind auto-detection looks for. Now nested under a synthetic `biome/streams` wrapper before being passed to peach.
- Fixed the SQLite Freelist Recovery, Freeblocks, and Unallocated Space scanners (and page→table attribution) reading only the database's frozen base file, ignoring a live, not-yet-checkpointed `-wal` sidecar — a delete/drop recorded only in the WAL could look like nothing was ever freed.
- Fixed the Freelist Recovery tab only appearing when a live PRAGMA reported freed pages, unlike Freeblocks/Unallocated Space (always shown regardless); it's now always shown too, with a status message distinguishing "nothing recoverable" from "no freed pages at all".
- Fixed Freeblocks' Data column rendering an all-zero freeblock as an apparently empty cell (NUL bytes render invisibly) instead of stating so explicitly.
- Fixed the SQLite Table Viewer's status line below the SQL box keeping a previous tab's message (e.g. WAL Frames' hex-viewer hint) after switching to a plain table, which never sets its own. Same bug class as [#73](https://github.com/kalink0/crush-forensics/issues/73).
- Fixed the MMKV parser trusting a store's `.crc` meta file's "non-zero vector" field as proof of AES encryption — confirmed false-positive on a real react-native-mmkv store with demonstrably plaintext data. It now only reports "encrypted" when the store genuinely fails to read as plaintext.
- Fixed the shared Hex Viewer's "Copy Selected Hex"/"Copy Selected ASCII" context-menu actions dropping the first row's content whenever a multi-row selection didn't start at column 0 (i.e. almost any real mouse drag) — a 2-row selection looked exactly like only the last line got copied. Affects every viewer with a hex/ASCII pane (LevelDB, Realm, SQLite blob cells, and more).
- Fixed the vendored SEGB v2 reader crashing or silently misreading records on real device data in three cases: a trailer slot with an unrecognized state value, two trailer entries sharing the same end offset (e.g. a record written and later deleted), and a stale trailer entry pointing into an already-consumed data region. Re-vendored `ccl_segb2.py` from upstream ([cclgroupltd/ccl-segb](https://github.com/cclgroupltd/ccl-segb), MIT) at the commit that fixes all three, rather than patching our copy in place.
- Fixed the WAL Frames tab and SQLite Table Viewer's WAL-row injection misparsing any WAL frame targeting page 1 as "not a leaf page" instead of decoding it — page 1's b-tree header starts at byte 100, not 0, which nothing in the codebase accounted for until now.
- Fixed both of those same WAL-frame decode paths rendering any value that spilled onto an overflow page as the `<OVERFLOW>` sentinel instead of its real content, even though the same overflow-chasing already backs the Show Hex pane's byte lookup for regular table rows.
- Fixed exports failing on Windows when a source name (from a non-Windows acquisition) contained a character Windows filesystems reject (`: " < > | ? *`), a reserved device name (`CON`, `COM1`, ...), or a trailing dot/space — sanitization previously only replaced path separators, and the filtered/multi-file export path didn't sanitize at all. Every renamed entry is now logged and recorded in a `crush-export-renames.txt` sidecar next to the export for forensic traceability back to the original name.
- Fixed the Log pane showing every open window's log messages instead of just its own — all `MainWindow` instances shared one process-wide logger, so N open windows meant N handlers all receiving every record. Every source of log output is now attributed to the window it actually belongs to: the window's own code, its load/export/logarchive worker threads, a parser invoked while opening or re-opening a file (including from a BLOB cell's "Open as new tab"), the filesystem tree's background type pre-scan, and Multi-Log Studio's loader/sort workers. Each window's log file still records everything, as before. ([#87](https://github.com/kalink0/crush-forensics/issues/87))

### Changed

- Bumped bundled peach from v0.6.0 to v0.7.0: adds Apple Biome (SEGB) support (**Sourcetype → Apple Biome (SEGB)**) — reads a `.../biome/streams` folder handed off from Crush's new "Send Biome Streams to Peach…" (or opened directly), decodes the SEGB v2 envelope and each record's protobuf payload with a real Message column instead of a raw dump (SEGB v1 is detected but not yet supported) — and a Timestamp sort direction toggle (oldest/newest-first) in the timeline. See peach's own [release notes](https://github.com/kalink0/peach-forensics/releases/tag/v0.7.0) for the full list.

## v0.18.0 - 2026-09-05

**Focus: MMKV support; full Realm format-9 (pre-Cluster) row-level parsing; SQLite blob-cell tab menu with per-cell provenance; `--focus` CLI flag; bundled peach updated to v0.6.0.**

### New Features

- Realm parser now extracts row/table data for pre-Cluster (file format <10) databases, not just class names — covers every old column type, including Mixed, Subtables, StringEnum, and Link/LinkList, validated against real sample files. Continues [#55](https://github.com/kalink0/crush-forensics/issues/55), reported by [@abrignoni](https://github.com/abrignoni).
- ABX Viewer's reconstructed XML pane now uses the same viewer as generic XML files, adding a Ctrl+F search bar (regex/case options, hit navigation) and pretty-printed, indented output instead of one unbroken line.
- Value Inspector now shows a Data Size interpretation, treating the parsed value as a byte count and auto-scaling it to both decimal (KB/MB/GB…) and binary (KiB/MiB/GiB…) units. Addresses [#59](https://github.com/kalink0/crush-forensics/issues/59), reported by [@JamesHabben](https://github.com/JamesHabben).
- Protobuf Viewer's schema-less decode tree now has a selected-value box showing the full value below the tree, and a right-click menu (Copy key / Copy value / Copy key = value / Inspect BLOB…) — matching the other tree-based viewers. Addresses [#60](https://github.com/kalink0/crush-forensics/issues/60), reported by [@JamesHabben](https://github.com/JamesHabben).
- Protobuf Viewer's schema-less decode tree now has Expand All / Collapse All buttons and a search box that filters to matching field names/values — matching the other tree-based viewers, and matching against each field's full value even when the tree cell shows it truncated. Addresses [#63](https://github.com/kalink0/crush-forensics/issues/63).
- Protobuf Viewer's schema-less decode tree now has an Export… toolbar button (whole tree, as text or JSON) and a right-click "Export Subtree as Text/JSON…" action for a single field and its children. Both formats always contain a bytes field's complete value — only the tree's on-screen cell still shows the parser's 64-byte display preview. Addresses [#64](https://github.com/kalink0/crush-forensics/issues/64).
- Added MMKV support (Tencent's mmap-backed key-value store used by many Android/iOS apps) — right-click a file → **Open as** → **MMKV**, or **MMKV (Encrypted)…** for an AES-encrypted store. MMKV has no magic bytes, so this is explicit-only, never auto-detected. Every entry is shown in file order and classified as Live, Superseded, or Removed, since MMKV is append-only between rewrites and superseded/removed values remain physically recoverable — see `crush/docs/format-support.md` for the full details. Built on [abrignoni/mmkv-parser](https://github.com/abrignoni/mmkv-parser) (MIT), with the on-disk format independently re-verified against Tencent/MMKV's own source. Addresses [#68](https://github.com/kalink0/crush-forensics/issues/68), reported by [@abrignoni](https://github.com/abrignoni).
- *Tools → Log Temp Directory…* lets you point log conversion's intermediate files (currently Apple Unified Log `.tracev3`/`.logarchive` processing) at a directory of your choice instead of the OS default temp location.
- SQLite Table Viewer's "Open as new tab" is now a submenu (**Auto-detect** / **Hex** / **Text** / **Protobuf**) instead of a single auto-detected action, and each blob cell — including individual rows from an ad-hoc SQL query result — gets its own tab identity, so opening several cells no longer risks one tab silently showing another's data. Tab labels now show just the filename; the full path, display format, and (for these cells) source table or full query text, column, row, and originating database file are shown in the tab tooltip and Properties panel. ([@JamesHabben](https://github.com/JamesHabben), [#72](https://github.com/kalink0/crush-forensics/pull/72), [#74](https://github.com/kalink0/crush-forensics/pull/74), [#77](https://github.com/kalink0/crush-forensics/pull/77))
- Added a `--focus REL_PATH` CLI flag, for use alongside a single `PATH`/`--open` target: opens that one file/folder/archive and immediately selects and opens a specific file inside it, instead of just showing the tree. Meant for other tools invoking Crush with evidence already queued up and a specific file to jump straight to.

### Bug Fixes

- Fixed `find_sibling()` (used by SQLite's `-wal`/`-shm` discovery, and now also MMKV's `.crc` lookup) recursing into every node of the whole VFS tree to find one sibling file in the same directory, instead of descending by path segment — unnoticeable on a small source, but a real cost on a full filesystem extraction with hundreds of thousands of files.
- Fixed the LevelDB viewer's Records table sorting the Seq column as text instead of numerically (`1, 10, 100, 2, 20…`) — the table's filter proxy has its own independent sort role, separate from the underlying model's, that was never set to match. Addresses [#61](https://github.com/kalink0/crush-forensics/issues/61), reported by [@JamesHabben](https://github.com/JamesHabben).
- Fixed Multi-Log Studio's PID column sorting the same way (text, not numeric) — found while auditing the codebase for the same bug class as [#61](https://github.com/kalink0/crush-forensics/issues/61).
- Fixed the Protobuf parser discarding a length-delimited field's payload past its 64-byte display preview instead of retaining the full bytes — meant a string/bytes/submessage field longer than that was silently missing data from the newly added value box and "Inspect BLOB…" action. Found while implementing [#60](https://github.com/kalink0/crush-forensics/issues/60).
- Fixed the BLOB Inspector's "Protobuf (schema-less)" decode also repeating that same capped 64-byte preview for bytes/message fields, and truncating any raw bytes field at 32 bytes with no way to see the rest — both now show the field's complete value.
- Fixed the Realm parser silently returning zero classes on file-format-9 (and older) databases, indistinguishable from a genuinely empty file — the class-name array uses a different on-disk form pre-format-10 that the parser didn't decode. Addresses [#55](https://github.com/kalink0/crush-forensics/issues/55), reported by [@abrignoni](https://github.com/abrignoni).
- Fixed the Realm parser decoding 1-bit-wide Int columns as `True`/`False` instead of their real integer value — array storage width depends on the largest value an array ever held, not the column's declared type. Found by [@abrignoni](https://github.com/abrignoni) on a real-world file.
- Fixed the Realm parser silently returning an empty schema for files in Realm's "streaming form" (e.g. `Group::write()` output, or a Realm Studio export) instead of resolving the real top reference from the file's end-of-file footer.
- Fixed the Realm parser leaving row/table decode failures unexplained — the Properties panel's "Row data" field now states the parser's own specific diagnosis instead of a generic or missing message.
- Fixed ABX files with more than one top-level element (e.g. `settings_secure.xml`) failing to build a tree view — these are now wrapped in a synthetic root instead of raising an XML syntax error.
- Fixed the ABX decoder silently dropping unsupported XML tokens and truncating the rest of the file on any decode error with no indication of scope, and raw XML-illegal control characters (a known real-world occurrence in `settings_secure.xml` values) breaking the reconstruction entirely — all three now produce explicit, visible warnings instead of silent or total data loss.
- Fixed the SQLite Table Viewer's cell-detail box (below the grid) keeping the previously selected cell's data visible after switching tables via the dropdown, instead of clearing until a new cell is selected in the freshly loaded table. Addresses [#73](https://github.com/kalink0/crush-forensics/issues/73), reported by [@JamesHabben](https://github.com/JamesHabben). Found two more spots with the same bug while auditing for it: switching the Freelist Recovery tab's "View as" filter, and running a SQL query — both now clear the box the same way.
- Fixed the Properties panel only ever reflecting whichever viewer tab was most recently opened — switching back to an already-open tab left it showing the previous tab's properties until something in the file tree was clicked. It now refreshes on every tab switch.
- Fixed exporting a file/folder from the tree silently overwriting an already-existing same-named item at the destination, with no warning. Now prompts to confirm first, matching the existing behavior of the "Save .logarchive to folder" export.

### Documentation

- Value Inspector and BLOB Inspector added to the README feature list with screenshots — both were long-standing, heavily-used features that were never actually documented there.

### Changed

- Bumped bundled peach from v0.4.1 to v0.6.0: adds Android Intrusion Log support (48-rule tagging pack, for Android 16+'s Advanced Protection Mode spyware-forensics logging), grows the EVTX/journald rule packs, fixes two Built-in Rules dialog bugs, and adds a configurable staging directory (peach's own File → Settings…) for `--ephemeral-session` and Portable Case export/import working files. See peach's own [release notes](https://github.com/kalink0/peach-forensics/releases/tag/v0.6.0) for the full list.

## v0.17.0 - 2026-08-31

**Focus: Standalone .gz VFS support; SQLite Freelist Recovery refinements; bundled peach updated to v0.4.1.**

### New Features

- SQLite Table viewer's Freelist Recovery tab now checks column *types*, not just column count, when matching a carved row to a candidate table, and marks higher-confidence matches (✓, both count and types match) separately from count-only matches. A new "View as" dropdown pivots the tab onto one candidate table, mapping columns to its real names.
- Standalone `.gz` files (e.g. rotated logs like `syslog.gz`) are now browsable as a VFS, showing the decompressed member under its original filename from the gzip header when present. Extensionless or renamed gzip files are also recognized from their magic bytes, and a gzip-wrapped TAR mistakenly saved with a plain `.gz` extension is still browsed as a TAR rather than one opaque blob.

### Bug Fixes

- Fixed the Freelist Recovery tab's explanatory status text getting cut off instead of wrapping to a second line.
- Fixed opening an encrypted 7z archive's content with the wrong password sometimes raising an unhandled `CrcError` instead of the expected password error, on macOS.
- Fixed Value Inspector not recognizing epoch timestamps with a fractional component (e.g. `1760996870913.061`) for any arithmetic-based timestamp format (Unix s/ms/µs, Cocoa, Chrome/WebKit, Windows FILETIME, HFS+, .NET Ticks, GPS Time). Sub-second precision is now shown when present. Addresses [#51](https://github.com/kalink0/crush-forensics/issues/51), reported by [@JamesHabben](https://github.com/JamesHabben).
- Fixed timestamp decoding (Value Inspector and the DB Table viewer's "interpret column as timestamp") relying on the OS's C library for epoch conversion, which made Windows reject valid pre-1970 timestamps that Linux/Mac decode fine — the same evidence value could show as a date on one examiner's machine and as a raw number on another's. Both now compute purely in Python.
- Fixed the SQLite Table viewer's Freeblocks/Freelist Recovery/Unallocated Space tabs hanging for tens of seconds on wide or deleted-data-heavy databases — several spots reopened the database file once per page instead of reusing one handle, and switching tabs after loading a large result could take almost a minute just to clear the old table view. Whatever scan time remains now runs in the background with a "please wait" dialog instead of freezing the window.
- Fixed the Rainbow and 'Merica themes never reaching open file tabs (hex/text/table/... viewers) — only the filesystem tree, properties panel, and docks were updating, so any already-open tab stayed on its previous theme's colors.

### Changed

- Bumped bundled peach from v0.2.1 to v0.4.1: adds Portable Case export/import (`.peachcase`), a Case Summary view, an opt-in "skip bad records instead of failing" load mode, and rule pack updates (File → Rule packs...) so AUL/EVTX/journald tagging rules can be refreshed without a new Peach release. See peach's own [release notes](https://github.com/kalink0/peach-forensics/releases/tag/v0.4.1) for the full list.

## v0.16.0 - 2026-08-26

**Focus: SQLite deleted-data recovery (Freelist Recovery, Freeblocks, Unallocated Space); Send to Peach handoff; CLI args to open evidence on startup; viewer tab management.**

### New Features

- Added to SQLite Table viewer -> Support for freelist page recovery ("Freelist Recovery" tab): carves deleted rows out of freed database pages.
- Added to SQLite Table viewer -> Support for freeblock recovery ("Freeblocks" tab): carves deleted rows still lingering in live pages.
- Added to SQLite Table viewer -> Support for unallocated intra-page space ("Unallocated Space" tab): shows raw leftover bytes for manual review.
- Added to SQLite Table viewer -> Support for overflow-page reconstruction in Freelist Recovery: values spilling onto overflow pages are recovered when those pages are still intact.
- Added "Send to Peach" (right-click an AUL source, or any log file): hands the source off to the bundled peach-forensics log viewer.
- Added Tools -> Peach -> Open Peach: launches peach standalone, no source pre-filled.
- Added multi-file and recursive-folder handoff to Peach (multi-select in the tree, or right-click a folder) — sends multiple sources to one peach session at once.
- Added CLI arguments: `crush PATH [PATH ...]` / `crush --open PATH` open one or more files/folders on startup, for other tools to invoke Crush with evidence pre-loaded.
- Added a viewer-tab context menu (Close / Close Others / Close All) and a tab-list dropdown in the top-right corner of the viewer area for quickly jumping between open tabs.
- The About dialog's Acknowledgements tab now shows the actual bundled version of unifiedlog_iterator and peach, including in nightly builds.

### Bug Fixes

- Fixed "Send to Peach" not finding the bundled peach binary on Windows: it's now copied to a persistent cache directory on first launch instead of run from the temporary extraction directory, which is deleted as soon as Crush exits.
- Fixed viewer tabs with long file paths pushing the close button off-screen: tab text is now capped in width and elided in the middle. Addresses [#47](https://github.com/kalink0/crush-forensics/issues/47), reported by [@JamesHabben](https://github.com/JamesHabben).

### Changed

- Bumped bundled unifiedlog_iterator from v0.5.1 to v0.6.0: fixes an incorrect Signpost name when the shared_cache/has_large_shared_cache flag was set, plus mach kernel error codes and message flags in the output.
- Bumped bundled peach from v0.1.0 to v0.2.1: adds an interactive text-log format builder, timezone settings, per-field filter chips, a configurable rules directory, and grows the built-in AUL/EVTX/journald rule packs — also fixes a bug where EVTX `event_id`/`provider` rule conditions never actually matched real data, and switches macOS to a single universal (arm64+x86_64) binary. See peach's own [release notes](https://github.com/kalink0/peach-forensics/releases/tag/v0.2.1) for the full list.

### Removed

- In SQLITE Tabler viewer - DB Info Tab: removed 16 PRAGMA rows that don't reflect the file's actual history, only the current connection's defaults.

## v0.15.2 - 2026-08-05

**Focus: JSON/XML/Plist Text tab and full-value tree field; keyboard selection fix for read-only text panes; FS/Properties panel theme-color bug.**

### New Features

- **JSON/XML/Plist viewers now show a "Text" tab alongside "Decoded"** — a second tab shows the raw source text (or, for binary plists, a reconstructed readable form of the decoded structure) next to the existing tree view.
- **Tree viewer shows the full value of the selected entry** — a field below the tree displays the currently selected entry's value in full and selectable, useful when it's too long for the Value column. Applies everywhere the tree viewer is used (JSON, XML, Plist, ABX, Protobuf, Realm, LevelDB).

### Bug Fixes

- **Keyboard cursor movement and Shift-selection didn't work in read-only text panes** — in Qt6, `setReadOnly(True)` only grants mouse-based selection, not keyboard. Fixed across the Text viewer, Hex viewer, ABX's reconstructed-XML pane, PDF diff view, Blob Inspector, LevelDB text views, Table viewer's cell detail pane, and Multi-Log viewer's preview/raw panels.
- **FS/Properties panel stuck on previous static theme's color when switching between two static themes** — once `QStyleSheetStyle` had polished a widget against the checkbox-contrast stylesheet, later `setPalette()` calls on it stopped taking effect until the stylesheet was actually removed and reapplied, not just replaced in place. The stylesheet is now cleared before reapplying on every theme switch.

## v0.15.1 - 2026-07-28

**Focus: Rainbow/'Merica theme colors not reaching every panel; Format Reference no longer blocks the main window.**

### Bug Fixes

- **Rainbow/'Merica theme colors stuck on the filesystem panel, properties panel, and dock titles** — after any static theme (Dark, Geek, ...) had applied its checkbox-contrast stylesheet, `QApplication.setPalette()` alone no longer reliably reached these widgets, leaving them frozen on the previous theme's colors. Palette changes are now also pushed directly to the filesystem tree, properties panel, and dock widgets instead of relying on propagation.
- **Format Reference blocked the main window** — opened as a modal dialog (`exec()`); it's now non-modal (`show()`), matching Value Inspector and Paste & Decode.

## v0.15.0 - 2026-07-26

**Focus: PDF viewer overhaul — page rendering, extended metadata/attachments, and revision-history diffing; Blob Inspector schema-based Protobuf decode; theme and stability fixes.**

### New Features

- **Properties panel shows the original iTunes backup file ID** — the raw `fileID`-named path (e.g. `ab/ab54f7c9...e1`) is now shown alongside the resolved `domain/relativePath`, for files only. Addresses [#41](https://github.com/kalink0/crush-forensics/issues/41).
- **PDF viewer renders pages, not just text** — double-clicking a PDF now shows a "Pages" tab with page-by-page rendering (via `pypdfium2`) and navigation/zoom (also via Ctrl+scroll wheel, same as the Image viewer), alongside the existing extracted-text "Text" tab. Password-protected PDFs are supported via **Open as → PDF (Encrypted)…**.
- **PDF: extended metadata, attachments, and revision history** — Properties panel gains PDF version, XMP metadata, and always-shown JavaScript/Signatures/Attachments/Revisions fields; embedded files get their own **Attachments** tab. PDFs saved multiple times get a **History** tab exposing every revision (including content/JS/attachments since removed from the current one), with **Text Diff** and **Visual Diff** (pixel-level page comparison) between any two revisions.
- **Blob Inspector: schema-based Protobuf decode** — selecting **Protobuf (schema-less)** now reveals a **Load .proto schema…** toolbar; loading a `.proto`/`.pb`/`.desc`/`.fds` file and picking a message type decodes the blob with real field names, using the same schema loader the standalone Protobuf Viewer already had.

### Bug Fixes

- **Rainbow/'Merica theme: flicker and dialog clicks not registering** — the checkbox-contrast fix's stylesheet refresh was re-applied on every animation tick (as often as every 50ms), forcing a full UI re-polish. It's now static-themes-only; Rainbow/'Merica just animate the palette.
- **Protobuf Viewer's schema-based decode was broken on current protobuf versions** — `MessageFactory.GetPrototype` was removed in protobuf 6.x and `including_default_value_fields` was renamed to `always_print_fields_with_no_presence`; both call sites now use the current API.
- **Opening a moved/deleted file from Open Recent showed "Unsupported source type"** — `open_vfs()` fell through to that generic error whenever a path didn't exist instead of checking existence first; now raises a clear "File no longer exists" error.

## v0.14.0 - 2026-07-12

**Focus: SQLCipher-encrypted SQLite support (raw key and Signal-style custom cipher parameters included); Realm viewer overhaul — rewritten B+-tree-correct parser, AES-256 file encryption, Dictionary/nested-Mixed decoding, and a new Views tab resolving multi-hop Link/LinkList relationships into a queryable result;**

### New Features

- **SQLCipher-encrypted SQLite database support** — right-click a file → **Open as** → **SQLite DB (SQLCipher)…**; a wrong password/key re-prompts instead of failing silently. Unlike `.realm` encryption, this opens the real SQLCipher engine (`sqlcipher3`) rather than a custom decryptor, so page and WAL-frame decryption/checkpointing are handled natively — including data still only in a `-wal` companion, never checkpointed into the main file (the realistic forensic case: seized mid-session). By default, opening tries the linked library's current cipher settings first, then each legacy `cipher_compatibility` preset (SQLCipher 4 down to 1) — each a real, cryptographically-verified pass/fail via the engine's own per-page HMAC check, not a guess. As with encrypted `.realm` files, a normal double-click open never auto-prompts, since ciphertext can't be told apart from corrupt/other binary data. The dialog also has a **Raw key** option (SQLCipher's own recommended approach for a key "managed externally," e.g. an Android Keystore-derived key, rather than a user-typed passphrase — applies independently of Advanced, since page size/HMAC algorithm still matter for a raw key too) and an **Advanced** section for explicit cipher parameters (page size, KDF iterations, KDF/HMAC digest, plaintext header size) covering apps whose settings don't match any standard preset — notably Signal and its forks (Session, Molly), which set `kdf_iter = 1` since their key is already full-entropy from the platform keystore.
- **Image rotation** — the image viewer now has rotate-left and rotate-right buttons (90° steps), useful for photos with incorrect orientation metadata.
- **Copy Path / Copy File Name** — the filesystem panel's context menu gained a "Copy" submenu with "Copy Path" (full virtual path) and "Copy File Name" entries, grouped under one submenu rather than two more top-level items to keep the already-long menu manageable.
- **Filesystem panel: hover tooltips for truncated names/paths** — the tree view's Name column and the search results' Name and Path columns now show the full value as a tooltip on hover, so you no longer have to widen the column to read a long file name or path.
- **Realm viewer: new Views tab resolves Link/LinkList relationships, including multi-hop chains, into a queryable result** — the Schema tab shows each Link/LinkList column's target table (e.g. `attachments: linklist → class_AttachmentLocalDto`). The new **Views** tab lets you pick a table and, per Link/LinkList column, choose which columns of the linked table to pull in; a chosen target column that's itself a Link/LinkList expands into its own checklist (lazily, capped at 8 hops, never revisiting a table already on the chain), so a relationship spanning several tables (e.g. `message.attachments → attachment.uploader → participant`) resolves in one view instead of stopping after the first hop. A resolved to-one Link lands in its own named column per selected field (e.g. `messageAttributes.subject`, `messageAttributes.spamInfo.category`) instead of every field being crammed into one flattened text cell; a to-many LinkList still collapses into one combined text cell, since a variable-length list of targets can't become a fixed set of columns without multiplying rows. The opened tab is backed by a real temp SQLite file, so its own SQL box can further pick/reorder/filter columns for display or CSV export (`SELECT col_a, col_c FROM ...`), independently of the Views tab's own configuration. Every table with a Link/LinkList column also gets a matching single-hop `v_<table>` SQL view (`SELECT * FROM v_class_MessageAttributesLocalDto`) for scripted queries, alongside `json_each()` support for exact per-element matching and hand-written multi-hop joins. Table-grid cells holding a List/Set/LinkList value are now colour-flagged with an explanatory tooltip instead of looking like plain text.
- **Realm viewer: Dictionary columns and nested Mixed collections now decode** — `Dictionary<K,Mixed>` columns, previously left as an undecoded placeholder, now decode fully (the Schema tab shows the declared key type, e.g. `dictionary<string, mixed>`); a Mixed value that itself holds a nested List/Set/Dictionary is now expanded recursively too instead of showing a placeholder, with a depth cap against a corrupt/malicious reference chain (surfaced visibly, never silently truncated). Both were derived directly from the Realm Core C++ source (Apache-2.0) — Dictionary's per-row 2-slot key/value BPlusTree structure (`dictionary.cpp`), and nested-in-Mixed collections via `array_mixed.hpp`'s `m_refs` payload array — following the same spec-driven, no-shape-guessing approach as the rest of the parser. A nested Dictionary is always treated as String-keyed, since `dictionary.cpp`'s ref-only constructor hardcodes that when there's no owning Spec column to read a key type from.
- **Encrypted `.realm` file support** — Realm's built-in AES-256-CBC + HMAC-SHA224 per-page database encryption is now supported when the 64-byte encryption key is known (a raw key the app itself generates and stores, e.g. Keychain/Keystore — not a password, no key derivation). Right-click a file → **Open as** → **Realm DB (Encrypted)…**, enter the key as a hex string; a wrong key re-prompts instead of failing silently. A normal double-click open still never auto-prompts for a key, since a header that fails to decode is equally consistent with "encrypted" and "corrupt/non-standard" and the two can't be told apart from content alone — an encrypted file therefore still needs its `.realm` extension to be recognized at all.
- **Filesystem panel: "Open as" submenu** — "Open in Hex", "Open as Plain Text", and "Open as Protobuf Viewer" are now grouped under a single **Open as** submenu (Hex / Text / Protobuf) instead of three separate top-level context-menu entries, keeping the already-long menu manageable; the new "Realm DB (Encrypted)…" and "SQLite DB (SQLCipher)…" actions live there too.
- **Properties panel: "Open Format Info…" button** — replaces the single reference URL that used to be shown directly in the Properties panel (hardcoded to whichever link happened to be first for that format, not necessarily the most relevant one — some formats have half a dozen: spec, general overview, forensic write-ups, …). The button appears at a fixed position right after Path — not after the parser metadata, whose length varies — and only when a format was actually identified. It opens the existing Format Info dialog, which already lists every known reference link with its own label, so there's no more guessing which single URL to surface.
- **Drag and drop** — files, archives, and folders can now be dropped straight onto the Crush window instead of going through the File menu, on Windows, macOS, and Linux alike. Follows the same append-vs-replace rule as **Open file…**/**Open folder…**: a dropped file appends to the current tree, a dropped folder or archive replaces it.

### Bug Fixes

- **Checkboxes and radio buttons were nearly invisible in every theme** — the Fusion style's built-in indicator painting shades its border from palette roles (Light/Midlight/Mid/Dark/Shadow) that Crush's theme palettes leave mostly unset; measured directly (rendered to an offscreen pixmap, sampled the indicator's border vs. fill pixels), border-vs-fill contrast came out to only ~60/255 in the Light theme and ~1-8/255 in Dark/Geek — i.e. an unchecked box was close to invisible everywhere, worst in Light (noticed first in the new SQLCipher dialog's several checkboxes, but affects every checkbox/radio button in the app). Fixed with a targeted stylesheet, generated from each theme's own palette, that gives the indicator an explicit bordered box (unchecked) vs. a solid Highlight-filled box (checked) — verified to bring border-vs-fill contrast up to 190-230/255 across Light, Dark, and Geek.
- **RealmDB parsing was fundamentally wrong for real-world files** — the parser guessed at each column's shape instead of reading its declared type, and any table split across multiple internal B+-tree clusters (i.e. any table with enough rows, including the message/conversation tables in a real mail app) had its rows silently misread as tree bookkeeping data, truncating hundreds of rows down to single digits. Rewritten from scratch against the real Realm Core C++ source (Apache-2.0), with every column type now dispatched deterministically from its declared type instead of guessed. Closes [#38](https://github.com/kalink0/crush-forensics/issues/38).
- **Parser-wide audit for the same class of bug: silently guessing structure instead of reading it** — every parser in `crush/parsers/` was reviewed for shape-based guessing that could silently produce wrong or missing data. Fixed: `abx_decoder` (an unrecognized ABX value type was silently treated as a string, desyncing every field after it — now surfaces as a decode error instead); `segb_parser` (undecodable protobuf blobs disappeared from the readable Payload column instead of showing a hex preview; a Cocoa-range timestamp field silently overwrote the raw number, including in the SQL-queryable JSON column, breaking type-consistent comparisons); `realm_parser` (dead, never-matched millisecond/nanosecond timestamp-unit guessing removed; the row-count fallback used only when a Cluster leaf is corrupted is now labeled "estimated" in the Schema/Summary tabs instead of shown as a normal count); `unified_log_parser` (timestamps before 2000 — which can also mean a tampered device clock, not just a boot-relative artifact — were discarded instead of kept visible); `log_parser` (JSON field-priority lookup used a `set`, whose iteration order isn't guaranteed, so the same file could resolve a different timestamp/level field between runs); `protobuf_parser`/`segb_parser` (a field shown as a nested message now always carries a "raw bytes" hint alongside it, since the wire format never actually guarantees the bytes are a submessage).
- **Frozen builds could fail to start entirely if `cryptography` failed to load** — `crush.core.vfs` imported `android_backup_crypto`/`ios_keybag` (and therefore `cryptography`) at module load time, so if `cryptography`'s compiled extension failed to load in a packaged build (observed on macOS: a PyInstaller dylib version mismatch — see below), the whole app crashed on startup for every user on that build, not just when opening an Android/iTunes backup. Both are now imported lazily, inside only the methods that actually need them, so a broken `cryptography` load degrades to a normal "Load error" dialog when opening a password-protected mobile backup instead of preventing the app from starting at all.
- **macOS Intel build: app failed to start (`dlopen` symbol not found in `libssl.3.dylib`)** — under investigation; PyInstaller appears to bundle a stale system/interpreter-provided `libssl.3.dylib` instead of the one `cryptography`'s wheel ships, based on a [known PyInstaller issue pattern](https://github.com/pyinstaller/pyinstaller/issues/8797). The lazy-import fix above contains the blast radius in the meantime; the root cause in the build pipeline is not yet fixed.
- **SEGB v1 supported iOS range corrected** — the Format Reference entry stated iOS 15-16; SEGB v1 is actually used from iOS 14.
- **Wrong password on a header-encrypted 7z archive could raise an unhandled error instead of the password dialog** — `py7zr` has no reliable way to distinguish "wrong password" from "corrupt file" for header encryption (decrypting with the wrong key just yields garbage that fails to parse), and *which* parse step trips first — and so which exception type surfaces — isn't stable across `py7zr` versions or platforms: observed as a bare `TypeError` on Linux and a `Bad7zFile` on Windows CI for the same fixture. `SevenZipVFS` now catches both and reports it as a wrong password.
- **Hex viewer's toolbar forced an oversized minimum window width, most visible in the Realm viewer** — all ~15 toolbar widgets (search, match navigation, page navigation, copy actions) lived in a single non-wrapping row, whose combined minimum width (~1177px) a `QTabWidget` then adopts as its own minimum even for tabs that never show that hex view at all (Qt sizes a tab widget from its largest page, not just the current one) — so opening any Realm file pinned the window near ~1200px wide and blocked shrinking, because both its "Hex Preview" and "Freed Data" tabs embed a hex view alongside much narrower ones. Split into two rows; the Realm viewer's minimum width drops from ~1200px to ~690px.

## v0.13.0 - 2026-07-04

**Focus: Mobile backup support (Android `.ab` / iTunes) with full password/encryption handling extended to ZIP and 7z archives; Apple ATX image decoding; hex/text search overhaul; Value Inspector expansion.**

### New Features

- **7z archive support** — `.7z` files now open as browsable trees, same as ZIP and TAR, via a new `SevenZipVFS` backed by `py7zr`. Type-detection scanning batch-extracts the whole archive in one pass (archives up to 1 GiB) instead of re-decompressing shared solid-compression blocks once per file — ~13x faster in testing on a 40-file archive; larger archives fall back to the previous per-file extraction. Addresses [#28](https://github.com/kalink0/crush-forensics/issues/28).
- **Mobile backup support (Android `.ab` / iTunes backup)** — two new VFS backends reconstruct the original device filesystem instead of just listing the raw container layout. `AndroidBackupVFS` unpacks an `adb backup` container (header + deflate-compressed tar) and shows it like any other TAR. `ITunesBackupVFS` reads a Finder/iTunes backup folder's `Manifest.db` and rebuilds the `domain/relativePath` tree so files appear under paths like `HomeDomain/Library/SMS/sms.db` instead of the flat, fileID-named layout on disk. Since iOS 10.2, `Manifest.db` is always KeyBag/AES encrypted regardless of whether the backup itself has a password — `crush.core.ios_keybag` implements that unwrap/decrypt (PBKDF2 + RFC 3394 AES key-unwrap + AES-CBC, via `cryptography`) so this works transparently for the common no-password case. Opening a `.zip` that contains a wrapped iTunes backup now prompts the user ("open as iTunes backup?") instead of silently reinterpreting an otherwise ordinary ZIP; detection requires all three backup metadata files (`Info.plist`, `Manifest.plist`, `Status.plist`) alongside `Manifest.db`, a hex-sharded fileID subdirectory as an immediate sibling, and `Manifest.plist` actually containing a `BackupKeyBag` — filename matching alone (the initial version) produced false positives on full filesystem extractions, where an unrelated app's own `Manifest.db` sitting next to the `Info.plist` every app bundle has was enough to trigger it. Password-protected backups (iTunes `IsEncrypted=True`, or an Android backup encrypted via `adb backup`'s on-device password prompt) now prompt for a password via the GUI (and re-prompt on a wrong one) instead of just failing — `crush.core.android_backup_crypto` implements Android's PBKDF2/AES-256 master-key-unwrap scheme (verified against the Android Backup Extractor reference implementation), reusing the same generic `password_required` signal already wired up for iTunes backups, so no GUI changes were needed to support it. Individual file contents in password-protected iTunes backups are additionally per-file encrypted (protection-class keys derived from the same KeyBag) and are now transparently decrypted on read, using the existing NSKeyedArchiver decoder already vendored for plist parsing to read each file's `ProtectionClass`/`EncryptionKey` metadata. Verified end-to-end against a real password-protected iOS 14.3 backup. `crush.core.passwords` holds the shared `PasswordRequiredError`/`WrongPasswordError` types so encrypted ZIP/TAR/7z support can reuse the same password flow later.
- **Encrypted ZIP and 7z archive support** — both password-protection schemes for each format now open transparently via the same GUI password prompt already built for mobile backups. For 7z, `py7zr` already does the AES/PBKDF2 work internally; `SevenZipVFS` just passes the password through and translates `py7zr`'s exceptions, including proactively test-decrypting one entry at open time for content-only-encrypted archives (archives with header encryption enabled fail immediately when listing, so without this check a missing/wrong password on a content-only-encrypted archive would otherwise only surface later — confusingly, from a background type-detection scan or when opening a specific file). For ZIP, legacy ZipCrypto is handled by stdlib `zipfile`'s own built-in password support (unchanged, no new dependency); WinZip AES entries (`compress_type == 99`, which stdlib can list but never decompress) are routed to a lazily-constructed `pyzipper.AESZipFile` handle instead — `ZipVFS` itself still uses stdlib zipfile as its primary backend, since it's by far the most heavily used VFS backend in the app and swapping its foundation wholesale for a less battle-tested third-party library was judged not worth the risk for what only a minority of archives need.
- **Apple ATX image support** — `.atx` texture archive files (used by iOS PosterBoard and similar system UI caches) now decode and display as images. Some samples store ASTC blocks with ambiguous Morton-order tile addressing, so the parser decodes both plausible orientations and picks whichever leaves the smaller brightness discontinuity across macro-tile boundaries. ([@JamesHabben](https://github.com/JamesHabben), [#29](https://github.com/kalink0/crush-forensics/pull/29))
- **Value Inspector: 9 new timestamp formats and Base64 decoding** — added Cocoa/Apple (ns), .NET Ticks, OLE Automation Date, Twitter/X Snowflake ID, FAT/exFAT MS-DOS, BCD (7-byte YYYYMMDDHHMMSS), UUID v1 Timestamp, GPS Time (s/ns), and Windows SYSTEMTIME interpretations. A new Encoding group decodes Base64/Base64url, showing the result as hex and, where valid, UTF-8; a guard skips strings made up only of hex/decimal digits to avoid false positives.
- **Search overhaul for the hex and text viewers** — the hex viewer replaces single-shot find with find-next/prev navigation, yellow/orange match highlights in both the hex and ASCII columns, a "Show all" results panel (offset · hex · ASCII preview), and a right-click context menu to search a selected byte range as ASCII or hex. The text viewer gets a matching "Show all" results panel (line · column · preview) with click-to-jump, synced to find-next/prev. Addresses [#30](https://github.com/kalink0/crush-forensics/issues/30).

### Improvements

- **"Open as Hex" fallback on load error** — when a source fails to load (e.g. a corrupt or truncated ZIP), the error dialog now offers an "Open as Hex" button that opens the raw file bytes in the hex viewer instead of leaving the file completely inaccessible. Addresses [#31](https://github.com/kalink0/crush-forensics/issues/31).
- **Format Reference / Format Info accuracy** — ZIP, TAR, 7z, Android Backup Archive, and iOS Backup (iTunes/Finder) now correctly show as "Supported" instead of "Not yet supported": these are handled by VFS backends rather than a `crush/parsers/` parser class, and the format database's `parser_class` field previously only recognized the latter. The field's scope was broadened to cover both. Also corrected an outdated claim in the iOS Backup entry — it read "unencrypted backups: all files directly accessible," which is wrong since iOS 10.2 (`Manifest.db` is always KeyBag-encrypted regardless of backup password; only individual file contents stay in the clear when unencrypted).
- **Shift+wheel horizontal scrolling** — hex, text, tree, table, LevelDB, Realm, protobuf, and image viewers, the BLOB inspector, and the filesystem/properties/search panels now scroll horizontally on Shift + mouse wheel. ([@JamesHabben](https://github.com/JamesHabben), [#27](https://github.com/kalink0/crush-forensics/pull/27))

### Bug Fixes

- **SQLite temp companion files not deleted on close** — when a SQLite database with WAL or SHM companions was opened, `SQLiteParser` correctly extracted all three files (`-wal`, `-shm`) to the OS temp directory, but `TableViewer.closeEvent` only deleted the main `.db` file. The companion files are now also deleted on close.
- **"Open in New Window" missing inside archives** — the context menu entry only appeared for files with a real path on disk, so a SQLite database or nested archive found inside an opened ZIP/TAR was stuck without it. The file is now extracted to a temp file and loaded into the new window regardless of source type; the extracted file's cleanup is now owned by the new window rather than the source window, so closing the archive window first no longer deletes the file out from under the still-open new window. If Integrity Mode is on, the original archive-relative path is hashed and logged before extraction, so the chain-of-custody log still reflects where the file actually came from. Re-addresses [#15](https://github.com/kalink0/crush-forensics/issues/15).

## v0.12.1 - 2026-06-22

**Focus: Audio/video playback fix in distributed builds; format knowledge base corrections; format identification accuracy.**

### Bug Fixes

- **Audio/video playback broken in all distributed builds** — `PySide6.QtMultimedia` and `PySide6.QtMultimediaWidgets` were accidentally excluded from all PyInstaller builds (Linux, macOS, Windows) since the May 10 size-reduction commit. All audio and video playback in the `.AppImage`, `.app`, and `.exe` releases was non-functional. The exclusion lines have been removed and `QtMultimedia` is now bundled correctly; the macOS post-build framework-strip step no longer removes the `QtMultimedia.framework`.
- **Audio formats not linked to MediaParser in Format Reference** — MP3, WAV, M4A, AAC, FLAC, OGG, Opus, WMA, and AMR entries in the format knowledge base had `parser_class = None`, causing the Format Reference panel to show no associated viewer for these formats. All nine audio entries now correctly reference `MediaParser`.
- **Format identification — WAV misidentified as AVI** — `FormatDatabase.identify()` scored magic byte patterns individually; formats with a shared container prefix (WAV and AVI both start with `RIFF` at offset 0) were resolved by query order rather than specificity. The scorer now accumulates the total matched bytes across all patterns for each format: a WAV file matches both `RIFF` (offset 0, 4 bytes) and `WAVE` (offset 8, 4 bytes) for a combined score of 8, while AVI only matches `RIFF` (4 bytes) — so WAV wins. The same logic correctly disambiguates MOV from MP4 via the `qt  ` QuickTime brand, and MKV/WebM via their respective EBML DocType patterns.

## v0.12.0 - 2026-06-21

**Focus: Value Inspector, extended BLOB decode pipeline, multiple windows, welcome screen, and SQLite query performance.**

### New Features

- **Value Inspector** — *Tools → Value Inspector…* opens a persistent non-modal window that shows all plausible interpretations of any text value. On Linux/X11 the window auto-updates whenever text is selected anywhere within Crush (via X11 PRIMARY clipboard); on other platforms enter or paste a value manually. Interpretation groups: *Integer* (decimal, hex, signed/unsigned 32 & 64-bit, big-endian and little-endian variants for hex-byte input), *Float* (64-bit double, Float32 and Double reinterpret as BE and LE), *Timestamp* (Unix s/ms/µs, Cocoa/Apple, Chrome/WebKit, Windows FILETIME, HFS+), *UUID*, *Network* (IPv4 BE/LE, MAC address), *Text* (ASCII and UTF-8 rendering of hex bytes). All cells show a tooltip with the full text on hover.
- **'Merica theme** — a deliberately over-the-top red-white-blue U-S-A intro settles into a calmer hold-and-fade patriotic palette, with a status-bar button to replay the show. The intro uses an accessibility-conscious cadence below three colour changes per second.
- **Open in New Window** — right-clicking any file in a folder source now shows *Open in New Window*; the file is loaded into a fresh Crush window without affecting the current session. Addresses [#15](https://github.com/kalink0/crush-forensics/issues/15).
- **Multiple windows** — *File → New Window* (Ctrl+N) opens an additional Crush window; *File → Close Window* (Ctrl+W) closes the current window without exiting the application. The window title shows the loaded source name to help distinguish windows. ([@JamesHabben](https://github.com/JamesHabben), [#17](https://github.com/kalink0/crush-forensics/pull/17))
- **Welcome screen** — an *Open something to begin* screen with *Open File* and *Open Folder* buttons is shown when no source is loaded. ([@JamesHabben](https://github.com/JamesHabben), [#18](https://github.com/kalink0/crush-forensics/pull/18))
- **Recent files on welcome screen** — the last 10 recently opened sources are listed on the welcome screen for quick access.

### Improvements

- **BLOB Inspector — extended decode pipeline** — three new byte→byte transform steps: *Base64url (decode)* (URL-safe alphabet, padding added automatically), *lzfse decompress* (Apple LZFSE; new dependency `lzfse>=0.4.2`), and the panel layout is now a reusable `_BlobPanel` widget shared with Paste & Decode. The auto-selection logic restores the previous format only when it still produces output after a pipeline change.
- **Paste & Decode — redesigned as BLOB Inspector entry point** — the *Tools → Paste & Decode…* dialog now embeds the full BLOB Inspector panel directly below the input field. Paste hex, base64, or text; the panel updates live as you type. All decode steps and interpretations available in the BLOB Inspector are automatically available here too.
- **Unified Open dialog** — *File → Open ZIP archive…* and *File → Open TAR archive…* are replaced by a single *File → Open file…* entry; Crush detects the format automatically from file content.
- **SQLite query improvements** — virtual table model replaces cell objects for significantly faster rendering; background type indexing paused during queries and table interaction; default result limit of 10 000 rows with option to load full results; per-query timing display with detailed breakdown tooltip; Cmd+Enter shortcut added alongside F5. A 55 MB single-table database returning 200 000 rows improved from >15 s to ~1.4 s. ([@JamesHabben](https://github.com/JamesHabben), [#22](https://github.com/kalink0/crush-forensics/pull/22))
- **About dialog — Contributors section** — the Acknowledgements tab now has a *Contributors* heading with a short thank-you to the open-source and DFIR community ahead of the third-party library list.

### Bug Fixes

- **LevelDB log offset double-multiplication** — `LogFile._get_batches()` yielded `start_block_offset * LOG_BLOCK_SIZE` as the batch offset, but `start_block_offset` already included the `idx * LOG_BLOCK_SIZE` factor. The extra multiplication produced wrong byte offsets for multi-block log records. Fix ported from upstream `ccl_chromium_reader` (PR #41 by RyanDFIR).
- **About dialog — ccl_segb link** — the link in the Acknowledgements tab pointed to `cclgroupltd/ccl_segb` (underscore); the correct repository name is `cclgroupltd/ccl-segb` (hyphen).
- **Dangling content view and stale properties after source change** — opening a folder or archive while files were already open left the previous file's content and metadata visible. The content tabs and properties panel are now cleared whenever a source replaces the current one; closing the last source returns to the welcome screen. Closes [#16](https://github.com/kalink0/crush-forensics/issues/16). ([#20](https://github.com/kalink0/crush-forensics/pull/20))
- **Theme switching broken with multiple windows** — each new window started its own rainbow timer; switching the theme in one window stopped only that window's timer while the others kept overwriting the application palette every 50 ms. Animated theme cleanup now stops timers in all open windows.
- **Ctrl+Q exits the application** — previously called `close()` on the current window only; now calls `QApplication.quit()` so all open windows are closed.
- **macOS build — app bundle not launching** — `--collect-all PySide6` caused a `pkg_resources.NullProvider` error at startup; removed in favour of PyInstaller's built-in PySide6 hook. The `ditto` packaging step now passes `--keepParent` so the `.app` bundle is preserved inside the ZIP. ([@JamesHabben](https://github.com/JamesHabben), [#14](https://github.com/kalink0/crush-forensics/pull/14), closes [#8](https://github.com/kalink0/crush-forensics/issues/8))

## v0.11.0 - 2026-06-07

**Focus: Protobuf decoding improvements**

### Bug Fixes

- **Search — negation filter (`-type:`, `-name:`)** — `-type:segb` was silently parsed as `type=segb` plus `name=-`, so it matched nothing instead of excluding the given type. The filter parser now recognises a leading `-` as a negation prefix; `-type:segb` returns all files that are *not* SEGB, and `-name:foo` excludes files whose name contains `foo`.
- **Protobuf rendering fixes** — the BlobInspector's Protobuf decode mode incorrectly compared `wire_type` against `"message"` instead of inspecting `value.type`; nested messages now render as indented blocks (`field { … }`). Plain strings now display as `field: "text"` and raw bytes as `field: <hex>`; both previously showed unformatted dict reprs. The nested-first heuristic in `_decode_message` was also inverted: a length-delimited payload is now tried as a nested message first and falls back to UTF-8 string or hex bytes only if that yields no entries.

### Improvements

**Protobuf viewer**
- **Multi-interpretation display** — every numeric field in the schema-less viewer now shows all plausible type readings as dimmed child rows: `uint64`, `int64`, `sint64 (zigzag)`, `bool`, Unix/Cocoa/Chrome timestamps, `double`, and `float` — each only when the value falls within a plausible range. The same hints appear in the BlobInspector as `# label: value` lines; `uint64` and `uint32` are suppressed there since they equal the primary value. Parse warnings are prepended as `# Warning:` headers.
- **Shared varint primitive** — the duplicate `_read_varint` implementations in `protobuf_parser` and `segb_parser` are replaced by a single `read_varint` in `crush/parsers/proto_wire.py`, following the Protobuf spec (max 10 bytes for a 64-bit varint).
- **Group wire types skipped gracefully** — wire types 3 (start-group) and 4 (end-group) previously aborted the entire parse. The decoder now skips group fields — including nested groups — and continues with subsequent fields. Truncated groups or unexpected end-group tags at the top level produce a parse warning.

## v0.10.0 - 2026-05-28

**Focus: Extended image support, cross-platform audio playback, and plist/NSKeyedArchiver improvements.**

### New Features

- **HEIC / HEIF / AVIF / JPEG XL image support** — the image viewer now renders HEIC, HEIF, AVIF, and JPEG XL files. Qt's native decoder is tried first; if it cannot handle the format, Pillow decodes to raw pixels directly — no intermediate encode. EXIF metadata (GPS, device make/model, timestamp, ISO, aperture) is extracted and shown in the Properties panel. **Known limitation:** HEIC/HEIF multi-image containers (burst frames, HDR layers, depth maps, Live Photo previews) — only the primary image is currently shown.
- **Plist tree viewer — BLOB Inspector** — right-clicking any field in the plist tree now shows *Inspect BLOB…*: raw `bytes` values passed through directly, dicts/lists serialised to XML plist, scalars wrapped in a plist envelope — consistent with SQLite, Realm, SEGB, and LevelDB viewers.

### Improvements

**Image / Media**
- **OGG / Opus / AMR playback** — decoded via PyAV (bundled FFmpeg) and played through Qt's `QAudioSink`, bypassing codec gaps on macOS (AVFoundation) and Windows (Media Foundation). WhatsApp (`.opus`) and Telegram (`.ogg`) voice notes now play on all platforms.
- **OGG / Opus / AMR metadata** — Properties panel shows codec, sample rate, channels, duration, and Vorbis comment tags. The `Encoder` field identifies the originating app (e.g. `libopus` version from WhatsApp / Signal).
- **Magic-byte fallback for renamed audio** — OGG and AMR files with non-standard extensions (e.g. `.bin`) open in the media viewer based on content (`OggS` / `#!AMR`) rather than extension.
- **Type detection** — `HEIC`, `HEIF`, `AVIF`, `JXL` detected from ISOBMFF `ftyp` brand and JXL signatures before falling through to the `filetype` library; content wins over extension for misnamed files. `OGG` / `Opus` detected from Ogg page codec bytes (`\x01vorbis` / `OpusHead`).
- **`type:image` filter** — now category-aware; matches all image formats including HEIC, AVIF, and JXL even when the type label does not contain the word `image`. Use `type:heic`, `type:avif`, or `type:jxl` to narrow to a specific format.
- **Format knowledge base** — AVIF added with forensic context and ISOBMFF magic bytes. HEIC/HEIF and JPEG XL entries corrected (`parser_class` was missing, causing fallback to hex viewer).
- **Magic match — most-specific wins** — `identify()` now returns the format with the longest matching magic pattern; prevents generic container signatures (e.g. `OggS`) from shadowing specific codec identifiers (e.g. `OpusHead`).

**Plist / NSKeyedArchiver**
- **Extended type converter** — `NSData`/`NSMutableData` (→ `bytes`), `NSNull` (→ `None`), `NSDateComponents` (→ readable string) added; implemented as a wrapper around the vendored ccl_bplist converter.
- **Unknown custom classes** — unhandled `$class`/`$classname` metadata now shows the class name in the Type column; internal `$class`/`$classes`/`$classname` keys hidden, only data fields visible.
- **NSKeyedArchiver in BLOB Inspector** — the *Plist / bplist* decode mode now goes through the full `deserialise_NsKeyedArchiver` path, matching the file parser. SQLite BLOBs containing NSKeyedArchiver payloads show the decoded object graph instead of raw `$objects`/`$top` internals.
- **Deserialization failure surfaced** — a failed `deserialise_NsKeyedArchiver` was previously swallowed silently; Properties panel now reads `binary (NSKeyedArchiver — deserialization failed)` and logs a warning, while the raw plist structure remains visible.
- **Additional supported extensions** — `.sfl` and `.archive` added to `PlistParser`'s extension list (already handled via magic-byte detection; list now reflects reality).

### Bug Fixes

- **Wayland — floating dock panels** — `Qt::Tool` window type drew without resize handles on KDE/GNOME Wayland; switched to `Qt::Window` when floating.
- **Wayland — move/resize broken after first interaction** — `startSystemMove()` fails after a resize because no active button press is tracked by the compositor; replaced with manual delta-based dragging. Wayland/XWayland detection now covers `XDG_SESSION_TYPE` and `WAYLAND_DISPLAY`.
- **XML plist — DOCTYPE files opened in hex viewer** — parser registry peeked only 64 bytes; Apple's standard DOCTYPE declaration is ~150 bytes, so `<plist>` was not reached. Peek size raised to 256 bytes.
- **XML plist — root-tag detection** — previous logic navigated past `<?…?>` and `<!…>` blocks by searching for `>`; failed when blocks extended past the peek window. Replaced with direct `<plist` substring search.
- **Format label — XML files misidentified as "XML plist"** — `FormatDatabase.identify()` matched any `<?xml` file against the plist entry without verifying the root tag; `_looks_like_plist_xml()` is now called as an additional guard.

## [0.9.0] — 2026-05-16

### New Features

- **SEGB / Biome viewer** — complete forensic overhaul of the SEGB v1/v2 parser:
  - Protobuf payloads decoded automatically: Cocoa timestamps shown as ISO datetimes, nested messages expanded inline, full field-number range supported (up to 2²⁹−1), repeated fields collected into arrays.
  - Backing SQLite database created on open with autocomplete-enabled SQL editor. `Payload` column shows human-readable text; `Payload JSON` column enables `json_extract("Payload JSON", '$.N')` field queries (nested: `$.N.M`, repeated: `$.N[i]`).
  - Raw protobuf bytes always accessible via Blob Inspector on double-click.
- **New themes** — *Geek* (phosphor-green terminal), *Purple* (synthwave), and *Ocean* (cyan/navy) added under *View → Theme*; all persist across sessions.
- **Rainbow theme + custom snapshot** — *View → Theme → Rainbow* cycles the UI palette through the full colour spectrum; a *⏸ Snapshot* button in the status bar lets you pause, name, and save the current hue as a permanent custom theme entry.

### Improvements

- **Table viewers — cell detail panel** — a collapsible pane below the table shows the full content of the currently selected cell and updates live on click or keyboard navigation. Decoded text (e.g. SEGB protobuf payload) is shown where available; binary BLOBs fall back to a UTF-8 decode or a hex preview with a byte-count hint. Applies to SQLite, SEGB, and Realm viewers.
- **Table viewers — wide-column usability** — columns are now capped at 400 px after auto-sizing so a single long cell can no longer force the table far off-screen; holding **Shift** while scrolling moves the table horizontally. Applies to SQLite, SEGB, and Realm viewers.
- **BLOB Inspector — "Decoded (from table)" view** — when opening the BLOB Inspector on a cell that has a decoded display (e.g. SEGB protobuf payload), a *Decoded (from table)* option is inserted at the top of the format dropdown and selected by default, showing the human-readable content immediately. Raw bytes are always preserved, so switching to *Protobuf (schema-less)*, *Hex*, or any other format mode continues to work correctly on the original binary data.
- **SQLite viewer — SQL autocomplete** — context-aware completion for table/view names after `FROM`/`JOIN` and column names after dot notation; aliases resolved automatically.
- **SQLite viewer — summary navigation** — double-clicking a table row in the Summary tab jumps directly to that table.
- **Realm / SQLite viewers** — BLOB cells now expose raw bytes to the Blob Inspector on double-click; SQL autocomplete and summary-tab navigation work in the Realm viewer.

### Bug Fixes

**SEGB / Biome**

- **SEGB viewer — spurious Bundle ID / Stream ID / Payload Timestamp columns removed** — these columns appeared empty for most entries because the field number mapping was based on incorrect assumptions about the SEGB protobuf schema; removed to avoid misleading analysts. The full protobuf payload remains accessible via the `Payload` and `Payload JSON` columns.
- **SEGB — Inspect Cell / double-click inconsistency on decoded columns** — double-clicking a payload cell sent raw bytes to the BLOB Inspector while right-click *Inspect Cell…* sent the decoded text string; choosing *Protobuf (schema-less)* in the inspector then produced garbage because it tried to parse the text as wire format. Both paths now always send raw bytes and pass the decoded text separately as the *Decoded (from table)* default view.
- **Show Format Info — SEGB files reported as Unknown** — right-clicking a SEGB file and choosing *Show Format Info* always reported "Unknown format": (a) the format lookup only peeked 32 bytes, too few to reach the SEGB v1 magic at offset 52; (b) SEGB v2 (magic at offset 0) had no entry in `formats.db`. Both are fixed; a `detect_fast_label` fallback is also applied so format detection is consistent with the filesystem panel.

**SQL Editor**

- **SQL editor — run selected query** — running a selection was rejected with *"Only SELECT queries allowed"* due to a Unicode paragraph-separator stripping bug; fixed. Affects SQLite, SEGB, and Realm viewers.
- **SQL editor — fixed height** — the SQL input could not grow when the panel below was resized; now expands freely with a 6-line minimum.

**Realm**

- **Realm viewer — summary double-click navigation** — double-clicking a table row in the Summary tab did not navigate to that table; fixed (the "Row" prefix column shifted the name to column 1 while the handler always read column 0).

**Platform / UI**

- **macOS rendering** — tab close buttons, tab colours, and file-tree expand arrows all rendered incorrectly with the native Qt style; switching to Fusion style (already used on Windows) fixes all three.
- **Linux / Wayland — floating dock panels could not be resized** — undocking a panel on Wayland triggered a *"mouse grab only for popup windows"* warning and the panel had no resize handles; caused by the custom dock title bar added in a previous release, which prevents the Wayland compositor from providing its own decorations. On Wayland the custom title bar is now skipped so the window manager handles move and resize natively.
- **Filter history — Enter key** — pressing Enter committed the top history suggestion instead of the typed text; fixed by switching completion mode.

**AppImage**

- **AppImage — missing execute permission** — the nightly CI pipeline uploaded the AppImage as an artifact and re-downloaded it without restoring the execute bit, causing file managers to open it as a disk image instead of running it; fixed by adding `chmod +x` in the release job.
- **AppImage — Open External broken** — `xdg-open` failed silently because AppImage environment variables leaked into the subprocess; stripped before invocation.

### Build / Distribution

- **Native packages** — Linux AppImage, macOS ZIP (Apple Silicon + Intel), Windows ZIP produced by CI.
- **Bundle size** — unused Qt modules stripped; macOS artifacts use `ditto` to preserve framework symlinks.
- **Application icon** — window icon set at runtime on all platforms; Wayland app-id registered via `setDesktopFileName`.

---

## [0.8.0] — 2026-05-10

### New Features

- **Recent files menu** — *File → Open Recent* lists the last 10 opened files, archives, and folders (full path shown, persisted across sessions); includes a *Clear Recent* option.
- **Filter history*b* — the filesystem panel filter field remembers the last 30 used filters (persisted across sessions); click the field to browse history, or type to narrow by substring. Filter applies on Enter; picking from the dropdown applies immediately.
- **LevelDB viewer** — LevelDB databases are parsed in a dedicated viewer:
  - *Overview* — all `MANIFEST-*` files (active one labelled *(current)*), comparator, sequence number, and files by level.
  - *Files* — per-file summary with size, key ranges, and live/deleted/unknown counts; deleted files highlighted red.
  - *Records* — all records with live/deleted state, sortable *Offset* (byte position in source file), split *Key* / *Value* hex pane, state filter, free-text search, and *Export CSV…*.
  - *Forensic columns* — full *Internal Key* (user key + 8-byte sequence/type suffix) for `.ldb`/`.sst` files; CSV exports include complete hex-encoded key and value bytes.
  - *Cell inspector* — right-click any row for *Inspect Key…*, *Inspect Value…*, or *Inspect Internal Key…* in the BLOB Inspector.
  - *LOG tabs* — `LOG` and `LOG.old` shown in dedicated read-only tabs with a *Find* toolbar.
- **Realm Freed Data — cell inspector** — right-clicking a freed block now offers *Inspect Block…* in the BLOB Inspector.
- **BLOB Inspector — new decode modes** — *Protobuf (schema-less)*, *Android Binary XML (ABX)*, *Image (PNG / JPEG / GIF)*, and *JSON* modes added; all auto-detected in Auto mode where applicable.

### Improvements

- **atime preservation** — `DirectoryVFS` and `FileVFS` no longer update the access time of source evidence files (Linux: `O_NOATIME`; Windows: atime restored after read; macOS: not yet implemented).
- **BLOB Inspector — non-blocking** — opens as a non-modal window; multiple inspectors can be open simultaneously.
- **Paste & Decode — inline result** — decoded output appears in the same window instead of a separate tab.
- **macOS badge** — README updated to reflect source-only macOS support (no working pre-built executable).

### Testing

- **Forensic timestamp/atime preservation** — new tests verify that `DirectoryVFS`, `ZipVFS`, `TarVFS`, `SQLiteParser`, `RealmParser`, and `LeveldbParser` do not modify mtime, ctime, or atime of source evidence files.

---

## [0.7.0] — 2026-05-04

### Bug Fixes

- **SQLite WAL support from ZIP** — fixed incorrect path resolution preventing WAL from loading correctly.
- **Realm table viewer crash (OverflowError)** — fixed Qt overflow when decoding invalid >64B integer widths; unsupported scheme=1 widths are now rejected.
- **Realm schema mapping (BackLink issue)** — replaced heuristic column mapping with explicit `spec→child[5]` colkey mapping; BackLink (type 14) excluded.
- **Realm timestamp decoding** — fixed type-8 decoding where nanoseconds were misinterpreted as a null bitmap.
- **Realm row count mismatch** — row count now derived from ObjKey array instead of heuristic, fixing sparse table issues.
- **Realm nullable booleans** — correct decoding of 2-bit values (True / False / None instead of raw integers).
- **Realm NULL-only columns missing** — now preserved and displayed as all-`None` columns.

---

### Improvements

- **Realm Freed Data tab** — added view of free-space entries with offset, size, source refs, decoded content, and hex view. Entries are color-coded by source ref state.
- **Realm Top Refs diff** — added child-level comparison of root structure (count, width, flags); offset diff removed as non-informative.
- **Dual Top Ref decoding** — active and previous snapshots are now both parsed and available for comparison.
- **Top Refs schema diff** — added detection of added/removed tables and row-count changes between snapshots.
- **Realm file labeling** — `.realm` files now correctly identified in the VFS tree.
- **Schema tab overhaul** — real column names and types are now displayed instead of generic `col_N`.
- **Format 24 decoding fixes**
  - correct string decoding (fixed-width inline entries)
  - correct column ordering (last-N user columns)
  - correct link column handling (ObjKey refs)
- **Type system improvements** — column types now parsed from schema and shown consistently across Schema and Tables tabs.
- **SQL support in Tables tab** — in-memory SQLite database enables full querying, including JOINs.
- **Cross-table joins** — link columns can be joined directly via ObjKey-based mapping.

---

### Testing

- **Realm forensic test suite**
  - immutability check (no modification of source file)
  - no side effects (no sibling files created)
  - read-only media support
  - deterministic output validation
  - known fixture validation (`minimal.realm`)
- **Corpus integrity expansion** — Realm added to existing SQLite/plist/ZIP/TAR test coverage with SHA-256 verified fixture.

## [0.6.0] — 2026-05-01

### New Features

- **Export as .logarchive** — iOS diagnostics nodes (`diagnostics/`) now have an "Export as .logarchive…" right-click action. Crush assembles the logarchive (diagnostics tree + uuidtext sibling) in a temporary directory and copies the result to a user-chosen location, producing a standard `.logarchive` folder that can be opened in other tools.
- **SQLite timestamp column decoding** — right-clicking a column header in the SQLite / table viewer now offers a "Decode column as timestamp" submenu. Supported formats: Unix seconds, Unix milliseconds, Unix microseconds, Mac Absolute Time (seconds since 2001-01-01), Windows FILETIME (100 ns since 1601-01-01), and Chrome / WebKit time (µs since 1601-01-01). The decoded values are displayed as `YYYY-MM-DD HH:MM:SS UTC`; the column header shows the active format as a suffix (e.g. `created_at [unix ms]`). Sorting remains chronologically correct because the raw numeric value is preserved internally. Select "Clear timestamp format" to revert.
- **Parallel Apple Unified Log conversion** — Multi-Log Studio now splits large logarchives and iOS diagnostics across multiple `unifiedlog_iterator` processes (one per physical core by default). Entries stream into the viewer as each chunk finishes rather than waiting for the full conversion. On a typical 200 MB acquisition this yields a ~25 % wall-time reduction; the speedup scales with the number of tracev3 files and available cores.
- **Paste & Decode** — **Tools → Paste & Decode…** opens a dialog where you can paste raw hex, base64, or plain text and open it immediately in any supported viewer. The input encoding is auto-detected (or can be forced), and the target format is chosen from a dropdown (Auto-detect, Binary plist, XML plist, JSON, XML, SQLite, Realm, Android Binary XML, SEGB / Biome, Protobuf, or raw Hex view). Useful for inspecting data copied out of a hex editor, BLOB cell, or network capture without saving it to disk first.

### Bug Fixes

- **Paste & Decode: Protobuf option silently fell back to auto-detect** — the Protobuf parser was not registered in the parser registry, so selecting "Protobuf (schema-less)" in the Paste & Decode dialog had no effect and auto-detection was used instead. The parser is now registered (explicit-only: it never wins in auto-detection but is reachable by name).
- **Multi-Log Studio hang on close during unified log conversion** — closing the Multi-Log Studio window while Apple Unified Log data was still being converted caused the whole application to freeze until the conversion finished (potentially many minutes). The underlying `unifiedlog_iterator` subprocess is now killed immediately when the window is closed, and the worker thread exits within milliseconds.
- **Apple Unified Log timestamps missing in Multi-Log Studio** — when loading an iOS full-filesystem acquisition directly, all log entries showed "—" in the Timestamp column. The root cause was that `unifiedlog_iterator` does not follow symbolic links for `timesync/` directories; the parallel mini-archive setup now copies `timesync/` and `Special/` into each chunk instead of symlinking them. Additionally, the CSV timestamp format emitted by the binary (`2024-01-15 10:23:45.123456789 +0000`, with a space before the timezone offset) was not handled by the timestamp parser; this is now fixed.

### Improvements

- **SQLite WAL forensic analysis:**
  - *WAL Frames (generated)* — new combo entry appears whenever a `-wal` companion is present. Shows a full frame inventory (Frame / Page / Transaction / Status / Table / Offset) with every frame classified as **Active**, **Superseded**, **Uncommitted**, or **WAL slack** (salt-mismatch frames from a previous WAL cycle, per Sanderson's terminology). Superseded and uncommitted frames are colour-coded amber and blue respectively so the examiner immediately sees whether overwritten or in-flight data exists. The Table column shows which schema object owns each page, resolved by walking the B-tree from `sqlite_master` root pages.
  - *Show WAL history toggle* — a **Show WAL history** checkbox appears in the table toolbar whenever the active table has non-Active frames in the WAL. When enabled, the table gains a **WAL Source** column and rows decoded from Superseded, Uncommitted, and WAL-slack frames are appended below the current data with colour coding (amber / blue / gray). The row count label shows how many additional rows were recovered from WAL history.
  - *DB Info WAL summary* — when a WAL is present, six WAL metrics (file size, total frames, active / superseded / uncommitted / WAL-slack counts) are prepended to the DB Info view above the PRAGMA list, with amber/blue highlights on non-zero forensic counts.
  - *Raw page access* — double-clicking any WAL frame row extracts the raw page bytes (frame offset + 24 to skip the frame header) and opens them in the hex viewer, labelled `WAL frame N — page M`.
  - *WAL discovery for single-file open* — when a `.db` file is opened directly (not from inside a ZIP or folder), the parser now also checks the real filesystem for a `-wal` / `-shm` companion next to the file. Previously `FileVFS` scoped to the single file only, so companions were silently skipped.
  - *Parser read-only connection* — the SQLite parser now opens its internal connection with `mode=ro` (URI flag), preventing the automatic WAL checkpoint that previously destroyed the WAL companion before the viewer could read it.
- **SQLite / Table viewer — schema and settings inspection:**
  - *Summary view* now shows tables and views with row counts; the status label reports the full schema object count (tables, views, indexes, triggers) at a glance.
  - *DB Structure (generated)* — new combo entry listing all schema objects (tables, views, indexes, triggers) with structural details: column list for tables, CREATE SQL for views, `ON table (columns)` for indexes, and the first line of CREATE TRIGGER for triggers.
  - *DB Info (generated)* — new combo entry showing 28 PRAGMA settings in a three-column layout (Setting / Value / Description), styled after the DB Browser for SQLite "Edit Pragma" view. Enum values are decoded to their named constant (e.g. `2 — FULL` for auto_vacuum), booleans show as `1 — ON` / `0 — OFF`. The integrity_check hint pre-fills the SQL bar for on-demand use.
  - *Views in the selector* — database views are added to the combo box (below a separator) and are fully browsable like tables.
  - *SQL bar enhancements* — `PRAGMA` statements are now accepted alongside `SELECT`/`WITH`. Status feedback appears below the input field in red on error and default color on success. Selected text only: if a query fragment is highlighted, F5 / Run executes only that selection, enabling step-by-step debugging of complex queries.
  - *SQL syntax highlighting* — keywords, strings/identifiers, numbers, and comments are highlighted; colors adapt to light and dark palette.
  - *Resizable panes* — a splitter between the SQL bar and the results table lets the examiner maximise the data area.
- **Theme moved to View menu** — the Theme submenu (System default / Light / Dark) has been moved from **Tools** to **View**, where display-related settings belong.
- **Refinement of File Format Database entries** - all entries were double checked, the descriptions refined and relevant URLs added.

### Testing

- **Forensic integrity test suite** — added `crush/tests/test_forensic.py` with 14 tests that verify the tool is safe to run on real evidence. Tests are grouped into five categories and each carries a human-readable description of the forensic property it checks:
  - *Source Immutability* — DirectoryVFS, ZipVFS, and TarVFS must leave every source file or archive byte-identical after a full read.
  - *No Side Effects* — SQLiteParser must not create WAL, journal, or any other sibling file next to the evidence.
  - *Read-only Media* — all three VFS types and SQLiteParser must work correctly when the evidence file and its directory are `chmod 0o444 / 0o555`, simulating write-protected forensic media.
  - *Known-output Verification* — four committed reference artifacts (SQLite, binary plist, ZIP, TAR) must always parse to their exact pre-computed values.
  - *Reproducibility* — parsing the same artifact twice must produce structurally identical results.
- **WAL preservation test** — `test_sqlite_parser_preserves_wal_companion` verifies that parsing a WAL-mode database leaves the `-wal` companion byte-identical in the temporary working copy. The test simulates a live acquisition: a writer commits data to the WAL while a reader holds an open transaction (preventing auto-checkpoint), and the parser is run in that window. This test would have caught the read-write connection bug that silently checkpointed the WAL before the viewer could read it.
- **Reference corpus with checksum guard** — `crush/tests/fixtures/` contains four committed binary test-evidence files (`minimal.sqlite`, `minimal_binary.plist`, `minimal.zip`, `minimal.tar.gz`) with a `checksums.json` of their SHA-256 digests. `conftest.py` verifies every checksum before the first test runs and aborts the session with a clear `TAMPERED` message if any file has changed.
- **Forensic audit report** — every test run automatically generates `reports/forensic_audit.html`: a self-contained, printable HTML document structured by forensic category with intro text per section and a Reference Corpus table showing file names, SHA-256 hashes, and sizes. In CI the report is uploaded as the `forensic-test-report` artifact (90-day retention).

## [0.5.0] — 2026-04-25

### New Features

- **macOS support** — portable builds are now available for Apple Silicon (arm64). Nightly and release builds include a `crush-macos.tar.gz` artifact alongside the existing Linux and Windows builds. Running from source on macOS has always worked; this adds an official build and support badge.

### Performance

- **ZIP pre-scan** — file-type indexing now reads ZIP entries in physical storage order instead of alphabetical order, eliminating random seeks and significantly reducing scan time on large archives

### Improvements

- **Multi-Log Studio column filters** — added a persistent text-input row above the log table with one field per filterable column (Level, Process, PID, Subsystem, Category, Message); typing performs a live contains-match filter, complementing the existing right-click exact-value filter
- **Forensic Mode renamed to Integrity Mode** — the feature previously called "Forensic Mode" is now called "Integrity Mode" throughout the UI (status badge, Tools menu, tooltips, and log messages). Behaviour is unchanged; the new name better reflects that the feature is about integrity verification (hashing) rather than implying a specific legal or procedural context.
- **Nightly build identifier** — the build stamp shown in **Help → About** now includes the short commit SHA (e.g. `20260425-nightly-a3f9c12`) so nightly builds are precisely traceable.
- **About dialog** — added a direct link to the issue tracker; corrected CCL third-party attribution.
- **Bug reporting** — issue tracker link added to the README, user handbook, and About dialog.

### Documentation

- Added `CONTRIBUTING.md` with development setup, checks, and build process.
- Added `SECURITY.md` with vulnerability reporting instructions.
- JSON Viewer, XML Viewer, and LevelDB Viewer added to the README feature list (these viewers were already present but not documented).

## [0.4.1] — 2026-04-21

### Performance

- **File type indexing** — Multi-thread support for directories. Minimized the necessary unpacking of files for ZIP/Tar.
- **Apple Unified Log** — removed the hard 600-second subprocess timeout; large logarchives (1 GB+) no longer abort mid-conversion

## [0.4.0] — 2026-04-19

### New Features

- **Multi-Log Studio** — dedicated viewer for large and multi-source log analysis, replacing the old Log Viewer:
  - Load multiple log files simultaneously into a shared, merged timeline; each source is colour-coded and can be toggled on/off independently
  - Level toggles, free-text search (message, process, PID, subsystem, category), and time-range filter with calendar pickers
  - **Apple Unified Log support** — `.tra## [0.3.0] — 2026-04-03cev3` files and `.logarchive` bundles are parsed directly; extracts subsystem, category, event type, euid, and message entries; `lossEvent` gaps and Private/Sensitive entries are clearly annotated
  - **Column filters** — right-click any cell to pin an exact-match filter for that column; active filters shown as removable chips below the toolbar
  - **Custom format profiles** — define arbitrary log formats via a named-group regex with live preview; profiles saved and reloaded automatically
  - Background loading and sorting — the UI stays responsive at all times; a progress bar shows sort activity on large datasets
  - **Folder log discovery** — right-click a folder to open all recognised log files at once via a checklist dialog
- **Realm Database Viewer** — multi-tab viewer for `.realm` files: header decode, schema/class extraction, top-ref comparison, and table/column data decoding

### Improvements

- **Log Viewer retired** — replaced by Multi-Log Studio; "Open in Multi-Log Studio" is the new entry point for all log analysis
- **Hex viewer** — right-click a selection to copy as hex bytes or ASCII
- **BLOB Inspector** — same copy-as-hex / copy-as-ASCII actions available inside the inline hex view

### Fixes

- **Multi-Log Studio source bar** — adding a second source no longer causes the window to grow wider than the screen
- **SEGB v1 detection** — SEGB v1 files without a recognised extension are now auto-detected correctly
- **Realm format identification** — `.realm` files are now reliably identified by magic bytes
- **Magic-byte sniffing** — increased peek size to cover offset-based signatures beyond the first 16 bytes

## [0.3.0] — 2026-04-03

### New Features

- **Log Viewer** — open any file as structured logs with auto-detection (JSON Lines, logcat, syslog, timestamped, plain text), level/time/text filtering, timezone control, and a detail panel for full events (including multiline).
- **Protobuf Viewer** — explicit “Open as Protobuf Viewer” with schema-less wire decoding and optional schema-based decoding via `.proto` or descriptor sets.

### Improvements

- **Filesystem panel search overhaul** — flat results view, typed filters, context menu shortcuts, size sorting, type labels, and background type indexing with status spinner.
- **Forensic mode enhancements** — status badge toggle (with context menu), source hashing on ZIP/TAR/file open, and export hash manifests.
- **Tree viewer: expand/collapse all** — added toolbar buttons to expand or collapse the entire hierarchy at once.
- **Nightly builds** — automated prereleases plus build identifier display across the UI.
- **Format identification & reference** — magic-byte detection improvements and a curated, link-rich format reference.

### Fixes

- **Export: crash when re-exporting after a prior export** — export now safely handles a finished/cleared worker thread.

### Documentation

- User handbook updated with filter/search syntax, type indexing explanation, and forensic mode notes.

## [0.2.1] — 2026-03-25

### Fixes

- **Windows theme inversion** — menus and context menus were unreadable on Windows because the native Windows style partially ignores the application QPalette; the Fusion style is now applied on Windows so all palette colours are honoured correctly
- **SQLite viewer: numeric column sorting treated as string sort** — columns with integer or real values (including TEXT columns storing numeric strings) now sort numerically when clicking the column header
- **SQLite viewer: summary "Rows" column sorted as string** — row counts in the summary view now sort numerically
- **Properties panel: name and path not selectable** — file name and path labels now have text selection enabled; all property values can be marked and copied via right-click

## [0.2.0] — 2026-03-24 (updated)

### Fixes (post-release)

- **Portable build: `formats.db` not found** — corrected `--add-data` destination path in PyInstaller build and added `sys._MEIPASS` path resolution for frozen executables
- **Portable build: `libmagic` missing on Windows** — Windows build now installs `python-magic-bin` which bundles the required `magic1.dll`
- **About dialog unreadable in dark mode** — acknowledgements table now uses palette colours instead of hardcoded light-mode values
- **`MediaViewer` import failure on systems without PulseAudio** — guarded with `try/except ImportError`; app starts cleanly without audio support

### New Features

- **TAR archive support** — open `.tar`, `.tar.gz`, `.tgz`, `.tar.bz2`, `.tar.xz` acquisitions directly
- **PDF viewer** — extracts and displays text content; falls back to hex if pypdf is not installed
- **EXIF metadata** — camera make/model, GPS coordinates, timestamp, ISO, aperture extracted from JPEG/TIFF/PNG images and shown in the Properties panel
- **Artifact chaining** — SQLite BLOB cells can be opened as a new viewer tab (right-click → Open as new tab), enabling inspection of embedded plists, images, and other binary data
- **Format Knowledge Base** — bundled `formats.db` identifies 33 forensic file formats by magic bytes and extension; format name, platforms, and forensic relevance shown in the Properties panel for every opened file, including unsupported formats
- **Format Info popup** — right-click any file → Show Format Info for an instant format summary without opening a viewer tab
- **Help → Format Reference** — searchable table of all known formats with reference links
- **Hex viewer pagination** — navigate files larger than 256 KB with Prev/Next page buttons; search now jumps to the correct page automatically
- **Text viewer encoding detection** — automatically detects UTF-8, UTF-16 LE/BE (with and without BOM); detected encoding shown in toolbar
- **SQLite WAL/SHM support** — companion `-wal` and `-shm` files are automatically included when opening a database, providing the most current view of the data
- **SQLite row limit notice** — tables truncated at the display limit show a clear notice; full data accessible via SQL query

### Improvements

- Properties panel always shows all four MACB timestamp fields; unavailable fields (e.g. from ZIP/TAR sources) display `—` with an explanatory note
- Per-table and per-record error handling in SQLite, plist, SEGB, and LevelDB parsers — partial results shown instead of crashes on malformed data
- LevelDB parser now correctly cleans up temporary files after parsing
- Hex fallback parser identifies unknown formats by magic bytes and surfaces forensic context

### Documentation

- `crush/docs/handbook.md` — user handbook covering all features and forensic workflow tips
- `crush/admin/format_knowledge_base.md` — admin guide for maintaining the format knowledge base
