# Evidence references: `ufd_references/`, `itunes_backup_zip_duplicates.zip`

Files the evidence names on the host, used by `crush/tests/test_evidence_references.py`.
Made by `generate_evidence_references.py`:

```
python crush/tests/fixtures/generate_evidence_references.py OUT_DIR
cp -r OUT_DIR/ufd_references OUT_DIR/itunes_backup_zip_duplicates.zip crush/tests/fixtures/
```

The ZIP entries carry a fixed time; the output is the same on every run. After regenerating,
update `checksums.json`.

## `ufd_references/`

| File | What it holds |
|---|---|
| `case/references.ufd` | `UfdVer=1.2`. [Dumps] `DotDot` (`..\outside\EXTRACTION_FFS.zip`), `Rooted` (`\outside\…`), `Posix` (`/outside/…`), `Drive` (`C:\Cases\…`), `DriveRelative` (`C:EXTRACTION_FFS.zip`), `Unc` (`\\server\share\…`), `DotSub` (`.\sub\EXTRACTION_FFS.zip`), `Sub` (`sub\EXTRACTION_FFS.zip`), each a ZIPfolder dump of `Dump`. [SHA256] for `..\outside\report.txt`, `\outside\report.txt`, `C:\Cases\report.txt`, `\\server\share\report.txt` (the SHA-256 of `outside/report.txt`), `sub\report.txt` and `.\sub\report.txt` (the SHA-256 of `case/sub/report.txt`). |
| `case/references.ufdx` | Extractions by `..\outside\outside.ufd`, `C:\Cases\outside\outside.ufd`, `\\server\share\outside\outside.ufd`, `/outside/outside.ufd`, `sub\inner.ufd` and `.\sub\inner.ufd`. |
| `case/sub/EXTRACTION_FFS.zip` | `Dump/note.txt` = `inside the case folder` |
| `case/sub/report.txt` | `inside the case folder` and a newline |
| `case/sub/inner.ufd` | One dump `FileDump=EXTRACTION_FFS.zip` (`Dump`), [SHA256] of `report.txt` beside it. |
| `outside/EXTRACTION_FFS.zip` | `Dump/note.txt` = `outside the case folder` |
| `outside/report.txt` | `outside the case folder` and a newline |
| `outside/outside.ufd` | As `case/sub/inner.ufd`, for the files beside it. |

## `itunes_backup_zip_duplicates.zip`

An unencrypted iTunes backup without a keybag (the layout before iOS 10.2) under `backup/`.
`Manifest.db` lists four files in `HomeDomain/Library/`: `dup.txt` (fileID `aa1…1`),
`rewritten.txt` (`bb2…2`), `plain.txt` (`cc3…3`), `dotdot.txt` (`dd4…4`).

| Member | Content |
|---|---|
| `backup/Manifest.db`, `Info.plist`, `Manifest.plist` (`IsEncrypted` false) | once each |
| `backup/Status.plist` | twice: `SnapshotState` `finished`, then `second copy` |
| `backup/aa/aa1…1` | twice: `first copy`, then `second copy` |
| `backup/bb/bb2…2.` | `trailing dot` (the fileID followed by a dot) |
| `backup/cc/cc3…3` | `plain` |
| `backup/../dd/dd4…4` | `dot dot` |
