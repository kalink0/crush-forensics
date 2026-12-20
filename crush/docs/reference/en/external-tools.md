## External Tools

Selected entries can be sent to programs you set up yourself: right-click → **Send to** → the tool. Crush starts the program with the entries' paths and doesn't wait for it. What the program shows or writes stays in the program; Crush keeps what it prints and logs its exit code. Crush installs and bundles none of these programs.

**Setting up a tool:** **Tools → External Tools…** (or **Send to → Configure External Tools…**). Each tool has:

| Field | Meaning |
|---|---|
| **Name** | Shown in the **Send to** menu; unique |
| **Program** | A full path, or a program name found on `PATH`. On macOS an `.app` bundle is started with `open -n -a … --args` |
| **Accepts** | **Files**, **Folders** or **Files and folders** |
| **Arguments** | Separated by spaces or line breaks, in one line or one per line. `"..."` keeps spaces together (`-o "/cases/my case/out"`); a backslash is an ordinary character, so Windows paths work as typed. No shell runs |
| **Argument before each path** | Optional, only with `{paths}`: put before every path, e.g. `--add-source` |
| **Always work on a copy** | Off: an entry from a folder on disk goes as its own path. On: it is copied first too, so the program never gets the original files |
| **Rebuild the path from the evidence** | Off: each copy goes at the top of its own folder. On: each copy goes under its path from the root of its source, with the folders above it, for programs that find files by their path (iLEAPP/ALEAPP, for instance). Always on while the tool has **Files to collect** |
| **Files to collect** | Optional, one file name pattern per line (`*.evtx`, `NTUSER.DAT`, `$MFT`): a selected folder goes as a copy of only the files under it whose name matches. See [Files to collect](#files-to-collect) |

The arguments say where the paths go, with one of two placeholders. They are filled in after the arguments are split, so a path with spaces needs no quotes:

- `{path}` — the program is started **once per selected entry**. It can sit inside an argument (`--input={path}`) and appear more than once. With several entries selected, the menu says how many starts that is, e.g. **Wireshark (6 starts)**.
- `{paths}` — the program is started **once for all selected entries**; `{paths}` becomes one argument per path. It must stand alone, with a space before and after it.

**Insert {path}** and **Insert {paths}** put a placeholder into the arguments. While a tool is edited, the dialog shows the command line it would start for two selected entries (an argument with spaces in quotes), and what still keeps it from being saved: a tool without either placeholder, with both, or with another problem can't be saved. An output folder, if the program needs one, is part of the arguments like any other:

```
-d {path} --csv /cases/case42/pecmd
```

A program whose arguments differ for a file and a folder (`-f` / `-d`) is set up as two tools, e.g. **PECmd (file)** and **PECmd (folder)**.

**Sharing tools:** **Export All…** or **Export Selected…** writes tools to a file (`….crush-tools.json`), as they are; **Import…** adds the tools of such a file to the list, kept with **Save** like any other change. When the list already has a tool of the same name, Crush asks whether to replace it or keep both (the imported one is then numbered, `Name (2)`). A file that isn't a tools file, or an entry in it that can't be read, is reported with the reason. Example files to import, with the program left for you to fill in, are in the repository under [examples/external-tools](https://github.com/kalink0/crush-forensics/tree/main/examples/external-tools).

Everything a program prints (its output and error messages) goes to a file of its own per start, `crush-tool-output-….txt` in the [temp directory](opening-evidence.md#large-files-memory-and-the-temp-directory). The file is kept when Crush closes, and the program keeps running and writing to it. It reads no input: a program that asks for something gets no answer instead of waiting unseen.

**Which tools are offered:** select files, folders or both, then right-click. **Send to** lists the tools that accept what is selected; a selection of files and folders together only goes to tools that accept both. When none accepts the selection, or stored tools can't be read, a line in the menu says so. Paths are passed in the tree's order.

**What the program gets:**

- An entry from a folder on disk is passed as its own path (unless **Always work on a copy** is on). An entry in an archive, a backup or a disk image is copied to the [temp directory](opening-evidence.md#large-files-memory-and-the-temp-directory) first. As for **Open With**, the free space is checked first (with the choice of another directory), the copy can be cancelled, and nothing is left behind and nothing is started when it is cancelled or fails. With several entries copied, each goes into its own numbered folder, so entries with the same name keep their names. With **Rebuild the path from the evidence**, each goes under its path from the root of its source instead, as **Export to ZIP…** lays it out with its source path: entries from several sources each under their source's folder first, an entry inside a selected folder at its place in that folder's copy. The program gets the path of the entry itself in that tree.
- The copies are deleted when the Crush window closes — with anything the program wrote into them. A copy that can't be deleted (on Windows, while the program still has a file open) is left and logged.
- The log records each entry with the path it was passed as, the full command line of each start with its output file, and with [integrity mode](integrity-mode.md) each copied file's SHA-256 (a single file passed as its own path is hashed before the start).
- When a program ends, the log records its exit code — as a warning when it isn't 0. A program still running when the window closes is logged as such; its exit is then not logged. Some programs hand over to an instance that is already running and end at once, so their exit code comes right after the start. For a macOS app bundle the process is `open`, which ends once the app is started.
- A program that isn't found, can't be started, or entries that can't be copied are reported with the reason; nothing is started then.
- On Linux the program is started without the AppImage's library path, so it uses its own libraries.

### Files to collect

For programs that need certain files out of a volume or folder (Prefetch files, event logs, registry hives), a tool can list file name patterns. A selected folder then goes to the program as a copy of only the files at any depth under it whose name matches a pattern, each under its path from the evidence:

- Patterns are matched against the file's name as shown in the tree, not its path: `*` stands for any text, `?` for one character, `[...]` for one of the characters in it. A pattern with `/` or `\` can't be saved. Case is ignored, on every platform.
- Files are picked by name, not by content: a renamed file is missed, and a file of the same name from another place comes along. An entry the tree shows with a number added, such as `SYSTEM (2)` (one of several entries of the same name in a disk image's `$Recovered` folder or an archive), doesn't match `SYSTEM`; a pattern like `SYSTEM*` does.
- A folder is copied even when it is on disk, and the path from the evidence is always rebuilt, so files of the same name from different folders stay apart.
- Files selected directly go to the program as they are, whether their name matches or not; one inside a selected folder is then also in that folder's copy, so the folder doesn't hold only matches.
- Deleted and recovered entries under the folder (a disk image's `$Recovered`, `$Orphaned`) are collected like any other; each collected file that has a status is named in the log with it.
- The log records, per selected folder, how many files each pattern matched. A pattern that matched no file is a warning in the log, and the status bar says how many patterns matched nothing. A selected folder with no matching file is not passed to the program, and a message names it; when nothing is left to pass, the program isn't started.
- A tool with files to collect has to accept folders.

---

