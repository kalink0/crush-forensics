## External Tools

Selected entries can be sent to programs you set up yourself: right-click → **Send to** → the tool. Crush starts the program with the entries' paths and doesn't wait for it: whatever the program shows or writes stays in the program, and Crush doesn't see whether it succeeded. Crush installs and bundles none of these programs.

**Setting up a tool:** **Tools → External Tools…** (or **Send to → Configure External Tools…**). Each tool has:

| Field | Meaning |
|---|---|
| **Name** | Shown in the **Send to** menu; unique |
| **Program** | A full path, or a program name found on `PATH`. On macOS an `.app` bundle is started with `open -n -a … --args` |
| **Accepts** | **Files**, **Folders** or **Files and folders** |
| **Arguments** | One argument per line, passed to the program exactly as typed: nothing is quoted or split, no shell runs. Empty lines are no argument |
| **Argument before each path** | Optional, only with `{paths}`: put before every path, e.g. `--add-source` |
| **Always work on a copy** | Off: an entry from a folder on disk goes as its own path. On: it is copied first too, so the program never gets the original files |

The arguments say where the paths go, with one of two placeholders:

- `{path}` — the program is started **once per selected entry**. It can sit inside an argument (`--input={path}`) and appear more than once. With several entries selected, the menu says how many starts that is, e.g. **Wireshark (6 starts)**.
- `{paths}` — the program is started **once for all selected entries**; the line holding `{paths}` becomes one argument per path. It must stand alone on its line.

**Insert {path}** and **Insert {paths}** put a placeholder into the arguments. While a tool is edited, the dialog shows the command line it would start for two selected entries, and what still keeps it from being saved: a tool without either placeholder, with both, or with another problem can't be saved. An output folder, if the program needs one, is part of the arguments like any other:

```
-d
{path}
--csv
/cases/case42/pecmd
```

A program whose arguments differ for a file and a folder (`-f` / `-d`) is set up as two tools, e.g. **PECmd (file)** and **PECmd (folder)**.

Crush doesn't show what a command-line program prints. Let such a program write its result to a file with its own options.

**Which tools are offered:** select files, folders or both, then right-click. **Send to** lists the tools that accept what is selected; a selection of files and folders together only goes to tools that accept both. When none accepts the selection, or stored tools can't be read, a line in the menu says so. Paths are passed in the tree's order.

**What the program gets:**

- An entry from a folder on disk is passed as its own path (unless **Always work on a copy** is on). An entry in an archive, a backup or a disk image is copied to the [temp directory](opening-evidence.md#large-files-memory-and-the-temp-directory) first. As for **Open With**, the free space is checked first (with the choice of another directory), the copy can be cancelled, and nothing is left behind and nothing is started when it is cancelled or fails. With several entries copied, each goes into its own numbered folder, so entries with the same name keep their names.
- The copies are deleted when the Crush window closes — with anything the program wrote into them. A copy that can't be deleted (on Windows, while the program still has a file open) is left and logged.
- The log records each entry with the path it was passed as, the full command line of each start, and with [integrity mode](integrity-mode.md) each copied file's SHA-256 (a single file passed as its own path is hashed before the start).
- A program that isn't found, can't be started, or entries that can't be copied are reported with the reason; nothing is started then.
- On Linux the program is started without the AppImage's library path, so it uses its own libraries.

---

