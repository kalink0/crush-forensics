# External tool examples

Tool setups to import into Crush: **Tools → External Tools… → Import…**. See [External Tools](../../crush/docs/reference/en/external-tools.md) for what each field does.

Crush doesn't ship these programs. After importing, fill these in for each tool (Crush asks for a missing program, but doesn't check the other two):

- **Program**: the path to the program on your machine.
- **Output folder**, where a tool has one: `/path/to/output folder` in the examples (`-o` for the LEAPPs, which need it to exist; `--csv` for the EZ tools; `--output` for Corrobora, a file in a folder that has to exist).
- **Time window**, for Corrobora (program execution): `SECONDS` in the example.

| File | Tools | Command line |
|---|---|---|
| [leapps.crush-tools.json](leapps.crush-tools.json) | [iLEAPP](https://github.com/abrignoni/iLEAPP), [ALEAPP](https://github.com/abrignoni/ALEAPP) | `-t fs -i {path} -o "/path/to/output folder"` |
| [ez-tools.crush-tools.json](ez-tools.crush-tools.json) | [PECmd](https://github.com/EricZimmerman/PECmd), [EvtxECmd](https://github.com/EricZimmerman/evtx), each for a file and a folder | `-f {path} --csv "/path/to/output folder"` / `-d {path} --csv …` |
| [corrobora.crush-tools.json](corrobora.crush-tools.json) | [Corrobora](https://github.com/Gear-I/Corrobora) 0.6.1 or later: `corrobora-case` (consistency findings) and `corrobora-corroborate` (program execution) | `{path} --analyze --format json --relative-paths --output …` / `{path} --window SECONDS --format json --relative-paths --output …` |

- The **LEAPP** tools take a folder (`-t fs`), are started once per selected folder (`{path}`) and rebuild the path from the evidence, so the LEAPPs' path patterns find the files in a folder copied out of an archive or image.
- The **EZ tools** take a single file with `-f` and a folder (searched recursively) with `-d`, so each is set up twice. On Linux and macOS they run with .NET: set **Program** to `dotnet` and put the path of the tool's `.dll` in front of the arguments.
- The **Corrobora** tools take a folder, such as the root of a Windows volume or a triage collection, and use **Files to collect**, so only the files each command reads are copied. **Program** is the `corrobora-case` or `corrobora-corroborate` that pip puts into the environment's `Scripts` (Windows) or `bin` folder.
  - Replace `SECONDS` with the largest time difference, in seconds, at which timestamps still count as agreeing. Corrobora has no validated default; until it is replaced, the command stops with an error.
  - `--output` overwrites an existing file. Change the file name for each case, and select one folder at a time: each start writes to the same file.
  - `--relative-paths` shows paths relative to the copied folder, because the copy is deleted when the Crush window closes.
  - `*.zip` in the consistency findings tool is for Corrobora 0.7.0 or later: a file extracted from a ZIP can have an older creation time that looks like timestomping, and Corrobora says so if a ZIP holds a file with the same name and time. Every ZIP under the selected folder is copied, which can take time and disk space; remove the pattern in **Files to collect** if you don't need it.
- A tool can list file name patterns in `"collect"` (**Files to collect**), so a selected folder goes as a copy of only the matching files; the Corrobora example uses it.

To add an example: set the tool up in Crush, select it, **Export Selected…**, and leave **Program** empty and machine-specific paths as placeholders.
