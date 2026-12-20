# External tool examples

Tool setups to import into Crush: **Tools → External Tools… → Import…**. See [External Tools](../../crush/docs/reference/en/external-tools.md) for what each field does.

Crush doesn't ship these programs. After importing, each tool needs two things filled in before it can be saved:

- **Program**: the path to the program on your machine.
- **Output folder**, where a tool has one: `/path/to/output folder` in the examples (`-o` for the LEAPPs, which need it to exist; `--csv` for the EZ tools).

| File | Tools | Command line |
|---|---|---|
| [leapps.crush-tools.json](leapps.crush-tools.json) | [iLEAPP](https://github.com/abrignoni/iLEAPP), [ALEAPP](https://github.com/abrignoni/ALEAPP) | `-t fs -i {path} -o "/path/to/output folder"` |
| [ez-tools.crush-tools.json](ez-tools.crush-tools.json) | [PECmd](https://github.com/EricZimmerman/PECmd), [EvtxECmd](https://github.com/EricZimmerman/evtx), each for a file and a folder | `-f {path} --csv "/path/to/output folder"` / `-d {path} --csv …` |

- The **LEAPP** tools take a folder (`-t fs`), are started once per selected folder (`{path}`) and rebuild the path from the evidence, so the LEAPPs' path patterns find the files in a folder copied out of an archive or image.
- The **EZ tools** take a single file with `-f` and a folder (searched recursively) with `-d`, so each is set up twice. On Linux and macOS they run with .NET: set **Program** to `dotnet` and put the path of the tool's `.dll` in front of the arguments.
- A tool can also list file name patterns in `"collect"` (**Files to collect**), so a selected folder goes as a copy of only the matching files; none of these examples uses it.

To add an example: set the tool up in Crush, select it, **Export Selected…**, and leave **Program** empty and machine-specific paths as placeholders.
