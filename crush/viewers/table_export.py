# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""The Table Viewer's CSV export: what each cell writes, and the writing.

A cell writes what the grid shows, with two differences: Crush's own words
in English (as copy does), and a cell holding stored bytes (a BLOB) writes
all of them, Base64-encoded, instead of the grid's "<BLOB n B>". A column
that holds at least one such cell says so in its header (" [base64]"). A
timestamp format the analyst chose writes the decoded time, as the grid
shows it.

The rows come either from the grid (everything it shows, in its order) or,
when the grid shows only the first rows of a table or query result, from
the database again: every row, in its order, each cell made here exactly as
the grid makes the cells it shows, and the grid's filter applied to the
cells' grid texts. Writing runs off the UI thread; a read error stops it,
and what was written is kept with a last line saying so.
"""
from __future__ import annotations

import base64
import csv
import os
import shutil
from collections.abc import Callable, Iterable
from typing import Any, NamedTuple

from crush.core import tempdir
from crush.core.cell_values import DecodedValue, RenderedBytes, cell_text
from crush.core.load_phase import check_cancelled
from crush.core.ts_decode import decode_cell
from crush.viewers.generated_text import Gen

BASE64_SUFFIX = " [base64]"

# Timestamp state of a cell, for the header of a decoded column.
TS_NONE, TS_DECODED, TS_FAILED = 0, 1, 2

_SKIP = object()  # a cell a timestamp format doesn't apply to (list, dict)


class Cell(NamedTuple):
    """One cell of an export row. *shown*: the grid's text (what its filter
    matches); *text*: what the CSV gets; *blob*: stored bytes the CSV gets
    as Base64 instead of *text*; *ts*: TS_* for a timestamp-formatted column."""

    shown: str
    text: str
    blob: bytes | None = None
    ts: int = TS_NONE


class ExportResult(NamedTuple):
    rows_read: int
    rows_written: int
    error: str | None  # the read error that stopped it, None when complete


def stored_bytes(value: object) -> bytes | None:
    """The bytes of a cell whose stored bytes are the value (a BLOB, or
    bytes the grid shows a rendering of), None for any other cell."""
    if isinstance(value, RenderedBytes):
        return bytes(value.raw)
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    if isinstance(value, memoryview):
        return value.tobytes()
    return None


def grid_texts(value: object) -> tuple[str, str]:
    """(English, shown) text of a cell as the grid makes it from *value*
    (see TableViewer._append_row): Crush's own words in both languages,
    file data as it is."""
    if isinstance(value, Gen):
        return value.pair()
    if value is None:
        text = ""
    elif isinstance(value, (bytes, bytearray, memoryview)):
        text = f"<BLOB {len(value):,} B>"
    elif isinstance(value, (DecodedValue, RenderedBytes)):
        text = value.text
    elif isinstance(value, list):
        text = str([cell_text(v) for v in value]) if value else "[]"
    elif isinstance(value, dict):
        text = str(value) if value else "{}"
    else:
        text = str(value)
    return text, text


def _ts_input(value: object, shown: str) -> object:
    """What a timestamp format decodes for a cell, as the grid does (see
    TableViewer._apply_col_ts_format): a number or the stored bytes, else
    the shown text; _SKIP for a list or dict."""
    if isinstance(value, (DecodedValue, RenderedBytes)):
        return bytes(value.raw)
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    if isinstance(value, (int, float)):
        return value
    if isinstance(value, (list, dict)):
        return _SKIP
    return shown


def value_cell(value: object, ts_format: str | None) -> Cell:
    """The export cell for one value as the parser or the database gives it."""
    english, shown = grid_texts(value)
    ts = TS_NONE
    if ts_format is not None:
        ts_value = _ts_input(value, shown)
        if ts_value is not _SKIP:
            decoded, problem = decode_cell(ts_value, ts_format)
            if decoded is not None:
                return Cell(decoded, decoded, None, TS_DECODED)
            if problem is not None:
                ts = TS_FAILED
    return Cell(shown, english, stored_bytes(value), ts)


def _clean_line(text: str) -> str:
    return " ".join(text.splitlines())


def write_csv(
    path: str,
    rows: Iterable[list[Cell]],
    header: Callable[[list[bool], list[tuple[int, int]]], list[str]],
    width: int,
    matches: Callable[[list[str]], bool] | None = None,
    preamble: Iterable[str] = (),
) -> ExportResult:
    """Write *rows* to the CSV at *path*, keeping those *matches* takes
    (all without it). *preamble*: comment lines ("# " + text) before the
    header, e.g. the database state the rows are of. The header comes
    last, from which columns got Base64
    cells and each column's (decoded, not decodable) timestamp counts, so
    the rows go to a working file first. *path* is only written once all
    rows are read; a cancel (load_phase) leaves it untouched. An exception
    raised while reading the rows stops the export: the rows written so far
    are kept, and a last line says that the file is incomplete and why."""
    base64_cols = [False] * width
    ts_counts = [(0, 0)] * width
    read = written = 0
    error: str | None = None
    fd, body_path = tempdir.mkstemp(suffix=".csv", prefix="crush_csv_export_")
    try:
        with os.fdopen(fd, "w", newline="", encoding="utf-8") as body:
            writer = csv.writer(body)
            iterator = iter(rows)
            while True:
                if read % 1000 == 0:
                    check_cancelled()
                try:
                    cells = next(iterator)
                except StopIteration:
                    break
                except Exception as exc:  # noqa: BLE001 -- said in the file and to the analyst
                    error = str(exc) or type(exc).__name__
                    break
                read += 1
                if matches is not None and not matches([c.shown for c in cells]):
                    continue
                out: list[str] = []
                for col, cell in enumerate(cells):
                    if cell.blob is not None:
                        base64_cols[col] = True
                        out.append(base64.b64encode(cell.blob).decode("ascii"))
                    else:
                        out.append(cell.text)
                    if cell.ts != TS_NONE:
                        decoded, failed = ts_counts[col]
                        ts_counts[col] = (
                            (decoded + 1, failed) if cell.ts == TS_DECODED else (decoded, failed + 1)
                        )
                writer.writerow(out)
                written += 1
        check_cancelled()
        with open(path, "w", newline="", encoding="utf-8") as f:
            for line in preamble:
                f.write(_clean_line(f"# {line}") + "\r\n")
            csv.writer(f).writerow(header(base64_cols, ts_counts))
            with open(body_path, encoding="utf-8", newline="") as body_in:
                shutil.copyfileobj(body_in, f)
            if error is not None:
                f.write(_clean_line(
                    f"# export incomplete: read error after {read:,} rows: {error}"
                ) + "\r\n")
    finally:
        tempdir.remove(body_path)  # logs what it can't remove
    return ExportResult(read, written, error)


def iter_value_rows(
    values: Iterable[list[Any]],
    ts_formats: dict[int, str],
    *,
    source_column: bool = False,
    then: Iterable[list[Cell]] = (),
) -> Iterable[list[Cell]]:
    """Export rows from value rows (the parser's or the database's), each
    led by its "Row" number as in the grid, with an empty source column
    when the grid shows one; then *then* (rows the grid adds after the
    table's own, e.g. from the WAL), numbered on."""
    number = 0
    for row in values:
        number += 1
        cells = [value_cell(number, ts_formats.get(0))]
        cells += [value_cell(v, ts_formats.get(i)) for i, v in enumerate(row, start=1)]
        if source_column:
            cells.append(Cell("", ""))
        yield cells
    for cells in then:
        number += 1
        yield [value_cell(number, ts_formats.get(0)), *cells[1:]]
