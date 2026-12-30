"""Reading a table's rows from an open SQLite connection: shared by the
SQLite parser (the current database) and the table viewer's earlier WAL
states (a state copy), so both read the same columns, rowids, text decoding
and number of rows."""
from __future__ import annotations

from collections.abc import Callable, Iterator
from typing import Any

from crush.core.sql_ident import quote_ident
from crush.core.sqlite_wal import TableRecordLayout


def lenient_text_factory(raw: bytes) -> str | bytes:
    """SQLite is dynamically typed: a column declared TEXT can still hold
    bytes an app wrote that aren't valid UTF-8 (e.g. a generic key/value
    "meta" table whose "value" column mixes real text and serialized
    binary data). The sqlite3 driver's default text_factory decodes every
    fetched TEXT value as UTF-8 and raises on the first one that isn't,
    which would fail the *entire* table's read -- every other row,
    including ones with no problem at all, would be lost along with it.
    Falling back to the exact original bytes (not a lossy decode) for just
    that one value keeps the rest of the table readable and lets the table
    viewer's BLOB handling (hex view, "Inspect Cell") show it, rather than
    losing or corrupting the data.
    """
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw


def read_table(
    cursor: Any, table: str, layouts: dict[str, TableRecordLayout], limit: int,
) -> dict[str, Any]:
    """The first *limit* rows of *table* as the table grid shows them:
    {"columns", "rows", "truncated", "rowids"}. Each row's rowid is read
    alongside its columns (the viewer's "Locate in Hex" finds the row's
    bytes by it). WITHOUT ROWID tables raise "no such column: rowid"; their
    rows are keyed by the PRIMARY KEY values instead (a tuple, in PRIMARY
    KEY order -- what identifies a row there), from *layouts*
    (read_table_layouts()). A read error is raised."""
    rowids: list[Any] | None
    try:
        cursor.execute(f"SELECT rowid, * FROM {quote_ident(table)} LIMIT {limit + 1}")  # noqa: S608
        raw_rows = cursor.fetchall()
        rowids = [r[0] for r in raw_rows[:limit]]
        rows = [list(r)[1:] for r in raw_rows[:limit]]
        columns = [desc[0] for desc in cursor.description or []][1:]
    except Exception:  # noqa: BLE001 -- WITHOUT ROWID tables
        cursor.execute(f"SELECT * FROM {quote_ident(table)} LIMIT {limit + 1}")  # noqa: S608
        raw_rows = cursor.fetchall()
        rows = [list(r) for r in raw_rows[:limit]]
        columns = [desc[0] for desc in cursor.description or []]
        layout = layouts.get(table)
        rowids = (
            [tuple(row[i] for i in layout.pk_columns) for row in rows]
            if layout is not None and layout.without_rowid
            and len(columns) == len(layout.columns)
            else None
        )
    return {
        "columns": columns,
        "rows": rows,
        "truncated": len(raw_rows) > limit,
        "rowids": rowids,
    }


def all_rows_reader(connect: Callable[[], Any]) -> Callable[[str], Iterator[list[Any]]]:
    """Every row of a table or view, as the grid's rows of it are read (the
    same database state, text decoding and key) -- for an export of a table
    the grid shows only the first rows of. Opens its own connection through
    *connect*, so it can run on any thread; a read error is raised where it
    happens."""
    def rows(name: str) -> Iterator[list[Any]]:
        conn = connect()
        try:
            cursor = conn.cursor()
            # The grid's query, so the rows come in its order: with the
            # rowid where the table has one (dropped here), else without.
            skip = 1
            try:
                cursor.execute(f"SELECT rowid, * FROM {quote_ident(name)}")  # noqa: S608
            except Exception:  # noqa: BLE001 -- WITHOUT ROWID tables and views
                cursor.execute(f"SELECT * FROM {quote_ident(name)}")  # noqa: S608
                skip = 0
            while batch := cursor.fetchmany(1000):
                for row in batch:
                    yield list(row)[skip:]
        finally:
            conn.close()

    return rows
