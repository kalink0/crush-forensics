# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Status codes: what a decoder reports about a value, a record or a source.

A status is data -- a code plus parameters -- never a translated text. The
caller (Crush: crush/parsers/indexeddb_bridge.py) turns codes into its own
messages. Codes are stable; parameters are plain JSON values.

Decoding a value
    decode.truncated            {offset, need}  the bytes end inside a field
    decode.unknown_tag          {format, tag, offset}  a tag the format's source
                                doesn't define (decoding of the value stops here)
    decode.unsupported_tag      {format, tag, name, offset, reason}  a tag the
                                source defines but this decoder doesn't decode;
                                reason "transfer_only" for tags the writer
                                produces only for postMessage, never for storage;
                                "same_process_only" (SpiderMonkey shared memory);
                                "not_stored" (tags Gecko never writes to disk)
    decode.version_unsupported  {format, version, supported}
    decode.invalid              {format, what, offset}  the bytes break a rule of
                                the format (e.g. a count that doesn't match)
    decode.invalid_reference    {format, id, offset}  a back-reference to an
                                object that wasn't read (yet)
    decode.stopped_inside       {}  set on every container that holds the value
                                where decoding stopped
    decode.trailing_bytes       {offset, count}  bytes left after the value
    decode.nesting_too_deep     {format, offset}  the value nests deeper than the
                                decoder can follow (decoding stops here)
    decode.exception            {detail}  an unexpected error in the decoder

Compression and external data
    compression.unavailable     {method}  no decompressor was passed in
    compression.failed          {method, detail}
    compression.unknown_type    {type}  a compression type the source doesn't
                                define (Chromium SQLite records.compression_type)
    external.unavailable        {index, reason}  the value or Blob is stored
                                outside the database and wasn't readable;
                                reason: an ExternalObject.file_status or
                                "unreadable"
    external.missing_entry      {index}  the value refers to an external object
                                the record's external-object list doesn't hold
    external.not_paired         {index}  an older record version whose
                                external-object list can't be told apart from
                                a later version's

Values
    value.invalid_date          {}  a Date holding NaN (JS "Invalid Date")
    value.date_out_of_range     {ms}  outside what a calendar date can show here
    value.date_not_time_clipped {}  a Date whose stored double isn't a clipped
                                time value (SpiderMonkey refuses to read it)

Firefox
    firefox.database_rows       {rows}  the database table doesn't hold one row
    firefox.locale_sort_key     {}  value_locale (an ICU collation key) is
                                shown raw

WebKit
    webkit.crypto_key_wrapped   {}  a CryptoKey wrapped with the device's
                                key-encryption key (Apple); not decoded
    webkit.database_info_missing {keys}  IDBDatabaseInfo rows that aren't there
    webkit.blob_file_row_missing {url}  a BlobRecords URL without a BlobFiles
                                row
    webkit.database_name_form   {metadataVersion, stored}  DatabaseName is
                                stored in the other metadata version's form
                                ("text" under 2, "blob" under 1); the name is
                                shown as stored
    webkit.origin_file_not_found {path}  the origin folder is in the source,
                                its "origin" file isn't
    webkit.origin_file_not_available {path}  the source doesn't reach the
                                origin folder
    webkit.origin_file_unreadable {path, detail}

Detecting a SQLite backend (detect.py)
    detect.partial              {backend, missing, extra}  tables of a
                                backend's layout, but not all of them
    detect.version_unsupported  {backend, version}
    detect.version_unreadable   {backend, value}

Records and sources (Chromium LevelDB)
    leveldb.key_undecodable     {detail}  an IndexedDB key that doesn't decode
    leveldb.unknown_key_type    {type_byte}  a metadata key type the source
                                doesn't define
    leveldb.scopes_not_decoded  {count}  scopes records (the backend's cleanup
                                and undo journal) are kept raw
    leveldb.database_id_unknown {name}  only a deletion record names the
                                database; the record with its id is gone
    leveldb.copies_differ       {seq, copies}  records with the same sequence
                                number for one key hold different bytes

Rows and sources (SQLite backends)
    sqlite.value_unrecoverable  {column}  a column of a WAL or freelist row whose
                                bytes the page reader couldn't recover (its
                                overflow chain isn't readable)
    sqlite.chunk_missing        {blob, chunk}  a Blob's overflow chunk the
                                database doesn't hold
    sqlite.blob_rows_missing    {blobs}  blob references to blobs rows the
                                database doesn't hold
    sqlite.blob_unreferenced    {blob}  a blobs row no reference names
    sqlite.history_incomplete   {issue}  why the WAL history's table
                                attribution or row decoding may be incomplete
                                (the caller's SQLite reader sets it)
    sqlite.no_candidate_table   {columns}  a carved cell no IndexedDB table's
                                (or, for an index b-tree cell, index's) field
                                count fits
    sqlite.candidate_index_entry {index, table}  a carved index b-tree cell
                                read as an ordinary index's entry (not table
                                data)
    sqlite.candidate_types      {table}  a carved row whose values can't be
                                that table's (e.g. a number where a BLOB is)

Every unsupported tag, version or layout gets one of these; a decoder never
returns an empty value without a status.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class Status:
    """A status code with its parameters (plain JSON values)."""

    code: str
    params: dict[str, Any] = field(default_factory=dict)

    def to_json(self) -> dict[str, Any]:
        out: dict[str, Any] = {"code": self.code}
        if self.params:
            out["params"] = dict(self.params)
        return out


class DecodeError(Exception):
    """Raised inside a decoder; carries the status of where it stopped."""

    def __init__(self, status: Status) -> None:
        super().__init__(status.code)
        self.status = status


def truncated(offset: int, need: int) -> DecodeError:
    return DecodeError(Status("decode.truncated", {"offset": offset, "need": need}))


def invalid(fmt: str, what: str, offset: int) -> DecodeError:
    return DecodeError(Status("decode.invalid", {"format": fmt, "what": what, "offset": offset}))
