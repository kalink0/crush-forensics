# SPDX-License-Identifier: Apache-2.0
"""The shared corpus helper (crush/tests/corpus.py), on a corpus built in a
temporary folder."""
from __future__ import annotations

import gzip
import hashlib
import json
import sqlite3
from pathlib import Path
from typing import Any

import pytest

from crush.tests.corpus import ROOT_VAR, corpus


def _write_format(folder: Path, files: dict[str, bytes], *, key: str = "files",
                  gzipped: bool = False, version: int = 1) -> list[dict[str, Any]]:
    """A format folder with a manifest listing *files*; returns its entries."""
    folder.mkdir(parents=True)
    entries = []
    for name, data in files.items():
        stored = gzip.compress(data) if gzipped else data
        path = f"files/{name}" + (".gz" if gzipped else "")
        (folder / "files").mkdir(exist_ok=True)
        (folder / path).write_bytes(stored)
        file: dict[str, Any] = {"path": path, "sha256": hashlib.sha256(data).hexdigest()}
        if gzipped:
            file["compressed_as"] = "gzip"
        entries.append({"id": name, "file": file})
    manifest = {"manifest_version": version, key: entries}
    (folder / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    return entries


def test_not_set_skips() -> None:
    c = corpus("abx", environ={})
    assert c.skip_reason and ROOT_VAR in c.skip_reason
    assert c.entries == []


def test_root_reads_format_folder(tmp_path: Path) -> None:
    _write_format(tmp_path / "abx", {"a": b"one", "b": b"two"})
    c = corpus("abx", environ={ROOT_VAR: str(tmp_path)})
    assert c.skip_reason is None
    assert [e["id"] for e in c.entries] == ["a", "b"]
    assert c.load(c.entries[1]) == b"two"


def test_missing_root_stops_the_run(tmp_path: Path) -> None:
    with pytest.raises(pytest.UsageError, match="no such folder"):
        corpus("abx", environ={ROOT_VAR: str(tmp_path / "typo")})


def test_root_without_format_folder_skips(tmp_path: Path) -> None:
    _write_format(tmp_path / "ese", {"a": b"x"})
    c = corpus("abx", environ={ROOT_VAR: str(tmp_path)})
    assert c.skip_reason and "abx/manifest.json" in c.skip_reason


def test_format_variable_takes_precedence(tmp_path: Path) -> None:
    _write_format(tmp_path / "root" / "abx", {"from-root": b"x"})
    _write_format(tmp_path / "own", {"from-own": b"y"})
    c = corpus("abx", environ={ROOT_VAR: str(tmp_path / "root"),
                               "CRUSH_ABX_CORPUS": str(tmp_path / "own")})
    assert [e["id"] for e in c.entries] == ["from-own"]


def test_format_variable_without_manifest_stops_the_run(tmp_path: Path) -> None:
    with pytest.raises(pytest.UsageError, match="no manifest.json"):
        corpus("abx", environ={"CRUSH_ABX_CORPUS": str(tmp_path)})


def test_databases_key_and_gzip(tmp_path: Path) -> None:
    _write_format(tmp_path / "ese", {"db": b"\x00ESE" * 100}, key="databases", gzipped=True)
    c = corpus("ese", environ={ROOT_VAR: str(tmp_path)})
    assert c.load(c.entries[0]) == b"\x00ESE" * 100


def test_wrong_version_stops_the_run(tmp_path: Path) -> None:
    _write_format(tmp_path / "abx", {"a": b"x"}, version=2)
    with pytest.raises(pytest.UsageError, match="manifest_version"):
        corpus("abx", environ={ROOT_VAR: str(tmp_path)})


def test_no_entry_list_stops_the_run(tmp_path: Path) -> None:
    (tmp_path / "abx").mkdir()
    (tmp_path / "abx" / "manifest.json").write_text('{"manifest_version": 1}', encoding="utf-8")
    with pytest.raises(pytest.UsageError, match="files"):
        corpus("abx", environ={ROOT_VAR: str(tmp_path)})


def test_changed_file_fails(tmp_path: Path) -> None:
    _write_format(tmp_path / "abx", {"a": b"original"})
    (tmp_path / "abx" / "files" / "a").write_bytes(b"changed")
    c = corpus("abx", environ={ROOT_VAR: str(tmp_path)})
    with pytest.raises(AssertionError, match="does not match the manifest"):
        c.load(c.entries[0])


def test_missing_file_skips(tmp_path: Path) -> None:
    _write_format(tmp_path / "abx", {"a": b"x"})
    (tmp_path / "abx" / "files" / "a").unlink()
    c = corpus("abx", environ={ROOT_VAR: str(tmp_path)})
    with pytest.raises(pytest.skip.Exception, match="not present"):
        c.load(c.entries[0])


# -- Multi-file artifacts ------------------------------------------------------


def _part(folder: Path, path: str, data: bytes, *, gzipped: bool = False) -> dict[str, Any]:
    """Store *data* at *path* (relative to *folder*); its manifest part."""
    stored = folder / path
    stored.parent.mkdir(parents=True, exist_ok=True)
    stored.write_bytes(gzip.compress(data) if gzipped else data)
    part: dict[str, Any] = {"path": path, "sha256": hashlib.sha256(data).hexdigest()}
    if gzipped:
        part["compressed_as"] = "gzip"
    return part


def _write_manifest(folder: Path, entries: list[dict[str, Any]]) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "manifest.json").write_text(
        json.dumps({"manifest_version": 1, "files": entries}), encoding="utf-8"
    )


def _wal_database(folder: Path) -> dict[str, bytes]:
    """A WAL-mode SQLite database whose last row is only in its -wal: the
    files as they are while the app still has it open."""
    db = folder / "app.db"
    con = sqlite3.connect(db)
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA wal_autocheckpoint=0")
    con.execute("CREATE TABLE t (v TEXT)")
    con.execute("INSERT INTO t VALUES ('in the main file')")
    con.commit()
    con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    con.execute("INSERT INTO t VALUES ('only in the wal')")
    con.commit()
    files = {name: (folder / name).read_bytes() for name in ("app.db", "app.db-wal", "app.db-shm")}
    con.close()
    return files


def test_database_with_wal_and_shm(tmp_path: Path) -> None:
    live = tmp_path / "live"
    live.mkdir()
    files = _wal_database(live)
    assert files["app.db-wal"]
    corpus_dir = tmp_path / "corpus" / "sqlite"
    parts = [
        _part(corpus_dir, "files/redist/app/app.db", files["app.db"]),
        _part(corpus_dir, "files/redist/app/app.db-wal.gz", files["app.db-wal"], gzipped=True),
        _part(corpus_dir, "files/redist/app/app.db-shm", files["app.db-shm"]),
    ]
    _write_manifest(corpus_dir, [{"id": "app", "parts": parts}])
    c = corpus("sqlite", environ={ROOT_VAR: str(tmp_path / "corpus")})

    out = tmp_path / "out"
    db = c.materialize(c.entries[0], out)
    assert db == out / "app.db"  # "open" defaults to the first part
    assert sorted(p.name for p in out.iterdir()) == ["app.db", "app.db-shm", "app.db-wal"]
    con = sqlite3.connect(db)
    try:
        rows = [r[0] for r in con.execute("SELECT v FROM t ORDER BY rowid")]
    finally:
        con.close()
    assert rows == ["in the main file", "only in the wal"]  # the -wal came along


def test_folder_artifact_keeps_its_layout(tmp_path: Path) -> None:
    folder = tmp_path / "leveldb"
    parts = [
        _part(folder, "files/local/ls/leveldb/CURRENT", b"MANIFEST-000001\n"),
        _part(folder, "files/local/ls/leveldb/000003.log", b"log", gzipped=True),
        _part(folder, "files/local/ls/leveldb/lost/000002.ldb", b"table"),
    ]
    # The .gz part's stored name keeps .gz; its name in the artifact doesn't.
    parts[1]["path"] += ".gz"
    (folder / "files/local/ls/leveldb/000003.log").rename(folder / parts[1]["path"])
    _write_manifest(folder, [{"id": "ls", "parts": parts, "open": "."}])
    c = corpus("leveldb", environ={"CRUSH_LEVELDB_CORPUS": str(folder)})

    assert set(c.load_parts(c.entries[0])) == {"CURRENT", "000003.log", "lost/000002.ldb"}
    opened = c.materialize(c.entries[0], tmp_path / "out")
    assert opened == tmp_path / "out"
    assert (opened / "000003.log").read_bytes() == b"log"
    assert (opened / "lost" / "000002.ldb").read_bytes() == b"table"


def test_load_is_for_one_file(tmp_path: Path) -> None:
    folder = tmp_path / "f"
    parts = [_part(folder, "a/x", b"1"), _part(folder, "a/y", b"2")]
    _write_manifest(folder, [{"id": "two", "parts": parts}])
    c = corpus("f", environ={"CRUSH_F_CORPUS": str(folder)})
    with pytest.raises(pytest.fail.Exception, match="2 parts"):
        c.load(c.entries[0])


def test_missing_part_skips_and_names_it(tmp_path: Path) -> None:
    folder = tmp_path / "f"
    parts = [_part(folder, "a/x", b"1"), _part(folder, "a/x-wal", b"2")]
    (folder / "a" / "x-wal").unlink()
    _write_manifest(folder, [{"id": "db", "parts": parts}])
    c = corpus("f", environ={"CRUSH_F_CORPUS": str(folder)})
    with pytest.raises(pytest.skip.Exception, match="a/x-wal not present"):
        c.materialize(c.entries[0], tmp_path / "out")


def test_changed_part_fails(tmp_path: Path) -> None:
    folder = tmp_path / "f"
    parts = [_part(folder, "a/x", b"1"), _part(folder, "a/x-wal", b"2")]
    (folder / "a" / "x-wal").write_bytes(b"changed")
    _write_manifest(folder, [{"id": "db", "parts": parts}])
    c = corpus("f", environ={"CRUSH_F_CORPUS": str(folder)})
    with pytest.raises(AssertionError, match="a/x-wal: SHA-256"):
        c.load_parts(c.entries[0])


@pytest.mark.parametrize("entry, message", [
    ({"id": "e"}, "either"),
    ({"id": "e", "file": {"path": "a", "sha256": "0"}, "parts": []}, "either"),
    ({"id": "e", "parts": []}, "non-empty"),
    ({"id": "e", "parts": [{"path": "a"}]}, "sha256"),
    ({"id": "e", "parts": [{"path": "../outside", "sha256": "0"}]}, "inside the corpus"),
    ({"id": "e", "parts": [{"path": "/abs", "sha256": "0"}]}, "inside the corpus"),
    ({"id": "e", "parts": [{"path": "a/x", "sha256": "0"}], "open": "y"}, "none of its parts"),
    ({"id": "e", "parts": [{"path": "a/x", "sha256": "0"}], "open": "../x"}, "inside the corpus"),
    ({"id": "e", "file": {"path": "a", "sha256": "0"}, "open": "a"}, "\"open\" is for"),
    ({"id": "e", "parts": [{"path": "a/x", "sha256": "0"},
                           {"path": "a/x.gz", "sha256": "1", "compressed_as": "gzip"}]}, "same name"),
])
def test_malformed_entry_stops_the_run(tmp_path: Path, entry: dict[str, Any], message: str) -> None:
    _write_manifest(tmp_path, [entry])
    with pytest.raises(pytest.UsageError, match=message):
        corpus("f", environ={"CRUSH_F_CORPUS": str(tmp_path)})


def test_ids_must_be_unique(tmp_path: Path) -> None:
    one = {"id": "same", "file": {"path": "a", "sha256": "0"}}
    _write_manifest(tmp_path, [one, dict(one)])
    with pytest.raises(pytest.UsageError, match="own \"id\""):
        corpus("f", environ={"CRUSH_F_CORPUS": str(tmp_path)})
