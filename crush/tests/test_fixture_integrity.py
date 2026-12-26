# SPDX-License-Identifier: Apache-2.0
"""The fixture integrity check's tracked-files comparison (crush/tests/conftest.py)."""
from __future__ import annotations

from crush.tests.conftest import untracked_fixtures


def test_every_key_tracked() -> None:
    assert untracked_fixtures(["a.db", "hive/x.hive"], {"a.db", "hive/x.hive", "other"}) == []


def test_untracked_keys_in_checksums_order() -> None:
    keys = ["hive/lib/b.dart", "a.db", "hive/lib/a.dart"]
    assert untracked_fixtures(keys, {"a.db"}) == ["hive/lib/b.dart", "hive/lib/a.dart"]


def test_tracked_files_not_in_checksums_are_no_concern() -> None:
    assert untracked_fixtures([], {"README.md"}) == []
