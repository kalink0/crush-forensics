# SPDX-License-Identifier: Apache-2.0
"""Realm database decryption for Crush: crush.formats.realm's decryption,
with its key errors as WrongPasswordError ("password.realm_<code>") and its
statuses as ParseIssues ("realm.<code>")."""
from __future__ import annotations

from crush.core.issues import ParseIssue
from crush.core.passwords import WrongPasswordError
from crush.core.realm_issues import to_issues
from crush.formats import realm as _realm
from crush.formats.realm import KEY_SIZE_BYTES, RealmKeyError

__all__ = ["KEY_SIZE_BYTES", "decrypt_realm_file", "parse_hex_key"]


def _wrong_password(exc: RealmKeyError) -> WrongPasswordError:
    st = exc.status
    return WrongPasswordError(ParseIssue(f"password.realm_{st.code}", dict(st.params), detail=st.detail))


def parse_hex_key(text: str) -> bytes:
    """The raw 64-byte key from a hex string (crush.formats.realm.parse_hex_key)."""
    try:
        return _realm.parse_hex_key(text)
    except RealmKeyError as exc:
        raise _wrong_password(exc) from exc


def decrypt_realm_file(encrypted: bytes, key: bytes) -> tuple[bytes, list[ParseIssue]]:
    """The plaintext of an encrypted .realm file and the decryption's
    statuses (crush.formats.realm.decrypt_realm). Raises WrongPasswordError
    when the key is the wrong length or doesn't open the file."""
    try:
        plain, statuses = _realm.decrypt_realm(encrypted, key)
    except RealmKeyError as exc:
        raise _wrong_password(exc) from exc
    return plain, to_issues(statuses)
