from __future__ import annotations

import hashlib
import time
from contextlib import contextmanager

import pytest

from app.services import postgres_mfa
from app.services.identity import IdentityError, Principal
from app.services.mfa import _encrypt, _totp

KEY = "test-only-axis-mfa-encryption-key-32"


class Cursor:
    def __init__(self, row=None, rowcount=1):
        self.row = row
        self.rowcount = rowcount

    def fetchone(self):
        return self.row


class Connection:
    def __init__(self, row=None):
        self.row = row
        self.calls = []

    def execute(self, query, params=()):
        self.calls.append((query, params))
        if "SELECT mfa_pending_secret_ciphertext" in query or "SELECT mfa_enabled" in query:
            return Cursor(self.row)
        if "RETURNING auth_version" in query:
            return Cursor({"auth_version": 1})
        return Cursor(rowcount=1)


def install(monkeypatch, connection):
    @contextmanager
    def transaction(*args, **kwargs):
        yield connection
    monkeypatch.setattr(postgres_mfa, "identity_transaction", transaction)


def principal():
    return Principal("user-1", "owner@example.com", "tenant-1", "Example Ltd", "owner")


def test_begin_mfa_persists_only_encrypted_pending_secret(monkeypatch):
    connection = Connection()
    install(monkeypatch, connection)
    monkeypatch.setattr(postgres_mfa, "consume_postgres_step_up_challenge", lambda *args, **kwargs: None)
    result = postgres_mfa.begin_postgres_mfa(
        "postgresql://unused", principal(), KEY,
        session_token="test-session", challenge="c" * 48,
    )
    assert result["secret"] not in connection.calls[0][1][0]
    assert result["otpauth_uri"].startswith("otpauth://totp/")
    assert "mfa_pending_secret_ciphertext" in connection.calls[0][0]


def test_confirm_mfa_returns_recovery_codes_and_enables_mfa(monkeypatch):
    secret = "JBSWY3DPEHPK3PXP"
    connection = Connection({"mfa_pending_secret_ciphertext": _encrypt(secret, KEY)})
    install(monkeypatch, connection)
    monkeypatch.setattr(postgres_mfa, "consume_postgres_step_up_challenge", lambda *args, **kwargs: None)
    result = postgres_mfa.confirm_postgres_mfa(
        "postgresql://unused", principal(), _totp(secret), KEY,
        session_token="test-session", challenge="c" * 48,
    )
    codes = result["recovery_codes"]
    assert len(codes) == 10
    assert len(set(codes)) == 10
    query, params = next(item for item in connection.calls if "mfa_enabled=TRUE" in item[0])
    assert "mfa_enabled=TRUE" in query
    assert all(len(code) == 32 for code in codes)
    assert params[1] == __import__("json").dumps(
        [hashlib.sha256(code.encode()).hexdigest() for code in codes]
    )


def test_confirm_rejects_invalid_code(monkeypatch):
    connection = Connection({"mfa_pending_secret_ciphertext": _encrypt("JBSWY3DPEHPK3PXP", KEY)})
    install(monkeypatch, connection)
    monkeypatch.setattr(postgres_mfa, "consume_postgres_step_up_challenge", lambda *args, **kwargs: None)
    with pytest.raises(IdentityError, match="Authenticator code is invalid"):
        postgres_mfa.confirm_postgres_mfa(
            "postgresql://unused", principal(), "000000", KEY,
            session_token="test-session", challenge="c" * 48,
        )


def test_consume_totp_updates_replay_counter():
    secret = "JBSWY3DPEHPK3PXP"
    connection = Connection({
        "mfa_enabled": True, "mfa_secret_ciphertext": _encrypt(secret, KEY),
        "mfa_recovery_hashes": [], "mfa_last_counter": int(time.time() // 30) - 1,
    })
    assert postgres_mfa.consume_postgres_mfa_code(connection, "user-1", _totp(secret), KEY)
    assert "mfa_last_counter=%s" in connection.calls[-1][0]


def test_consume_recovery_code_is_hashed_and_removed():
    secret = "JBSWY3DPEHPK3PXP"
    recovery = "A1B2C3D4E5"
    digest = hashlib.sha256(recovery.encode()).hexdigest()
    connection = Connection({
        "mfa_enabled": True, "mfa_secret_ciphertext": _encrypt(secret, KEY),
        "mfa_recovery_hashes": [digest], "mfa_last_counter": int(time.time() // 30),
    })
    assert postgres_mfa.consume_postgres_mfa_code(connection, "user-1", recovery, KEY)
    query, params = connection.calls[-1]
    assert "mfa_recovery_hashes=%s::jsonb" in query
    assert params[0] == "[]"


def test_consume_rejects_disabled_mfa():
    connection = Connection({
        "mfa_enabled": False, "mfa_secret_ciphertext": None,
        "mfa_recovery_hashes": [], "mfa_last_counter": -1,
    })
    assert not postgres_mfa.consume_postgres_mfa_code(connection, "user-1", "123456", KEY)


def test_consume_rejects_missing_code_without_database():
    class NoDatabase:
        def execute(self, *args, **kwargs):
            raise AssertionError("database must not be queried")
    assert not postgres_mfa.consume_postgres_mfa_code(NoDatabase(), "user-1", None, KEY)
