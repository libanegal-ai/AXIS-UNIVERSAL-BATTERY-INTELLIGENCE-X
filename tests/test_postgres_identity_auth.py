from __future__ import annotations

from contextlib import contextmanager

import pytest

from app.services.identity import IdentityError
from app.services import postgres_identity_auth as auth


class FakeConnection:
    def __init__(self, rows):
        self.rows = iter(rows)
        self.calls = []

    def execute(self, query, params=()):
        self.calls.append((query, params))
        if "SELECT tenant_id, user_id" in query:
            return FakeCursor(next(self.rows, None))
        if "SELECT u.id AS user_id" in query:
            return FakeCursor(next(self.rows, None))
        if "DELETE FROM axis.identity_sessions" in query:
            return FakeCursor(None, rowcount=1)
        return FakeCursor(None)


class FakeCursor:
    def __init__(self, row, rowcount=0):
        self.row = row
        self.rowcount = rowcount

    def fetchone(self):
        return self.row


def install_connection(monkeypatch, connection):
    @contextmanager
    def transaction(*args, **kwargs):
        yield connection
    monkeypatch.setattr(auth, "identity_transaction", transaction)


def test_authenticate_resolves_exact_session_then_sets_tenant(monkeypatch):
    connection = FakeConnection([
        {"tenant_id": "tenant-1", "user_id": "user-1"},
        {
            "user_id": "user-1", "email": "owner@example.com",
            "is_active": True, "email_verified_at": None,
            "tenant_id": "tenant-1", "role": "owner",
            "company_name": "Example Ltd",
        },
    ])
    install_connection(monkeypatch, connection)

    principal = auth.authenticate_postgres("postgresql://unused", "opaque-token")

    assert principal.user_id == "user-1"
    assert principal.tenant_id == "tenant-1"
    assert principal.role == "owner"
    assert "axis.session_token_hash" in connection.calls[0][0]
    assert "axis.tenant_id" in connection.calls[2][0]


def test_authenticate_rejects_missing_or_expired_session(monkeypatch):
    connection = FakeConnection([None])
    install_connection(monkeypatch, connection)

    with pytest.raises(IdentityError, match="invalid or expired"):
        auth.authenticate_postgres("postgresql://unused", "opaque-token")


def test_authenticate_enforces_verified_email(monkeypatch):
    connection = FakeConnection([
        {"tenant_id": "tenant-1", "user_id": "user-1"},
        {
            "user_id": "user-1", "email": "owner@example.com",
            "is_active": True, "email_verified_at": None,
            "tenant_id": "tenant-1", "role": "owner",
            "company_name": "Example Ltd",
        },
    ])
    install_connection(monkeypatch, connection)

    with pytest.raises(IdentityError, match="Email verification is required"):
        auth.authenticate_postgres(
            "postgresql://unused", "opaque-token", require_verified_email=True
        )


def test_authenticate_rejects_missing_token_before_database_access(monkeypatch):
    def fail_if_called(*args, **kwargs):
        raise AssertionError("database must not be accessed")
    monkeypatch.setattr(auth, "identity_transaction", fail_if_called)

    with pytest.raises(IdentityError, match="Authentication required"):
        auth.authenticate_postgres("postgresql://unused", None)


def test_revoke_requires_explicit_tenant(monkeypatch):
    def fail_if_called(*args, **kwargs):
        raise AssertionError("database must not be accessed")
    monkeypatch.setattr(auth, "identity_transaction", fail_if_called)

    with pytest.raises(IdentityError, match="Tenant ID is required"):
        auth.revoke_postgres_session(
            "postgresql://unused", "opaque-token", tenant_id=" "
        )


def test_revoke_deletes_only_matching_token_and_tenant(monkeypatch):
    connection = FakeConnection([])
    install_connection(monkeypatch, connection)

    assert auth.revoke_postgres_session(
        "postgresql://unused", "opaque-token", tenant_id="tenant-1"
    ) is True
    query, params = connection.calls[0]
    assert "tenant_id=%s" in query
    assert params[1] == "tenant-1"
