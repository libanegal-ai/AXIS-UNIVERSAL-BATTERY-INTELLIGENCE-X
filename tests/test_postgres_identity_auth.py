from __future__ import annotations

from contextlib import contextmanager

import pytest

from app.services import postgres_identity_auth as auth
from app.services.identity import IdentityError, Principal


class FakeCursor:
    def __init__(self, row=None, rows=None, rowcount=0):
        self.row, self.rows, self.rowcount = row, rows or [], rowcount

    def fetchone(self):
        return self.row

    def fetchall(self):
        return self.rows


class FakeConnection:
    def __init__(self, session=None, principal_row=None, rows=None, rowcount=0):
        self.session, self.principal_row = session, principal_row
        self.rows, self.rowcount, self.calls = rows or [], rowcount, []

    def execute(self, query, params=()):
        self.calls.append((query, params))
        if "s.tenant_id, s.user_id" in query or "SELECT tenant_id, user_id" in query:
            return FakeCursor(self.session)
        if "SELECT u.id AS user_id" in query:
            return FakeCursor(self.principal_row)
        if "s.token_hash, s.created_at, s.expires_at" in query or "SELECT token_hash, created_at, expires_at" in query:
            return FakeCursor(rows=self.rows)
        if "DELETE FROM axis.identity_sessions" in query:
            return FakeCursor(rowcount=self.rowcount)
        return FakeCursor()


def install(monkeypatch, connection):
    @contextmanager
    def transaction(*args, **kwargs):
        yield connection
    monkeypatch.setattr(auth, "identity_transaction", transaction)


def sample_principal():
    return Principal("user-1", "owner@example.com", "tenant-1", "Example Ltd", "owner")


def test_authenticate_resolves_session_then_rechecks_tenant(monkeypatch):
    connection = FakeConnection(
        session={"tenant_id": "tenant-1", "user_id": "user-1"},
        principal_row={"user_id": "user-1", "email": "owner@example.com", "is_active": True,
                       "email_verified_at": None, "tenant_id": "tenant-1", "role": "owner",
                       "company_name": "Example Ltd"},
    )
    install(monkeypatch, connection)
    result = auth.authenticate_postgres("postgresql://unused", "opaque-token")
    assert result.user_id == "user-1"
    assert "axis.session_token_hash" in connection.calls[0][0]
    assert "axis.tenant_id" in connection.calls[2][0]


def test_authenticate_rejects_invalid_session(monkeypatch):
    connection = FakeConnection()
    install(monkeypatch, connection)
    with pytest.raises(IdentityError, match="invalid or expired"):
        auth.authenticate_postgres("postgresql://unused", "opaque-token")


def test_authenticate_enforces_verified_email(monkeypatch):
    connection = FakeConnection(
        session={"tenant_id": "tenant-1", "user_id": "user-1"},
        principal_row={"user_id": "user-1", "email": "owner@example.com", "is_active": True,
                       "email_verified_at": None, "tenant_id": "tenant-1", "role": "owner",
                       "company_name": "Example Ltd"},
    )
    install(monkeypatch, connection)
    with pytest.raises(IdentityError, match="Email verification is required"):
        auth.authenticate_postgres("postgresql://unused", "opaque-token", require_verified_email=True)


def test_missing_token_rejected_before_database(monkeypatch):
    def fail(*args, **kwargs):
        raise AssertionError("database must not be accessed")
    monkeypatch.setattr(auth, "identity_transaction", fail)
    with pytest.raises(IdentityError, match="Authentication required"):
        auth.authenticate_postgres("postgresql://unused", None)


def test_revoke_session_is_tenant_scoped(monkeypatch):
    connection = FakeConnection(rowcount=1)
    install(monkeypatch, connection)
    assert auth.revoke_postgres_session("postgresql://unused", "opaque-token", tenant_id="tenant-1")
    assert connection.calls[0][1][1] == "tenant-1"


def test_list_sessions_returns_metadata_only_and_marks_current(monkeypatch):
    from app.services.identity import _token_hash
    connection = FakeConnection(rows=[{"token_hash": _token_hash("opaque-token"),
                                      "created_at": "2026-12-23T00:00:00Z",
                                      "expires_at": "2026-12-23T12:00:00Z"}])
    install(monkeypatch, connection)
    result = auth.list_postgres_sessions("postgresql://unused", principal=sample_principal(),
                                         current_token="opaque-token")
    assert result[0]["is_current"] is True
    assert "token_hash" not in result[0]
    assert connection.calls[0][1] == ("user-1", "tenant-1")


def test_revoke_all_sessions_is_scoped_to_user_and_tenant(monkeypatch):
    connection = FakeConnection(rowcount=3)
    install(monkeypatch, connection)
    assert auth.revoke_all_postgres_sessions("postgresql://unused", principal=sample_principal()) == 3
    assert connection.calls[0][1] == ("user-1", "tenant-1")


def test_revoke_requires_nonblank_tenant_before_database(monkeypatch):
    def fail(*args, **kwargs):
        raise AssertionError("database must not be accessed")
    monkeypatch.setattr(auth, "identity_transaction", fail)
    with pytest.raises(IdentityError, match="Tenant ID is required"):
        auth.revoke_postgres_session("postgresql://unused", "opaque-token", tenant_id=" ")
