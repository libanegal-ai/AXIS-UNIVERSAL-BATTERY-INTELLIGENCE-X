from __future__ import annotations

from contextlib import contextmanager

import pytest

from app.services import postgres_memberships as memberships
from app.services.identity import IdentityError, Principal


class FakeCursor:
    def __init__(self, row=None, rowcount=1):
        self.row = row
        self.rowcount = rowcount

    def fetchone(self):
        return self.row

    def fetchall(self):
        return []


class FakeConnection:
    def __init__(self, rows=()):
        self.rows = list(rows)
        self.statements = []

    def execute(self, query, params=()):
        self.statements.append((query, params))
        if "SELECT auth_version FROM axis.identity_users" in query:
            return FakeCursor({"auth_version": 0})
        return FakeCursor(self.rows.pop(0) if self.rows else None)


def install(monkeypatch, conn):
    @contextmanager
    def transaction(*args, **kwargs):
        yield conn

    monkeypatch.setattr(memberships, "identity_transaction", transaction)
    monkeypatch.setattr(memberships, "_append_audit", lambda *args, **kwargs: None)


@pytest.fixture
def owner():
    return Principal(
        user_id="owner-1", email="owner@example.com", tenant_id="tenant-1",
        company_name="Example", role="owner",
    )


def test_create_invitation_stores_digest_only(monkeypatch, owner):
    conn = FakeConnection([None])
    install(monkeypatch, conn)
    result = memberships.create_postgres_invitation(
        "postgresql://example", owner, "new@example.com", "technician"
    )
    assert result["invitation_token"]
    insert = next(item for item in conn.statements if "INSERT INTO axis.identity_invitations" in item[0])
    assert memberships._token_hash(result["invitation_token"]) in insert[1]
    assert result["invitation_token"] not in insert[1]


def test_invitation_role_cannot_be_owner(monkeypatch, owner):
    def fail(*args, **kwargs):
        raise AssertionError("database should not be reached")
    monkeypatch.setattr(memberships, "identity_transaction", fail)
    with pytest.raises(IdentityError, match="Invitation role"):
        memberships.create_postgres_invitation(
            "postgresql://example", owner, "new@example.com", "owner"
        )


def test_accept_invitation_requires_tenant(monkeypatch):
    def fail(*args, **kwargs):
        raise AssertionError("database should not be reached")
    monkeypatch.setattr(memberships, "identity_transaction", fail)
    with pytest.raises(IdentityError, match="tenant_id"):
        memberships.accept_postgres_invitation(
            "postgresql://example", "token-value", " ", "long-enough-password"
        )


def test_accept_invitation_rejects_invalid_token(monkeypatch):
    def fail(*args, **kwargs):
        raise AssertionError("database should not be reached")
    monkeypatch.setattr(memberships, "identity_transaction", fail)
    with pytest.raises(IdentityError, match="invalid or expired"):
        memberships.accept_postgres_invitation(
            "postgresql://example", "", "tenant-1", "long-enough-password"
        )


def test_accept_invitation_creates_membership_and_digest_session(monkeypatch):
    conn = FakeConnection([
        {"token_hash": "a" * 64, "email": "new@example.com",
         "role": "technician", "tenant_id": "tenant-1"},
        None,
    ])
    install(monkeypatch, conn)
    monkeypatch.setattr(memberships, "_password_hash", lambda password: "hashed-password")
    result = memberships.accept_postgres_invitation(
        "postgresql://example", "raw-invitation-token", "tenant-1",
        "long-enough-password",
    )
    assert result["role"] == "technician"
    session_insert = next(
        item for item in conn.statements if "INSERT INTO axis.identity_sessions" in item[0]
    )
    assert memberships._token_hash(result["access_token"]) in session_insert[1]
    assert result["access_token"] not in session_insert[1]
    assert any("INSERT INTO axis.identity_memberships" in q for q, _ in conn.statements)


def test_role_update_cannot_assign_owner(monkeypatch, owner):
    def fail(*args, **kwargs):
        raise AssertionError("database should not be reached")
    monkeypatch.setattr(memberships, "identity_transaction", fail)
    with pytest.raises(IdentityError, match="Role must be"):
        memberships.update_postgres_member_role(
            "postgresql://example", owner, "member-1", "owner"
        )


def test_owner_membership_cannot_be_revoked(monkeypatch, owner):
    conn = FakeConnection([{"role": "owner"}])
    install(monkeypatch, conn)
    with pytest.raises(IdentityError, match="ownership"):
        memberships.revoke_postgres_member(
            "postgresql://example", owner, "another-owner"
        )


def test_existing_mfa_account_cannot_accept_invitation_without_second_factor(monkeypatch):
    conn = FakeConnection([
        {"token_hash": "a" * 64, "email": "member@example.com",
         "role": "analyst", "tenant_id": "tenant-1"},
        {"id": "user-2", "password_hash": "stored-hash",
         "is_active": True, "mfa_enabled": True},
    ])
    install(monkeypatch, conn)
    monkeypatch.setattr(memberships, "_verify_password", lambda password, encoded: True)
    with pytest.raises(IdentityError, match="MFA"):
        memberships.accept_postgres_invitation(
            "postgresql://example", "raw-invitation-token", "tenant-1",
            "long-enough-password",
        )
    assert not any("INSERT INTO axis.identity_sessions" in q for q, _ in conn.statements)


def test_existing_mfa_account_accepts_invitation_with_valid_second_factor(monkeypatch):
    conn = FakeConnection([
        {"token_hash": "a" * 64, "email": "member@example.com",
         "role": "analyst", "tenant_id": "tenant-1"},
        {"id": "user-2", "password_hash": "stored-hash",
         "is_active": True, "mfa_enabled": True},
    ])
    install(monkeypatch, conn)
    monkeypatch.setattr(memberships, "_verify_password", lambda password, encoded: True)
    consumed = []
    monkeypatch.setattr(
        "app.services.postgres_mfa.consume_postgres_mfa_code",
        lambda connection, user_id, code, key: consumed.append(
            (user_id, code, key)
        ) or True,
    )
    result = memberships.accept_postgres_invitation(
        "postgresql://example", "raw-invitation-token", "tenant-1",
        "long-enough-password", mfa_code="123456", mfa_encryption_key="test-key",
    )
    assert result["role"] == "analyst"
    assert consumed == [("user-2", "123456", "test-key")]
    assert any("INSERT INTO axis.identity_sessions" in q for q, _ in conn.statements)


def test_existing_non_mfa_account_rejects_unexpected_mfa_code(monkeypatch):
    conn = FakeConnection([
        {"token_hash": "a" * 64, "email": "member@example.com",
         "role": "analyst", "tenant_id": "tenant-1"},
        {"id": "user-2", "password_hash": "stored-hash",
         "is_active": True, "mfa_enabled": False},
    ])
    install(monkeypatch, conn)
    monkeypatch.setattr(memberships, "_verify_password", lambda password, encoded: True)
    with pytest.raises(IdentityError, match="without MFA"):
        memberships.accept_postgres_invitation(
            "postgresql://example", "raw-invitation-token", "tenant-1",
            "long-enough-password", mfa_code="123456",
        )
    assert not any("INSERT INTO axis.identity_sessions" in q for q, _ in conn.statements)
