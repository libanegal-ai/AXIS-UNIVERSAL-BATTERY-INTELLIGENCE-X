from contextlib import contextmanager

import pytest

from app.services import postgres_platform_roles as roles
from app.services.identity import IdentityError


class FakeCursor:
    def __init__(self, row=None):
        self.row = row

    def fetchone(self):
        return self.row


class FakeConnection:
    def __init__(self, rows=()):
        self.rows = list(rows)
        self.statements = []

    def execute(self, query, params=()):
        self.statements.append((query, params))
        return FakeCursor(self.rows.pop(0) if self.rows else None)


def install(monkeypatch, conn):
    @contextmanager
    def transaction(*args, **kwargs):
        yield conn
    monkeypatch.setattr(roles, "identity_transaction", transaction)


def test_unknown_platform_role_fails_closed(monkeypatch):
    def fail(*args, **kwargs):
        raise AssertionError("database should not be reached")
    monkeypatch.setattr(roles, "identity_transaction", fail)
    assert roles.has_postgres_platform_role(
        "postgresql://example", "user-1", "tenant_owner"
    ) is False


def test_require_platform_role_rejects_missing_role(monkeypatch):
    monkeypatch.setattr(roles, "has_postgres_platform_role", lambda *a, **k: False)
    with pytest.raises(IdentityError, match="Platform permission"):
        roles.require_postgres_platform_role(
            "postgresql://example", "user-1", "platform_security_admin"
        )


def test_grant_requires_security_admin(monkeypatch):
    conn = FakeConnection([None])
    install(monkeypatch, conn)
    with pytest.raises(IdentityError, match="administrator"):
        roles.grant_postgres_platform_role(
            "postgresql://example", "actor-1", "subject-1",
            "dataset_rights_reviewer",
        )


def test_platform_security_admin_cannot_be_granted_through_api(monkeypatch):
    def fail(*args, **kwargs):
        raise AssertionError("database should not be reached")
    monkeypatch.setattr(roles, "identity_transaction", fail)
    with pytest.raises(IdentityError, match="Only dataset_rights_reviewer"):
        roles.grant_postgres_platform_role(
            "postgresql://example", "actor-1", "subject-1",
            "platform_security_admin",
        )


def test_self_grant_is_rejected(monkeypatch):
    def fail(*args, **kwargs):
        raise AssertionError("database should not be reached")
    monkeypatch.setattr(roles, "identity_transaction", fail)
    with pytest.raises(IdentityError, match="self-grant"):
        roles.grant_postgres_platform_role(
            "postgresql://example", "same-user", "same-user",
            "dataset_rights_reviewer",
        )


def test_grant_existing_revoked_role_and_audit(monkeypatch):
    conn = FakeConnection([
        {"one": 1}, {"id": "subject-1", "is_active": True},
        {"revoked_at": "2026-01-01T00:00:00Z"},
    ])
    install(monkeypatch, conn)
    roles.grant_postgres_platform_role(
        "postgresql://example", "admin-1", "subject-1",
        "dataset_rights_reviewer",
    )
    assert any("UPDATE axis.identity_platform_roles" in q for q, _ in conn.statements)
    assert any("INSERT INTO axis.identity_platform_audit_events" in q for q, _ in conn.statements)


def test_revoke_requires_active_assignment(monkeypatch):
    conn = FakeConnection([{"one": 1}, None])
    install(monkeypatch, conn)
    with pytest.raises(IdentityError, match="not found"):
        roles.revoke_postgres_platform_role(
            "postgresql://example", "admin-1", "subject-1",
            "dataset_rights_reviewer",
        )


def test_revoke_writes_revocation_and_audit(monkeypatch):
    conn = FakeConnection([{"one": 1}, {"revoked_at": None}])
    install(monkeypatch, conn)
    roles.revoke_postgres_platform_role(
        "postgresql://example", "admin-1", "subject-1",
        "dataset_rights_reviewer",
    )
    assert any("SET revoked_at=%s, revoked_by=%s" in q for q, _ in conn.statements)
    assert any("platform_role.revoked" in params for q, params in conn.statements)


def test_platform_role_check_is_global_not_tenant_scoped(monkeypatch):
    conn = FakeConnection([{"one": 1}])
    install(monkeypatch, conn)
    assert roles.has_postgres_platform_role(
        "postgresql://example", "user-1", "platform_security_admin"
    ) is True
    assert all("tenant_id" not in q for q, _ in conn.statements)
