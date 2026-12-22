from __future__ import annotations

from contextlib import contextmanager

import pytest

from app.services import postgres_identity_runtime as runtime
from app.services.identity import IdentityError
from app.services.postgres_identity_runtime import (
    _audit_hash,
    login_postgres,
    register_company_postgres,
)


def test_postgres_login_requires_explicit_tenant_before_database_access():
    with pytest.raises(IdentityError, match="tenant_id is required"):
        login_postgres(
            "postgresql://axis:secret@localhost/axis",
            "user@example.com",
            "a sufficiently long password",
            " ",
        )


@pytest.mark.parametrize(
    ("company", "email", "password"),
    [
        (" ", "owner@example.com", "a sufficiently long password"),
        ("Valid Company", "not-an-email", "a sufficiently long password"),
        ("Valid Company", "owner@example.com", "short"),
    ],
)
def test_postgres_registration_rejects_invalid_input_before_database_access(
    company, email, password
):
    with pytest.raises(IdentityError):
        register_company_postgres(
            "postgresql://axis:secret@localhost/axis",
            company,
            email,
            password,
        )


def test_audit_hash_is_deterministic_for_identical_event_payload():
    values = {
        "event_id": "00000000-0000-4000-8000-000000000001",
        "tenant_id": "00000000-0000-4000-8000-000000000002",
        "actor_user_id": "00000000-0000-4000-8000-000000000003",
        "action": "company.registered",
        "occurred_at": "2026-12-23T00:00:00+00:00",
        "metadata": {},
    }
    # Exercise the canonical digest contract without a live database.
    import hashlib
    import json

    canonical = json.dumps(values, sort_keys=True, separators=(",", ":")).encode()
    expected = hashlib.sha256(canonical).hexdigest()
    assert _audit_hash(**values) == expected



class FakeCursor:
    def __init__(self, row=None):
        self.row = row

    def fetchone(self):
        return self.row


class FakeConnection:
    def __init__(self, user, membership):
        self.user = user
        self.membership = membership
        self.statements = []

    def execute(self, query, params=()):
        self.statements.append((query, params))
        if "FROM axis.identity_users" in query:
            return FakeCursor(self.user)
        if "FROM axis.identity_memberships" in query:
            return FakeCursor(self.membership)
        return FakeCursor()


def install_login_fakes(monkeypatch, connection, *, mfa_result=True):
    @contextmanager
    def transaction(*args, **kwargs):
        yield connection

    monkeypatch.setattr(runtime, "identity_transaction", transaction)
    monkeypatch.setattr(runtime, "_verify_password", lambda password, encoded: True)
    monkeypatch.setattr(runtime, "_append_audit", lambda *args, **kwargs: None)
    calls = []
    def consume(conn, user_id, code, key):
        calls.append((conn, user_id, code, key))
        return mfa_result
    monkeypatch.setattr(
        "app.services.postgres_mfa.consume_postgres_mfa_code", consume,
        raising=False,
    )
    return calls


def login_user(*, mfa_enabled=True, verified=True):
    return {
        "id": "user-1", "email": "user@example.com",
        "password_hash": "test-hash", "is_active": True,
        "email_verified_at": object() if verified else None,
        "mfa_enabled": mfa_enabled, "auth_version": 0,
    }


def login_membership():
    return {"tenant_id": "tenant-1", "role": "owner", "name": "Example Ltd"}


def test_mfa_enabled_login_fails_closed_without_code(monkeypatch):
    connection = FakeConnection(login_user(), login_membership())
    calls = install_login_fakes(monkeypatch, connection)
    with pytest.raises(IdentityError, match="valid MFA"):
        login_postgres(
            "postgresql://axis:secret@localhost/axis", "user@example.com",
            "a sufficiently long password", "tenant-1",
        )
    assert calls == []
    assert not any("INSERT INTO axis.identity_sessions" in q for q, _ in connection.statements)


def test_mfa_login_consumes_second_factor_before_creating_session(monkeypatch):
    connection = FakeConnection(login_user(), login_membership())
    calls = install_login_fakes(monkeypatch, connection)
    result = login_postgres(
        "postgresql://axis:secret@localhost/axis", "user@example.com",
        "a sufficiently long password", "tenant-1",
        mfa_code="123456", mfa_encryption_key="test-key",
    )
    assert result["tenant_id"] == "tenant-1"
    assert len(calls) == 1
    assert calls[0] == (connection, "user-1", "123456", "test-key")
    assert any("INSERT INTO axis.identity_sessions" in q for q, _ in connection.statements)


def test_invalid_mfa_does_not_create_session(monkeypatch):
    connection = FakeConnection(login_user(), login_membership())
    install_login_fakes(monkeypatch, connection, mfa_result=False)
    with pytest.raises(IdentityError, match="valid MFA"):
        login_postgres(
            "postgresql://axis:secret@localhost/axis", "user@example.com",
            "a sufficiently long password", "tenant-1", mfa_code="000000",
        )
    assert not any("INSERT INTO axis.identity_sessions" in q for q, _ in connection.statements)


def test_verified_email_gate_blocks_login_before_mfa(monkeypatch):
    connection = FakeConnection(login_user(verified=False), login_membership())
    calls = install_login_fakes(monkeypatch, connection)
    with pytest.raises(IdentityError, match="Email verification"):
        login_postgres(
            "postgresql://axis:secret@localhost/axis", "user@example.com",
            "a sufficiently long password", "tenant-1",
            mfa_code="123456", require_verified_email=True,
        )
    assert calls == []
    assert not any("INSERT INTO axis.identity_sessions" in q for q, _ in connection.statements)


def test_mfa_code_rejected_when_account_has_no_mfa(monkeypatch):
    connection = FakeConnection(login_user(mfa_enabled=False), login_membership())
    install_login_fakes(monkeypatch, connection)
    with pytest.raises(IdentityError, match="without MFA"):
        login_postgres(
            "postgresql://axis:secret@localhost/axis", "user@example.com",
            "a sufficiently long password", "tenant-1", mfa_code="123456",
        )
    assert not any("INSERT INTO axis.identity_sessions" in q for q, _ in connection.statements)
