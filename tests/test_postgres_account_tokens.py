from __future__ import annotations

from contextlib import contextmanager
from datetime import UTC, datetime, timedelta

from app.services import postgres_account_tokens as tokens


class Cursor:
    def __init__(self, row=None, rowcount=1):
        self.row = row
        self.rowcount = rowcount

    def fetchone(self):
        return self.row


class Connection:
    def __init__(self, rows=()):
        self.rows = list(rows)
        self.statements = []

    def execute(self, query, params=()):
        self.statements.append((query, params))
        if self.rows:
            return Cursor(self.rows.pop(0))
        return Cursor()


def install(monkeypatch, conn):
    @contextmanager
    def transaction(*args, **kwargs):
        yield conn
    monkeypatch.setattr(tokens, "identity_transaction", transaction)
    monkeypatch.setattr(tokens, "_append_audit", lambda *a, **k: None)


def test_email_verification_issuance_persists_digest_not_raw_token(monkeypatch):
    conn = Connection([{"id": "user-1", "email_verified_at": None}])
    install(monkeypatch, conn)
    raw = tokens.issue_postgres_email_verification(
        "postgresql://x:y@localhost/db", "person@example.com", "tenant-1"
    )
    assert raw
    insert = next((q, p) for q, p in conn.statements if "INSERT INTO axis.identity_email_tokens" in q)
    assert tokens._digest(raw) in insert[1]
    assert raw not in insert[1]


def test_email_verification_unknown_user_returns_none(monkeypatch):
    conn = Connection([None])
    install(monkeypatch, conn)
    assert tokens.issue_postgres_email_verification(
        "postgresql://x:y@localhost/db", "person@example.com", "tenant-1"
    ) is None


def test_email_verification_rejects_missing_tenant_before_database(monkeypatch):
    def fail(*args, **kwargs):
        raise AssertionError("database should not be reached")
    monkeypatch.setattr(tokens, "identity_transaction", fail)
    from app.services.identity import IdentityError
    import pytest
    with pytest.raises(IdentityError, match="tenant_id"):
        tokens.issue_postgres_email_verification(
            "postgresql://x:y@localhost/db", "person@example.com", " "
        )


def test_expired_or_malformed_verification_token_is_rejected_without_db(monkeypatch):
    def fail(*args, **kwargs):
        raise AssertionError("database should not be reached")
    monkeypatch.setattr(tokens, "identity_transaction", fail)
    assert not tokens.verify_postgres_email(
        "postgresql://x:y@localhost/db", "", "tenant-1"
    )
    assert not tokens.verify_postgres_email(
        "postgresql://x:y@localhost/db", "x" * 300, "tenant-1"
    )


def test_password_reset_unknown_account_returns_none(monkeypatch):
    conn = Connection([None])
    install(monkeypatch, conn)
    assert tokens.issue_postgres_password_reset(
        "postgresql://x:y@localhost/db", "nobody@example.com"
    ) is None


def test_password_reset_rejects_missing_token_without_database(monkeypatch):
    def fail(*args, **kwargs):
        raise AssertionError("database should not be reached")
    monkeypatch.setattr(tokens, "identity_transaction", fail)
    assert not tokens.reset_postgres_password(
        "postgresql://x:y@localhost/db", "", "a sufficiently long password", "tenant-1"
    )
