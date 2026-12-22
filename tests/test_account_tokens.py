# ruff: noqa: I001
import sqlite3
from datetime import UTC, datetime, timedelta

import pytest

from app.services.account_tokens import (
    issue_action_token,
    reset_password,
    verify_email,
)
from app.services.identity import IdentityError, authenticate, login, register_company


PASSWORD = "Correct-Horse-Battery-42!"


def _register(db):
    return register_company(db, "Battery Fleet Ltd", "owner@example.com", PASSWORD)


def test_email_verification_token_is_hashed_and_single_use(tmp_path):
    db = tmp_path / "identity.sqlite3"
    _register(db)
    token = issue_action_token(db, "OWNER@example.com", "email_verification")
    assert token
    conn = sqlite3.connect(db)
    try:
        stored_hash, purpose = conn.execute(
            "SELECT token_hash,purpose FROM identity_action_tokens"
        ).fetchone()
        assert stored_hash != token
        assert purpose == "email_verification"
    finally:
        conn.close()

    assert verify_email(db, token) is True
    conn = sqlite3.connect(db)
    try:
        actions = [
            row[0]
            for row in conn.execute(
                "SELECT action FROM identity_audit WHERE action='account.email_verified'"
            ).fetchall()
        ]
        assert len(actions) == 1
    finally:
        conn.close()
    assert verify_email(db, token) is False
    assert issue_action_token(db, "owner@example.com", "email_verification") is None


def test_email_verification_rejects_wrong_purpose_and_expired_token(tmp_path):
    db = tmp_path / "identity.sqlite3"
    _register(db)
    reset_token = issue_action_token(db, "owner@example.com", "password_reset")
    assert reset_token
    assert verify_email(db, reset_token) is False

    verify_token = issue_action_token(db, "owner@example.com", "email_verification")
    conn = sqlite3.connect(db)
    try:
        expired = (datetime.now(UTC) - timedelta(minutes=1)).isoformat()
        import hashlib

        conn.execute(
            "UPDATE identity_action_tokens SET expires_at=? WHERE token_hash=?",
            (expired, hashlib.sha256(verify_token.encode()).hexdigest()),
        )
        conn.commit()
    finally:
        conn.close()
    assert verify_email(db, verify_token) is False


def test_unknown_email_does_not_issue_token(tmp_path):
    db = tmp_path / "identity.sqlite3"
    _register(db)
    assert issue_action_token(db, "nobody@example.com", "password_reset") is None


def test_password_reset_is_single_use_and_revokes_existing_sessions(tmp_path):
    db = tmp_path / "identity.sqlite3"
    created = _register(db)
    token = issue_action_token(db, "owner@example.com", "password_reset")
    assert token

    assert reset_password(db, token, "New-Correct-Horse-2027!") is True
    assert reset_password(db, token, "Another-Correct-Horse-2027!") is False
    with pytest.raises(IdentityError, match="invalid or expired"):
        authenticate(db, created["access_token"])

    logged_in = login(db, "owner@example.com", "New-Correct-Horse-2027!")
    assert authenticate(db, logged_in["access_token"]).email == "owner@example.com"
    with pytest.raises(IdentityError, match="Invalid email or password"):
        login(db, "owner@example.com", PASSWORD)


def test_invalid_password_does_not_consume_reset_token(tmp_path):
    db = tmp_path / "identity.sqlite3"
    _register(db)
    token = issue_action_token(db, "owner@example.com", "password_reset")
    with pytest.raises(IdentityError, match="12 and 256"):
        reset_password(db, token, "short")
    assert reset_password(db, token, "New-Correct-Horse-2027!") is True


def test_token_purpose_is_validated(tmp_path):
    db = tmp_path / "identity.sqlite3"
    _register(db)
    with pytest.raises(IdentityError, match="Unsupported account action"):
        issue_action_token(db, "owner@example.com", "login")
