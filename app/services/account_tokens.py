"""Single-use email verification and password recovery token workflows.

Tokens are random, stored only as SHA-256 digests, purpose-bound, and expire.
This module provides persistence primitives; API delivery and policy enforcement
remain at the application boundary.
"""
from __future__ import annotations

import hashlib
import secrets
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Literal

from app.services.identity import IdentityError, _audit, _connect, _email, _password_hash

TokenPurpose = Literal["email_verification", "password_reset"]
TOKEN_TTL_MINUTES = 30
_ALLOWED_PURPOSES = {"email_verification", "password_reset"}


def _digest(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _ensure_schema(database_path: str | Path) -> None:
    conn = _connect(database_path)
    try:
        conn.execute("BEGIN IMMEDIATE")
        columns = {
            row["name"] for row in conn.execute("PRAGMA table_info(users)").fetchall()
        }
        if "email_verified" not in columns:
            conn.execute(
                "ALTER TABLE users ADD COLUMN email_verified INTEGER NOT NULL DEFAULT 0"
            )
        conn.execute(
            """CREATE TABLE IF NOT EXISTS identity_action_tokens (
                token_hash TEXT PRIMARY KEY,
                user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                purpose TEXT NOT NULL CHECK (
                    purpose IN ('email_verification', 'password_reset')
                ),
                expires_at TEXT NOT NULL,
                created_at TEXT NOT NULL,
                consumed_at TEXT
            )"""
        )
        conn.execute(
            """CREATE INDEX IF NOT EXISTS idx_identity_action_tokens_user_purpose
               ON identity_action_tokens(user_id, purpose, expires_at)"""
        )
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def issue_action_token(
    database_path: str | Path, email: str, purpose: TokenPurpose
) -> str | None:
    """Issue a purpose-bound token; return None for unknown/ineligible accounts."""
    if purpose not in _ALLOWED_PURPOSES:
        raise IdentityError("Unsupported account action")
    normalized = _email(email)
    _ensure_schema(database_path)
    conn = _connect(database_path)
    try:
        conn.execute("BEGIN IMMEDIATE")
        user = conn.execute(
            "SELECT id, email_verified FROM users WHERE email=? AND is_active=1",
            (normalized,),
        ).fetchone()
        if not user or (purpose == "email_verification" and user["email_verified"]):
            conn.commit()
            return None

        now = datetime.now(UTC)
        conn.execute(
            """UPDATE identity_action_tokens SET consumed_at=?
               WHERE user_id=? AND purpose=? AND consumed_at IS NULL""",
            (now.isoformat(), user["id"], purpose),
        )
        token = secrets.token_urlsafe(32)
        conn.execute(
            """INSERT INTO identity_action_tokens
               (token_hash,user_id,purpose,expires_at,created_at,consumed_at)
               VALUES (?,?,?,?,?,NULL)""",
            (
                _digest(token),
                user["id"],
                purpose,
                (now + timedelta(minutes=TOKEN_TTL_MINUTES)).isoformat(),
                now.isoformat(),
            ),
        )
        conn.commit()
        return token
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def verify_email(database_path: str | Path, token: str) -> bool:
    """Consume a valid email-verification token exactly once."""
    if not token or len(token) > 256:
        return False
    _ensure_schema(database_path)
    conn = _connect(database_path)
    try:
        conn.execute("BEGIN IMMEDIATE")
        now = datetime.now(UTC).isoformat()
        row = conn.execute(
            """SELECT token_hash,user_id FROM identity_action_tokens
               WHERE token_hash=? AND purpose='email_verification'
                 AND consumed_at IS NULL AND expires_at>?""",
            (_digest(token), now),
        ).fetchone()
        if not row:
            conn.rollback()
            return False
        changed = conn.execute(
            """UPDATE identity_action_tokens SET consumed_at=?
               WHERE token_hash=? AND consumed_at IS NULL""",
            (now, row["token_hash"]),
        ).rowcount
        if changed != 1:
            conn.rollback()
            return False
        conn.execute("UPDATE users SET email_verified=1 WHERE id=?", (row["user_id"],))
        memberships = conn.execute(
            "SELECT tenant_id FROM memberships WHERE user_id=?", (row["user_id"],)
        ).fetchall()
        for membership in memberships:
            _audit(
                conn,
                membership["tenant_id"],
                row["user_id"],
                "account.email_verified",
                subject_user_id=row["user_id"],
            )
        conn.commit()
        return True
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def reset_password(
    database_path: str | Path, token: str, new_password: str
) -> bool:
    """Consume a password-reset token, replace password and revoke all sessions."""
    if not token or len(token) > 256:
        return False
    _ensure_schema(database_path)
    conn = _connect(database_path)
    try:
        conn.execute("BEGIN IMMEDIATE")
        now = datetime.now(UTC).isoformat()
        row = conn.execute(
            """SELECT token_hash,user_id FROM identity_action_tokens
               WHERE token_hash=? AND purpose='password_reset'
                 AND consumed_at IS NULL AND expires_at>?""",
            (_digest(token), now),
        ).fetchone()
        if not row:
            conn.rollback()
            return False

        encoded = _password_hash(new_password)
        changed = conn.execute(
            """UPDATE identity_action_tokens SET consumed_at=?
               WHERE token_hash=? AND consumed_at IS NULL""",
            (now, row["token_hash"]),
        ).rowcount
        if changed != 1:
            conn.rollback()
            return False
        conn.execute(
            "UPDATE users SET password_hash=? WHERE id=?",
            (encoded, row["user_id"]),
        )
        conn.execute("DELETE FROM sessions WHERE user_id=?", (row["user_id"],))
        memberships = conn.execute(
            "SELECT tenant_id FROM memberships WHERE user_id=?", (row["user_id"],)
        ).fetchall()
        for membership in memberships:
            _audit(
                conn,
                membership["tenant_id"],
                row["user_id"],
                "account.password_reset",
                subject_user_id=row["user_id"],
            )
        conn.commit()
        return True
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()
