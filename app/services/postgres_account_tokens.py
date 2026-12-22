"""PostgreSQL single-use email verification and password recovery primitives.

Raw tokens are returned once to the trusted delivery boundary; only SHA-256
digests are persisted. Tenant-scoped email verification requires an explicit
tenant context. Password reset revokes sessions in that tenant; global
cross-tenant session revocation requires a separately audited identity-plane
workflow and is deliberately not implied here.
"""
from __future__ import annotations

import hashlib
import secrets
from datetime import UTC, datetime, timedelta

from app.services.identity import IdentityError, _email, _password_hash
from app.services.postgres_identity import identity_transaction
from app.services.postgres_identity_runtime import _append_audit

TOKEN_TTL_MINUTES = 30
MAX_TOKEN_LENGTH = 256


def _digest(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def issue_postgres_email_verification(
    database_url: str, email: str, tenant_id: str,
    *, environment: str = "development",
) -> str | None:
    """Issue a tenant-bound verification token; None for ineligible accounts."""
    normalized = _email(email)
    if not tenant_id or not tenant_id.strip():
        raise IdentityError("tenant_id is required for email verification")
    with identity_transaction(database_url, tenant_id=tenant_id, environment=environment) as conn:
        user = conn.execute(
            """SELECT u.id, u.email_verified_at
               FROM axis.identity_users u
               JOIN axis.identity_memberships m ON m.user_id=u.id
               WHERE u.email=%s AND u.is_active=TRUE AND m.tenant_id=%s""",
            (normalized, tenant_id),
        ).fetchone()
        if not user or user["email_verified_at"] is not None:
            return None
        now = datetime.now(UTC)
        conn.execute(
            """UPDATE axis.identity_email_tokens SET consumed_at=%s
               WHERE user_id=%s AND tenant_id=%s AND consumed_at IS NULL""",
            (now, user["id"], tenant_id),
        )
        token = secrets.token_urlsafe(32)
        conn.execute(
            """INSERT INTO axis.identity_email_tokens
               (token_hash, tenant_id, user_id, expires_at, consumed_at, created_at)
               VALUES (%s, %s, %s, %s, NULL, %s)""",
            (_digest(token), tenant_id, user["id"],
             now + timedelta(minutes=TOKEN_TTL_MINUTES), now),
        )
        return token


def verify_postgres_email(
    database_url: str, token: str, tenant_id: str,
    *, environment: str = "development",
) -> bool:
    """Consume one valid tenant-bound verification token exactly once."""
    if not token or len(token) > MAX_TOKEN_LENGTH or not tenant_id:
        return False
    with identity_transaction(database_url, tenant_id=tenant_id, environment=environment) as conn:
        now = datetime.now(UTC)
        row = conn.execute(
            """SELECT token_hash, user_id FROM axis.identity_email_tokens
               WHERE token_hash=%s AND tenant_id=%s AND consumed_at IS NULL
                 AND expires_at>%s FOR UPDATE""",
            (_digest(token), tenant_id, now),
        ).fetchone()
        if not row:
            return False
        changed = conn.execute(
            """UPDATE axis.identity_email_tokens SET consumed_at=%s
               WHERE token_hash=%s AND tenant_id=%s AND consumed_at IS NULL""",
            (now, row["token_hash"], tenant_id),
        ).rowcount
        if changed != 1:
            return False
        conn.execute(
            """UPDATE axis.identity_users SET email_verified_at=%s, updated_at=%s
               WHERE id=%s""",
            (now, now, row["user_id"]),
        )
        _append_audit(
            conn, tenant_id=tenant_id, actor_user_id=str(row["user_id"]),
            action="account.email_verified",
        )
        return True


def issue_postgres_password_reset(
    database_url: str, email: str,
    *, environment: str = "development",
) -> str | None:
    """Issue a global identity recovery token without revealing unknown users."""
    normalized = _email(email)
    # The global user and recovery-token tables are accessible only to the
    # dedicated identity service role; no tenant RLS context is needed here.
    with identity_transaction(database_url, environment=environment) as conn:
        user = conn.execute(
            "SELECT id FROM axis.identity_users WHERE email=%s AND is_active=TRUE",
            (normalized,),
        ).fetchone()
        if not user:
            return None
        now = datetime.now(UTC)
        conn.execute(
            """UPDATE axis.identity_recovery_tokens SET consumed_at=%s
               WHERE user_id=%s AND consumed_at IS NULL""",
            (now, user["id"]),
        )
        token = secrets.token_urlsafe(32)
        conn.execute(
            """INSERT INTO axis.identity_recovery_tokens
               (token_hash, user_id, expires_at, consumed_at, created_at)
               VALUES (%s, %s, %s, NULL, %s)""",
            (_digest(token), user["id"], now + timedelta(minutes=TOKEN_TTL_MINUTES), now),
        )
        return token


def reset_postgres_password(
    database_url: str, token: str, new_password: str, tenant_id: str,
    *, environment: str = "development",
) -> bool:
    """Consume reset token, replace password and revoke sessions in this tenant."""
    if not token or len(token) > MAX_TOKEN_LENGTH or not tenant_id:
        return False
    encoded = _password_hash(new_password)
    with identity_transaction(database_url, tenant_id=tenant_id, environment=environment) as conn:
        now = datetime.now(UTC)
        row = conn.execute(
            """SELECT token_hash, user_id FROM axis.identity_recovery_tokens
               WHERE token_hash=%s AND consumed_at IS NULL AND expires_at>%s
               FOR UPDATE""",
            (_digest(token), now),
        ).fetchone()
        if not row:
            return False
        membership = conn.execute(
            """SELECT 1 FROM axis.identity_memberships
               WHERE tenant_id=%s AND user_id=%s""",
            (tenant_id, row["user_id"]),
        ).fetchone()
        if not membership:
            return False
        changed = conn.execute(
            """UPDATE axis.identity_recovery_tokens SET consumed_at=%s
               WHERE token_hash=%s AND consumed_at IS NULL""",
            (now, row["token_hash"]),
        ).rowcount
        if changed != 1:
            return False
        conn.execute(
            """UPDATE axis.identity_users SET password_hash=%s, updated_at=%s
               WHERE id=%s""",
            (encoded, now, row["user_id"]),
        )
        conn.execute(
            "DELETE FROM axis.identity_sessions WHERE tenant_id=%s AND user_id=%s",
            (tenant_id, row["user_id"]),
        )
        _append_audit(
            conn, tenant_id=tenant_id, actor_user_id=str(row["user_id"]),
            action="account.password_reset",
        )
        return True
