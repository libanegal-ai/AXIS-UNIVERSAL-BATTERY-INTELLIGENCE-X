"""First PostgreSQL-backed identity service primitives.

Not wired into FastAPI routes yet. Login requires an explicit tenant ID because
memberships are protected by forced RLS. MFA-enabled accounts fail closed until
PostgreSQL MFA replay/recovery operations are implemented.
"""
from __future__ import annotations

import hashlib
import json
import secrets
from datetime import UTC, datetime, timedelta
from uuid import uuid4

from app.services.identity import (
    SESSION_HOURS,
    IdentityError,
    _email,
    _password_hash,
    _token_hash,
    _verify_password,
)
from app.services.postgres_identity import identity_transaction


def _audit_hash(*, event_id: str, tenant_id: str, actor_user_id: str, action: str, occurred_at: str, metadata: dict) -> str:
    canonical = json.dumps({"event_id": event_id, "tenant_id": tenant_id, "actor_user_id": actor_user_id, "action": action, "occurred_at": occurred_at, "metadata": metadata}, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _append_audit(connection, *, tenant_id: str, actor_user_id: str, action: str) -> None:
    event_id = str(uuid4())
    occurred_at = datetime.now(UTC)
    metadata = {}
    digest = _audit_hash(
        event_id=event_id, tenant_id=tenant_id, actor_user_id=actor_user_id,
        action=action, occurred_at=occurred_at.isoformat(), metadata=metadata,
    )
    connection.execute(
        """
        INSERT INTO axis.identity_audit_events
            (event_id, tenant_id, actor_user_id, action, metadata,
             occurred_at, previous_hash, event_hash)
        VALUES (%s, %s, %s, %s, %s::jsonb, %s, NULL, %s)
        """,
        (
            event_id, tenant_id, actor_user_id, action,
            json.dumps(metadata), occurred_at, digest,
        ),
    )


def register_company_postgres(
    database_url: str, company_name: str, email: str, password: str,
    *, environment: str = "development",
) -> dict:
    """Atomically create tenant, owner, initial session and audit event."""
    name = company_name.strip()
    if not name or len(name) > 200:
        raise IdentityError("Company name is required (maximum 200 characters)")
    normalized_email = _email(email)
    encoded_password = _password_hash(password)
    tenant_id, user_id = str(uuid4()), str(uuid4())
    now = datetime.now(UTC)
    token = secrets.token_urlsafe(48)

    with identity_transaction(
        database_url, tenant_id=tenant_id, environment=environment
    ) as connection:
        existing = connection.execute(
            "SELECT 1 FROM axis.identity_users WHERE email=%s",
            (normalized_email,),
        ).fetchone()
        if existing:
            raise IdentityError("An account with this email already exists")
        connection.execute(
            "INSERT INTO axis.tenants(id, name, created_at) VALUES (%s, %s, %s)",
            (tenant_id, name, now),
        )
        connection.execute(
            """
            INSERT INTO axis.identity_users
                (id, email, password_hash, is_active, created_at, updated_at)
            VALUES (%s, %s, %s, TRUE, %s, %s)
            """,
            (user_id, normalized_email, encoded_password, now, now),
        )
        connection.execute(
            """
            INSERT INTO axis.identity_memberships(tenant_id, user_id, role, created_at)
            VALUES (%s, %s, 'owner', %s)
            """,
            (tenant_id, user_id, now),
        )
        connection.execute(
            """
            INSERT INTO axis.identity_sessions
                (token_hash, tenant_id, user_id, expires_at, created_at, auth_version)
            VALUES (%s, %s, %s, %s, %s, %s)
            """,
            (_token_hash(token), tenant_id, user_id,
             now + timedelta(hours=SESSION_HOURS), now, 0),
        )
        _append_audit(
            connection, tenant_id=tenant_id, actor_user_id=user_id,
            action="company.registered",
        )

    return {
        "access_token": token, "token_type": "bearer",
        "expires_in": SESSION_HOURS * 3600, "user_id": user_id,
        "tenant_id": tenant_id, "company_name": name, "role": "owner",
    }


def login_postgres(
    database_url: str, email: str, password: str, tenant_id: str,
    *, mfa_code: str | None = None, require_verified_email: bool = False,
    mfa_encryption_key: str | None = None, environment: str = "development",
) -> dict:
    """Authenticate password, optional verified-email gate and MFA atomically.

    MFA replay-counter advancement/recovery-code consumption and session
    creation share one PostgreSQL transaction. Invalid/missing MFA raises and
    rolls back, so no bearer session is issued. MFA-enabled accounts always
    fail closed if the encryption key or valid second factor is unavailable.
    """
    normalized_email = _email(email)
    if not tenant_id or not tenant_id.strip():
        raise IdentityError("tenant_id is required for PostgreSQL identity login")

    with identity_transaction(
        database_url, tenant_id=tenant_id, environment=environment
    ) as connection:
        user = connection.execute(
            """
            SELECT id, email, password_hash, is_active, email_verified_at,
                   mfa_enabled, auth_version
            FROM axis.identity_users WHERE email=%s
            """,
            (normalized_email,),
        ).fetchone()
        if (
            not user or not user["is_active"]
            or not _verify_password(password, user["password_hash"])
        ):
            raise IdentityError("Invalid email or password")
        if require_verified_email and user["email_verified_at"] is None:
            raise IdentityError("Email verification is required before signing in")

        if user["mfa_enabled"]:
            if not mfa_code:
                raise IdentityError(
                    "A valid MFA authenticator or recovery code is required"
                )
            from app.services.postgres_mfa import consume_postgres_mfa_code

            if not consume_postgres_mfa_code(
                connection, str(user["id"]), mfa_code, mfa_encryption_key
            ):
                raise IdentityError(
                    "A valid MFA authenticator or recovery code is required"
                )
        elif mfa_code:
            raise IdentityError("MFA code was supplied for an account without MFA")

        membership = connection.execute(
            """
            SELECT m.tenant_id, m.role, t.name
            FROM axis.identity_memberships AS m
            JOIN axis.tenants AS t ON t.id=m.tenant_id
            WHERE m.user_id=%s AND m.tenant_id=%s
            """,
            (user["id"], tenant_id),
        ).fetchone()
        if not membership:
            raise IdentityError("User is not a member of the requested company")

        token = secrets.token_urlsafe(48)
        now = datetime.now(UTC)
        connection.execute(
            """
            INSERT INTO axis.identity_sessions
                (token_hash, tenant_id, user_id, expires_at, created_at, auth_version)
            VALUES (%s, %s, %s, %s, %s, %s)
            """,
            (_token_hash(token), tenant_id, user["id"],
             now + timedelta(hours=SESSION_HOURS), now, user["auth_version"]),
        )
        _append_audit(
            connection, tenant_id=tenant_id, actor_user_id=str(user["id"]),
            action="user.login",
        )
        result = {
            "access_token": token, "token_type": "bearer",
            "expires_in": SESSION_HOURS * 3600, "user_id": str(user["id"]),
            "tenant_id": str(membership["tenant_id"]),
            "company_name": membership["name"], "role": membership["role"],
        }
    return result
