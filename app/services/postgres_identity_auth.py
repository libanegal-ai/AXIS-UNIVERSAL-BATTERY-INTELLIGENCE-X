"""Tenant-safe PostgreSQL bearer-session authentication.

Session resolution uses a SELECT-only RLS policy keyed by the SHA-256 digest
of the opaque bearer token. The tenant is then established transaction-locally
and membership is revalidated under the existing forced tenant RLS policy.
"""
from __future__ import annotations

from app.services.identity import (
    IdentityError,
    Principal,
    _token_hash,
)
from app.services.postgres_identity import identity_transaction


def authenticate_postgres(
    database_url: str,
    token: str | None,
    *,
    environment: str = "development",
    require_verified_email: bool = False,
) -> Principal:
    """Resolve a bearer token without a cross-tenant query or RLS bypass."""
    if not token:
        raise IdentityError("Authentication required")

    digest = _token_hash(token)
    with identity_transaction(database_url, environment=environment) as connection:
        # The dedicated SELECT policy permits only the exact digest row.
        connection.execute(
            "SELECT set_config('axis.session_token_hash', %s, true)",
            (digest,),
        )
        session = connection.execute(
            """
            SELECT tenant_id, user_id
            FROM axis.identity_sessions
            WHERE token_hash=%s AND expires_at > now()
            """,
            (digest,),
        ).fetchone()
        if not session:
            raise IdentityError("Session is invalid or expired")

        tenant_id = str(session["tenant_id"])
        user_id = str(session["user_id"])
        connection.execute(
            "SELECT set_config('axis.tenant_id', %s, true)",
            (tenant_id,),
        )
        row = connection.execute(
            """
            SELECT u.id AS user_id, u.email, u.is_active,
                   u.email_verified_at, m.tenant_id, m.role, t.name AS company_name
            FROM axis.identity_users AS u
            JOIN axis.identity_memberships AS m
              ON m.user_id=u.id AND m.tenant_id=%s
            JOIN axis.tenants AS t ON t.id=m.tenant_id
            WHERE u.id=%s
            """,
            (tenant_id, user_id),
        ).fetchone()
        if not row or not row["is_active"]:
            raise IdentityError("Session is invalid or expired")
        if require_verified_email and row["email_verified_at"] is None:
            raise IdentityError("Email verification is required before accessing AXIS")
        return Principal(
            user_id=str(row["user_id"]),
            email=row["email"],
            tenant_id=str(row["tenant_id"]),
            company_name=row["company_name"],
            role=row["role"],
        )


def revoke_postgres_session(
    database_url: str,
    token: str | None,
    *,
    tenant_id: str,
    environment: str = "development",
) -> bool:
    """Revoke only the caller's session within an explicitly scoped tenant."""
    if not token:
        raise IdentityError("Authentication required")
    if not tenant_id or not tenant_id.strip():
        raise IdentityError("Tenant ID is required to revoke a session")
    digest = _token_hash(token)
    with identity_transaction(
        database_url, tenant_id=tenant_id, environment=environment
    ) as connection:
        cursor = connection.execute(
            """
            DELETE FROM axis.identity_sessions
            WHERE token_hash=%s AND tenant_id=%s
            """,
            (digest, tenant_id),
        )
        return cursor.rowcount == 1
