"""Tenant-safe PostgreSQL bearer-session authentication and lifecycle."""
from __future__ import annotations

from app.services.identity import IdentityError, Principal, _token_hash
from app.services.postgres_identity import identity_transaction


def authenticate_postgres(database_url: str, token: str | None, *, environment: str = "development", require_verified_email: bool = False) -> Principal:
    """Resolve one bearer digest, then revalidate its tenant membership."""
    if not token:
        raise IdentityError("Authentication required")
    digest = _token_hash(token)
    with identity_transaction(database_url, environment=environment) as connection:
        connection.execute("SELECT set_config('axis.session_token_hash', %s, true)", (digest,))
        session = connection.execute(
            """SELECT s.tenant_id, s.user_id
               FROM axis.identity_sessions AS s
               JOIN axis.identity_users AS u ON u.id=s.user_id
               WHERE s.token_hash=%s AND s.expires_at > now()
                 AND s.auth_version=u.auth_version""",
            (digest,),
        ).fetchone()
        if not session:
            raise IdentityError("Session is invalid or expired")
        tenant_id, user_id = str(session["tenant_id"]), str(session["user_id"])
        connection.execute("SELECT set_config('axis.tenant_id', %s, true)", (tenant_id,))
        row = connection.execute(
            """
            SELECT u.id AS user_id, u.email, u.is_active, u.email_verified_at,
                   m.tenant_id, m.role, t.name AS company_name
            FROM axis.identity_users AS u
            JOIN axis.identity_memberships AS m ON m.user_id=u.id AND m.tenant_id=%s
            JOIN axis.tenants AS t ON t.id=m.tenant_id
            WHERE u.id=%s
            """,
            (tenant_id, user_id),
        ).fetchone()
        if not row or not row["is_active"]:
            raise IdentityError("Session is invalid or expired")
        if require_verified_email and row["email_verified_at"] is None:
            raise IdentityError("Email verification is required before accessing AXIS")
        return Principal(user_id=str(row["user_id"]), email=row["email"],
                         tenant_id=str(row["tenant_id"]), company_name=row["company_name"],
                         role=row["role"])


def revoke_postgres_session(database_url: str, token: str | None, *, tenant_id: str, environment: str = "development") -> bool:
    """Revoke a single token only inside its explicit tenant."""
    if not token:
        raise IdentityError("Authentication required")
    if not tenant_id or not tenant_id.strip():
        raise IdentityError("Tenant ID is required to revoke a session")
    with identity_transaction(database_url, tenant_id=tenant_id, environment=environment) as connection:
        cursor = connection.execute(
            "DELETE FROM axis.identity_sessions WHERE token_hash=%s AND tenant_id=%s",
            (_token_hash(token), tenant_id),
        )
        return cursor.rowcount == 1


def list_postgres_sessions(database_url: str, *, principal: Principal, current_token: str, environment: str = "development") -> list[dict]:
    """List non-secret session metadata for the authenticated user and tenant."""
    if not current_token:
        raise IdentityError("Authentication required")
    with identity_transaction(database_url, tenant_id=principal.tenant_id, environment=environment) as connection:
        rows = connection.execute(
            """
            SELECT s.token_hash, s.created_at, s.expires_at
            FROM axis.identity_sessions AS s
            JOIN axis.identity_users AS u ON u.id=s.user_id
            WHERE s.user_id=%s AND s.tenant_id=%s AND s.expires_at > now()
              AND s.auth_version=u.auth_version
            ORDER BY s.created_at DESC
            """,
            (principal.user_id, principal.tenant_id),
        ).fetchall()
        current_hash = _token_hash(current_token)
        return [{"created_at": row["created_at"], "expires_at": row["expires_at"],
                 "is_current": row["token_hash"].strip() == current_hash} for row in rows]


def revoke_all_postgres_sessions(database_url: str, *, principal: Principal, environment: str = "development") -> int:
    """Revoke all sessions for this user in this tenant, and no others."""
    with identity_transaction(database_url, tenant_id=principal.tenant_id, environment=environment) as connection:
        cursor = connection.execute(
            "DELETE FROM axis.identity_sessions WHERE user_id=%s AND tenant_id=%s",
            (principal.user_id, principal.tenant_id),
        )
        return cursor.rowcount
