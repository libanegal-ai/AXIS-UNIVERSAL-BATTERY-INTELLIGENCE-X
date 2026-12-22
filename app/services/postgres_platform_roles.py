"""Global platform-role governance, separate from tenant memberships.

These primitives are for an isolated identity control-plane workload only.
They are not wired to FastAPI routes and must not be exposed through tenant
administration endpoints. platform_security_admin bootstrap/revocation is
intentionally an out-of-band break-glass operation.
"""
from __future__ import annotations

from datetime import UTC, datetime
from uuid import uuid4

from app.services.identity import IdentityError
from app.services.postgres_identity import identity_transaction

_PLATFORM_ROLES = {"dataset_rights_reviewer", "platform_security_admin"}
_API_MANAGED_ROLES = {"dataset_rights_reviewer"}


def _has_role(connection, user_id: str, role: str) -> bool:
    row = connection.execute(
        """SELECT 1 FROM axis.identity_platform_roles
           WHERE user_id=%s AND role=%s AND revoked_at IS NULL FOR SHARE""",
        (user_id, role),
    ).fetchone()
    return row is not None


def has_postgres_platform_role(
    database_url: str, user_id: str, role: str,
    *, environment: str = "development",
) -> bool:
    """Return whether a user holds an active global platform role."""
    if role not in _PLATFORM_ROLES:
        return False
    with identity_transaction(database_url, environment=environment) as conn:
        return _has_role(conn, user_id, role)


def require_postgres_platform_role(
    database_url: str, user_id: str, role: str,
    *, environment: str = "development",
) -> None:
    if role not in _PLATFORM_ROLES or not has_postgres_platform_role(
        database_url, user_id, role, environment=environment
    ):
        raise IdentityError("Platform permission required")


def grant_postgres_platform_role(
    database_url: str, actor_user_id: str, subject_user_id: str, role: str,
    *, environment: str = "development",
) -> None:
    """Grant the reviewer role; security-admin bootstrap remains out-of-band."""
    if role not in _API_MANAGED_ROLES:
        raise IdentityError(
            "Only dataset_rights_reviewer can be granted through this workflow"
        )
    if actor_user_id == subject_user_id:
        raise IdentityError("Platform role self-grant is prohibited")

    now = datetime.now(UTC)
    with identity_transaction(database_url, environment=environment) as conn:
        if not _has_role(conn, actor_user_id, "platform_security_admin"):
            raise IdentityError("Platform security administrator permission required")
        subject = conn.execute(
            "SELECT id, is_active FROM axis.identity_users WHERE id=%s",
            (subject_user_id,),
        ).fetchone()
        if not subject or not subject["is_active"]:
            raise IdentityError("Active platform user not found")

        current = conn.execute(
            """SELECT revoked_at FROM axis.identity_platform_roles
               WHERE user_id=%s AND role=%s FOR UPDATE""",
            (subject_user_id, role),
        ).fetchone()
        if current and current["revoked_at"] is None:
            raise IdentityError("User already holds this platform role")

        if current:
            conn.execute(
                """UPDATE axis.identity_platform_roles
                   SET granted_by=%s, granted_at=%s, revoked_at=NULL, revoked_by=NULL
                   WHERE user_id=%s AND role=%s""",
                (actor_user_id, now, subject_user_id, role),
            )
        else:
            conn.execute(
                """INSERT INTO axis.identity_platform_roles
                   (user_id, role, granted_by, granted_at)
                   VALUES (%s, %s, %s, %s)""",
                (subject_user_id, role, actor_user_id, now),
            )
        conn.execute(
            """INSERT INTO axis.identity_platform_audit_events
               (event_id, actor_user_id, subject_user_id, role, action, occurred_at, metadata)
               VALUES (%s, %s, %s, %s, %s, %s, %s::jsonb)""",
            (str(uuid4()), actor_user_id, subject_user_id, role,
             "platform_role.granted", now, "{}"),
        )


def revoke_postgres_platform_role(
    database_url: str, actor_user_id: str, subject_user_id: str, role: str,
    *, environment: str = "development",
) -> None:
    """Revoke reviewer access; security-admin changes remain break-glass only."""
    if role not in _API_MANAGED_ROLES:
        raise IdentityError(
            "Only dataset_rights_reviewer can be revoked through this workflow"
        )
    if actor_user_id == subject_user_id:
        raise IdentityError("Platform role self-revocation is prohibited")

    now = datetime.now(UTC)
    with identity_transaction(database_url, environment=environment) as conn:
        if not _has_role(conn, actor_user_id, "platform_security_admin"):
            raise IdentityError("Platform security administrator permission required")
        current = conn.execute(
            """SELECT revoked_at FROM axis.identity_platform_roles
               WHERE user_id=%s AND role=%s FOR UPDATE""",
            (subject_user_id, role),
        ).fetchone()
        if not current or current["revoked_at"] is not None:
            raise IdentityError("Active platform role assignment not found")
        conn.execute(
            """UPDATE axis.identity_platform_roles
               SET revoked_at=%s, revoked_by=%s
               WHERE user_id=%s AND role=%s""",
            (now, actor_user_id, subject_user_id, role),
        )
        conn.execute(
            """INSERT INTO axis.identity_platform_audit_events
               (event_id, actor_user_id, subject_user_id, role, action, occurred_at, metadata)
               VALUES (%s, %s, %s, %s, %s, %s, %s::jsonb)""",
            (str(uuid4()), actor_user_id, subject_user_id, role,
             "platform_role.revoked", now, "{}"),
        )
