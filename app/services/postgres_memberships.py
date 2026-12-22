"""PostgreSQL tenant-scoped invitations and membership administration."""
from __future__ import annotations

import secrets
from datetime import UTC, datetime, timedelta
from uuid import uuid4

from app.services.identity import (
    INVITATION_HOURS,
    SESSION_HOURS,
    IdentityError,
    Principal,
    _email,
    _password_hash,
    _token_hash,
    _verify_password,
    require_permission,
)
from app.services.postgres_identity import identity_transaction
from app.services.postgres_identity_runtime import _append_audit

_ASSIGNABLE_ROLES = {"admin", "analyst", "technician", "viewer"}
_TOKEN_MAX_LENGTH = 256


def create_postgres_invitation(
    database_url: str, principal: Principal, email: str, role: str,
    *, environment: str = "development",
) -> dict:
    """Create a tenant-bound invitation and return its raw token once."""
    require_permission(principal, "members:invite")
    normalized = _email(email)
    if role not in _ASSIGNABLE_ROLES:
        raise IdentityError("Invitation role must be admin, analyst, technician or viewer")
    token = secrets.token_urlsafe(40)
    now = datetime.now(UTC)
    with identity_transaction(
        database_url, tenant_id=principal.tenant_id, environment=environment
    ) as conn:
        member = conn.execute(
            """SELECT 1 FROM axis.identity_memberships m
               JOIN axis.identity_users u ON u.id=m.user_id
               WHERE m.tenant_id=%s AND u.email=%s""",
            (principal.tenant_id, normalized),
        ).fetchone()
        if member:
            raise IdentityError("User is already a member of this company")
        conn.execute(
            """UPDATE axis.identity_invitations SET consumed_at=%s
               WHERE tenant_id=%s AND lower(email)=lower(%s) AND consumed_at IS NULL""",
            (now, principal.tenant_id, normalized),
        )
        conn.execute(
            """INSERT INTO axis.identity_invitations
               (token_hash, tenant_id, email, role, expires_at, created_by, consumed_at, created_at)
               VALUES (%s, %s, %s, %s, %s, %s, NULL, %s)""",
            (_token_hash(token), principal.tenant_id, normalized, role,
             now + timedelta(hours=INVITATION_HOURS), principal.user_id, now),
        )
        _append_audit(
            conn, tenant_id=principal.tenant_id, actor_user_id=principal.user_id,
            action="member.invited",
        )
    return {"invitation_token": token, "expires_in": INVITATION_HOURS * 3600}


def accept_postgres_invitation(
    database_url: str, invitation_token: str, tenant_id: str, password: str,
    *, mfa_code: str | None = None, mfa_encryption_key: str | None = None,
    environment: str = "development",
) -> dict:
    """Consume a tenant invitation; existing users must prove their password and MFA."""
    if not invitation_token or len(invitation_token) > _TOKEN_MAX_LENGTH:
        raise IdentityError("Invitation is invalid or expired")
    if not tenant_id or not tenant_id.strip():
        raise IdentityError("tenant_id is required to accept an invitation")
    now = datetime.now(UTC)
    with identity_transaction(database_url, tenant_id=tenant_id, environment=environment) as conn:
        invitation = conn.execute(
            """SELECT token_hash, email, role, tenant_id
               FROM axis.identity_invitations
               WHERE token_hash=%s AND tenant_id=%s
                 AND consumed_at IS NULL AND expires_at>%s
               FOR UPDATE""",
            (_token_hash(invitation_token), tenant_id, now),
        ).fetchone()
        if not invitation:
            raise IdentityError("Invitation is invalid or expired")
        user = conn.execute(
            "SELECT id, password_hash, is_active, mfa_enabled FROM axis.identity_users WHERE email=%s",
            (invitation["email"],),
        ).fetchone()
        if user:
            if not user["is_active"]:
                raise IdentityError("This account is disabled")
            if not _verify_password(password, user["password_hash"]):
                raise IdentityError("Existing account password is required to join another company")
            user_id = str(user["id"])
            if user["mfa_enabled"]:
                if not mfa_code:
                    raise IdentityError("A valid MFA authenticator or recovery code is required")
                from app.services.postgres_mfa import consume_postgres_mfa_code

                if not consume_postgres_mfa_code(
                    conn, user_id, mfa_code, mfa_encryption_key
                ):
                    raise IdentityError("A valid MFA authenticator or recovery code is required")
            elif mfa_code:
                raise IdentityError("MFA code was supplied for an account without MFA")
            conn.execute(
                """UPDATE axis.identity_users SET email_verified_at=COALESCE(email_verified_at,%s),
                   updated_at=%s WHERE id=%s""",
                (now, now, user_id),
            )
        else:
            if mfa_code:
                raise IdentityError("MFA code was supplied for an account without MFA")
            user_id = str(uuid4())
            conn.execute(
                """INSERT INTO axis.identity_users
                   (id,email,password_hash,is_active,email_verified_at,created_at,updated_at)
                   VALUES (%s,%s,%s,TRUE,%s,%s,%s)""",
                (user_id, invitation["email"], _password_hash(password), now, now, now),
            )
        conn.execute(
            """INSERT INTO axis.identity_memberships(tenant_id,user_id,role,created_at)
               VALUES (%s,%s,%s,%s)""",
            (tenant_id, user_id, invitation["role"], now),
        )
        consumed = conn.execute(
            """UPDATE axis.identity_invitations SET consumed_at=%s
               WHERE token_hash=%s AND tenant_id=%s AND consumed_at IS NULL""",
            (now, invitation["token_hash"], tenant_id),
        )
        if consumed.rowcount != 1:
            raise IdentityError("Invitation is invalid or expired")
        session_auth_version = conn.execute(
            "SELECT auth_version FROM axis.identity_users WHERE id=%s",
            (user_id,),
        ).fetchone()["auth_version"]
        session_token = secrets.token_urlsafe(48)
        conn.execute(
            """INSERT INTO axis.identity_sessions
               (token_hash,tenant_id,user_id,expires_at,created_at,auth_version)
               VALUES (%s,%s,%s,%s,%s,%s)""",
            (_token_hash(session_token), tenant_id, user_id,
             now + timedelta(hours=SESSION_HOURS), now, session_auth_version),
        )
        _append_audit(
            conn, tenant_id=tenant_id, actor_user_id=user_id, action="member.joined"
        )
        return {
            "access_token": session_token, "token_type": "bearer",
            "expires_in": SESSION_HOURS * 3600, "user_id": user_id,
            "tenant_id": tenant_id, "role": invitation["role"],
        }


def list_postgres_members(
    database_url: str, principal: Principal, *, environment: str = "development",
) -> list[dict]:
    require_permission(principal, "members:read")
    with identity_transaction(
        database_url, tenant_id=principal.tenant_id, environment=environment
    ) as conn:
        rows = conn.execute(
            """SELECT u.id AS user_id, u.email, m.role, m.created_at
               FROM axis.identity_memberships m
               JOIN axis.identity_users u ON u.id=m.user_id
               WHERE m.tenant_id=%s ORDER BY m.created_at""",
            (principal.tenant_id,),
        ).fetchall()
        return [dict(row) for row in rows]


def update_postgres_member_role(
    database_url: str, principal: Principal, user_id: str, role: str,
    *, environment: str = "development",
) -> None:
    require_permission(principal, "company:manage")
    if role not in _ASSIGNABLE_ROLES:
        raise IdentityError("Role must be admin, analyst, technician or viewer")
    with identity_transaction(
        database_url, tenant_id=principal.tenant_id, environment=environment
    ) as conn:
        target = conn.execute(
            """SELECT role FROM axis.identity_memberships
               WHERE tenant_id=%s AND user_id=%s FOR UPDATE""",
            (principal.tenant_id, user_id),
        ).fetchone()
        if not target:
            raise IdentityError("Member not found in this company")
        if target["role"] == "owner":
            raise IdentityError("Company ownership cannot be changed through this endpoint")
        conn.execute(
            """UPDATE axis.identity_memberships SET role=%s
               WHERE tenant_id=%s AND user_id=%s""",
            (role, principal.tenant_id, user_id),
        )
        _append_audit(
            conn, tenant_id=principal.tenant_id, actor_user_id=principal.user_id,
            action="member.role_updated",
        )


def revoke_postgres_member(
    database_url: str, principal: Principal, user_id: str,
    *, environment: str = "development",
) -> None:
    require_permission(principal, "members:revoke")
    if user_id == principal.user_id:
        raise IdentityError("You cannot revoke your own membership")
    with identity_transaction(
        database_url, tenant_id=principal.tenant_id, environment=environment
    ) as conn:
        target = conn.execute(
            """SELECT role FROM axis.identity_memberships
               WHERE tenant_id=%s AND user_id=%s FOR UPDATE""",
            (principal.tenant_id, user_id),
        ).fetchone()
        if not target:
            raise IdentityError("Member not found in this company")
        if target["role"] == "owner":
            raise IdentityError("Company ownership cannot be revoked through this endpoint")
        conn.execute(
            """DELETE FROM axis.identity_memberships
               WHERE tenant_id=%s AND user_id=%s""",
            (principal.tenant_id, user_id),
        )
        _append_audit(
            conn, tenant_id=principal.tenant_id, actor_user_id=principal.user_id,
            action="member.revoked",
        )
