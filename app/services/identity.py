"""Pilot multi-tenant identity, company membership and RBAC.

Opaque random bearer sessions are stored as hashes. Passwords use PBKDF2.
For production, replace this with managed OIDC, MFA, rate limits and KMS.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import sqlite3
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

PBKDF2_ITERATIONS = 600_000
SESSION_HOURS = 12
INVITATION_HOURS = 48
ROLES = {"owner", "admin", "analyst", "technician", "viewer"}
ROLE_PERMISSIONS = {
    "owner": {"company:read", "company:manage", "members:read", "members:invite", "members:revoke", "battery:read", "battery:analyse", "audit:read"},
    "admin": {"company:read", "company:manage", "members:read", "members:invite", "members:revoke", "battery:read", "battery:analyse", "audit:read"},
    "analyst": {"company:read", "members:read", "battery:read", "battery:analyse"},
    "technician": {"company:read", "battery:read", "battery:analyse"},
    "viewer": {"company:read", "battery:read"},
}


class IdentityError(ValueError):
    """Expected identity, membership or authorization failure."""


@dataclass(frozen=True)
class Principal:
    user_id: str
    email: str
    tenant_id: str
    company_name: str
    role: str


def _now() -> datetime:
    return datetime.now(UTC)


def _connect(path: str | Path) -> sqlite3.Connection:
    db = Path(path)
    db.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS tenants (
            id TEXT PRIMARY KEY, name TEXT NOT NULL, created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS users (
            id TEXT PRIMARY KEY, email TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL, created_at TEXT NOT NULL,
            is_active INTEGER NOT NULL DEFAULT 1
        );
        CREATE TABLE IF NOT EXISTS memberships (
            tenant_id TEXT NOT NULL REFERENCES tenants(id),
            user_id TEXT NOT NULL REFERENCES users(id),
            role TEXT NOT NULL, created_at TEXT NOT NULL,
            PRIMARY KEY (tenant_id, user_id)
        );
        CREATE TABLE IF NOT EXISTS sessions (
            token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id),
            tenant_id TEXT REFERENCES tenants(id),
            expires_at TEXT NOT NULL, created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS invitations (
            token_hash TEXT PRIMARY KEY, tenant_id TEXT NOT NULL REFERENCES tenants(id),
            email TEXT NOT NULL, role TEXT NOT NULL, expires_at TEXT NOT NULL,
            created_by TEXT NOT NULL REFERENCES users(id), created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS platform_roles (
            user_id TEXT NOT NULL REFERENCES users(id),
            role TEXT NOT NULL CHECK (role IN ('dataset_rights_reviewer','platform_security_admin')),
            granted_by TEXT NOT NULL,
            granted_at TEXT NOT NULL,
            PRIMARY KEY (user_id, role)
        );
        CREATE TABLE IF NOT EXISTS identity_audit (
            sequence INTEGER PRIMARY KEY AUTOINCREMENT,
            event_id TEXT NOT NULL UNIQUE,
            tenant_id TEXT NOT NULL REFERENCES tenants(id),
            actor_user_id TEXT NOT NULL,
            action TEXT NOT NULL,
            subject_user_id TEXT,
            metadata_json TEXT NOT NULL,
            occurred_at TEXT NOT NULL
        );
        CREATE TRIGGER IF NOT EXISTS identity_audit_no_update
        BEFORE UPDATE ON identity_audit BEGIN
            SELECT RAISE(ABORT, 'identity audit events are append-only');
        END;
        CREATE TRIGGER IF NOT EXISTS identity_audit_no_delete
        BEFORE DELETE ON identity_audit BEGIN
            SELECT RAISE(ABORT, 'identity audit events are append-only');
        END;
    """)
    session_columns = {
        row["name"] for row in conn.execute("PRAGMA table_info(sessions)").fetchall()
    }
    if "tenant_id" not in session_columns:
        conn.execute("ALTER TABLE sessions ADD COLUMN tenant_id TEXT REFERENCES tenants(id)")
    user_columns = {row["name"] for row in conn.execute("PRAGMA table_info(users)").fetchall()}
    for column, definition in (
        ("email_verified", "INTEGER NOT NULL DEFAULT 0"),
        ("mfa_secret", "TEXT"),
        ("mfa_pending_secret", "TEXT"),
        ("mfa_enabled", "INTEGER NOT NULL DEFAULT 0"),
        ("mfa_recovery_hashes", "TEXT NOT NULL DEFAULT '[]'"),
        ("mfa_last_counter", "INTEGER NOT NULL DEFAULT -1"),
    ):
        if column not in user_columns:
            conn.execute(f"ALTER TABLE users ADD COLUMN {column} {definition}")
    return conn


def _audit(
    conn: sqlite3.Connection,
    tenant_id: str,
    actor_user_id: str,
    action: str,
    *,
    subject_user_id: str | None = None,
    metadata: dict | None = None,
) -> None:
    conn.execute(
        """INSERT INTO identity_audit
           (event_id,tenant_id,actor_user_id,action,subject_user_id,metadata_json,occurred_at)
           VALUES (?,?,?,?,?,?,?)""",
        (
            str(uuid4()), tenant_id, actor_user_id, action, subject_user_id,
            json.dumps(metadata or {}, sort_keys=True, separators=(",", ":")),
            _now().isoformat(),
        ),
    )


def _email(value: str) -> str:
    normalized = value.strip().lower()
    if len(normalized) > 254 or normalized.count("@") != 1 or " " in normalized:
        raise IdentityError("A valid email address is required")
    local, domain = normalized.split("@")
    if not local or "." not in domain or domain.startswith(".") or domain.endswith("."):
        raise IdentityError("A valid email address is required")
    return normalized


def _password_hash(password: str, salt: bytes | None = None) -> str:
    if len(password) < 12 or len(password) > 256:
        raise IdentityError("Password must be between 12 and 256 characters")
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, PBKDF2_ITERATIONS)
    return f"pbkdf2_sha256${PBKDF2_ITERATIONS}${salt.hex()}${digest.hex()}"


def _verify_password(password: str, encoded: str) -> bool:
    try:
        algorithm, iterations, salt_hex, expected = encoded.split("$")
        if algorithm != "pbkdf2_sha256" or int(iterations) != PBKDF2_ITERATIONS:
            return False
        actual = hashlib.pbkdf2_hmac(
            "sha256", password.encode(), bytes.fromhex(salt_hex), int(iterations)
        ).hex()
        return hmac.compare_digest(actual, expected)
    except (ValueError, TypeError):
        return False


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _new_session(conn: sqlite3.Connection, user_id: str, tenant_id: str) -> str:
    token = secrets.token_urlsafe(48)
    conn.execute(
        "INSERT INTO sessions (token_hash,user_id,tenant_id,expires_at,created_at) VALUES (?,?,?,?,?)",
        (_token_hash(token), user_id, tenant_id,
         (_now() + timedelta(hours=SESSION_HOURS)).isoformat(), _now().isoformat()),
    )
    return token


def register_company(path: str | Path, company_name: str, email: str, password: str) -> dict:
    name = company_name.strip()
    if not name or len(name) > 200:
        raise IdentityError("Company name is required (maximum 200 characters)")
    email = _email(email)
    encoded = _password_hash(password)
    tenant_id, user_id = str(uuid4()), str(uuid4())
    conn = _connect(path)
    try:
        conn.execute("BEGIN IMMEDIATE")
        if conn.execute("SELECT 1 FROM users WHERE email=?", (email,)).fetchone():
            raise IdentityError("An account with this email already exists")
        now = _now().isoformat()
        conn.execute("INSERT INTO tenants VALUES (?, ?, ?)", (tenant_id, name, now))
        conn.execute(
            "INSERT INTO users (id,email,password_hash,created_at,is_active) VALUES (?,?,?,?,1)",
            (user_id, email, encoded, now),
        )
        conn.execute("INSERT INTO memberships VALUES (?, ?, 'owner', ?)", (tenant_id, user_id, now))
        token = _new_session(conn, user_id, tenant_id)
        _audit(conn, tenant_id, user_id, "company.registered", subject_user_id=user_id)
        conn.commit()
        return {"access_token": token, "token_type": "bearer", "expires_in": SESSION_HOURS * 3600,
                "user_id": user_id, "tenant_id": tenant_id, "company_name": name, "role": "owner"}
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def login(
    path: str | Path, email: str, password: str,
    tenant_id: str | None = None, mfa_code: str | None = None,
    require_verified_email: bool = False,
) -> dict:
    email = _email(email)
    conn = _connect(path)
    try:
        conn.execute("BEGIN IMMEDIATE")
        user = conn.execute("SELECT * FROM users WHERE email=? AND is_active=1", (email,)).fetchone()
        if not user or not _verify_password(password, user["password_hash"]):
            raise IdentityError("Invalid email or password")
        if require_verified_email and not user["email_verified"]:
            raise IdentityError("Email verification is required before signing in")
        if user["mfa_enabled"]:
            from app.services.mfa import consume_mfa_code

            if not mfa_code or not consume_mfa_code(conn, user["id"], mfa_code):
                raise IdentityError("A valid MFA authenticator or recovery code is required")
        memberships = conn.execute(
            """SELECT m.tenant_id,m.role,t.name FROM memberships m
               JOIN tenants t ON t.id=m.tenant_id WHERE m.user_id=? ORDER BY t.name""",
            (user["id"],),
        ).fetchall()
        if not memberships:
            raise IdentityError("Account has no active company membership")
        if tenant_id is None and len(memberships) > 1:
            raise IdentityError("tenant_id is required because this user belongs to multiple companies")
        selected = next(
            (item for item in memberships if tenant_id is None or item["tenant_id"] == tenant_id),
            None,
        )
        if selected is None:
            raise IdentityError("User is not a member of the requested company")
        token = _new_session(conn, user["id"], selected["tenant_id"])
        _audit(conn, selected["tenant_id"], user["id"], "user.login")
        conn.commit()
        return {"access_token": token, "token_type": "bearer", "expires_in": SESSION_HOURS * 3600,
                "user_id": user["id"], "tenant_id": selected["tenant_id"],
                "company_name": selected["name"], "role": selected["role"]}
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def authenticate(
    path: str | Path, token: str | None, *, require_verified_email: bool = False
) -> Principal:
    if not token:
        raise IdentityError("Authentication required")
    conn = _connect(path)
    try:
        row = conn.execute(
            """SELECT u.id user_id,u.email,m.tenant_id,t.name company_name,m.role,u.email_verified
               FROM sessions s JOIN users u ON u.id=s.user_id
               JOIN memberships m ON m.user_id=u.id AND m.tenant_id=s.tenant_id
               JOIN tenants t ON t.id=m.tenant_id
               WHERE s.token_hash=? AND s.expires_at>? AND u.is_active=1
               LIMIT 1""",
            (_token_hash(token), _now().isoformat()),
        ).fetchone()
        if not row:
            raise IdentityError("Session is invalid or expired")
        if require_verified_email and not row["email_verified"]:
            raise IdentityError("Email verification is required before accessing AXIS")
        return Principal(**{key: row[key] for key in ("user_id", "email", "tenant_id", "company_name", "role")})
    finally:
        conn.close()


def require_permission(principal: Principal, permission: str) -> None:
    if permission not in ROLE_PERMISSIONS.get(principal.role, set()):
        raise IdentityError("Insufficient permissions")


def invite_member(path: str | Path, principal: Principal, email: str, role: str) -> str:
    require_permission(principal, "members:invite")
    email = _email(email)
    if role not in ROLES - {"owner"}:
        raise IdentityError("Invitation role must be admin, analyst, technician or viewer")
    token = secrets.token_urlsafe(40)
    conn = _connect(path)
    try:
        now = _now()
        conn.execute(
            "INSERT INTO invitations VALUES (?, ?, ?, ?, ?, ?, ?)",
            (_token_hash(token), principal.tenant_id, email, role,
             (now + timedelta(hours=INVITATION_HOURS)).isoformat(),
             principal.user_id, now.isoformat()),
        )
        _audit(conn, principal.tenant_id, principal.user_id, "member.invited", metadata={"role": role})
        conn.commit()
        return token
    except sqlite3.IntegrityError as exc:
        raise IdentityError("Unable to create invitation") from exc
    finally:
        conn.close()


def accept_invitation(path: str | Path, invitation_token: str, password: str) -> dict:
    if not invitation_token:
        raise IdentityError("Invitation token is required")
    conn = _connect(path)
    try:
        conn.execute("BEGIN IMMEDIATE")
        invitation = conn.execute(
            "SELECT * FROM invitations WHERE token_hash=? AND expires_at>?",
            (_token_hash(invitation_token), _now().isoformat()),
        ).fetchone()
        if not invitation:
            raise IdentityError("Invitation is invalid or expired")
        encoded = _password_hash(password)
        user = conn.execute("SELECT * FROM users WHERE email=?", (invitation["email"],)).fetchone()
        now = _now().isoformat()
        if user:
            if not user["is_active"]:
                raise IdentityError("This account is disabled")
            if not _verify_password(password, user["password_hash"]):
                raise IdentityError("Existing account password is required to join another company")
            user_id = user["id"]
        else:
            user_id = str(uuid4())
            conn.execute(
                "INSERT INTO users (id,email,password_hash,created_at,is_active) VALUES (?,?,?,?,1)",
                (user_id, invitation["email"], encoded, now),
            )
        conn.execute("INSERT INTO memberships VALUES (?, ?, ?, ?)",
                     (invitation["tenant_id"], user_id, invitation["role"], now))
        conn.execute("DELETE FROM invitations WHERE token_hash=?", (_token_hash(invitation_token),))
        token = _new_session(conn, user_id, invitation["tenant_id"])
        _audit(
            conn, invitation["tenant_id"], user_id, "member.joined",
            subject_user_id=user_id, metadata={"role": invitation["role"]},
        )
        conn.commit()
        return {"access_token": token, "token_type": "bearer", "expires_in": SESSION_HOURS * 3600,
                "user_id": user_id, "tenant_id": invitation["tenant_id"], "role": invitation["role"]}
    except sqlite3.IntegrityError as exc:
        conn.rollback()
        raise IdentityError("User is already a member of this company") from exc
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def list_members(path: str | Path, principal: Principal) -> list[dict]:
    require_permission(principal, "members:read")
    conn = _connect(path)
    try:
        rows = conn.execute(
            """SELECT u.id user_id,u.email,m.role,m.created_at
               FROM memberships m JOIN users u ON u.id=m.user_id
               WHERE m.tenant_id=? ORDER BY m.created_at""",
            (principal.tenant_id,),
        ).fetchall()
        return [dict(row) for row in rows]
    finally:
        conn.close()


def revoke_member(path: str | Path, principal: Principal, user_id: str) -> None:
    require_permission(principal, "members:revoke")
    if user_id == principal.user_id:
        raise IdentityError("You cannot revoke your own membership")
    conn = _connect(path)
    try:
        conn.execute("BEGIN IMMEDIATE")
        target = conn.execute(
            "SELECT role FROM memberships WHERE tenant_id=? AND user_id=?",
            (principal.tenant_id, user_id),
        ).fetchone()
        if not target:
            raise IdentityError("Member not found in this company")
        if target["role"] == "owner":
            raise IdentityError("Company ownership cannot be revoked through this endpoint")
        conn.execute("DELETE FROM memberships WHERE tenant_id=? AND user_id=?",
                     (principal.tenant_id, user_id))
        _audit(
            conn, principal.tenant_id, principal.user_id, "member.revoked",
            subject_user_id=user_id,
        )
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()



def list_audit_events(path: str | Path, principal: Principal, limit: int = 100) -> list[dict]:
    require_permission(principal, "audit:read")
    if limit < 1 or limit > 500:
        raise IdentityError("Audit page size must be between 1 and 500")
    conn = _connect(path)
    try:
        rows = conn.execute(
            """SELECT sequence,event_id,actor_user_id,action,subject_user_id,
                      metadata_json,occurred_at
               FROM identity_audit WHERE tenant_id=?
               ORDER BY sequence DESC LIMIT ?""",
            (principal.tenant_id, limit),
        ).fetchall()
        return [
            {
                **{key: row[key] for key in (
                    "sequence", "event_id", "actor_user_id", "action",
                    "subject_user_id", "occurred_at",
                )},
                "metadata": json.loads(row["metadata_json"]),
            }
            for row in rows
        ]
    finally:
        conn.close()



def has_platform_role(path: str | Path, user_id: str, role: str) -> bool:
    if role not in {"dataset_rights_reviewer", "platform_security_admin"}:
        return False
    conn = _connect(path)
    try:
        return conn.execute(
            "SELECT 1 FROM platform_roles WHERE user_id=? AND role=?",
            (user_id, role),
        ).fetchone() is not None
    finally:
        conn.close()
