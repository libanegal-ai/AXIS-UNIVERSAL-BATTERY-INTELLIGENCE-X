"""Session inventory and bulk revocation for AXIS opaque bearer sessions."""
from __future__ import annotations

import hashlib
import sqlite3
from pathlib import Path


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def revoke_session(database_path: str | Path, token: str) -> bool:
    """Revoke one opaque bearer session without storing or logging its raw token."""
    if not token or len(token) > 512:
        return False
    connection = sqlite3.connect(database_path, timeout=10)
    try:
        cursor = connection.execute(
            "DELETE FROM sessions WHERE token_hash = ?", (_token_hash(token),)
        )
        connection.commit()
        return cursor.rowcount == 1
    finally:
        connection.close()


def list_sessions(
    database_path: str | Path,
    *,
    user_id: str,
    tenant_id: str,
    current_token: str,
) -> list[dict]:
    """List session metadata for one authenticated user in one tenant."""
    connection = sqlite3.connect(database_path, timeout=10)
    connection.row_factory = sqlite3.Row
    try:
        rows = connection.execute(
            """SELECT created_at, expires_at, token_hash
               FROM sessions
               WHERE user_id=? AND tenant_id=? AND expires_at>?
               ORDER BY created_at DESC""",
            (user_id, tenant_id, __import__("datetime").datetime.now(
                __import__("datetime").UTC
            ).isoformat()),
        ).fetchall()
        current_hash = _token_hash(current_token)
        return [
            {
                "created_at": row["created_at"],
                "expires_at": row["expires_at"],
                "is_current": row["token_hash"] == current_hash,
            }
            for row in rows
        ]
    finally:
        connection.close()


def revoke_all_sessions(
    database_path: str | Path, *, user_id: str, tenant_id: str
) -> int:
    """Revoke every session for this user within the authenticated tenant."""
    connection = sqlite3.connect(database_path, timeout=10)
    try:
        cursor = connection.execute(
            "DELETE FROM sessions WHERE user_id=? AND tenant_id=?",
            (user_id, tenant_id),
        )
        connection.commit()
        return cursor.rowcount
    finally:
        connection.close()
