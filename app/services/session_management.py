"""Explicit revocation for opaque identity bearer sessions."""
from __future__ import annotations

import hashlib
import sqlite3
from pathlib import Path


def revoke_session(database_path: str | Path, token: str) -> bool:
    """Delete the hashed bearer session; return False when it was already absent."""
    if not token or len(token) > 512:
        return False
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    connection = sqlite3.connect(database_path, timeout=10)
    try:
        cursor = connection.execute(
            "DELETE FROM sessions WHERE token_hash = ?", (token_hash,)
        )
        connection.commit()
        return cursor.rowcount == 1
    finally:
        connection.close()
