"""Authenticated dataset-rights administration and tamper-evident audit log.

This is a single-admin-token pilot control, not a full identity provider.
Use a unique high-entropy token and signing key from a secret manager.
The SQLite event log is append-only at the application/database-trigger level;
production deployments still need managed durable storage, backups and external
log replication.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

from app.services.dataset_licensing import (
    DatasetRightsReview,
    RightsStatus,
    sign_rights_review,
)

MIN_KEY_BYTES = 32


class AdminTrustError(RuntimeError):
    """Raised when the administrative trust operation cannot be completed."""


def authenticate_admin(provided_token: str | None, configured_token: str | None) -> bool:
    """Constant-time comparison; no configured token means closed access."""
    if not provided_token or not configured_token:
        return False
    return hmac.compare_digest(provided_token.encode(), configured_token.encode())


def _connect(database_path: str | Path) -> sqlite3.Connection:
    path = Path(database_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(path, timeout=10, isolation_level=None)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA journal_mode=WAL")
    connection.execute("PRAGMA foreign_keys=ON")
    connection.executescript(
        """
        CREATE TABLE IF NOT EXISTS trust_events (
            sequence INTEGER PRIMARY KEY AUTOINCREMENT,
            event_id TEXT NOT NULL UNIQUE,
            event_type TEXT NOT NULL,
            actor_id TEXT NOT NULL,
            occurred_at TEXT NOT NULL,
            payload_json TEXT NOT NULL,
            previous_hash TEXT NOT NULL,
            event_hash TEXT NOT NULL UNIQUE
        );
        CREATE TRIGGER IF NOT EXISTS trust_events_no_update
        BEFORE UPDATE ON trust_events BEGIN
            SELECT RAISE(ABORT, 'trust events are append-only');
        END;
        CREATE TRIGGER IF NOT EXISTS trust_events_no_delete
        BEFORE DELETE ON trust_events BEGIN
            SELECT RAISE(ABORT, 'trust events are append-only');
        END;
        """
    )
    return connection


def _event_digest(
    key: bytes, event_id: str, event_type: str, actor_id: str,
    occurred_at: str, payload_json: str, previous_hash: str,
) -> str:
    canonical = json.dumps(
        {
            "event_id": event_id,
            "event_type": event_type,
            "actor_id": actor_id,
            "occurred_at": occurred_at,
            "payload_json": payload_json,
            "previous_hash": previous_hash,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode()
    return hmac.new(key, canonical, hashlib.sha256).hexdigest()


def append_trust_event(
    database_path: str | Path,
    signing_key: bytes,
    *,
    event_type: str,
    actor_id: str,
    payload: dict[str, Any],
) -> dict[str, Any]:
    if len(signing_key) < MIN_KEY_BYTES:
        raise AdminTrustError("Trust signing key must contain at least 32 bytes")
    if not actor_id.strip():
        raise AdminTrustError("Authenticated actor identity is required")
    payload_json = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    occurred_at = datetime.now(UTC).isoformat()
    event_id = str(uuid4())
    connection = _connect(database_path)
    try:
        connection.execute("BEGIN IMMEDIATE")
        previous = connection.execute(
            "SELECT event_hash FROM trust_events ORDER BY sequence DESC LIMIT 1"
        ).fetchone()
        previous_hash = previous["event_hash"] if previous else "GENESIS"
        digest = _event_digest(
            signing_key, event_id, event_type, actor_id,
            occurred_at, payload_json, previous_hash,
        )
        cursor = connection.execute(
            """INSERT INTO trust_events
            (event_id,event_type,actor_id,occurred_at,payload_json,previous_hash,event_hash)
            VALUES (?,?,?,?,?,?,?)""",
            (event_id,event_type,actor_id,occurred_at,payload_json,previous_hash,digest),
        )
        sequence = cursor.lastrowid
        connection.execute("COMMIT")
        return {
            "sequence": sequence, "event_id": event_id, "event_type": event_type,
            "actor_id": actor_id, "occurred_at": occurred_at,
            "previous_hash": previous_hash, "event_hash": digest,
        }
    except Exception:
        if connection.in_transaction:
            connection.execute("ROLLBACK")
        raise
    finally:
        connection.close()


def verify_trust_chain(database_path: str | Path, signing_key: bytes) -> dict[str, Any]:
    if len(signing_key) < MIN_KEY_BYTES:
        raise AdminTrustError("Trust signing key must contain at least 32 bytes")
    connection = _connect(database_path)
    try:
        rows = connection.execute("SELECT * FROM trust_events ORDER BY sequence").fetchall()
        previous_hash = "GENESIS"
        for row in rows:
            if row["previous_hash"] != previous_hash:
                return {"valid": False, "checked_events": row["sequence"], "reason": "previous_hash_mismatch"}
            expected = _event_digest(
                signing_key, row["event_id"], row["event_type"], row["actor_id"],
                row["occurred_at"], row["payload_json"], previous_hash,
            )
            if not hmac.compare_digest(expected, row["event_hash"]):
                return {"valid": False, "checked_events": row["sequence"], "reason": "event_hash_mismatch"}
            previous_hash = row["event_hash"]
        return {"valid": True, "checked_events": len(rows), "head_hash": previous_hash}
    finally:
        connection.close()


def issue_dataset_approval(
    database_path: str | Path,
    signing_key: bytes,
    *,
    actor_id: str,
    review: DatasetRightsReview,
) -> DatasetRightsReview:
    """Sign and audit an admin-attested review; does not itself grant legal rights."""
    if review.status is not RightsStatus.COMMERCIAL_APPROVED:
        raise AdminTrustError("Only explicitly approved commercial reviews can be signed")
    if not review.source_sha256 or len(review.source_sha256) != 64:
        raise AdminTrustError("A SHA-256 digest of the exact source file is required")
    signed = sign_rights_review(review, signing_key)
    append_trust_event(
        database_path, signing_key, event_type="DATASET_RIGHTS_APPROVED",
        actor_id=actor_id,
        payload={
            "dataset_title": signed.dataset_title,
            "source_url": signed.source_url,
            "dataset_version": signed.dataset_version,
            "file_names": sorted(signed.file_names),
            "licence_id": signed.licence_id,
            "source_sha256": signed.source_sha256.lower(),
            "approval_signature": signed.approval_signature,
        },
    )
    return signed


def revoke_dataset_approval(
    database_path: str | Path,
    signing_key: bytes,
    *,
    actor_id: str,
    approval_signature: str,
    reason: str,
) -> dict[str, Any]:
    if len(approval_signature) != 64 or not reason.strip():
        raise AdminTrustError("A valid approval signature and revocation reason are required")
    return append_trust_event(
        database_path, signing_key, event_type="DATASET_RIGHTS_REVOKED",
        actor_id=actor_id,
        payload={"approval_signature": approval_signature, "reason": reason.strip()},
    )


def assert_approval_active(
    database_path: str | Path,
    signing_key: bytes,
    approval_signature: str,
) -> None:
    """Fail closed unless this exact approval is active in the verified audit log."""
    verification = verify_trust_chain(database_path, signing_key)
    if not verification["valid"]:
        raise AdminTrustError("Rights audit chain is invalid; dataset use denied")
    connection = _connect(database_path)
    try:
        rows = connection.execute(
            "SELECT event_type, payload_json FROM trust_events ORDER BY sequence"
        ).fetchall()
    finally:
        connection.close()

    active = False
    for row in rows:
        payload = json.loads(row["payload_json"])
        if payload.get("approval_signature") != approval_signature:
            continue
        if row["event_type"] == "DATASET_RIGHTS_APPROVED":
            active = True
        elif row["event_type"] == "DATASET_RIGHTS_REVOKED":
            active = False
    if not active:
        raise AdminTrustError("Dataset approval is absent or revoked; commercial use denied")
