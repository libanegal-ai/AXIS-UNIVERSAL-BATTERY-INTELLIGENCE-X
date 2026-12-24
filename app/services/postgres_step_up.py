"""Action-bound PostgreSQL step-up challenges for sensitive MFA operations."""
from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import time
from datetime import UTC, datetime, timedelta

from cryptography.exceptions import InvalidTag

from app.services.identity import IdentityError, Principal, _token_hash, _verify_password
from app.services.mfa import _decrypt, _totp
from app.services.postgres_identity import identity_transaction
from app.services.postgres_identity_runtime import _append_audit

_ALLOWED_ACTIONS = {"mfa.enrol", "mfa.confirm", "mfa.disable", "mfa.recovery.regenerate"}
_CHALLENGE_TTL = timedelta(minutes=5)


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _mfa_state_hash(row) -> str:
    state = {
        "enabled": bool(row["mfa_enabled"]),
        "secret": row["mfa_secret_ciphertext"],
        "pending": row["mfa_pending_secret_ciphertext"],
        "recovery": row["mfa_recovery_hashes"],
        "counter": int(row["mfa_last_counter"]),
    }
    encoded = json.dumps(state, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(encoded).hexdigest()


def issue_postgres_step_up_challenge(
    database_url: str,
    *,
    principal: Principal,
    session_token: str,
    password: str,
    action: str,
    mfa_code: str | None,
    encryption_key: str | None,
    environment: str = "development",
) -> dict:
    """Verify fresh credentials and issue a five-minute, action-bound challenge.

    A TOTP counter or recovery-code digest is recorded as a proof reference and
    consumed only when the protected operation consumes the challenge. This
    keeps second-factor consumption atomic with the protected database change.
    """
    if action not in _ALLOWED_ACTIONS:
        raise IdentityError("Unsupported step-up action")
    if not session_token:
        raise IdentityError("Authentication required")

    session_hash = _token_hash(session_token)
    with identity_transaction(
        database_url, tenant_id=principal.tenant_id, environment=environment
    ) as connection:
        row = connection.execute(
            """
            SELECT u.id, u.password_hash, u.is_active, u.mfa_enabled,
                   u.mfa_secret_ciphertext, u.mfa_pending_secret_ciphertext,
                   u.mfa_recovery_hashes, u.mfa_last_counter
            FROM axis.identity_users AS u
            JOIN axis.identity_sessions AS s ON s.user_id=u.id
            WHERE u.id=%s AND s.tenant_id=%s AND s.token_hash=%s
              AND s.expires_at>now() AND s.auth_version=u.auth_version
            FOR UPDATE OF u
            """,
            (principal.user_id, principal.tenant_id, session_hash),
        ).fetchone()
        if not row or not row["is_active"]:
            raise IdentityError("Session is invalid or expired")
        if not _verify_password(password, row["password_hash"]):
            raise IdentityError("Current password is invalid")

        factor_kind = None
        factor_value = None
        if action in {"mfa.disable", "mfa.recovery.regenerate"} and not row["mfa_enabled"]:
            raise IdentityError("MFA is not enabled for this account")
        if row["mfa_enabled"]:
            if not mfa_code or len(mfa_code) > 128:
                raise IdentityError("A valid existing MFA factor is required")
            if len(mfa_code) == 6 and mfa_code.isdigit():
                if not row["mfa_secret_ciphertext"] or not encryption_key:
                    raise IdentityError("MFA verification is unavailable")
                try:
                    secret = _decrypt(row["mfa_secret_ciphertext"], encryption_key)
                except (InvalidTag, ValueError, TypeError) as exc:
                    raise IdentityError("MFA verification is unavailable") from exc
                current = int(time.time() // 30)
                last = int(row["mfa_last_counter"])
                matched = next(
                    (
                        counter for counter in (current - 1, current, current + 1)
                        if counter > last
                        and hmac.compare_digest(_totp(secret, counter * 30), mfa_code)
                    ),
                    None,
                )
                if matched is None:
                    raise IdentityError("A fresh valid MFA factor is required")
                factor_kind, factor_value = "totp", str(matched)
            else:
                hashes = row["mfa_recovery_hashes"]
                if isinstance(hashes, str):
                    try:
                        hashes = json.loads(hashes)
                    except json.JSONDecodeError:
                        hashes = []
                candidate = _digest(mfa_code.strip().upper())
                matched_hash = next(
                    (
                        item for item in hashes
                        if isinstance(item, str) and hmac.compare_digest(item, candidate)
                    ),
                    None,
                ) if isinstance(hashes, list) else None
                if matched_hash is None:
                    raise IdentityError("A fresh valid MFA factor is required")
                factor_kind, factor_value = "recovery", matched_hash
        elif mfa_code:
            raise IdentityError("MFA factor supplied for an account without MFA")

        raw_challenge = secrets.token_urlsafe(32)
        now = datetime.now(UTC)
        connection.execute(
            """
            UPDATE axis.identity_step_up_challenges
            SET consumed_at=%s
            WHERE tenant_id=%s AND user_id=%s AND session_hash=%s
              AND action=%s AND consumed_at IS NULL
            """,
            (now, principal.tenant_id, principal.user_id, session_hash, action),
        )
        connection.execute(
            """
            INSERT INTO axis.identity_step_up_challenges
                (challenge_hash, tenant_id, user_id, session_hash, action,
                 factor_kind, factor_value, mfa_state_hash, expires_at, created_at)
            VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
            """,
            (
                _digest(raw_challenge), principal.tenant_id, principal.user_id,
                session_hash, action, factor_kind, factor_value,
                _mfa_state_hash(row), now + _CHALLENGE_TTL, now,
            ),
        )
        _append_audit(
            connection, tenant_id=principal.tenant_id,
            actor_user_id=principal.user_id, action=f"identity.{action.replace(chr(46), chr(95))}_step_up_issued",
        )
    return {
        "challenge": raw_challenge,
        "action": action,
        "expires_in": int(_CHALLENGE_TTL.total_seconds()),
    }


def consume_postgres_step_up_challenge(
    connection,
    *,
    principal: Principal,
    session_token: str,
    challenge: str,
    action: str,
) -> None:
    """Consume one challenge and its second-factor proof in the caller transaction."""
    if action not in _ALLOWED_ACTIONS or not challenge or len(challenge) > 256:
        raise IdentityError("Step-up challenge is invalid or expired")
    session_hash = _token_hash(session_token)
    # Keep lock ordering consistent with challenge issuance: global user first,
    # then session, then challenge. This avoids a user/challenge lock inversion.
    user = connection.execute(
        """
        SELECT mfa_enabled, mfa_secret_ciphertext, mfa_pending_secret_ciphertext,
               mfa_recovery_hashes, mfa_last_counter, is_active
        FROM axis.identity_users WHERE id=%s FOR UPDATE
        """,
        (principal.user_id,),
    ).fetchone()
    if not user or not user["is_active"]:
        raise IdentityError("Session is invalid or expired")

    active_session = connection.execute(
        """
        SELECT 1
        FROM axis.identity_sessions AS s
        JOIN axis.identity_users AS u ON u.id=s.user_id
        WHERE s.token_hash=%s AND s.tenant_id=%s AND s.user_id=%s
          AND s.expires_at>now() AND s.auth_version=u.auth_version
        FOR UPDATE OF s
        """,
        (session_hash, principal.tenant_id, principal.user_id),
    ).fetchone()
    if not active_session:
        raise IdentityError("Session is invalid or expired")

    row = connection.execute(
        """
        SELECT challenge_hash, factor_kind, factor_value, mfa_state_hash
        FROM axis.identity_step_up_challenges
        WHERE challenge_hash=%s AND tenant_id=%s AND user_id=%s
          AND session_hash=%s AND action=%s
          AND consumed_at IS NULL AND expires_at>now()
        FOR UPDATE
        """,
        (_digest(challenge), principal.tenant_id, principal.user_id, session_hash, action),
    ).fetchone()
    if not row:
        raise IdentityError("Step-up challenge is invalid, expired or already used")

    if not hmac.compare_digest(
        _mfa_state_hash(user), row["mfa_state_hash"]
    ):
        raise IdentityError("MFA state changed; request a new step-up challenge")

    if row["factor_kind"] == "totp":
        counter = int(row["factor_value"])
        if not user["mfa_enabled"] or counter <= int(user["mfa_last_counter"]):
            raise IdentityError("MFA factor has already been used")
        changed = connection.execute(
            """
            UPDATE axis.identity_users SET mfa_last_counter=%s, updated_at=now()
            WHERE id=%s AND mfa_last_counter<%s
            """,
            (counter, principal.user_id, counter),
        ).rowcount
        if changed != 1:
            raise IdentityError("MFA factor has already been used")
    elif row["factor_kind"] == "recovery":
        hashes = user["mfa_recovery_hashes"]
        if isinstance(hashes, str):
            try:
                hashes = json.loads(hashes)
            except json.JSONDecodeError as exc:
                raise IdentityError("Recovery code is no longer valid") from exc
        if not isinstance(hashes, list) or row["factor_value"] not in hashes:
            raise IdentityError("Recovery code is no longer valid")
        remaining = [item for item in hashes if item != row["factor_value"]]
        connection.execute(
            """
            UPDATE axis.identity_users SET mfa_recovery_hashes=%s::jsonb, updated_at=now()
            WHERE id=%s
            """,
            (json.dumps(remaining), principal.user_id),
        )
    elif row["factor_kind"] is not None:
        raise IdentityError("Step-up factor is invalid")

    consumed = connection.execute(
        """
        UPDATE axis.identity_step_up_challenges SET consumed_at=now()
        WHERE challenge_hash=%s AND consumed_at IS NULL AND expires_at>now()
        """,
        (row["challenge_hash"],),
    ).rowcount
    if consumed != 1:
        raise IdentityError("Step-up challenge is invalid, expired or already used")


def record_postgres_mfa_failure(
    database_url: str,
    *,
    principal: Principal,
    action: str,
    stage: str,
    environment: str = "development",
) -> None:
    """Persist a secret-free audit event after a failed MFA operation."""
    if action not in _ALLOWED_ACTIONS or stage not in {"step_up", "operation"}:
        raise IdentityError("Unsupported MFA audit event")
    audit_action = f"identity.{action.replace('.', '_')}_{stage}_failed"
    with identity_transaction(
        database_url, tenant_id=principal.tenant_id, environment=environment
    ) as connection:
        _append_audit(
            connection, tenant_id=principal.tenant_id,
            actor_user_id=principal.user_id, action=audit_action,
        )
