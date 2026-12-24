"""PostgreSQL TOTP MFA enrollment and verification primitives.

The caller must invoke consume_postgres_mfa_code inside the same transaction
as login/session creation so counter advancement or recovery-code consumption
is atomic with the authentication decision.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from datetime import UTC, datetime, timedelta
from urllib.parse import quote

from cryptography.exceptions import InvalidTag

from app.services.identity import SESSION_HOURS, IdentityError, Principal, _token_hash
from app.services.mfa import ISSUER, _decrypt, _encrypt, _totp
from app.services.postgres_identity import identity_transaction
from app.services.postgres_step_up import consume_postgres_step_up_challenge
from app.services.postgres_identity_runtime import _append_audit


def begin_postgres_mfa(database_url: str, principal: Principal, encryption_key: str | None, *, session_token: str, challenge: str, environment: str = "development") -> dict:
    """Create a pending encrypted TOTP secret for the authenticated user."""
    secret = base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")
    ciphertext = _encrypt(secret, encryption_key)
    with identity_transaction(database_url, tenant_id=principal.tenant_id, environment=environment) as connection:
        consume_postgres_step_up_challenge(
            connection, principal=principal, session_token=session_token,
            challenge=challenge, action="mfa.enrol",
        )
        cursor = connection.execute(
            """
            UPDATE axis.identity_users
            SET mfa_pending_secret_ciphertext=%s, updated_at=now()
            WHERE id=%s AND is_active=TRUE
            """,
            (ciphertext, principal.user_id),
        )
        if cursor.rowcount != 1:
            raise IdentityError("Active user account was not found")
        _append_audit(
            connection, tenant_id=principal.tenant_id,
            actor_user_id=principal.user_id, action="identity.mfa_enrollment_started",
        )
    label = quote(f"{ISSUER}:{principal.email}")
    uri = f"otpauth://totp/{label}?secret={secret}&issuer={quote(ISSUER)}&algorithm=SHA1&digits=6&period=30"
    return {"secret": secret, "otpauth_uri": uri,
            "notice": "Store the secret securely; it is shown only during enrollment."}


def confirm_postgres_mfa(database_url: str, principal: Principal, code: str, encryption_key: str | None, *, session_token: str, challenge: str, environment: str = "development") -> dict:
    """Confirm pending TOTP enrollment and return one-time recovery codes."""
    with identity_transaction(database_url, tenant_id=principal.tenant_id, environment=environment) as connection:
        consume_postgres_step_up_challenge(
            connection, principal=principal, session_token=session_token,
            challenge=challenge, action="mfa.confirm",
        )
        row = connection.execute(
            """
            SELECT mfa_pending_secret_ciphertext
            FROM axis.identity_users
            WHERE id=%s AND is_active=TRUE
            FOR UPDATE
            """,
            (principal.user_id,),
        ).fetchone()
        if not row or not row["mfa_pending_secret_ciphertext"]:
            raise IdentityError("No pending MFA enrollment exists")
        try:
            secret = _decrypt(row["mfa_pending_secret_ciphertext"], encryption_key)
        except (InvalidTag, ValueError, TypeError) as exc:
            raise IdentityError("Pending MFA secret cannot be decrypted") from exc
        current_counter = int(time.time() // 30)
        matched_counter = next(
            (
                counter
                for counter in (current_counter - 1, current_counter, current_counter + 1)
                if len(code) == 6
                and code.isdigit()
                and hmac.compare_digest(_totp(secret, counter * 30), code)
            ),
            None,
        )
        if matched_counter is None:
            raise IdentityError("Authenticator code is invalid")
        recovery_codes = [secrets.token_hex(16).upper() for _ in range(10)]
        recovery_hashes = [hashlib.sha256(item.encode()).hexdigest() for item in recovery_codes]
        cursor = connection.execute(
            """
            UPDATE axis.identity_users
            SET mfa_secret_ciphertext=%s, mfa_pending_secret_ciphertext=NULL,
                mfa_enabled=TRUE, mfa_recovery_hashes=%s::jsonb,
                mfa_last_counter=GREATEST(mfa_last_counter,%s), auth_version=auth_version+1, updated_at=now()
            WHERE id=%s
            RETURNING auth_version
            """,
            (_encrypt(secret, encryption_key), json.dumps(recovery_hashes),
             matched_counter, principal.user_id),
        )
        updated_user = cursor.fetchone()
        if not updated_user:
            raise IdentityError("MFA enrollment could not be completed")
        _append_audit(
            connection, tenant_id=principal.tenant_id,
            actor_user_id=principal.user_id, action="identity.mfa_enabled_or_replaced",
        )

        # Incrementing the global auth_version invalidates every pre-existing
        # session across tenants. Issue a replacement only for this caller.
        new_token = secrets.token_urlsafe(48)
        now = datetime.now(UTC)
        connection.execute(
            """
            INSERT INTO axis.identity_sessions
                (token_hash, tenant_id, user_id, expires_at, created_at, auth_version)
            VALUES (%s, %s, %s, %s, %s, %s)
            """,
            (_token_hash(new_token), principal.tenant_id, principal.user_id,
             now + timedelta(hours=SESSION_HOURS), now, updated_user["auth_version"]),
        )
        return {
            "recovery_codes": recovery_codes,
            "access_token": new_token,
            "token_type": "bearer",
            "expires_in": SESSION_HOURS * 3600,
        }


def consume_postgres_mfa_code(connection, user_id: str, code: str | None, encryption_key: str | None) -> bool:
    """Verify TOTP or atomically consume one recovery code in caller transaction."""
    if not code or len(code) > 128:
        return False
    row = connection.execute(
        """
        SELECT mfa_enabled, mfa_secret_ciphertext, mfa_recovery_hashes, mfa_last_counter
        FROM axis.identity_users WHERE id=%s AND is_active=TRUE FOR UPDATE
        """,
        (user_id,),
    ).fetchone()
    if not row or not row["mfa_enabled"] or not row["mfa_secret_ciphertext"]:
        return False
    try:
        secret = _decrypt(row["mfa_secret_ciphertext"], encryption_key)
    except (InvalidTag, ValueError, TypeError):
        return False

    if len(code) == 6 and code.isdigit():
        current_counter = int(time.time() // 30)
        last_counter = int(row["mfa_last_counter"])
        matched_counter = next(
            (counter for counter in (current_counter - 1, current_counter, current_counter + 1)
             if counter > last_counter and hmac.compare_digest(_totp(secret, counter * 30), code)),
            None,
        )
        if matched_counter is not None:
            connection.execute(
                """
                UPDATE axis.identity_users SET mfa_last_counter=%s, updated_at=now()
                WHERE id=%s AND mfa_last_counter < %s
                """,
                (matched_counter, user_id, matched_counter),
            )
            return True

    recovery_hashes = row["mfa_recovery_hashes"]
    if isinstance(recovery_hashes, str):
        try:
            recovery_hashes = json.loads(recovery_hashes)
        except json.JSONDecodeError:
            return False
    if not isinstance(recovery_hashes, list):
        return False
    candidate = hashlib.sha256(code.strip().upper().encode()).hexdigest()
    matched = next((item for item in recovery_hashes
                    if isinstance(item, str) and hmac.compare_digest(item, candidate)), None)
    if matched is None:
        return False
    remaining = [item for item in recovery_hashes if item != matched]
    connection.execute(
        "UPDATE axis.identity_users SET mfa_recovery_hashes=%s::jsonb, updated_at=now() WHERE id=%s",
        (json.dumps(remaining), user_id),
    )
    return True


def _rotate_global_session(connection, principal: Principal) -> dict:
    """Advance the global auth epoch and issue one replacement session."""
    cursor = connection.execute(
        """
        UPDATE axis.identity_users
        SET auth_version=auth_version+1, updated_at=now()
        WHERE id=%s AND is_active=TRUE
        RETURNING auth_version
        """,
        (principal.user_id,),
    )
    row = cursor.fetchone()
    if not row:
        raise IdentityError("Active user account was not found")
    token = secrets.token_urlsafe(48)
    now = datetime.now(UTC)
    connection.execute(
        """
        INSERT INTO axis.identity_sessions
            (token_hash, tenant_id, user_id, expires_at, created_at, auth_version)
        VALUES (%s,%s,%s,%s,%s,%s)
        """,
        (_token_hash(token), principal.tenant_id, principal.user_id,
         now + timedelta(hours=SESSION_HOURS), now, row["auth_version"]),
    )
    return {
        "access_token": token,
        "token_type": "bearer",
        "expires_in": SESSION_HOURS * 3600,
        "sessions_invalidated_globally": True,
    }


def disable_postgres_mfa(
    database_url: str, principal: Principal, *,
    session_token: str, challenge: str, environment: str = "development",
) -> dict:
    """Disable MFA only after a fresh password+factor step-up proof."""
    with identity_transaction(database_url, tenant_id=principal.tenant_id, environment=environment) as connection:
        consume_postgres_step_up_challenge(
            connection, principal=principal, session_token=session_token,
            challenge=challenge, action="mfa.disable",
        )
        cursor = connection.execute(
            """
            UPDATE axis.identity_users
            SET mfa_enabled=FALSE, mfa_secret_ciphertext=NULL,
                mfa_pending_secret_ciphertext=NULL, mfa_recovery_hashes='[]'::jsonb,
                updated_at=now()
            WHERE id=%s AND is_active=TRUE AND mfa_enabled=TRUE
            """,
            (principal.user_id,),
        )
        if cursor.rowcount != 1:
            raise IdentityError("MFA could not be disabled")
        _append_audit(connection, tenant_id=principal.tenant_id, actor_user_id=principal.user_id, action="identity.mfa_disabled")
        return {"enabled": False, **_rotate_global_session(connection, principal)}


def regenerate_postgres_mfa_recovery_codes(
    database_url: str, principal: Principal, *,
    session_token: str, challenge: str, environment: str = "development",
) -> dict:
    """Replace all recovery codes after a fresh password+factor step-up proof."""
    with identity_transaction(database_url, tenant_id=principal.tenant_id, environment=environment) as connection:
        consume_postgres_step_up_challenge(
            connection, principal=principal, session_token=session_token,
            challenge=challenge, action="mfa.recovery.regenerate",
        )
        recovery_codes = [secrets.token_hex(16).upper() for _ in range(10)]
        recovery_hashes = [hashlib.sha256(item.encode()).hexdigest() for item in recovery_codes]
        cursor = connection.execute(
            """
            UPDATE axis.identity_users
            SET mfa_recovery_hashes=%s::jsonb, updated_at=now()
            WHERE id=%s AND is_active=TRUE AND mfa_enabled=TRUE
            """,
            (json.dumps(recovery_hashes), principal.user_id),
        )
        if cursor.rowcount != 1:
            raise IdentityError("Recovery codes could not be regenerated")
        _append_audit(connection, tenant_id=principal.tenant_id, actor_user_id=principal.user_id, action="identity.mfa_recovery_codes_regenerated")
        return {"recovery_codes": recovery_codes, **_rotate_global_session(connection, principal)}
