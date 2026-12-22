"""TOTP MFA with encrypted-at-rest secrets and one-use recovery codes."""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import secrets
import sqlite3
import struct
import time
from pathlib import Path
from urllib.parse import quote

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.services.identity import _connect

ISSUER = "AXIS Universal Battery Intelligence X"


def _key(raw: str | None) -> bytes:
    if not raw or len(raw.encode()) < 32:
        raise ValueError("AXIS_MFA_ENCRYPTION_KEY must be configured with at least 32 characters")
    return hashlib.sha256(raw.encode()).digest()


def _encrypt(secret: str, raw_key: str | None) -> str:
    nonce = secrets.token_bytes(12)
    ciphertext = AESGCM(_key(raw_key)).encrypt(nonce, secret.encode(), b"axis-mfa-v1")
    return base64.urlsafe_b64encode(nonce + ciphertext).decode()


def _decrypt(value: str, raw_key: str | None) -> str:
    payload = base64.urlsafe_b64decode(value.encode())
    return AESGCM(_key(raw_key)).decrypt(payload[:12], payload[12:], b"axis-mfa-v1").decode()


def _totp(secret: str, timestamp: int | None = None) -> str:
    counter = int((timestamp if timestamp is not None else time.time()) // 30)
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    number = (struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % 1_000_000
    return f"{number:06d}"


def _valid_totp(secret: str, code: str, timestamp: int | None = None) -> bool:
    if len(code) != 6 or not code.isdigit():
        return False
    now = time.time() if timestamp is None else timestamp
    return any(hmac.compare_digest(_totp(secret, int(now) + shift * 30), code) for shift in (-1, 0, 1))


def begin_mfa(database_path: str | Path, user_id: str, encryption_key: str | None) -> dict:
    secret = base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")
    encrypted = _encrypt(secret, encryption_key)
    conn = _connect(database_path)
    try:
        conn.execute(
            "UPDATE users SET mfa_pending_secret=? WHERE id=?",
            (encrypted, user_id),
        )
        if conn.total_changes != 1:
            raise ValueError("User account was not found")
        conn.commit()
    finally:
        conn.close()
    label = quote(f"{ISSUER}:{user_id}")
    uri = f"otpauth://totp/{label}?secret={secret}&issuer={quote(ISSUER)}&algorithm=SHA1&digits=6&period=30"
    return {"secret": secret, "otpauth_uri": uri, "notice": "Store the secret securely; it is shown only during enrollment."}


def confirm_mfa(
    database_path: str | Path, user_id: str, code: str, encryption_key: str | None
) -> list[str]:
    conn = _connect(database_path)
    try:
        row = conn.execute(
            "SELECT mfa_pending_secret FROM users WHERE id=?", (user_id,)
        ).fetchone()
        if not row or not row["mfa_pending_secret"]:
            raise ValueError("No pending MFA enrollment exists")
        secret = _decrypt(row["mfa_pending_secret"], encryption_key)
        if not _valid_totp(secret, code):
            raise ValueError("Authenticator code is invalid")
        recovery_codes = [secrets.token_hex(5).upper() for _ in range(10)]
        hashes = [hashlib.sha256(item.encode()).hexdigest() for item in recovery_codes]
        conn.execute(
            """UPDATE users SET mfa_secret=?,mfa_pending_secret=NULL,
               mfa_enabled=1,mfa_recovery_hashes=? WHERE id=?""",
            (_encrypt(secret, encryption_key), json.dumps(hashes), user_id),
        )
        conn.commit()
        return recovery_codes
    finally:
        conn.close()


def consume_mfa_code(conn: sqlite3.Connection, user_id: str, code: str) -> bool:
    row = conn.execute(
        "SELECT mfa_secret,mfa_recovery_hashes,mfa_last_counter FROM users WHERE id=?",
        (user_id,),
    ).fetchone()
    if not row or not row["mfa_secret"]:
        return False
    # The caller's login path uses the same configured encryption key via this module setting.
    from app.config import settings

    try:
        secret = _decrypt(row["mfa_secret"], settings.AXIS_MFA_ENCRYPTION_KEY)
    except (InvalidTag, ValueError, binascii.Error):
        return False
    if len(code) == 6 and code.isdigit():
        current_counter = int(time.time() // 30)
        matched_counter = next(
            (
                counter
                for counter in (current_counter - 1, current_counter, current_counter + 1)
                if counter > row["mfa_last_counter"]
                and hmac.compare_digest(_totp(secret, counter * 30), code)
            ),
            None,
        )
        if matched_counter is not None:
            conn.execute(
                "UPDATE users SET mfa_last_counter=? WHERE id=?",
                (matched_counter, user_id),
            )
            return True
    candidate = hashlib.sha256(code.strip().upper().encode()).hexdigest()
    hashes = json.loads(row["mfa_recovery_hashes"] or "[]")
    match = next((value for value in hashes if hmac.compare_digest(value, candidate)), None)
    if not match:
        return False
    hashes.remove(match)
    conn.execute(
        "UPDATE users SET mfa_recovery_hashes=? WHERE id=?",
        (json.dumps(hashes), user_id),
    )
    return True
