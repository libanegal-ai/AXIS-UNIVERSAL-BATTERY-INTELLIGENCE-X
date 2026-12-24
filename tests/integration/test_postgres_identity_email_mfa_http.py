"""Live PostgreSQL HTTP coverage for email verification and MFA."""
from __future__ import annotations

import hashlib
import os
import time
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from app.api import postgres_identity_routes as identity_api
from app.api import routes as legacy_routes
from app.main import app
from app.services.identity import IdentityError
from app.services.mfa import _totp
from app.services.postgres_identity import identity_transaction
from app.services.postgres_identity_auth import authenticate_postgres, revoke_postgres_session
from app.services.postgres_identity_runtime import register_company_postgres
from app.services.postgres_mfa import begin_postgres_mfa
from app.services.postgres_step_up import issue_postgres_step_up_challenge

IDENTITY_URL = os.getenv("AXIS_TEST_POSTGRES_IDENTITY_URL")
MFA_KEY = "axis-ci-only-mfa-encryption-key-32"
pytestmark = pytest.mark.skipif(
    not IDENTITY_URL,
    reason="dedicated PostgreSQL identity test URL is required",
)


async def _no_rate_limit(*args, **kwargs):
    return None


def test_email_verification_and_mfa_http_lifecycle_live_postgresql(monkeypatch):
    monkeypatch.setattr(identity_api.settings, "AXIS_POSTGRES_IDENTITY_API_ENABLED", True)
    monkeypatch.setattr(identity_api.settings, "AXIS_IDENTITY_DATABASE_URL", IDENTITY_URL)
    monkeypatch.setattr(identity_api.settings, "ENVIRONMENT", "test")
    monkeypatch.setattr(identity_api.settings, "AXIS_REQUIRE_VERIFIED_EMAIL", True)
    monkeypatch.setattr(identity_api.settings, "AXIS_MFA_ENCRYPTION_KEY", MFA_KEY)
    monkeypatch.setattr(identity_api, "_mfa_key", lambda: MFA_KEY)
    monkeypatch.setattr(identity_api, "enforce_login_rate_limit", _no_rate_limit)
    monkeypatch.setattr(identity_api, "enforce_account_action_rate_limit", _no_rate_limit)
    monkeypatch.setattr(identity_api, "enforce_mfa_rate_limit", _no_rate_limit)
    monkeypatch.setattr(
        legacy_routes, "_account_email_base_url",
        lambda: "https://accounts.example.invalid",
    )

    delivered: dict[str, str] = {}

    def capture_email(email, token, *, purpose, tenant_id):
        delivered.update(email=email, token=token, purpose=purpose, tenant_id=tenant_id)

    monkeypatch.setattr(
        identity_api, "_send_postgres_account_action_email", capture_email
    )

    suffix = uuid4().hex
    email = f"axis-verify-mfa-{suffix}@example.invalid"
    password = "CI-Only-Verify-MFA-Password-2026!"
    client = TestClient(app)

    registered = client.post(
        "/api/v1/postgres-identity/register-company",
        json={"company_name": f"AXIS Verify MFA {suffix[:8]}",
              "email": email, "password": password},
    )
    assert registered.status_code == 201, registered.text
    owner = registered.json()
    tenant_id = owner["tenant_id"]
    assert owner["email_verification_required"] is True
    assert "access_token" not in owner
    assert delivered["purpose"] == "email_verification"
    assert delivered["tenant_id"] == tenant_id

    blocked_login = client.post(
        "/api/v1/postgres-identity/login",
        json={"email": email, "password": password, "tenant_id": tenant_id},
    )
    assert blocked_login.status_code == 401

    confirmed_email = client.post(
        "/api/v1/postgres-identity/email-verification/confirm",
        json={"token": delivered["token"], "tenant_id": tenant_id},
    )
    assert confirmed_email.status_code == 200, confirmed_email.text
    assert confirmed_email.json() == {"email_verified": True}

    replay = client.post(
        "/api/v1/postgres-identity/email-verification/confirm",
        json={"token": delivered["token"], "tenant_id": tenant_id},
    )
    assert replay.status_code == 400

    login = client.post(
        "/api/v1/postgres-identity/login",
        json={"email": email, "password": password, "tenant_id": tenant_id},
    )
    assert login.status_code == 200, login.text
    headers = {"Authorization": f"Bearer {login.json()['access_token']}"}
    principal = authenticate_postgres(IDENTITY_URL, login.json()["access_token"])

    # A valid bearer session without the current password cannot obtain a
    # challenge, so possession of a stolen session alone cannot enrol MFA.
    stolen_bearer_attempt = client.post(
        "/api/v1/postgres-identity/mfa/step-up",
        headers=headers,
        json={"action": "mfa.enrol", "password": "wrong-password"},
    )
    assert stolen_bearer_attempt.status_code == 401
    with identity_transaction(IDENTITY_URL, tenant_id=tenant_id) as connection:
        failed_step_up_audit = connection.execute(
            """SELECT action FROM axis.identity_audit_events
               WHERE tenant_id=%s AND actor_user_id=%s
                 AND action='identity.mfa_enrol_step_up_failed'
               ORDER BY occurred_at DESC LIMIT 1""",
            (tenant_id, owner["user_id"]),
        ).fetchone()
    assert failed_step_up_audit is not None

    # Give the same global identity a second tenant session. MFA activation
    # must invalidate this session through the global auth_version epoch.
    second_company = register_company_postgres(
        IDENTITY_URL, f"AXIS MFA Secondary {suffix[:8]}",
        f"axis-mfa-secondary-{suffix}@example.invalid",
        "CI-Only-Secondary-Password-2026!",
    )
    with identity_transaction(IDENTITY_URL, tenant_id=second_company["tenant_id"]) as connection:
        connection.execute(
            """INSERT INTO axis.identity_memberships (tenant_id,user_id,role)
               VALUES (%s,%s,'viewer')""",
            (second_company["tenant_id"], owner["user_id"]),
        )
    second_tenant_login = client.post(
        "/api/v1/postgres-identity/login",
        json={"email": email, "password": password,
              "tenant_id": second_company["tenant_id"]},
    )
    assert second_tenant_login.status_code == 200, second_tenant_login.text
    second_tenant_headers = {
        "Authorization": f"Bearer {second_tenant_login.json()['access_token']}"
    }
    same_tenant_login = client.post(
        "/api/v1/postgres-identity/login",
        json={"email": email, "password": password, "tenant_id": tenant_id},
    )
    assert same_tenant_login.status_code == 200, same_tenant_login.text
    same_tenant_token = same_tenant_login.json()["access_token"]
    same_tenant_principal = authenticate_postgres(IDENTITY_URL, same_tenant_token)

    # A challenge tied to a subsequently revoked session must not authorize
    # the protected operation.
    revoked_session_challenge = issue_postgres_step_up_challenge(
        IDENTITY_URL, principal=same_tenant_principal,
        session_token=same_tenant_token, password=password,
        action="mfa.enrol", mfa_code=None, encryption_key=MFA_KEY,
    )
    assert revoke_postgres_session(
        IDENTITY_URL, same_tenant_token, tenant_id=tenant_id
    )
    with pytest.raises(IdentityError, match="Session is invalid or expired"):
        begin_postgres_mfa(
            IDENTITY_URL, same_tenant_principal, MFA_KEY,
            session_token=same_tenant_token,
            challenge=revoked_session_challenge["challenge"],
        )

    other_same_tenant_login = client.post(
        "/api/v1/postgres-identity/login",
        json={"email": email, "password": password, "tenant_id": tenant_id},
    )
    assert other_same_tenant_login.status_code == 200
    other_same_tenant_token = other_same_tenant_login.json()["access_token"]
    other_same_tenant_principal = authenticate_postgres(
        IDENTITY_URL, other_same_tenant_token
    )

    expired_step_up = client.post(
        "/api/v1/postgres-identity/mfa/step-up",
        headers=headers,
        json={"action": "mfa.enrol", "password": password},
    )
    assert expired_step_up.status_code == 200, expired_step_up.text
    expired_hash = hashlib.sha256(
        expired_step_up.json()["challenge"].encode()
    ).hexdigest()
    with identity_transaction(IDENTITY_URL, tenant_id=tenant_id) as connection:
        connection.execute(
            """UPDATE axis.identity_step_up_challenges
               SET expires_at=now()-interval '1 second'
               WHERE challenge_hash=%s""",
            (expired_hash,),
        )
    expired_attempt = client.post(
        "/api/v1/postgres-identity/mfa/enrol",
        headers=headers,
        json={"challenge": expired_step_up.json()["challenge"]},
    )
    assert expired_attempt.status_code == 401

    step_up = client.post(
        "/api/v1/postgres-identity/mfa/step-up",
        headers=headers,
        json={"action": "mfa.enrol", "password": password},
    )
    assert step_up.status_code == 200, step_up.text

    # The challenge is bound to both its action, tenant and exact session.
    with pytest.raises(IdentityError, match="Step-up challenge"):
        begin_postgres_mfa(
            IDENTITY_URL, other_same_tenant_principal, MFA_KEY,
            session_token=other_same_tenant_token,
            challenge=step_up.json()["challenge"],
        )
    wrong_action = client.post(
        "/api/v1/postgres-identity/mfa/confirm",
        headers=headers,
        json={"code": "123456", "challenge": step_up.json()["challenge"]},
    )
    assert wrong_action.status_code == 401
    wrong_tenant = client.post(
        "/api/v1/postgres-identity/mfa/enrol",
        headers=second_tenant_headers,
        json={"challenge": step_up.json()["challenge"]},
    )
    assert wrong_tenant.status_code == 401

    barrier = Barrier(2)

    def enrol_once():
        barrier.wait(timeout=10)
        try:
            return begin_postgres_mfa(
                IDENTITY_URL, principal, MFA_KEY,
                session_token=login.json()["access_token"],
                challenge=step_up.json()["challenge"],
            )
        except IdentityError:
            return None

    with ThreadPoolExecutor(max_workers=2) as executor:
        enrolment_results = list(executor.map(lambda _: enrol_once(), range(2)))
    successful_enrolments = [item for item in enrolment_results if item is not None]
    rejected_enrolments = [item for item in enrolment_results if item is None]
    assert len(successful_enrolments) == 1
    assert len(rejected_enrolments) == 1
    enrolled = successful_enrolments[0]
    replayed_challenge = client.post(
        "/api/v1/postgres-identity/mfa/enrol",
        headers=headers,
        json={"challenge": step_up.json()["challenge"]},
    )
    assert replayed_challenge.status_code == 401
    secret = enrolled["secret"]
    code = _totp(secret, int(__import__("time").time()))

    confirm_step_up = client.post(
        "/api/v1/postgres-identity/mfa/step-up",
        headers=headers,
        json={"action": "mfa.confirm", "password": password},
    )
    assert confirm_step_up.status_code == 200, confirm_step_up.text
    confirmed_mfa = client.post(
        "/api/v1/postgres-identity/mfa/confirm",
        headers=headers,
        json={"code": code, "challenge": confirm_step_up.json()["challenge"]},
    )
    assert confirmed_mfa.status_code == 200, confirmed_mfa.text
    recovery_codes = confirmed_mfa.json()["recovery_codes"]
    assert len(recovery_codes) == 10
    assert all(len(item) == 32 for item in recovery_codes)
    assert len(set(recovery_codes)) == 10
    initial_recovery_codes = recovery_codes

    # Activation invalidates every previous session, including another
    # tenant's session, and returns a newly rotated session for this caller.
    old_tenant_session = client.get(
        "/api/v1/postgres-identity/me", headers=second_tenant_headers
    )
    assert old_tenant_session.status_code == 401
    headers = {
        "Authorization": f"Bearer {confirmed_mfa.json()['access_token']}"
    }
    rotated_session = client.get("/api/v1/postgres-identity/me", headers=headers)
    assert rotated_session.status_code == 200, rotated_session.text

    # A recovery factor is not consumed when the challenge is issued; it is
    # consumed atomically with the protected enrolment operation.
    recovery_step_up = client.post(
        "/api/v1/postgres-identity/mfa/step-up",
        headers=headers,
        json={
            "action": "mfa.enrol", "password": password,
            "mfa_code": recovery_codes[1],
        },
    )
    assert recovery_step_up.status_code == 200, recovery_step_up.text
    recovery_enrolment = client.post(
        "/api/v1/postgres-identity/mfa/enrol",
        headers=headers,
        json={"challenge": recovery_step_up.json()["challenge"]},
    )
    assert recovery_enrolment.status_code == 200, recovery_enrolment.text
    replacement_secret = recovery_enrolment.json()["secret"]

    # The factor used to authorize beginning replacement is consumed once.
    consumed_enrolment_factor = client.post(
        "/api/v1/postgres-identity/login",
        json={"email": email, "password": password,
              "tenant_id": tenant_id, "mfa_code": initial_recovery_codes[1]},
    )
    assert consumed_enrolment_factor.status_code == 401

    replacement_confirm_step_up = client.post(
        "/api/v1/postgres-identity/mfa/step-up",
        headers=headers,
        json={
            "action": "mfa.confirm", "password": password,
            "mfa_code": initial_recovery_codes[2],
        },
    )
    assert replacement_confirm_step_up.status_code == 200, replacement_confirm_step_up.text
    replacement_confirmed = client.post(
        "/api/v1/postgres-identity/mfa/confirm",
        headers=headers,
        json={
            "code": _totp(replacement_secret, int(time.time())),
            "challenge": replacement_confirm_step_up.json()["challenge"],
        },
    )
    assert replacement_confirmed.status_code == 200, replacement_confirmed.text
    recovery_codes = replacement_confirmed.json()["recovery_codes"]
    assert len(recovery_codes) == 10
    assert all(len(item) == 32 for item in recovery_codes)
    replaced_session = client.get("/api/v1/postgres-identity/me", headers=headers)
    assert replaced_session.status_code == 401
    headers = {
        "Authorization": f"Bearer {replacement_confirmed.json()['access_token']}"
    }
    assert client.get("/api/v1/postgres-identity/me", headers=headers).status_code == 200

    blocked_without_factor = client.post(
        "/api/v1/postgres-identity/login",
        json={"email": email, "password": password, "tenant_id": tenant_id},
    )
    assert blocked_without_factor.status_code == 401

    # The TOTP used to confirm enrollment must not be reusable for login.
    replayed_enrollment_code = client.post(
        "/api/v1/postgres-identity/login",
        json={"email": email, "password": password,
              "tenant_id": tenant_id, "mfa_code": code},
    )
    assert replayed_enrollment_code.status_code == 401

    # A fresh code from the next time-step remains valid.
    fresh_totp = _totp(replacement_secret, (int(time.time() // 30) + 1) * 30)
    fresh_totp_login = client.post(
        "/api/v1/postgres-identity/login",
        json={"email": email, "password": password,
              "tenant_id": tenant_id, "mfa_code": fresh_totp},
    )
    assert fresh_totp_login.status_code == 200, fresh_totp_login.text

    mfa_login = client.post(
        "/api/v1/postgres-identity/login",
        json={"email": email, "password": password,
              "tenant_id": tenant_id, "mfa_code": recovery_codes[0]},
    )
    assert mfa_login.status_code == 200, mfa_login.text

    reused_recovery_code = client.post(
        "/api/v1/postgres-identity/login",
        json={"email": email, "password": password,
              "tenant_id": tenant_id, "mfa_code": recovery_codes[0]},
    )
    assert reused_recovery_code.status_code == 401


    # Recovery-code rotation requires the current password and one remaining
    # MFA factor. It invalidates every previous recovery code and session.
    recovery_rotation_step_up = client.post(
        "/api/v1/postgres-identity/mfa/step-up",
        headers=headers,
        json={
            "action": "mfa.recovery.regenerate", "password": password,
            "mfa_code": recovery_codes[3],
        },
    )
    assert recovery_rotation_step_up.status_code == 200, recovery_rotation_step_up.text
    recovery_rotation = client.post(
        "/api/v1/postgres-identity/mfa/recovery-codes/regenerate",
        headers=headers,
        json={"challenge": recovery_rotation_step_up.json()["challenge"]},
    )
    assert recovery_rotation.status_code == 200, recovery_rotation.text
    new_recovery_codes = recovery_rotation.json()["recovery_codes"]
    assert len(new_recovery_codes) == 10
    assert all(len(item) == 32 for item in new_recovery_codes)
    assert len(set(new_recovery_codes)) == 10
    rotated_headers = {
        "Authorization": f"Bearer {recovery_rotation.json()['access_token']}"
    }
    old_session_after_recovery_rotation = client.get(
        "/api/v1/postgres-identity/me", headers=headers
    )
    assert old_session_after_recovery_rotation.status_code == 401
    old_recovery_after_rotation = client.post(
        "/api/v1/postgres-identity/login",
        json={"email": email, "password": password,
              "tenant_id": tenant_id, "mfa_code": recovery_codes[2]},
    )
    assert old_recovery_after_rotation.status_code == 401

    # Disabling MFA also requires a fresh second factor and globally rotates
    # the session epoch; the returned token is the sole surviving session.
    missing_disable_factor = client.post(
        "/api/v1/postgres-identity/mfa/step-up",
        headers=rotated_headers,
        json={"action": "mfa.disable", "password": password},
    )
    assert missing_disable_factor.status_code == 401
    invalid_disable_factor = client.post(
        "/api/v1/postgres-identity/mfa/step-up",
        headers=rotated_headers,
        json={
            "action": "mfa.disable", "password": password,
            "mfa_code": "INVALID-RECOVERY-CODE",
        },
    )
    assert invalid_disable_factor.status_code == 401

    stale_disable_step_up = client.post(
        "/api/v1/postgres-identity/mfa/step-up",
        headers=rotated_headers,
        json={
            "action": "mfa.disable", "password": password,
            "mfa_code": new_recovery_codes[0],
        },
    )
    assert stale_disable_step_up.status_code == 200
    with identity_transaction(IDENTITY_URL, tenant_id=tenant_id) as connection:
        connection.execute(
            """UPDATE axis.identity_users
               SET mfa_last_counter=mfa_last_counter+1
               WHERE id=%s""",
            (owner["user_id"],),
        )
    stale_disable = client.post(
        "/api/v1/postgres-identity/mfa/disable",
        headers=rotated_headers,
        json={"challenge": stale_disable_step_up.json()["challenge"]},
    )
    assert stale_disable.status_code == 401

    # The stale challenge did not consume the recovery code; a new challenge
    # bound to the current MFA state can use it exactly once.
    disable_step_up = client.post(
        "/api/v1/postgres-identity/mfa/step-up",
        headers=rotated_headers,
        json={
            "action": "mfa.disable", "password": password,
            "mfa_code": new_recovery_codes[0],
        },
    )
    assert disable_step_up.status_code == 200, disable_step_up.text
    disabled = client.post(
        "/api/v1/postgres-identity/mfa/disable",
        headers=rotated_headers,
        json={"challenge": disable_step_up.json()["challenge"]},
    )
    assert disabled.status_code == 200, disabled.text
    assert disabled.json()["enabled"] is False
    final_headers = {"Authorization": f"Bearer {disabled.json()['access_token']}"}
    invalidated_session = client.get(
        "/api/v1/postgres-identity/me", headers=rotated_headers
    )
    assert invalidated_session.status_code == 401
    active_final_session = client.get(
        "/api/v1/postgres-identity/me", headers=final_headers
    )
    assert active_final_session.status_code == 200, active_final_session.text

    # After explicit MFA disable, password-only login is allowed again.
    password_only_login = client.post(
        "/api/v1/postgres-identity/login",
        json={"email": email, "password": password, "tenant_id": tenant_id},
    )
    assert password_only_login.status_code == 200, password_only_login.text
