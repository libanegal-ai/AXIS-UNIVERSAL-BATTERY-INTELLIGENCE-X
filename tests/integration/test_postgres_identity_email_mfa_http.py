"""Live PostgreSQL HTTP coverage for email verification and MFA."""
from __future__ import annotations

import os
import time
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from app.api import postgres_identity_routes as identity_api
from app.api import routes as legacy_routes
from app.main import app
from app.services.mfa import _totp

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

    enrolled = client.post("/api/v1/postgres-identity/mfa/enrol", headers=headers)
    assert enrolled.status_code == 200, enrolled.text
    secret = enrolled.json()["secret"]
    code = _totp(secret, int(__import__("time").time()))

    confirmed_mfa = client.post(
        "/api/v1/postgres-identity/mfa/confirm",
        headers=headers,
        json={"code": code},
    )
    assert confirmed_mfa.status_code == 200, confirmed_mfa.text
    recovery_codes = confirmed_mfa.json()["recovery_codes"]
    assert len(recovery_codes) == 10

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
    fresh_totp = _totp(secret, (int(time.time() // 30) + 1) * 30)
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
