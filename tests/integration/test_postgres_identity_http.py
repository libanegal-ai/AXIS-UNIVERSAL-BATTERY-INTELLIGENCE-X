"""Real HTTP-to-PostgreSQL coverage for the opt-in identity pilot.

Only external side effects (rate-limit provider and SMTP delivery) are replaced.
Registration, authentication, tenant membership, invitation, session and
password-recovery operations execute against the disposable PostgreSQL service.
"""
from __future__ import annotations

import os
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from app.api import postgres_identity_routes as identity_api
from app.api import routes as legacy_routes
from app.main import app

IDENTITY_URL = os.getenv("AXIS_TEST_POSTGRES_IDENTITY_URL")
MFA_KEY = "axis-ci-only-mfa-encryption-key-32"

pytestmark = pytest.mark.skipif(
    not IDENTITY_URL,
    reason="dedicated PostgreSQL identity test URL is required",
)


async def _no_rate_limit(*args, **kwargs):
    return None


def test_http_identity_lifecycle_runs_against_live_postgresql(monkeypatch):
    monkeypatch.setattr(identity_api.settings, "AXIS_POSTGRES_IDENTITY_API_ENABLED", True)
    monkeypatch.setattr(identity_api.settings, "AXIS_IDENTITY_DATABASE_URL", IDENTITY_URL)
    monkeypatch.setattr(identity_api.settings, "ENVIRONMENT", "test")
    monkeypatch.setattr(identity_api.settings, "AXIS_REQUIRE_VERIFIED_EMAIL", False)
    monkeypatch.setattr(identity_api.settings, "AXIS_MFA_ENCRYPTION_KEY", MFA_KEY)
    monkeypatch.setattr(identity_api, "enforce_login_rate_limit", _no_rate_limit)
    monkeypatch.setattr(identity_api, "enforce_account_action_rate_limit", _no_rate_limit)
    monkeypatch.setattr(identity_api, "_mfa_key", lambda: MFA_KEY)
    monkeypatch.setattr(
        legacy_routes, "_account_email_base_url",
        lambda: "https://accounts.example.invalid",
    )

    delivered: dict[str, str] = {}

    def capture_account_email(email, token, *, purpose, tenant_id):
        delivered.update(
            email=email, token=token, purpose=purpose, tenant_id=tenant_id
        )

    monkeypatch.setattr(
        identity_api, "_send_postgres_account_action_email", capture_account_email
    )

    suffix = uuid4().hex
    email = f"axis-http-owner-{suffix}@example.invalid"
    client = TestClient(app)

    registered = client.post(
        "/api/v1/postgres-identity/register-company",
        json={
            "company_name": f"AXIS HTTP Integration {suffix[:8]}",
            "email": email,
            "password": "CI-Only-Strong-Password-2026!",
        },
    )
    assert registered.status_code == 201, registered.text
    owner = registered.json()
    assert owner["tenant_id"]
    assert owner["access_token"]

    login = client.post(
        "/api/v1/postgres-identity/login",
        json={
            "email": email,
            "password": "CI-Only-Strong-Password-2026!",
            "tenant_id": owner["tenant_id"],
        },
    )
    assert login.status_code == 200, login.text
    owner_token = login.json()["access_token"]
    owner_headers = {"Authorization": f"Bearer {owner_token}"}

    me = client.get("/api/v1/postgres-identity/me", headers=owner_headers)
    assert me.status_code == 200, me.text
    assert me.json()["user_id"] == owner["user_id"]
    assert me.json()["tenant_id"] == owner["tenant_id"]

    invite_email = f"axis-http-invite-{suffix}@example.invalid"
    invitation = client.post(
        "/api/v1/postgres-identity/invitations",
        headers=owner_headers,
        json={"email": invite_email, "role": "technician"},
    )
    assert invitation.status_code == 201, invitation.text
    invitation_token = invitation.json()["invitation_token"]

    accepted = client.post(
        "/api/v1/postgres-identity/invitations/accept",
        json={
            "invitation_token": invitation_token,
            "tenant_id": owner["tenant_id"],
            "password": "CI-Only-Invite-Password-2026!",
        },
    )
    assert accepted.status_code == 200, accepted.text
    invited_user_id = accepted.json()["user_id"]
    invited_headers = {
        "Authorization": f"Bearer {accepted.json()['access_token']}"
    }

    members = client.get("/api/v1/postgres-identity/members", headers=owner_headers)
    assert members.status_code == 200, members.text
    assert {member["email"] for member in members.json()["members"]} == {
        email, invite_email,
    }

    changed_role = client.patch(
        f"/api/v1/postgres-identity/members/{invited_user_id}/role",
        headers=owner_headers,
        json={"role": "analyst"},
    )
    assert changed_role.status_code == 200, changed_role.text
    updated_members = client.get(
        "/api/v1/postgres-identity/members", headers=owner_headers
    )
    invited_member = next(
        member for member in updated_members.json()["members"]
        if member["user_id"] == invited_user_id
    )
    assert invited_member["role"] == "analyst"

    revoked = client.delete(
        f"/api/v1/postgres-identity/members/{invited_user_id}",
        headers=owner_headers,
    )
    assert revoked.status_code == 204, revoked.text
    assert client.get(
        "/api/v1/postgres-identity/members", headers=owner_headers
    ).json()["members"] == [
        member for member in updated_members.json()["members"]
        if member["user_id"] != invited_user_id
    ]

    reset_requested = client.post(
        "/api/v1/postgres-identity/password-reset/request",
        json={"email": email, "tenant_id": owner["tenant_id"]},
    )
    assert reset_requested.status_code == 202, reset_requested.text
    assert delivered["email"] == email
    assert delivered["purpose"] == "password_reset"
    assert delivered["tenant_id"] == owner["tenant_id"]
    reset_token = delivered["token"]

    reset = client.post(
        "/api/v1/postgres-identity/password-reset/confirm",
        json={
            "token": reset_token,
            "tenant_id": owner["tenant_id"],
            "new_password": "CI-Only-New-Strong-Password-2026!",
        },
    )
    assert reset.status_code == 200, reset.text
    assert reset.json() == {
        "password_reset": True,
        "sessions_invalidated_globally": True,
    }

    stale_session = client.get(
        "/api/v1/postgres-identity/me", headers=owner_headers
    )
    assert stale_session.status_code == 401

    new_login = client.post(
        "/api/v1/postgres-identity/login",
        json={
            "email": email,
            "password": "CI-Only-New-Strong-Password-2026!",
            "tenant_id": owner["tenant_id"],
        },
    )
    assert new_login.status_code == 200, new_login.text
    new_headers = {
        "Authorization": f"Bearer {new_login.json()['access_token']}"
    }
    assert client.get(
        "/api/v1/postgres-identity/me", headers=new_headers
    ).status_code == 200

    # The invitation-created bearer session belongs to a different identity and
    # must not be confused with the owner's account-wide password reset.
    assert client.get(
        "/api/v1/postgres-identity/me", headers=invited_headers
    ).status_code == 401
