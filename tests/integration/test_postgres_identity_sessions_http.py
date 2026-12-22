"""Live HTTP-to-PostgreSQL coverage for session inventory and revocation."""
from __future__ import annotations

import os
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from app.api import postgres_identity_routes as identity_api
from app.main import app

IDENTITY_URL = os.getenv("AXIS_TEST_POSTGRES_IDENTITY_URL")
pytestmark = pytest.mark.skipif(
    not IDENTITY_URL,
    reason="dedicated PostgreSQL identity test URL is required",
)


async def _no_rate_limit(*args, **kwargs):
    return None


def test_http_session_inventory_current_revoke_and_revoke_all_live_postgresql(monkeypatch):
    monkeypatch.setattr(identity_api.settings, "AXIS_POSTGRES_IDENTITY_API_ENABLED", True)
    monkeypatch.setattr(identity_api.settings, "AXIS_IDENTITY_DATABASE_URL", IDENTITY_URL)
    monkeypatch.setattr(identity_api.settings, "ENVIRONMENT", "test")
    monkeypatch.setattr(identity_api.settings, "AXIS_REQUIRE_VERIFIED_EMAIL", False)
    monkeypatch.setattr(identity_api, "enforce_login_rate_limit", _no_rate_limit)

    suffix = uuid4().hex
    email = f"axis-session-http-{suffix}@example.invalid"
    password = "CI-Only-Session-Password-2026!"
    client = TestClient(app)

    registered = client.post(
        "/api/v1/postgres-identity/register-company",
        json={"company_name": f"AXIS Session Test {suffix[:8]}", "email": email,
              "password": password},
    )
    assert registered.status_code == 201, registered.text
    tenant_id = registered.json()["tenant_id"]

    login = client.post(
        "/api/v1/postgres-identity/login",
        json={"email": email, "password": password, "tenant_id": tenant_id},
    )
    assert login.status_code == 200, login.text
    token = login.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    inventory = client.get("/api/v1/postgres-identity/sessions", headers=headers)
    assert inventory.status_code == 200, inventory.text
    sessions = inventory.json()["sessions"]
    assert sessions
    assert sum(session["is_current"] for session in sessions) == 1
    assert all("token" not in session and "token_hash" not in session for session in sessions)

    current_revoke = client.post(
        "/api/v1/postgres-identity/sessions/revoke-current", headers=headers
    )
    assert current_revoke.status_code == 200, current_revoke.text
    assert current_revoke.json() == {
        "revoked": True, "reauthentication_required": True,
    }
    assert client.get("/api/v1/postgres-identity/me", headers=headers).status_code == 401

    relogin = client.post(
        "/api/v1/postgres-identity/login",
        json={"email": email, "password": password, "tenant_id": tenant_id},
    )
    assert relogin.status_code == 200, relogin.text
    fresh_headers = {"Authorization": f"Bearer {relogin.json()['access_token']}"}

    all_revoke = client.post(
        "/api/v1/postgres-identity/sessions/revoke-all", headers=fresh_headers
    )
    assert all_revoke.status_code == 200, all_revoke.text
    assert all_revoke.json()["revoked_sessions"] >= 1
    assert all_revoke.json()["reauthentication_required"] is True
    assert client.get(
        "/api/v1/postgres-identity/me", headers=fresh_headers
    ).status_code == 401
