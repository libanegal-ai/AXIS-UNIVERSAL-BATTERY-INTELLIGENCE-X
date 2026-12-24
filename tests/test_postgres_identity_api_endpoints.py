"""HTTP dispatch coverage for the opt-in PostgreSQL identity API.

These tests exercise FastAPI request validation, routing, auth dependencies,
rate-limit hooks, and service argument wiring with service boundaries mocked.
They are not a substitute for the live PostgreSQL integration tests.
"""
from fastapi.testclient import TestClient

from app.api import postgres_identity_routes as api
from app.main import app
from app.services.identity import Principal


def _principal():
    return Principal(
        user_id="user-1",
        email="owner@example.com",
        tenant_id="tenant-1",
        company_name="Example",
        role="owner",
    )


def _client(monkeypatch):
    monkeypatch.setattr(api, "_principal", lambda authorization: _principal())
    monkeypatch.setattr(api, "_database_url", lambda: "postgresql+psycopg://identity/db")
    monkeypatch.setattr(api, "_environment", lambda: "test")
    monkeypatch.setattr(api, "_mfa_key", lambda: "x" * 40)
    return TestClient(app)


async def _no_rate_limit(*args, **kwargs):
    return None


def test_invitation_and_member_http_routes_dispatch_with_authenticated_principal(monkeypatch):
    client = _client(monkeypatch)
    monkeypatch.setattr(api, "enforce_login_rate_limit", _no_rate_limit)
    calls = {}

    def create(database_url, principal, email, role, *, environment):
        calls["create"] = (database_url, principal, email, role, environment)
        return {"invitation_id": "invite-1"}

    def accept(database_url, token, tenant_id, password, **kwargs):
        calls["accept"] = (database_url, token, tenant_id, password, kwargs)
        return {"tenant_id": tenant_id, "access_token": "session"}

    def list_members(database_url, *, principal, environment):
        calls["list"] = (database_url, principal, environment)
        return [{"user_id": "user-2", "role": "technician"}]

    def update_role(database_url, principal, user_id, role, *, environment):
        calls["role"] = (database_url, principal, user_id, role, environment)

    def revoke_member(database_url, principal, user_id, *, environment):
        calls["revoke"] = (database_url, principal, user_id, environment)

    monkeypatch.setattr(api, "create_postgres_invitation", create)
    monkeypatch.setattr(api, "accept_postgres_invitation", accept)
    monkeypatch.setattr(api, "list_postgres_members", list_members)
    monkeypatch.setattr(api, "update_postgres_member_role", update_role)
    monkeypatch.setattr(api, "revoke_postgres_member", revoke_member)

    created = client.post(
        "/api/v1/postgres-identity/invitations",
        headers={"Authorization": "Bearer test-session"},
        json={"email": "tech@example.com", "role": "technician"},
    )
    assert created.status_code == 201
    assert created.json() == {"invitation_id": "invite-1"}
    assert calls["create"] == (
        "postgresql+psycopg://identity/db", _principal(),
        "tech@example.com", "technician", "test",
    )

    accepted = client.post(
        "/api/v1/postgres-identity/invitations/accept",
        json={
            "invitation_token": "i" * 32,
            "tenant_id": "tenant-1",
            "password": "Strong-Invitation-Password-2026!",
            "mfa_code": "123456",
        },
    )
    assert accepted.status_code == 200
    assert accepted.json()["tenant_id"] == "tenant-1"
    assert calls["accept"][1:4] == (
        "i" * 32, "tenant-1", "Strong-Invitation-Password-2026!",
    )
    assert calls["accept"][4]["mfa_code"] == "123456"
    assert calls["accept"][4]["mfa_encryption_key"] == "x" * 40

    members = client.get(
        "/api/v1/postgres-identity/members",
        headers={"Authorization": "Bearer test-session"},
    )
    assert members.status_code == 200
    assert members.json()["members"][0]["user_id"] == "user-2"

    role = client.patch(
        "/api/v1/postgres-identity/members/user-2/role",
        headers={"Authorization": "Bearer test-session"},
        json={"role": "viewer"},
    )
    assert role.status_code == 200
    assert role.json() == {"updated": True}
    assert calls["role"][2:4] == ("user-2", "viewer")

    revoked = client.delete(
        "/api/v1/postgres-identity/members/user-2",
        headers={"Authorization": "Bearer test-session"},
    )
    assert revoked.status_code == 204
    assert calls["revoke"][2] == "user-2"


def test_email_verification_http_routes_are_tenant_bound_and_rate_limited(monkeypatch):
    client = _client(monkeypatch)
    calls = {"limits": [], "issued": [], "verified": []}

    async def rate_limit(request, key, action):
        calls["limits"].append(action)

    monkeypatch.setattr(api, "enforce_account_action_rate_limit", rate_limit)
    monkeypatch.setattr(api, "issue_postgres_email_verification",
                        lambda database_url, email, tenant_id, **kw: (
                            calls["issued"].append((database_url, email, tenant_id, kw))
                            or "verification-token"
                        ))
    monkeypatch.setattr(api, "_send_postgres_account_action_email",
                        lambda email, token, **kw: calls.update(sent=(email, token, kw)))
    monkeypatch.setattr(api, "verify_postgres_email",
                        lambda database_url, token, tenant_id, **kw: (
                            calls["verified"].append((database_url, token, tenant_id, kw))
                            or True
                        ))
    from app.api import routes as legacy_routes
    monkeypatch.setattr(legacy_routes, "_account_email_base_url",
                        lambda: "https://accounts.example.test")

    requested = client.post(
        "/api/v1/postgres-identity/email-verification/request",
        json={"email": "owner@example.com", "tenant_id": "tenant-1"},
    )
    assert requested.status_code == 202
    assert requested.json()["message"].startswith("If the account is eligible")
    assert calls["issued"][0][1:3] == ("owner@example.com", "tenant-1")
    assert calls["sent"][0:2] == ("owner@example.com", "verification-token")

    confirmed = client.post(
        "/api/v1/postgres-identity/email-verification/confirm",
        json={"token": "v" * 32, "tenant_id": "tenant-1"},
    )
    assert confirmed.status_code == 200
    assert confirmed.json() == {"email_verified": True}
    assert calls["verified"][0][1:3] == ("v" * 32, "tenant-1")
    assert calls["limits"] == [
        "postgres_verification_request", "postgres_verification_consume",
    ]


def test_password_recovery_http_routes_are_tenant_bound_and_rate_limited(monkeypatch):
    client = _client(monkeypatch)
    calls = {"limits": [], "issued": [], "reset": []}

    async def rate_limit(request, key, action):
        calls["limits"].append(action)

    monkeypatch.setattr(api, "enforce_account_action_rate_limit", rate_limit)
    monkeypatch.setattr(api, "issue_postgres_password_reset",
                        lambda database_url, email, **kw: (
                            calls["issued"].append((database_url, email, kw))
                            or "password-reset-token"
                        ))
    monkeypatch.setattr(api, "reset_postgres_password",
                        lambda database_url, token, password, tenant_id, **kw: (
                            calls["reset"].append(
                                (database_url, token, password, tenant_id, kw)
                            ) or True
                        ))
    monkeypatch.setattr(api, "_send_postgres_account_action_email",
                        lambda email, token, **kw: calls.update(sent=(email, token, kw)))
    from app.api import routes as legacy_routes
    monkeypatch.setattr(legacy_routes, "_account_email_base_url",
                        lambda: "https://accounts.example.test")

    requested = client.post(
        "/api/v1/postgres-identity/password-reset/request",
        json={"email": "owner@example.com", "tenant_id": "tenant-1"},
    )
    assert requested.status_code == 202
    assert calls["issued"][0][1] == "owner@example.com"
    assert calls["sent"][1] == "password-reset-token"

    confirmed = client.post(
        "/api/v1/postgres-identity/password-reset/confirm",
        json={
            "token": "r" * 32,
            "tenant_id": "tenant-1",
            "new_password": "Brand-New-Strong-Password-2026!",
        },
    )
    assert confirmed.status_code == 200
    assert confirmed.json() == {
        "password_reset": True,
        "sessions_invalidated_globally": True,
    }
    assert calls["reset"][0][1:4] == (
        "r" * 32, "Brand-New-Strong-Password-2026!", "tenant-1",
    )
    assert calls["limits"] == [
        "postgres_password_reset_request", "postgres_password_reset_consume",
    ]


def test_mfa_step_up_and_session_lifecycle_http_dispatch(monkeypatch):
    client = _client(monkeypatch)
    calls = {"limits": [], "step_up": [], "begin": [], "confirm": [], "revoke_all": []}

    async def rate_limit(request, user_id, action):
        calls["limits"].append((user_id, action))

    monkeypatch.setattr(api, "enforce_mfa_rate_limit", rate_limit)

    def issue_step_up(database_url, **kwargs):
        calls["step_up"].append((database_url, kwargs))
        return {"challenge": "c" * 48, "action": kwargs["action"], "expires_in": 300}

    monkeypatch.setattr(api, "issue_postgres_step_up_challenge", issue_step_up)
    monkeypatch.setattr(
        api, "begin_postgres_mfa",
        lambda database_url, principal, key, **kw: (
            calls["begin"].append((database_url, principal, key, kw))
            or {"secret": "synthetic-secret", "otpauth_uri": "otpauth://test"}
        ),
    )
    monkeypatch.setattr(
        api, "confirm_postgres_mfa",
        lambda database_url, principal, code, key, **kw: (
            calls["confirm"].append((database_url, principal, code, key, kw))
            or {
                "recovery_codes": ["one-time-recovery-code"],
                "access_token": "rotated-session",
                "token_type": "bearer",
                "expires_in": 3600,
            }
        ),
    )
    monkeypatch.setattr(
        api, "revoke_all_postgres_sessions",
        lambda database_url, *, principal, environment: (
            calls["revoke_all"].append((database_url, principal, environment)) or 3
        ),
    )

    headers = {"Authorization": "Bearer test-session"}
    step_up = client.post(
        "/api/v1/postgres-identity/mfa/step-up",
        headers=headers,
        json={"action": "mfa.enrol", "password": "current-password"},
    )
    assert step_up.status_code == 200
    assert step_up.json()["challenge"] == "c" * 48
    assert calls["step_up"][0][1]["session_token"] == "test-session"
    assert calls["step_up"][0][1]["action"] == "mfa.enrol"

    enrolled = client.post(
        "/api/v1/postgres-identity/mfa/enrol",
        headers=headers,
        json={"challenge": "c" * 48},
    )
    assert enrolled.status_code == 200
    assert enrolled.json()["secret"] == "synthetic-secret"
    assert calls["begin"][0][2] == "x" * 40
    assert calls["begin"][0][3]["session_token"] == "test-session"
    assert calls["begin"][0][3]["challenge"] == "c" * 48

    confirm_step_up = client.post(
        "/api/v1/postgres-identity/mfa/step-up",
        headers=headers,
        json={"action": "mfa.confirm", "password": "current-password"},
    )
    assert confirm_step_up.status_code == 200
    confirmed = client.post(
        "/api/v1/postgres-identity/mfa/confirm",
        headers=headers,
        json={"code": "123456", "challenge": "c" * 48},
    )
    assert confirmed.status_code == 200
    assert confirmed.json() == {
        "enabled": True,
        "recovery_codes": ["one-time-recovery-code"],
        "access_token": "rotated-session",
        "token_type": "bearer",
        "expires_in": 3600,
    }
    assert calls["confirm"][0][2:4] == ("123456", "x" * 40)
    assert calls["confirm"][0][4]["session_token"] == "test-session"

    revoked = client.post(
        "/api/v1/postgres-identity/sessions/revoke-all", headers=headers
    )
    assert revoked.status_code == 200
    assert revoked.json() == {
        "revoked_sessions": 3,
        "reauthentication_required": True,
    }
    assert calls["revoke_all"][0][1:] == (_principal(), "test")
    assert calls["limits"] == [
        ("user-1", "step_up"), ("user-1", "postgres_enrol"),
        ("user-1", "step_up"), ("user-1", "postgres_confirm"),
    ]


def test_protected_http_routes_reject_missing_bearer_session(monkeypatch):
    client = TestClient(app)
    monkeypatch.setattr(api.settings, "AXIS_POSTGRES_IDENTITY_API_ENABLED", True)
    monkeypatch.setattr(api.settings, "AXIS_IDENTITY_DATABASE_URL",
                        "postgresql+psycopg://identity/db")
    response = client.get("/api/v1/postgres-identity/members")
    assert response.status_code == 401
    assert response.json()["detail"] == "Bearer session required"


def test_http_session_inventory_and_current_revoke_dispatch(monkeypatch):
    client = _client(monkeypatch)
    calls = {"listed": [], "revoked": []}

    def list_sessions(database_url, *, principal, current_token, environment):
        calls["listed"].append((database_url, principal, current_token, environment))
        return [
            {"created_at": "2026-12-23T00:00:00Z", "expires_at": "2026-12-24T00:00:00Z",
             "is_current": True}
        ]

    def revoke_session(database_url, token, *, tenant_id, environment):
        calls["revoked"].append((database_url, token, tenant_id, environment))
        return True

    monkeypatch.setattr(api, "list_postgres_sessions", list_sessions)
    monkeypatch.setattr(api, "revoke_postgres_session", revoke_session)
    headers = {"Authorization": "Bearer synthetic-session"}

    inventory = client.get("/api/v1/postgres-identity/sessions", headers=headers)
    assert inventory.status_code == 200
    assert inventory.json()["sessions"][0]["is_current"] is True
    assert calls["listed"][0][2] == "synthetic-session"

    revoked = client.post(
        "/api/v1/postgres-identity/sessions/revoke-current", headers=headers
    )
    assert revoked.status_code == 200
    assert revoked.json() == {
        "revoked": True, "reauthentication_required": True,
    }
    assert calls["revoked"][0][1:] == (
        "synthetic-session", "tenant-1", "test",
    )


def test_mfa_disable_and_recovery_regeneration_http_dispatch(monkeypatch):
    client = _client(monkeypatch)
    calls = {"limits": [], "disable": [], "regenerate": []}

    async def rate_limit(request, user_id, action):
        calls["limits"].append((user_id, action))

    monkeypatch.setattr(api, "enforce_mfa_rate_limit", rate_limit)

    def disable(database_url, principal, **kwargs):
        calls["disable"].append((database_url, principal, kwargs))
        return {"enabled": False, "access_token": "rotated", "sessions_invalidated_globally": True}

    def regenerate(database_url, principal, **kwargs):
        calls["regenerate"].append((database_url, principal, kwargs))
        return {"recovery_codes": ["NEW-CODE"], "access_token": "rotated", "sessions_invalidated_globally": True}

    monkeypatch.setattr(api, "disable_postgres_mfa", disable)
    monkeypatch.setattr(api, "regenerate_postgres_mfa_recovery_codes", regenerate)
    headers = {"Authorization": "Bearer test-session"}

    disabled = client.post(
        "/api/v1/postgres-identity/mfa/disable",
        headers=headers, json={"challenge": "d" * 48},
    )
    assert disabled.status_code == 200
    assert disabled.json()["enabled"] is False
    assert calls["disable"][0][2]["session_token"] == "test-session"
    assert calls["disable"][0][2]["challenge"] == "d" * 48

    regenerated = client.post(
        "/api/v1/postgres-identity/mfa/recovery-codes/regenerate",
        headers=headers, json={"challenge": "r" * 48},
    )
    assert regenerated.status_code == 200
    assert regenerated.json()["recovery_codes"] == ["NEW-CODE"]
    assert calls["regenerate"][0][2]["session_token"] == "test-session"
    assert calls["regenerate"][0][2]["challenge"] == "r" * 48
    assert calls["limits"] == [
        ("user-1", "disable"), ("user-1", "recovery_regenerate"),
    ]

    invalid_action = client.post(
        "/api/v1/postgres-identity/mfa/step-up",
        headers=headers,
        json={"action": "mfa.unknown", "password": "current-password"},
    )
    assert invalid_action.status_code == 422
