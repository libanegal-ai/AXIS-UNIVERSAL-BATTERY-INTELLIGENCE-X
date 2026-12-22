from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from app.api import postgres_identity_routes as api
from app.services.identity import Principal


def test_postgres_identity_api_is_disabled_by_default(monkeypatch):
    monkeypatch.setattr(api.settings, "AXIS_POSTGRES_IDENTITY_API_ENABLED", False)
    with pytest.raises(HTTPException) as exc:
        api._database_url()
    assert exc.value.status_code == 404


def test_enabled_api_requires_postgresql_dsn(monkeypatch):
    monkeypatch.setattr(api.settings, "AXIS_POSTGRES_IDENTITY_API_ENABLED", True)
    monkeypatch.setattr(api.settings, "AXIS_IDENTITY_DATABASE_URL", None)
    with pytest.raises(HTTPException) as exc:
        api._database_url()
    assert exc.value.status_code == 503


def test_mfa_key_fails_closed_when_missing_or_short(monkeypatch):
    monkeypatch.setattr(api.settings, "AXIS_MFA_ENCRYPTION_KEY", "too-short")
    with pytest.raises(HTTPException) as exc:
        api._mfa_key()
    assert exc.value.status_code == 503


@pytest.mark.asyncio
async def test_revoke_all_sessions_passes_principal_by_keyword(monkeypatch):
    principal = Principal(
        user_id="user-1", email="user@example.com", tenant_id="tenant-1",
        company_name="Example", role="owner",
    )
    monkeypatch.setattr(api, "_principal", lambda authorization: principal)
    monkeypatch.setattr(api, "_database_url", lambda: "postgresql://identity/db")
    monkeypatch.setattr(api, "_environment", lambda: "test")
    calls = {}

    def revoke(database_url, *, principal, environment):
        calls.update(database_url=database_url, principal=principal, environment=environment)
        return 2

    monkeypatch.setattr(api, "revoke_all_postgres_sessions", revoke)
    result = await api.revoke_all_sessions("Bearer opaque-token")
    assert result["revoked_sessions"] == 2
    assert calls == {
        "database_url": "postgresql://identity/db",
        "principal": principal,
        "environment": "test",
    }


def test_identity_error_mapping_does_not_expose_database_details():
    exc = RuntimeError("database password leaked in low-level exception")
    mapped = api._identity_failure(exc)
    assert mapped.status_code == 503
    assert "password" not in mapped.detail
