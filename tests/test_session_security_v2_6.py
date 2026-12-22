import pytest
from fastapi.testclient import TestClient

from app.config import settings
from app.main import app
from app.services.identity import IdentityError, authenticate, login, register_company
from app.services.session_management import list_sessions, revoke_all_sessions

PASSWORD = "Correct-Horse-Battery-42!"


def test_session_inventory_is_tenant_and_user_scoped(tmp_path):
    database = tmp_path / "identity.sqlite3"
    owner = register_company(database, "Sessions Ltd", "owner@example.com", PASSWORD)
    second = login(database, "owner@example.com", PASSWORD)
    sessions = list_sessions(
        database, user_id=owner["user_id"], tenant_id=owner["tenant_id"],
        current_token=owner["access_token"],
    )
    assert len(sessions) == 2
    assert sum(item["is_current"] for item in sessions) == 1
    assert all("token_hash" not in item for item in sessions)
    assert authenticate(database, second["access_token"]).user_id == owner["user_id"]


def test_revoke_all_sessions_removes_all_sessions_for_tenant_user(tmp_path):
    database = tmp_path / "identity.sqlite3"
    owner = register_company(database, "Sessions Ltd", "owner@example.com", PASSWORD)
    second = login(database, "owner@example.com", PASSWORD)
    count = revoke_all_sessions(
        database, user_id=owner["user_id"], tenant_id=owner["tenant_id"]
    )
    assert count == 2
    for token in (owner["access_token"], second["access_token"]):
        with pytest.raises(IdentityError, match="invalid or expired"):
            authenticate(database, token)


def test_session_management_api_lists_and_revokes_all(tmp_path, monkeypatch):
    database = tmp_path / "identity.sqlite3"
    owner = register_company(database, "Sessions API Ltd", "api@example.com", PASSWORD)
    login(database, "api@example.com", PASSWORD)
    monkeypatch.setattr(settings, "AXIS_IDENTITY_DB_PATH", str(database))
    client = TestClient(app)
    headers = {"Authorization": f"Bearer {owner['access_token']}"}

    listed = client.get("/api/v1/identity/sessions", headers=headers)
    assert listed.status_code == 200
    assert len(listed.json()["sessions"]) == 2

    revoked = client.post("/api/v1/identity/sessions/revoke-all", headers=headers)
    assert revoked.status_code == 200
    assert revoked.json()["revoked_sessions"] == 2
    assert client.get("/api/v1/identity/sessions", headers=headers).status_code == 401
