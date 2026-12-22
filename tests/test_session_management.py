import pytest
from fastapi.testclient import TestClient

from app.config import settings
from app.main import app
from app.services.identity import IdentityError, authenticate, register_company
from app.services.session_management import revoke_session

PASSWORD = "Correct-Horse-Battery-42!"


def test_logout_revokes_only_the_selected_bearer_session(tmp_path):
    database = tmp_path / "identity.sqlite3"
    created = register_company(
        database, "Session Test Ltd", "owner@example.com", PASSWORD
    )
    second_database = tmp_path / "other.sqlite3"
    second = register_company(
        second_database, "Other Company Ltd", "other@example.com", PASSWORD
    )

    assert revoke_session(database, created["access_token"]) is True
    assert revoke_session(database, created["access_token"]) is False
    with pytest.raises(IdentityError, match="invalid or expired"):
        authenticate(database, created["access_token"])

    assert authenticate(second_database, second["access_token"]).tenant_id == second["tenant_id"]


def test_logout_endpoint_revokes_authenticated_session(tmp_path, monkeypatch):
    database = tmp_path / "identity.sqlite3"
    created = register_company(
        database, "Logout API Ltd", "logout@example.com", PASSWORD
    )
    monkeypatch.setattr(settings, "AXIS_IDENTITY_DB_PATH", str(database))
    client = TestClient(app)

    response = client.post(
        "/api/v1/identity/logout",
        headers={"Authorization": f"Bearer {created['access_token']}"},
    )
    assert response.status_code == 204

    with pytest.raises(IdentityError, match="invalid or expired"):
        authenticate(database, created["access_token"])
