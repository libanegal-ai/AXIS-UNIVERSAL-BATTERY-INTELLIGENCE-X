from fastapi.testclient import TestClient

from app.config import settings
from app.main import app
from app.services.identity import register_company

client = TestClient(app)


def test_tenant_telemetry_requires_bearer_session():
    response = client.post(
        "/api/v1/telemetry/analyse-and-store",
        files={"file": ("vehicle.csv", "timestamp_s,pack_voltage_v,pack_current_a,pack_temperature_c\n0,360,1,25\n", "text/csv")},
    )
    assert response.status_code == 401


def test_tenant_telemetry_fails_closed_when_database_is_not_configured(tmp_path, monkeypatch):
    identity_db = tmp_path / "identity.sqlite3"
    account = register_company(
        identity_db, "No DB Tenant", "no-db@example.com",
        "Strong-Test-Password-2026!",
    )
    monkeypatch.setattr(settings, "AXIS_IDENTITY_DB_PATH", str(identity_db))
    monkeypatch.setattr(settings, "AXIS_TENANT_DATABASE_URL", None)
    response = client.post(
        "/api/v1/telemetry/analyse-and-store",
        headers={"Authorization": f"Bearer {account['access_token']}"},
        files={"file": ("vehicle.csv", "timestamp_s,pack_voltage_v,pack_current_a,pack_temperature_c\n0,360,1,25\n", "text/csv")},
    )
    assert response.status_code == 503
