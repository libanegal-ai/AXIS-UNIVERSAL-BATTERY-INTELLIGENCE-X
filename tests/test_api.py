from fastapi.testclient import TestClient

from app.config import settings
from app.main import app

client = TestClient(app)


def test_telemetry_api_fails_closed_without_server_key(monkeypatch):
    monkeypatch.setattr(settings, "API_KEY", None)
    response = client.post(
        "/api/v1/telemetry/analyse",
        files={"file": ("telemetry.csv", "t,v,i,temp\n0,360,1,25\n1,359,1,25\n", "text/csv")},
    )
    assert response.status_code == 503


def test_telemetry_api_rejects_missing_or_invalid_key(monkeypatch):
    monkeypatch.setattr(settings, "API_KEY", "test-api-key-that-is-not-production")
    response = client.post(
        "/api/v1/telemetry/analyse",
        files={"file": ("telemetry.csv", "t,v,i,temp\n0,360,1,25\n1,359,1,25\n", "text/csv")},
    )
    assert response.status_code == 401


def test_telemetry_api_analyzes_csv_with_valid_key(monkeypatch):
    monkeypatch.setattr(settings, "API_KEY", "test-api-key-that-is-not-production")
    csv_data = (
        "timestamp_s,pack_voltage_v,pack_current_a,pack_temperature_c\n"
        "0,360,10,25\n"
        "360,360,10,25\n"
    )
    response = client.post(
        "/api/v1/telemetry/analyse",
        headers={"X-AXIS-API-Key": "test-api-key-that-is-not-production"},
        files={"file": ("telemetry.csv", csv_data, "text/csv")},
        data={"rated_capacity_ah": "2"},
    )
    assert response.status_code == 200
    payload = response.json()
    assert payload["report"]["sample_count"] == 2
    assert payload["report"]["discharge_capacity_ah"] == 1.0
    assert payload["report"]["soh_status"] == "ESTIMATED_FROM_THIS_EXPORT"
    assert "not an OEM diagnosis" in payload["notice"]


def test_telemetry_api_rejects_non_csv_upload(monkeypatch):
    monkeypatch.setattr(settings, "API_KEY", "test-api-key-that-is-not-production")
    response = client.post(
        "/api/v1/telemetry/analyse",
        headers={"X-AXIS-API-Key": "test-api-key-that-is-not-production"},
        files={"file": ("telemetry.json", "{}", "application/json")},
    )
    assert response.status_code == 415


def test_telemetry_api_rejects_invalid_csv(monkeypatch):
    monkeypatch.setattr(settings, "API_KEY", "test-api-key-that-is-not-production")
    response = client.post(
        "/api/v1/telemetry/analyse",
        headers={"X-AXIS-API-Key": "test-api-key-that-is-not-production"},
        files={"file": ("telemetry.csv", "wrong,headers\n1,2\n", "text/csv")},
    )
    assert response.status_code == 422
