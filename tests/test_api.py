import sqlite3

# ruff: noqa: I001
from fastapi.testclient import TestClient

from app.services.identity import register_company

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
    assert "Not an OEM diagnosis" in payload["notice"]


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



def _register_platform_user(tmp_path, monkeypatch, *, privileged):
    identity_db = tmp_path / "identity.sqlite3"
    trust_db = tmp_path / "trust.sqlite3"
    monkeypatch.setattr(settings, "AXIS_IDENTITY_DB_PATH", str(identity_db))
    monkeypatch.setattr(settings, "AXIS_ADMIN_DB_PATH", str(trust_db))
    monkeypatch.setattr(settings, "AXIS_RIGHTS_SIGNING_KEY", "test-rights-signing-key-material-32-bytes")
    account = register_company(
        identity_db, "AXIS Rights Review Ltd", "reviewer@example.com",
        "Strong-Test-Password-2026!",
    )
    if privileged:
        connection = sqlite3.connect(identity_db)
        connection.execute(
            "INSERT INTO platform_roles (user_id, role, granted_by, granted_at) "
            "VALUES (?, 'dataset_rights_reviewer', 'offline-test-provisioning', '2026-12-22T00:00:00Z')",
            (account["user_id"],),
        )
        connection.commit()
        connection.close()
    return account


def _rights_review_payload():
    return {
        "status": "COMMERCIAL_APPROVED",
        "dataset_title": "Synthetic rights test fixture",
        "source_url": "https://example.invalid/synthetic",
        "dataset_version": "test-v1",
        "file_names": ["synthetic.csv"],
        "licence_id": "CC0-1.0",
        "licence_url": "https://creativecommons.org/publicdomain/zero/1.0/",
        "attribution_text": "",
        "source_sha256": "a" * 64,
        "third_party_rights_checked": True,
        "privacy_and_database_rights_checked": True,
        "commercial_purpose": "Automated authorization test only",
        "permission_reference": "",
        "legal_review_completed": True,
    }


def test_legacy_admin_token_cannot_access_dataset_rights_endpoint(tmp_path, monkeypatch):
    _register_platform_user(tmp_path, monkeypatch, privileged=False)
    monkeypatch.setattr(settings, "AXIS_ADMIN_API_TOKEN", "legacy-admin-token-for-test")
    response = client.post(
        "/api/v1/admin/dataset-reviews",
        headers={"Authorization": "Bearer legacy-admin-token-for-test"},
        json=_rights_review_payload(),
    )
    assert response.status_code == 401


def test_identity_without_platform_privilege_cannot_approve_dataset(tmp_path, monkeypatch):
    account = _register_platform_user(tmp_path, monkeypatch, privileged=False)
    response = client.post(
        "/api/v1/admin/dataset-reviews",
        headers={"Authorization": f"Bearer {account['access_token']}"},
        json=_rights_review_payload(),
    )
    assert response.status_code == 403


def test_centrally_provisioned_reviewer_can_approve_and_verify(tmp_path, monkeypatch):
    account = _register_platform_user(tmp_path, monkeypatch, privileged=True)
    headers = {"Authorization": f"Bearer {account['access_token']}"}
    approved = client.post(
        "/api/v1/admin/dataset-reviews", headers=headers, json=_rights_review_payload()
    )
    assert approved.status_code == 200
    assert approved.json()["review"]["reviewer"] == account["user_id"]
    verified = client.get("/api/v1/admin/audit/verify", headers=headers)
    assert verified.status_code == 200
    assert verified.json()["valid"] is True
    assert verified.json()["checked_events"] == 1
