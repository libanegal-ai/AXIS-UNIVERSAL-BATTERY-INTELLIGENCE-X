import sqlite3

from fastapi.testclient import TestClient

from app.config import settings
from app.main import app
from app.services.identity import register_company

client = TestClient(app)
PASSWORD = "Correct-Horse-Battery-42!"


def configure_admin(monkeypatch, tmp_path):
    identity_db = tmp_path / "identity.sqlite3"
    registered = register_company(
        identity_db, "AXIS Platform Operations", "reviewer@example.com", PASSWORD
    )
    connection = sqlite3.connect(identity_db)
    try:
        connection.execute(
            """INSERT INTO platform_roles (user_id, role, granted_by, granted_at)
               VALUES (?, 'dataset_rights_reviewer', ?, '2026-12-22T00:00:00+00:00')""",
            (registered["user_id"], "offline-test-provisioning"),
        )
        connection.commit()
    finally:
        connection.close()

    monkeypatch.setattr(settings, "AXIS_IDENTITY_DB_PATH", str(identity_db))
    monkeypatch.setattr(
        settings, "AXIS_RIGHTS_SIGNING_KEY",
        "test-rights-signing-key-with-at-least-32-bytes",
    )
    monkeypatch.setattr(settings, "AXIS_ADMIN_DB_PATH", str(tmp_path / "admin.sqlite3"))
    return {"Authorization": f"Bearer {registered['access_token']}"}


def review_payload():
    return {
        "status": "COMMERCIAL_APPROVED",
        "dataset_title": "Synthetic approved fixture",
        "source_url": "https://example.invalid/data",
        "dataset_version": "test-1",
        "file_names": ["fixture.csv"],
        "licence_id": "CC0-1.0",
        "licence_url": "https://creativecommons.org/publicdomain/zero/1.0/",
        "attribution_text": "",
        "source_sha256": "a" * 64,
        "third_party_rights_checked": True,
        "privacy_and_database_rights_checked": True,
        "commercial_purpose": "Automated test only",
        "permission_reference": "",
        "legal_review_completed": True,
    }


def test_admin_endpoints_fail_closed_without_credentials():
    response = client.get("/api/v1/admin/audit/verify")
    assert response.status_code == 401


def test_admin_can_sign_and_verify_review(tmp_path, monkeypatch):
    headers = configure_admin(monkeypatch, tmp_path)
    response = client.post(
        "/api/v1/admin/dataset-reviews",
        headers=headers,
        json=review_payload(),
    )
    assert response.status_code == 200
    signed = response.json()["review"]
    assert signed["reviewer"]
    assert signed["approval_signature"]

    verification = client.get("/api/v1/admin/audit/verify", headers=headers)
    assert verification.status_code == 200
    assert verification.json()["valid"] is True
    assert verification.json()["checked_events"] == 1


def test_admin_rejects_pending_rights_review(tmp_path, monkeypatch):
    headers = configure_admin(monkeypatch, tmp_path)
    payload = review_payload()
    payload["status"] = "PERMISSION_PENDING"
    response = client.post(
        "/api/v1/admin/dataset-reviews",
        headers=headers,
        json=payload,
    )
    assert response.status_code == 422


def test_admin_revocation_is_recorded(tmp_path, monkeypatch):
    headers = configure_admin(monkeypatch, tmp_path)
    approved = client.post(
        "/api/v1/admin/dataset-reviews",
        headers=headers,
        json=review_payload(),
    ).json()["review"]
    response = client.post(
        "/api/v1/admin/dataset-reviews/revoke",
        headers=headers,
        json={
            "approval_signature": approved["approval_signature"],
            "reason": "Written permission was withdrawn",
        },
    )
    assert response.status_code == 200
    verification = client.get("/api/v1/admin/audit/verify", headers=headers)
    assert verification.json()["checked_events"] == 2
