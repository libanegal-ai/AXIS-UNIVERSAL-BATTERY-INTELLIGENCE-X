# ruff: noqa: I001
from urllib.parse import parse_qs, urlsplit

from fastapi.testclient import TestClient

from app.config import settings
from app.main import app
from app.services.account_tokens import issue_action_token
from app.services.identity import authenticate, login, register_company


client = TestClient(app)
PASSWORD = "Correct-Horse-Battery-42!"


def _configure_account_email(tmp_path, monkeypatch):
    db = tmp_path / "identity.sqlite3"
    monkeypatch.setattr(settings, "AXIS_IDENTITY_DB_PATH", str(db))
    monkeypatch.setattr(settings, "ENVIRONMENT", "test")
    monkeypatch.setattr(settings, "AXIS_REDIS_URL", None)
    monkeypatch.setattr(settings, "AXIS_PUBLIC_APP_URL", "https://app.example.test")
    monkeypatch.setattr(settings, "AXIS_EMAIL_SMTP_HOST", "smtp.example.test")
    monkeypatch.setattr(settings, "AXIS_EMAIL_FROM", "no-reply@example.test")
    monkeypatch.setattr(settings, "AXIS_EMAIL_USE_SSL", False)
    monkeypatch.setattr(settings, "AXIS_EMAIL_USE_STARTTLS", True)
    monkeypatch.setattr(settings, "AXIS_EMAIL_SMTP_USERNAME", None)
    monkeypatch.setattr(settings, "AXIS_EMAIL_SMTP_PASSWORD", None)
    return db


def test_email_verification_request_sends_link_but_never_returns_token(
    tmp_path, monkeypatch
):
    db = _configure_account_email(tmp_path, monkeypatch)
    register_company(db, "AXIS Test Fleet", "owner@example.com", PASSWORD)
    sent = []

    def fake_send(config, *, recipient, subject, text_body, html_body=None):
        sent.append((recipient, subject, text_body, html_body))

    monkeypatch.setattr("app.services.email_delivery.send_email", fake_send)
    known = client.post(
        "/api/v1/identity/email-verification/request",
        json={"email": "owner@example.com"},
    )
    unknown = client.post(
        "/api/v1/identity/email-verification/request",
        json={"email": "unknown@example.com"},
    )
    assert known.status_code == unknown.status_code == 202
    assert known.json() == unknown.json()
    assert len(sent) == 1
    assert sent[0][0] == "owner@example.com"
    assert "token" not in known.text.lower()
    link = sent[0][2].splitlines()[1]
    token = parse_qs(urlsplit(link).query)["token"][0]

    verified = client.post(
        "/api/v1/identity/email-verification/confirm", json={"token": token}
    )
    assert verified.status_code == 200
    assert verified.json()["email_verified"] is True
    replay = client.post(
        "/api/v1/identity/email-verification/confirm", json={"token": token}
    )
    assert replay.status_code == 400


def test_password_reset_api_sends_link_resets_password_and_revokes_sessions(
    tmp_path, monkeypatch
):
    db = _configure_account_email(tmp_path, monkeypatch)
    created = register_company(db, "AXIS Test Fleet", "owner@example.com", PASSWORD)
    sent = []

    def fake_send(config, *, recipient, subject, text_body, html_body=None):
        sent.append((recipient, subject, text_body, html_body))

    monkeypatch.setattr("app.services.email_delivery.send_email", fake_send)
    requested = client.post(
        "/api/v1/identity/password-reset/request",
        json={"email": "owner@example.com"},
    )
    assert requested.status_code == 202
    assert "token" not in requested.text.lower()
    link = sent[0][2].splitlines()[1]
    token = parse_qs(urlsplit(link).query)["token"][0]

    reset = client.post(
        "/api/v1/identity/password-reset/confirm",
        json={"token": token, "new_password": "New-Correct-Horse-2027!"},
    )
    assert reset.status_code == 200
    assert reset.json()["sessions_revoked"] is True
    try:
        authenticate(db, created["access_token"])
        assert False, "The pre-reset session must have been revoked"
    except ValueError as exc:
        assert "invalid or expired" in str(exc)

    logged_in = login(db, "owner@example.com", "New-Correct-Horse-2027!")
    assert authenticate(db, logged_in["access_token"]).email == "owner@example.com"
    replay = client.post(
        "/api/v1/identity/password-reset/confirm",
        json={"token": token, "new_password": "Another-Correct-Horse-2027!"},
    )
    assert replay.status_code == 400


def test_account_email_routes_fail_closed_without_trusted_origin(tmp_path, monkeypatch):
    _configure_account_email(tmp_path, monkeypatch)
    monkeypatch.setattr(settings, "AXIS_PUBLIC_APP_URL", "http://untrusted.example.test")
    response = client.post(
        "/api/v1/identity/password-reset/request",
        json={"email": "nobody@example.com"},
    )
    assert response.status_code == 503


def test_email_provider_error_does_not_change_public_request_response(
    tmp_path, monkeypatch
):
    db = _configure_account_email(tmp_path, monkeypatch)
    register_company(db, "AXIS Test Fleet", "owner@example.com", PASSWORD)

    from app.services.email_delivery import EmailDeliveryError

    def failing_send(*args, **kwargs):
        raise EmailDeliveryError("provider internal diagnostic")

    monkeypatch.setattr("app.services.email_delivery.send_email", failing_send)
    known = client.post(
        "/api/v1/identity/password-reset/request",
        json={"email": "owner@example.com"},
    )
    unknown = client.post(
        "/api/v1/identity/password-reset/request",
        json={"email": "unknown@example.com"},
    )
    assert known.status_code == unknown.status_code == 202
    assert known.json() == unknown.json()


def test_account_action_pages_render_with_strict_security_headers():
    verify = client.get("/verify-email", params={"token": "x" * 32})
    reset = client.get("/reset-password", params={"token": "y" * 32})
    assert verify.status_code == reset.status_code == 200
    assert "email-verification/confirm" in verify.text
    assert "password-reset/confirm" in reset.text
    assert "history.replaceState" in verify.text
    assert "history.replaceState" in reset.text
    for response in (verify, reset):
        assert response.headers["cache-control"] == "no-store, max-age=0"
        assert response.headers["referrer-policy"] == "no-referrer"
        assert "frame-ancestors 'none'" in response.headers["content-security-policy"]
        assert "connect-src 'self'" in response.headers["content-security-policy"]


def test_account_action_pages_reject_missing_or_invalid_token():
    assert client.get("/verify-email").status_code == 422
    assert client.get("/reset-password", params={"token": "short"}).status_code == 422


def test_verified_email_policy_blocks_unverified_login_and_sessions(
    tmp_path, monkeypatch
):
    db = _configure_account_email(tmp_path, monkeypatch)
    created = register_company(db, "AXIS Test Fleet", "owner@example.com", PASSWORD)
    monkeypatch.setattr(settings, "AXIS_REQUIRE_VERIFIED_EMAIL", True)

    denied_login = client.post(
        "/api/v1/identity/login",
        json={"email": "owner@example.com", "password": PASSWORD},
    )
    assert denied_login.status_code == 401
    assert "Email verification is required" in denied_login.json()["detail"]

    denied_session = client.get(
        "/api/v1/identity/me",
        headers={"Authorization": f"Bearer {created['access_token']}"},
    )
    assert denied_session.status_code == 401
    assert "Email verification is required" in denied_session.json()["detail"]

    token = issue_action_token(db, "owner@example.com", "email_verification")
    assert token
    verified = client.post(
        "/api/v1/identity/email-verification/confirm", json={"token": token}
    )
    assert verified.status_code == 200

    allowed_login = client.post(
        "/api/v1/identity/login",
        json={"email": "owner@example.com", "password": PASSWORD},
    )
    assert allowed_login.status_code == 200


def test_registration_with_verified_email_policy_sends_verification_and_no_session(
    tmp_path, monkeypatch
):
    _configure_account_email(tmp_path, monkeypatch)
    monkeypatch.setattr(settings, "AXIS_REQUIRE_VERIFIED_EMAIL", True)
    sent = []

    def fake_send(config, *, recipient, subject, text_body, html_body=None):
        sent.append((recipient, subject, text_body, html_body))

    monkeypatch.setattr("app.services.email_delivery.send_email", fake_send)
    response = client.post(
        "/api/v1/identity/register-company",
        json={
            "company_name": "AXIS Registration Test",
            "email": "new-owner@example.com",
            "password": PASSWORD,
        },
    )
    assert response.status_code == 201
    assert response.json()["email_verification_required"] is True
    assert "access_token" not in response.json()
    assert len(sent) == 1
    link = sent[0][2].splitlines()[1]
    token = parse_qs(urlsplit(link).query)["token"][0]
    verified = client.post(
        "/api/v1/identity/email-verification/confirm", json={"token": token}
    )
    assert verified.status_code == 200
    assert verified.json()["email_verified"] is True


def test_production_gate_requires_explicit_verified_email_policy(monkeypatch):
    from app.services.production_readiness import production_blockers

    monkeypatch.setattr(settings, "ENVIRONMENT", "production")
    monkeypatch.setattr(settings, "AXIS_REQUIRE_VERIFIED_EMAIL", False)
    blocked = production_blockers(settings)
    assert "AXIS_REQUIRE_VERIFIED_EMAIL must be enabled for production" in blocked

    monkeypatch.setattr(settings, "AXIS_REQUIRE_VERIFIED_EMAIL", True)
    unblocked_policy = production_blockers(settings)
    assert "AXIS_REQUIRE_VERIFIED_EMAIL must be enabled for production" not in unblocked_policy
