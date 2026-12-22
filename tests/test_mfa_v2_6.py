import time

import pytest
from fastapi.testclient import TestClient

from app.config import settings
from app.main import app
from app.services.identity import IdentityError, login, register_company
from app.services.mfa import _totp, begin_mfa, confirm_mfa

PASSWORD = "Correct-Horse-Battery-42!"
MFA_KEY = "test-only-encryption-key-material-32-bytes-minimum"


def _enrol(database, owner):
    pending = begin_mfa(database, owner["user_id"], MFA_KEY)
    secret = pending["secret"]
    code = _totp(secret, int(time.time() // 30) * 30)
    recovery_codes = confirm_mfa(database, owner["user_id"], code, MFA_KEY)
    return secret, recovery_codes


def test_totp_mfa_required_and_replay_is_rejected(tmp_path, monkeypatch):
    database = tmp_path / "identity.sqlite3"
    owner = register_company(database, "MFA Ltd", "mfa@example.com", PASSWORD)
    monkeypatch.setattr(settings, "AXIS_MFA_ENCRYPTION_KEY", MFA_KEY)
    secret, recovery = _enrol(database, owner)
    code = _totp(secret, int(time.time() // 30) * 30)

    with pytest.raises(IdentityError, match="MFA"):
        login(database, "mfa@example.com", PASSWORD)
    authenticated = login(database, "mfa@example.com", PASSWORD, mfa_code=code)
    assert authenticated["access_token"]

    with pytest.raises(IdentityError, match="MFA"):
        login(database, "mfa@example.com", PASSWORD, mfa_code=code)

    recovery_login = login(
        database, "mfa@example.com", PASSWORD, mfa_code=recovery[0]
    )
    assert recovery_login["access_token"]
    with pytest.raises(IdentityError, match="MFA"):
        login(database, "mfa@example.com", PASSWORD, mfa_code=recovery[0])


def test_mfa_enrollment_api_requires_encryption_key(tmp_path, monkeypatch):
    database = tmp_path / "identity.sqlite3"
    owner = register_company(database, "MFA API Ltd", "api-mfa@example.com", PASSWORD)
    monkeypatch.setattr(settings, "AXIS_IDENTITY_DB_PATH", str(database))
    monkeypatch.setattr(settings, "AXIS_MFA_ENCRYPTION_KEY", None)
    client = TestClient(app)
    headers = {"Authorization": f"Bearer {owner['access_token']}"}

    response = client.post("/api/v1/identity/mfa/enrol", headers=headers)
    assert response.status_code == 503
