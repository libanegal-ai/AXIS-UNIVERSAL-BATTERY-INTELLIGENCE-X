from __future__ import annotations

import pytest

from app.services.identity import IdentityError
from app.services.postgres_identity_runtime import (
    _audit_hash,
    login_postgres,
    register_company_postgres,
)


def test_postgres_login_requires_explicit_tenant_before_database_access():
    with pytest.raises(IdentityError, match="tenant_id is required"):
        login_postgres(
            "postgresql://axis:secret@localhost/axis",
            "user@example.com",
            "a sufficiently long password",
            " ",
        )


@pytest.mark.parametrize(
    ("company", "email", "password"),
    [
        (" ", "owner@example.com", "a sufficiently long password"),
        ("Valid Company", "not-an-email", "a sufficiently long password"),
        ("Valid Company", "owner@example.com", "short"),
    ],
)
def test_postgres_registration_rejects_invalid_input_before_database_access(
    company, email, password
):
    with pytest.raises(IdentityError):
        register_company_postgres(
            "postgresql://axis:secret@localhost/axis",
            company,
            email,
            password,
        )


def test_audit_hash_is_deterministic_for_identical_event_payload():
    values = {
        "event_id": "00000000-0000-4000-8000-000000000001",
        "tenant_id": "00000000-0000-4000-8000-000000000002",
        "actor_user_id": "00000000-0000-4000-8000-000000000003",
        "action": "company.registered",
        "occurred_at": "2026-12-23T00:00:00+00:00",
        "metadata": {},
    }
    from app.services.postgres_identity_runtime import _append_audit

    # Exercise the canonical digest contract without a live database.
    import hashlib
    import json

    canonical = json.dumps(values, sort_keys=True, separators=(",", ":")).encode()
    expected = hashlib.sha256(canonical).hexdigest()
    assert _audit_hash(**values) == expected
