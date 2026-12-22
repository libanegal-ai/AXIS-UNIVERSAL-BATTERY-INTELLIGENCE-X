from __future__ import annotations

import os
from uuid import uuid4

import pytest

from app.services.postgres_identity import (
    IdentityDatabaseConfigurationError,
    identity_transaction,
    normalize_identity_database_url,
)


def test_normalizes_psycopg_scheme_without_exposing_credentials():
    normalized = normalize_identity_database_url(
        "postgresql+psycopg://user:secret@localhost:5432/axis_test"
    )
    assert normalized == "postgresql://user:secret@localhost:5432/axis_test"


@pytest.mark.parametrize(
    "value",
    ["", "sqlite:///tmp/axis.db", "https://example.invalid/db", "postgresql://"],
)
def test_rejects_invalid_identity_database_urls(value):
    with pytest.raises(IdentityDatabaseConfigurationError):
        normalize_identity_database_url(value)


def test_production_requires_full_certificate_verification():
    with pytest.raises(IdentityDatabaseConfigurationError, match="sslmode=verify-full"):
        normalize_identity_database_url(
            "postgresql://axis:secret@db.example.invalid/axis",
            environment="production",
        )
    normalized = normalize_identity_database_url(
        "postgresql://axis:secret@db.example.invalid/axis?sslmode=verify-full",
        environment="production",
    )
    assert "sslmode=verify-full" in normalized


def test_restricted_postgres_role_and_transaction_local_tenant_context():
    database_url = os.getenv("AXIS_TEST_POSTGRES_URL")
    if not database_url:
        pytest.skip("AXIS_TEST_POSTGRES_URL is not configured")

    tenant_id = str(uuid4())
    user_id = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
    event_id = str(uuid4())

    # Deliberately abort after assertions so this integration test leaves no
    # fixture rows behind in the shared CI database.
    class RollbackProbe(Exception):
        pass

    with pytest.raises(RollbackProbe):
        with identity_transaction(database_url, tenant_id=tenant_id) as connection:
            connection.execute(
                "INSERT INTO axis.tenants(id, name) VALUES (%s, %s)",
                (tenant_id, "PostgreSQL identity runtime test"),
            )
            connection.execute(
                """
                INSERT INTO axis.identity_memberships(tenant_id, user_id, role)
                VALUES (%s, %s, 'owner')
                """,
                (tenant_id, user_id),
            )
            connection.execute(
                """
                INSERT INTO axis.identity_audit_events
                    (event_id, tenant_id, actor_user_id, action, event_hash)
                VALUES (%s, %s, %s, %s, %s)
                """,
                (event_id, tenant_id, user_id, "ci.runtime.context", "c" * 64),
            )
            visible = connection.execute(
                "SELECT id FROM axis.tenants"
            ).fetchall()
            assert [str(row["id"]) for row in visible] == [tenant_id]
            current = connection.execute(
                "SELECT current_setting('axis.tenant_id', true) AS tenant_id"
            ).fetchone()
            assert current["tenant_id"] == tenant_id
            raise RollbackProbe()


def test_rejects_blank_tenant_context():
    database_url = os.getenv("AXIS_TEST_POSTGRES_URL")
    if not database_url:
        pytest.skip("AXIS_TEST_POSTGRES_URL is not configured")
    with pytest.raises(IdentityDatabaseConfigurationError, match="Tenant ID"):
        with identity_transaction(database_url, tenant_id="   "):
            pass
