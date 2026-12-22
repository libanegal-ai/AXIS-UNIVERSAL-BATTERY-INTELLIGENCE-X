"""Optional PostgreSQL RLS integration tests.

Set AXIS_TEST_POSTGRES_URL to a pre-migrated, restricted runtime-role URL.
The URL must not connect as a superuser or a BYPASSRLS role.
"""
from __future__ import annotations

import os
from uuid import uuid4

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.exc import DBAPIError

from app.services.tenant_database import tenant_transaction

DATABASE_URL = os.getenv("AXIS_TEST_POSTGRES_URL")
pytestmark = pytest.mark.skipif(
    not DATABASE_URL,
    reason="AXIS_TEST_POSTGRES_URL is not configured for PostgreSQL RLS integration",
)


def test_battery_records_are_isolated_and_writes_are_tenant_checked():
    engine = create_engine(DATABASE_URL, pool_pre_ping=True)
    tenant_a, tenant_b = str(uuid4()), str(uuid4())
    battery_id = f"rls-test-{uuid4()}"
    try:
        with tenant_transaction(engine, tenant_a) as connection:
            connection.execute(
                text(
                    """INSERT INTO axis.battery_records
                       (tenant_id, battery_id, manufacturer, chemistry)
                       VALUES (:tenant_id, :battery_id, 'AXIS test fixture', 'other')"""
                ),
                {"tenant_id": tenant_a, "battery_id": battery_id},
            )

        with tenant_transaction(engine, tenant_b) as connection:
            visible = connection.execute(
                text("SELECT count(*) FROM axis.battery_records WHERE battery_id=:battery_id"),
                {"battery_id": battery_id},
            ).scalar_one()
            assert visible == 0

        with pytest.raises(DBAPIError):
            with tenant_transaction(engine, tenant_b) as connection:
                connection.execute(
                    text(
                        """INSERT INTO axis.battery_records
                           (tenant_id, battery_id, manufacturer, chemistry)
                           VALUES (:tenant_id, :battery_id, 'Cross-tenant attempt', 'other')"""
                    ),
                    {"tenant_id": tenant_a, "battery_id": f"{battery_id}-forged"},
                )
    finally:
        with tenant_transaction(engine, tenant_a) as connection:
            connection.execute(
                text("DELETE FROM axis.battery_records WHERE battery_id=:battery_id"),
                {"battery_id": battery_id},
            )
        engine.dispose()
