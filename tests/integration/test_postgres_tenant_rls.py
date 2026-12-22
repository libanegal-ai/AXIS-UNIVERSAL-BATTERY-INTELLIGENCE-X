"""PostgreSQL RLS integration tests; use a pre-migrated restricted runtime role."""
from __future__ import annotations

import os
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from sqlalchemy.exc import DBAPIError

from app.config import settings
from app.main import app
from app.services.identity import register_company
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

        with pytest.raises(DBAPIError), tenant_transaction(engine, tenant_b) as connection:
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


def test_telemetry_api_persists_report_only_in_authenticated_tenant(tmp_path, monkeypatch):
    identity_db = tmp_path / "identity.sqlite3"
    account_a = register_company(
        identity_db, "Telemetry Tenant A", "tenant-a@example.com",
        "Strong-Test-Password-2026!",
    )
    account_b = register_company(
        identity_db, "Telemetry Tenant B", "tenant-b@example.com",
        "Strong-Test-Password-2026!",
    )
    monkeypatch.setattr(settings, "AXIS_IDENTITY_DB_PATH", str(identity_db))
    monkeypatch.setattr(settings, "AXIS_TENANT_DATABASE_URL", DATABASE_URL)

    csv_data = (
        "timestamp_s,pack_voltage_v,pack_current_a,pack_temperature_c\n"
        "0,360,10,25\n"
        "360,360,10,25\n"
    )
    client = TestClient(app)
    response = client.post(
        "/api/v1/telemetry/analyse-and-store",
        headers={"Authorization": f"Bearer {account_a['access_token']}"},
        files={"file": ("vehicle.csv", csv_data, "text/csv")},
        data={"rated_capacity_ah": "2"},
    )
    assert response.status_code == 201, response.text
    record_id = response.json()["analysis_record_id"]
    assert response.json()["tenant_id"] == account_a["tenant_id"]

    engine = create_engine(DATABASE_URL, pool_pre_ping=True)
    try:
        with tenant_transaction(engine, account_a["tenant_id"]) as connection:
            own_count = connection.execute(
                text("SELECT count(*) FROM axis.telemetry_analysis_records WHERE id=:id"),
                {"id": record_id},
            ).scalar_one()
            assert own_count == 1

        with tenant_transaction(engine, account_b["tenant_id"]) as connection:
            other_count = connection.execute(
                text("SELECT count(*) FROM axis.telemetry_analysis_records WHERE id=:id"),
                {"id": record_id},
            ).scalar_one()
            assert other_count == 0
    finally:
        with tenant_transaction(engine, account_a["tenant_id"]) as connection:
            connection.execute(
                text("DELETE FROM axis.telemetry_analysis_records WHERE id=:id"),
                {"id": record_id},
            )
        engine.dispose()
