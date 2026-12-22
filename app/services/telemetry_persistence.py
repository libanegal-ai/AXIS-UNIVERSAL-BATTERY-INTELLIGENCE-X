"""Persist tenant-scoped telemetry analysis reports under PostgreSQL RLS."""
from __future__ import annotations

import hashlib
import json
from uuid import UUID, uuid4

from sqlalchemy import text
from sqlalchemy.engine import Engine

from app.services.tenant_database import tenant_transaction


def persist_telemetry_analysis(
    engine: Engine,
    *,
    tenant_id: str,
    source_bytes: bytes,
    report: dict,
    battery_record_id: str | None = None,
) -> str:
    """Persist report evidence; tenant authority comes from the authenticated principal."""
    tenant_uuid = str(UUID(tenant_id))
    battery_uuid = str(UUID(battery_record_id)) if battery_record_id else None
    record_id = str(uuid4())
    digest = hashlib.sha256(source_bytes).hexdigest()
    report_json = json.dumps(report, separators=(",", ":"), sort_keys=True)

    with tenant_transaction(engine, tenant_uuid) as connection:
        connection.execute(
            text(
                """INSERT INTO axis.telemetry_analysis_records
                   (id, tenant_id, battery_record_id, source_sha256, report)
                   VALUES (:id, :tenant_id, :battery_record_id, :source_sha256,
                           CAST(:report AS JSONB))"""
            ),
            {
                "id": record_id,
                "tenant_id": tenant_uuid,
                "battery_record_id": battery_uuid,
                "source_sha256": digest,
                "report": report_json,
            },
        )
    return record_id
