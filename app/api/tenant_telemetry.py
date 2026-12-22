"""Authenticated tenant-scoped telemetry analysis and persistence endpoint."""
from __future__ import annotations

import json
import tempfile
from pathlib import Path
from typing import Annotated

from fastapi import APIRouter, File, Form, Header, HTTPException, UploadFile, status
from sqlalchemy import create_engine
from sqlalchemy.exc import IntegrityError, SQLAlchemyError

from app.config import settings
from app.services.identity import (
    IdentityError,
    authenticate,
    require_permission,
)
from app.services.telemetry_persistence import persist_telemetry_analysis
from app.services.tenant_database import TenantDatabaseError
from app.services.vehicle_validation import (
    analyse_telemetry,
    load_telemetry_csv,
    report_to_json,
)

router = APIRouter(prefix="/api/v1/telemetry", tags=["Tenant telemetry"])
MAX_UPLOAD_BYTES = 10 * 1024 * 1024
MAX_UPLOAD_SAMPLES = 100_000


def _principal(authorization: str | None):
    scheme, _, token = (authorization or "").partition(" ")
    if scheme.lower() != "bearer" or not token:
        raise HTTPException(status_code=401, detail="Bearer session required")
    try:
        principal = authenticate(settings.AXIS_IDENTITY_DB_PATH, token)
        require_permission(principal, "battery:analyse")
        return principal
    except IdentityError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc


@router.post("/analyse-and-store", status_code=201)
async def analyse_and_store_telemetry(
    file: Annotated[UploadFile, File()],
    authorization: str | None = Header(default=None),
    rated_capacity_ah: Annotated[float | None, Form()] = None,
    battery_record_id: Annotated[str | None, Form()] = None,
):
    """Analyse a CSV and persist only its report/hash in the authenticated tenant."""
    principal = _principal(authorization)
    if not settings.AXIS_TENANT_DATABASE_URL:
        await file.close()
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Tenant PostgreSQL persistence is not configured",
        )

    filename = Path(file.filename or "").name
    if not filename.lower().endswith(".csv"):
        await file.close()
        raise HTTPException(
            status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
            detail="Only CSV telemetry uploads are supported",
        )

    engine = None
    try:
        content = await file.read(MAX_UPLOAD_BYTES + 1)
        if len(content) > MAX_UPLOAD_BYTES:
            raise HTTPException(
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                detail="Upload exceeds the 10 MiB pilot API limit",
            )
        with tempfile.NamedTemporaryFile(suffix=".csv") as temporary:
            temporary.write(content)
            temporary.flush()
            samples = load_telemetry_csv(
                temporary.name,
                max_file_bytes=MAX_UPLOAD_BYTES,
                max_samples=MAX_UPLOAD_SAMPLES,
            )
        report = analyse_telemetry(samples, rated_capacity_ah=rated_capacity_ah)
        report_data = json.loads(report_to_json(report))
        engine = create_engine(settings.AXIS_TENANT_DATABASE_URL, pool_pre_ping=True)
        record_id = persist_telemetry_analysis(
            engine,
            tenant_id=principal.tenant_id,
            source_bytes=content,
            report=report_data,
            battery_record_id=battery_record_id,
        )
        return {
            "analysis_record_id": record_id,
            "tenant_id": principal.tenant_id,
            "report": report_data,
            "notice": (
                "Stored report and source SHA-256 only. The uploaded CSV is not retained. "
                "This is informational analysis, not OEM diagnosis, certified SOH, "
                "safety assessment or a replacement for BMS/manufacturer protections."
            ),
        }
    except HTTPException:
        raise
    except (ValueError, OSError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except IntegrityError as exc:
        raise HTTPException(
            status_code=404,
            detail="The battery record was not found in this company or the reference is invalid",
        ) from exc
    except (TenantDatabaseError, SQLAlchemyError) as exc:
        raise HTTPException(
            status_code=503,
            detail="Tenant database operation failed closed; no analysis record was stored",
        ) from exc
    finally:
        if engine is not None:
            engine.dispose()
        await file.close()
