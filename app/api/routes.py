"""Versioned API routes for the AXIS technical pilot."""
from __future__ import annotations

import hmac
import json
import tempfile
from pathlib import Path
from typing import Annotated

from fastapi import APIRouter, Depends, File, Header, HTTPException, UploadFile, status

from app.config import settings
from app.services.vehicle_validation import (
    analyse_telemetry,
    load_telemetry_csv,
    report_to_json,
)

router = APIRouter(prefix="/api/v1", tags=["AXIS API"])
MAX_UPLOAD_BYTES = 10 * 1024 * 1024
MAX_UPLOAD_SAMPLES = 100_000


async def require_api_key(x_axis_api_key: str | None = Header(default=None)) -> None:
    """Require a configured server-side API key; never allow an open default."""
    configured_key = settings.API_KEY
    if not configured_key:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="API authentication is not configured",
        )
    if not x_axis_api_key or not hmac.compare_digest(x_axis_api_key, configured_key):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing API key",
            headers={"WWW-Authenticate": "ApiKey"},
        )


@router.get("/")
async def api_root():
    return {
        "name": "AXIS UNIVERSAL BATTERY INTELLIGENCE X",
        "version": "0.1.0",
        "status": "engineering_pilot",
    }


@router.get("/batteries")
async def list_batteries():
    return {
        "total": 0,
        "batteries": [],
        "message": "Battery registry is not implemented",
    }


@router.get("/engines")
async def list_ai_engines():
    return {
        "total_proposed": 30,
        "engines": [],
        "status": "planned",
    }


@router.get("/agents")
async def list_ai_agents():
    return {
        "total_proposed": 16,
        "agents": [],
        "status": "planned",
    }


@router.post("/telemetry/analyse", dependencies=[Depends(require_api_key)])
async def analyse_uploaded_telemetry(
    file: Annotated[UploadFile, File()],
    rated_capacity_ah: float | None = None,
):
    """Analyse a bounded user-supplied CSV export; no file is retained."""
    filename = Path(file.filename or "").name
    if not filename.lower().endswith(".csv"):
        await file.close()
        raise HTTPException(
            status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
            detail="Only CSV telemetry uploads are supported",
        )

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
        return {
            "report": json.loads(report_to_json(report)),
            "notice": (
                "Informational analysis of the supplied export only. "
                "Not an OEM diagnosis, certified SOH result, safety assessment, "
                "or replacement for BMS/manufacturer protections."
            ),
            "retention": "Uploaded file is processed temporarily and not retained by this endpoint.",
        }
    except HTTPException:
        raise
    except (ValueError, OSError) as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(exc),
        ) from exc
    finally:
        await file.close()
