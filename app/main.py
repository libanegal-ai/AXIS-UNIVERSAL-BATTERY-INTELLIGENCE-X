from fastapi import FastAPI, Header, HTTPException, Response

from app.api.routes import router
from app.api.tenant_telemetry import router as tenant_telemetry_router
from app.config import settings
from app.services.identity import IdentityError, authenticate
from app.services.session_management import revoke_session

app = FastAPI(
    title="AXIS UNIVERSAL BATTERY INTELLIGENCE X",
    description=(
        "Engineering pilot API for evidence-led battery telemetry analysis. "
        "This service does not replace BMS/OEM protections or accredited testing."
    ),
    version="0.1.0",
)

app.include_router(router)
app.include_router(tenant_telemetry_router)


@app.post("/api/v1/identity/logout", status_code=204)
async def identity_logout(authorization: str | None = Header(default=None)):
    """Revoke the current opaque bearer session immediately."""
    scheme, _, token = (authorization or "").partition(" ")
    if scheme.lower() != "bearer" or not token:
        raise HTTPException(status_code=401, detail="Bearer session required")
    try:
        authenticate(settings.AXIS_IDENTITY_DB_PATH, token)
    except IdentityError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc
    if not revoke_session(settings.AXIS_IDENTITY_DB_PATH, token):
        raise HTTPException(status_code=401, detail="Session is already revoked")
    return Response(status_code=204)


@app.get("/")
async def root():
    return {
        "project": "AXIS UNIVERSAL BATTERY INTELLIGENCE X",
        "organisation": "Axis Ledger Lab Ltd",
        "status": "engineering_pilot",
        "message": "AXIS telemetry analysis pilot API",
    }


@app.get("/health")
async def health_check():
    return {
        "status": "healthy",
        "service": "AXIS API",
        "version": "0.1.0",
    }
