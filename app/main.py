from contextlib import asynccontextmanager

from fastapi import FastAPI, Header, HTTPException, Response
from redis.asyncio import Redis
from redis.exceptions import RedisError

from app.api.account_pages import router as account_pages_router
from app.api.postgres_identity_routes import router as postgres_identity_router
from app.api.routes import router
from app.api.tenant_telemetry import router as tenant_telemetry_router
from app.config import settings
from app.services.identity import IdentityError, authenticate
from app.services.production_readiness import production_blockers
from app.services.session_management import revoke_session


@asynccontextmanager
async def lifespan(application: FastAPI):
    """Own one shared Redis connection pool for the lifetime of the API."""
    redis_client = (
        Redis.from_url(
            settings.AXIS_REDIS_URL,
            decode_responses=True,
            socket_connect_timeout=2,
            socket_timeout=2,
            health_check_interval=30,
        )
        if settings.AXIS_REDIS_URL
        else None
    )
    application.state.axis_redis = redis_client
    try:
        yield
    finally:
        if redis_client is not None:
            await redis_client.aclose()
        application.state.axis_redis = None


app = FastAPI(
    title="AXIS UNIVERSAL BATTERY INTELLIGENCE X",
    description=(
        "Engineering pilot API for evidence-led battery telemetry analysis. "
        "This service does not replace BMS/OEM protections or accredited testing."
    ),
    version="0.1.0",
    lifespan=lifespan,
)

app.include_router(router)
app.include_router(postgres_identity_router)
app.include_router(account_pages_router)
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


@app.get("/health/live")
async def liveness_check():
    """Process liveness only; deliberately does not depend on external services."""
    return {"status": "alive", "service": "AXIS API"}


@app.get("/health/ready")
async def readiness_check():
    """Readiness gate; never reports production-ready on the pilot SQLite stores."""
    blockers = production_blockers(settings)
    if settings.ENVIRONMENT.lower() == "production":
        redis_client = getattr(app.state, "axis_redis", None)
        if redis_client is None:
            blockers.append("shared Redis client is not initialized")
        else:
            try:
                await redis_client.ping()
            except (RedisError, OSError, TimeoutError):
                blockers.append("Redis health check failed")
    ready = not blockers
    if not ready:
        raise HTTPException(status_code=503, detail={"status": "not_ready", "blockers": blockers})
    return {"status": "ready", "service": "AXIS API", "version": "0.1.0"}


@app.get("/health")
async def health_check():
    """Backward-compatible liveness alias; use /health/ready for traffic gating."""
    return await liveness_check()
