from fastapi import FastAPI

from app.api.routes import router

app = FastAPI(
    title="AXIS UNIVERSAL BATTERY INTELLIGENCE X",
    description=(
        "Engineering pilot API for evidence-led battery telemetry analysis. "
        "This service does not replace BMS/OEM protections or accredited testing."
    ),
    version="0.1.0",
)

app.include_router(router)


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
