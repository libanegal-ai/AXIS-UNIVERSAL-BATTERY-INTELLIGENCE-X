
from fastapi import FastAPI

app = FastAPI(
    title="AXIS UNIVERSAL BATTERY INTELLIGENCE X",
    description="The Global Universal AI Battery Operating Infrastructure",
    version="0.1.0",
)


@app.get("/")
async def root():
    return {
        "project": "AXIS UNIVERSAL BATTERY INTELLIGENCE X",
        "organisation": "Axis Ledger Lab Ltd",
        "status": "development",
        "message": "Welcome to AXIS Battery Intelligence Infrastructure",
    }


@app.get("/health")
async def health_check():
    return {
        "status": "healthy",
        "service": "AXIS API",
        "version": "0.1.0",
    }
