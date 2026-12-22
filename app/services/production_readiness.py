"""Explicit production-readiness blockers for the AXIS pilot API.

This is a conservative configuration gate, not a certification or full
infrastructure health assessment. Production readiness requires external
evidence described in docs/PRODUCTION_READINESS_GATE.md.
"""
from __future__ import annotations

from typing import Any


def production_blockers(config: Any) -> list[str]:
    """Return non-secret blockers that prevent this pilot from claiming readiness."""
    blockers: list[str] = []
    if config.ENVIRONMENT.lower() != "production":
        return blockers

    if not config.AXIS_REDIS_URL:
        blockers.append("AXIS_REDIS_URL is not configured")
    elif not config.AXIS_REDIS_URL.startswith("rediss://"):
        blockers.append("production Redis URL must use TLS (rediss://)")

    if not config.AXIS_MFA_ENCRYPTION_KEY or len(config.AXIS_MFA_ENCRYPTION_KEY) < 32:
        blockers.append("MFA encryption key is missing or shorter than 32 characters")

    if not config.AXIS_RIGHTS_SIGNING_KEY or len(config.AXIS_RIGHTS_SIGNING_KEY) < 32:
        blockers.append("rights signing key is missing or shorter than 32 characters")

    tenant_url = config.AXIS_TENANT_DATABASE_URL or ""
    if not tenant_url.startswith(("postgresql://", "postgresql+psycopg://")):
        blockers.append("tenant database must use PostgreSQL")

    # Identity and admin trust still use SQLite in this engineering pilot.
    blockers.append("identity and admin trust stores are SQLite pilot infrastructure")
    blockers.append("email verification and secure account recovery are not implemented")
    blockers.append("independent security, privacy and operational release reviews are outstanding")
    return blockers
