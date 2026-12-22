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
    if not getattr(config, "AXIS_REQUIRE_VERIFIED_EMAIL", False):
        blockers.append("AXIS_REQUIRE_VERIFIED_EMAIL must be enabled for production")
    blockers.append(
        "email verification and account recovery are not production-complete "
        "(delivery operations and end-to-end operational evidence remain outstanding)"
    )
    public_url = getattr(config, "AXIS_PUBLIC_APP_URL", None) or ""
    if not public_url.startswith("https://"):
        blockers.append("AXIS_PUBLIC_APP_URL must be configured with an HTTPS origin")
    if not getattr(config, "AXIS_EMAIL_SMTP_HOST", None) or not getattr(config, "AXIS_EMAIL_FROM", None):
        blockers.append("outbound email SMTP host and sender are not configured")
    use_ssl = bool(getattr(config, "AXIS_EMAIL_USE_SSL", False))
    use_starttls = bool(getattr(config, "AXIS_EMAIL_USE_STARTTLS", True))
    if use_ssl == use_starttls:
        blockers.append("exactly one outbound email TLS mode must be configured")
    if bool(getattr(config, "AXIS_EMAIL_SMTP_USERNAME", None)) != bool(
        getattr(config, "AXIS_EMAIL_SMTP_PASSWORD", None)
    ):
        blockers.append("outbound email SMTP credentials must be configured as a pair")
    blockers.append("independent security, privacy and operational release reviews are outstanding")
    return blockers
