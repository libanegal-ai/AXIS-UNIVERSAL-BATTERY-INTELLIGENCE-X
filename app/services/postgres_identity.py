"""Restricted PostgreSQL connection foundation for the AXIS identity plane.

This module is deliberately not wired into the API identity flows yet. It
provides a small, testable boundary for the staged SQLite-to-PostgreSQL
migration: DSN validation, restricted-role checks, and transaction-local
tenant context. Do not switch customer traffic until every identity operation
has a PostgreSQL implementation and migration/rollback evidence.
"""
from __future__ import annotations

from contextlib import contextmanager
from collections.abc import Iterator
from urllib.parse import parse_qs, urlencode, urlsplit, urlunsplit

import psycopg
from psycopg.rows import dict_row


class IdentityDatabaseConfigurationError(RuntimeError):
    """Raised when the identity database URL or runtime role is unsafe."""


def normalize_identity_database_url(database_url: str, *, environment: str = "development") -> str:
    """Normalize supported PostgreSQL URLs and enforce TLS in production."""
    value = database_url.strip()
    if not value or "\r" in value or "\n" in value:
        raise IdentityDatabaseConfigurationError("Identity PostgreSQL URL is not configured")

    parsed = urlsplit(value)
    if parsed.scheme == "postgresql+psycopg":
        parsed = parsed._replace(scheme="postgresql")
    elif parsed.scheme != "postgresql":
        raise IdentityDatabaseConfigurationError("Identity database must use PostgreSQL")

    if not parsed.hostname or not parsed.path or parsed.path == "/":
        raise IdentityDatabaseConfigurationError("Identity PostgreSQL URL is incomplete")
    if parsed.fragment:
        raise IdentityDatabaseConfigurationError("Identity PostgreSQL URL must not contain a fragment")

    query = parse_qs(parsed.query, keep_blank_values=True)
    if environment.lower() == "production":
        sslmode = query.get("sslmode", [""])[-1].lower()
        if sslmode != "verify-full":
            raise IdentityDatabaseConfigurationError(
                "Production identity PostgreSQL must use sslmode=verify-full"
            )

    normalized_query = urlencode(query, doseq=True)
    return urlunsplit(
        (parsed.scheme, parsed.netloc, parsed.path, normalized_query, "")
    )


def _assert_restricted_runtime_role(connection: psycopg.Connection) -> None:
    """Reject superuser and BYPASSRLS roles before any identity query."""
    row = connection.execute(
        """
        SELECT rolname, rolsuper, rolbypassrls
        FROM pg_roles
        WHERE rolname = current_user
        """
    ).fetchone()
    if row is None or row["rolsuper"] or row["rolbypassrls"]:
        raise IdentityDatabaseConfigurationError(
            "Identity runtime role must be non-superuser and NOBYPASSRLS"
        )


@contextmanager
def identity_transaction(
    database_url: str,
    *,
    tenant_id: str | None = None,
    environment: str = "development",
) -> Iterator[psycopg.Connection]:
    """Yield one restricted transaction; tenant context is transaction-local.

    The connection is always closed. Successful work commits; exceptions roll
    back. SET LOCAL via set_config(..., true) prevents tenant context leaking
    across pooled/reused connections.
    """
    conninfo = normalize_identity_database_url(database_url, environment=environment)
    with psycopg.connect(conninfo, row_factory=dict_row) as connection:
        _assert_restricted_runtime_role(connection)
        if tenant_id is not None:
            if not tenant_id.strip():
                raise IdentityDatabaseConfigurationError("Tenant ID cannot be blank")
            connection.execute(
                "SELECT set_config('axis.tenant_id', %s, true)",
                (tenant_id,),
            )
        yield connection
