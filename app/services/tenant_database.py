"""PostgreSQL tenant context helpers for RLS-protected application data.

The current identity service remains a SQLite pilot. These helpers deliberately
refuse non-PostgreSQL engines so an SQLite connection cannot masquerade as RLS.
"""
from __future__ import annotations

from contextlib import contextmanager
from typing import Iterator
from uuid import UUID

from sqlalchemy import text
from sqlalchemy.engine import Connection, Engine


class TenantDatabaseError(RuntimeError):
    """Raised when a tenant-scoped database operation is unsafe or misconfigured."""


def _validated_tenant_id(tenant_id: str) -> str:
    try:
        return str(UUID(tenant_id))
    except (TypeError, ValueError, AttributeError) as exc:
        raise TenantDatabaseError("A valid tenant UUID is required") from exc


def assert_postgresql(connection: Connection) -> None:
    if connection.dialect.name != "postgresql":
        raise TenantDatabaseError(
            "Tenant RLS requires PostgreSQL; non-PostgreSQL fallback is disabled"
        )


def assert_runtime_role_is_restricted(connection: Connection) -> None:
    """Reject superuser/BYPASSRLS sessions; FORCE RLS handles table-owner bypass."""
    assert_postgresql(connection)
    row = connection.execute(
        text(
            "SELECT rolsuper, rolbypassrls "
            "FROM pg_roles WHERE rolname = current_user"
        )
    ).one_or_none()
    if row is None or bool(row[0]) or bool(row[1]):
        raise TenantDatabaseError(
            "Database runtime role must be neither SUPERUSER nor BYPASSRLS"
        )


def set_tenant_context(connection: Connection, tenant_id: str) -> None:
    """Set a transaction-local tenant variable consumed by PostgreSQL RLS policies."""
    assert_postgresql(connection)
    normalized = _validated_tenant_id(tenant_id)
    connection.execute(
        text("SELECT set_config('axis.tenant_id', :tenant_id, true)"),
        {"tenant_id": normalized},
    )


@contextmanager
def tenant_transaction(engine: Engine, tenant_id: str) -> Iterator[Connection]:
    """Yield one transaction with a validated tenant context and restricted role."""
    if engine.dialect.name != "postgresql":
        raise TenantDatabaseError(
            "Tenant RLS requires PostgreSQL; non-PostgreSQL fallback is disabled"
        )
    normalized = _validated_tenant_id(tenant_id)
    with engine.begin() as connection:
        assert_runtime_role_is_restricted(connection)
        set_tenant_context(connection, normalized)
        yield connection
