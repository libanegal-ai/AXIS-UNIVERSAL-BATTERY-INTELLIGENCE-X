from uuid import uuid4

import pytest

from app.services.tenant_database import (
    TenantDatabaseError,
    _validated_tenant_id,
)


def test_tenant_id_is_canonicalized():
    value = str(uuid4()).upper()
    assert _validated_tenant_id(value) == value.lower()


@pytest.mark.parametrize("value", ["", "not-a-uuid", None])
def test_invalid_tenant_id_fails_closed(value):
    with pytest.raises(TenantDatabaseError, match="valid tenant UUID"):
        _validated_tenant_id(value)


def test_sqlite_is_not_accepted_as_rls_database():
    class Dialect:
        name = "sqlite"

    class FakeEngine:
        dialect = Dialect()

    from app.services.tenant_database import tenant_transaction

    with pytest.raises(TenantDatabaseError, match="requires PostgreSQL"):
        with tenant_transaction(FakeEngine(), str(uuid4())):
            pytest.fail("SQLite must never enter a tenant RLS transaction")
