# AXIS v2.5 — Tenant Data Isolation Foundation

**Status:** Proposed implementation increment; not production approval.
**Branch:** `feature/v2.5-production-tenant-isolation`

## What is implemented

1. PostgreSQL migration `db/migrations/postgresql/0001_tenant_rls.sql` creates the first tenant-owned data tables:
   - `axis.battery_records`
   - `axis.telemetry_analysis_records`
2. Both tables enable and force PostgreSQL Row-Level Security (RLS).
3. Each policy filters and validates rows against the transaction-local `axis.tenant_id` setting. A missing setting evaluates to no matching tenant and therefore denies row access.
4. A composite foreign key prevents a telemetry record from referencing a battery belonging to a different tenant.
5. `app/services/tenant_database.py` validates tenant UUIDs, refuses non-PostgreSQL engines, rejects database runtime roles with SUPERUSER or BYPASSRLS, and sets tenant context with transaction-local `set_config(..., true)`.
6. `POST /api/v1/identity/logout` revokes the current opaque bearer session. Only the SHA-256 token hash is deleted; the raw token is never persisted.
7. Unit tests cover tenant UUID validation, non-PostgreSQL fail-closed behavior, and session revocation.
8. Optional PostgreSQL RLS integration test verifies cross-tenant reads return no rows and cross-tenant writes are denied.

## Required application usage

All customer-data SQL must execute inside `tenant_transaction(engine, principal.tenant_id)`. Do not use a global SQLAlchemy session or an unscoped connection for tenant-owned tables. Do not accept a tenant ID from a request body or query parameter as authority; derive it from the authenticated principal.

Example:

```python
from app.services.tenant_database import tenant_transaction

with tenant_transaction(engine, principal.tenant_id) as connection:
    rows = connection.execute(
        text("SELECT * FROM axis.battery_records ORDER BY created_at DESC")
    ).all()
```

The transaction helper sets a transaction-local value, so it is cleared automatically at commit/rollback and cannot bleed into a later pooled connection checkout.

## Deployment and integration test procedure

1. Back up the database and apply the SQL migration with a dedicated schema migration owner.
2. Create a separate application database role that is not SUPERUSER and does not have BYPASSRLS. Do not run the application as the migration owner or PostgreSQL superuser.
3. Grant that role only the required schema/table privileges; do not grant ownership, role-management, schema-creation or RLS-bypass privileges.
4. Configure the application to connect through that restricted role.
5. Route every tenant-owned query through `tenant_transaction`.
6. Set `AXIS_TEST_POSTGRES_URL` in CI to a pre-migrated test database URL using the restricted runtime role. The integration test is skipped when this variable is absent.
7. Run integration tests against the actual PostgreSQL major version and actual restricted runtime role.
8. Inspect every new customer-data table and require RLS ENABLE + FORCE plus tenant-scoped USING and WITH CHECK policies before release.

## Scope and limitations — read before deployment

- The current identity and membership store is still SQLite. This increment does not migrate identity, memberships, platform roles or identity audit to PostgreSQL.
- The current battery telemetry analysis endpoint remains an in-memory CSV pilot and is not yet wired to persist into these PostgreSQL tables.
- The migration protects only the two tables it creates. It does not automatically secure future tables, object storage, search indexes, caches, queues, logs, exports or backups.
- The RLS helper is a database access primitive, not proof that every application query uses it. Application integration and PostgreSQL integration tests are still required.
- The PostgreSQL integration test has been added but has not yet been executed against a live PostgreSQL database in this increment. A skipped test is not a passing isolation test.
- Logout revokes the current session only. Device/session listing, revoke-all, refresh-token rotation, MFA/SSO and recovery flows remain outstanding.
- SQLite identity audit triggers are not an independent immutable archive. External audit replication and access-change governance remain required.
- No production secrets, live PostgreSQL deployment, customer data migration, external security review or penetration test has been performed.

**Release gate:** engineering foundation only. Do not describe AXIS as production-grade multi-tenant or commercially production-ready until all tenant-owned tables and storage layers are covered, PostgreSQL integration/isolation tests pass using the restricted runtime role, identity is migrated and secured, and independent security review is complete.
