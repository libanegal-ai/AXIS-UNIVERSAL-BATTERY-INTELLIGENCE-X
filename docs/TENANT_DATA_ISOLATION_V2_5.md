# AXIS v2.5 — Tenant Data Isolation Foundation

**Status:** Proposed implementation increment; not production approval.
**Branch:** `feature/v2.5-production-tenant-isolation`

## What is implemented

1. PostgreSQL migration `db/migrations/postgresql/0001_tenant_rls.sql` creates the first tenant-owned data tables:
   - `axis.battery_records`
   - `axis.telemetry_analysis_records`
2. Both tables enable and force PostgreSQL Row-Level Security (RLS), with tenant-scoped `USING` and `WITH CHECK` policies.
3. A composite foreign key prevents a telemetry record from referencing a battery belonging to a different tenant.
4. `app/services/tenant_database.py` validates tenant UUIDs, refuses non-PostgreSQL engines, rejects runtime roles with SUPERUSER or BYPASSRLS, and sets transaction-local tenant context.
5. `POST /api/v1/identity/logout` revokes the current opaque bearer session.
6. New authenticated endpoint: `POST /api/v1/telemetry/analyse-and-store`.
   - Requires an AXIS bearer identity with `battery:analyse` permission.
   - Derives tenant identity exclusively from the authenticated principal; request-supplied tenant IDs are not accepted.
   - Validates and analyses a bounded CSV export, then stores the structured report and SHA-256 of the source bytes in PostgreSQL.
   - Does not retain the uploaded CSV.
   - Optional `battery_record_id` is checked by a tenant-aware composite foreign key; cross-tenant references fail.
   - Requires `AXIS_TENANT_DATABASE_URL` to point to PostgreSQL using the restricted runtime role. If missing or unsafe, persistence fails closed.
7. Tests cover tenant UUID validation, session revocation, endpoint authentication/configuration, PostgreSQL cross-tenant read/write isolation, and persistence isolation through the API.

## API use

`POST /api/v1/telemetry/analyse-and-store`

Headers: `Authorization: Bearer <AXIS access token>`

Multipart fields:
- `file`: CSV export with the required AXIS telemetry columns.
- `rated_capacity_ah`: optional numeric rated capacity.
- `battery_record_id`: optional UUID of a battery registered in the same tenant.

The endpoint returns the analysis report and `analysis_record_id`. It stores the report JSON and source digest, not the original CSV.

## Required application and deployment controls

- Configure `AXIS_TENANT_DATABASE_URL` using a secret manager; do not commit credentials.
- Apply the SQL migration using a dedicated schema migration owner.
- Run the application using a separate non-superuser, NO-BYPASSRLS database role with only required grants.
- All customer-data SQL must use `tenant_transaction(engine, principal.tenant_id)`.
- Never accept a client-provided tenant ID as authorization authority.
- Configure `AXIS_TEST_POSTGRES_URL` in CI against a migrated PostgreSQL test database and restricted runtime role.

## Scope and limitations — read before deployment

- Identity, memberships, platform roles and identity audit remain in SQLite pilot infrastructure.
- The existing `/api/v1/telemetry/analyse` API-key endpoint remains a stateless analysis endpoint; use the new bearer-authenticated endpoint for tenant-scoped persistence.
- Only the two tables created by the migration are protected. Future tables and external stores require explicit RLS/tenant controls.
- The PostgreSQL integration tests run against a disposable CI database, not a production deployment or customer data.
- No production secrets, live production database, customer-data migration, independent security review or penetration test has occurred.
- MFA/SSO, verified email, recovery, rate limiting, session/device management and independent immutable audit replication remain outstanding.

**Release gate:** engineering pilot only. Do not describe AXIS as production-grade multi-tenant or commercially production-ready until all tenant-owned tables and storage layers are covered, production identity is secured, all PostgreSQL isolation tests pass, and independent security review is complete.
