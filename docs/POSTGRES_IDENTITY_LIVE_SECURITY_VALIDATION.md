# PostgreSQL Identity Live Security Validation — v2.27

## Purpose

This change extends the v2.24 disposable PostgreSQL 16 identity-plane validation
with live MFA and password-recovery lifecycle checks. It verifies TOTP replay
protection, one-time MFA recovery-code consumption, tenant-bound password reset,
target-tenant session revocation, concurrent invitation acceptance and session
lifecycle behavior through the dedicated restricted identity runtime role.

## CI database roles

- `postgres`: disposable schema-migration and fixture owner only.
- `axis_app`: tenant-facing application test role. It is non-superuser and
  NOBYPASSRLS; migration 0004 revokes global identity-user/recovery access and
  migration 0007 revokes platform-role control-plane access.
- `axis_identity_service`: non-login privilege group, NOBYPASSRLS, with
  narrowly scoped identity-plane grants.
- `axis_identity_runtime`: disposable LOGIN principal that inherits
  `axis_identity_service`; it is the only role used by the identity service
  integration tests.

The runtime role is intentionally separate from the tenant application role.
The workflow does not use a superuser connection for application-level tests.

## Migration sequence

CI applies the following migrations in order using the disposable PostgreSQL
schema owner:

1. `0001_tenant_rls.sql`
2. `0002_identity_foundation.sql`
3. Provision tenant application role and its test-only table grants.
4. `0003_identity_session_resolution.sql`
5. `0004_dedicated_identity_service_role.sql`
6. `0005_identity_email_token_grants.sql`
7. `0006_identity_membership_service_grants.sql`
8. `0007_platform_roles_governance.sql`
9. Provision the isolated identity runtime login and grant membership in the
   non-login identity service role.

The dedicated identity role has schema USAGE and INSERT permission on
`axis.tenants`, required for the tenant-registration transaction. Tenant RLS
still limits the inserted tenant row to the transaction-local tenant ID.

## Live checks

The integration helper converts the application's
`postgresql+psycopg://` SQLAlchemy URL to a standard `postgresql://` libpq URI
when opening direct psycopg connections for role-attribute and privilege-boundary
assertions.

`tests/integration/test_postgres_identity_plane.py` verifies:

- Company registration and login using the dedicated PostgreSQL identity role.
- Bearer-session lookup and tenant membership revalidation.
- SHA-256 session digest persistence; raw bearer tokens are not stored.
- Wrong-tenant login rejection.
- Cross-tenant membership rows remain invisible under forced RLS.
- A cross-tenant membership insert is rejected by PostgreSQL RLS.
- Identity runtime role is non-superuser and NOBYPASSRLS.
- Tenant application role cannot read global identity users or platform-role
  control-plane tables.
- MFA enrollment and confirmation against live PostgreSQL.
- A TOTP time-step code cannot be replayed to create a second session.
- A recovery code can be consumed once and cannot be reused.
- Rejected TOTP/recovery attempts leave the session count unchanged, validating
  that failed MFA does not commit a bearer session.
- Password-reset token digests are stored instead of raw tokens.
- A password-reset token cannot be applied in a different tenant context and
  remains usable for the correct tenant after that rejected attempt.
- Successful password reset consumes the token once, changes the password and
  revokes sessions only in the selected tenant; another tenant's session remains.
- Replayed password-reset tokens are rejected, the old password fails, and the
  new password authenticates successfully.
- Two concurrent accept attempts for the same invitation yield exactly one
  accepted membership and one session; the invitation is consumed once.
- Session listing exposes only non-secret metadata and correctly identifies the
  current session.
- Single-session revocation is idempotent; revoked bearer tokens no longer
  authenticate.
- Tenant-scoped revoke-all removes the remaining sessions for that user in the
  selected tenant.

The existing tenant RLS smoke test continues to validate tenant-owned battery,
membership and audit-row isolation through the separate tenant application role.

## MFA configuration and test boundaries

The pilot API requires the encryption key for MFA enrollment and confirmation,
but does not block non-MFA login or invitation acceptance solely because
optional MFA has not been configured. MFA-enabled accounts fail closed if the
key or valid second factor is unavailable.

The live MFA test uses a CI-only encryption key and the password-recovery tests
use synthetic accounts and random one-time tokens in the ephemeral database.
They do not use customer credentials or production data. The invitation
concurrency test exercises two competing accept requests against the same row
lock in the disposable database; it is not a proof of every possible distributed
failure mode. The tests confirm the current service primitives; they do not
constitute an external penetration test or formal cryptographic review.

## PostgreSQL identity HTTP route checks

The API test suite also exercises the opt-in HTTP router: disabled mode returns 404, enabled mode without a PostgreSQL DSN returns 503 without a SQLite fallback, and login dispatches to the PostgreSQL service with the caller-supplied tenant ID and MFA code. These route tests use synthetic fixtures and mocked service boundaries; they are not live HTTP-to-PostgreSQL end-to-end tests.

## Scope and limits

- Tests run against an ephemeral PostgreSQL 16 CI service; they do not touch a
  production database.
- The migration owner is used only for migrations and disposable test fixtures.
- No live production data migration is performed.
- No down-migration scripts are implied. Rollback rehearsal must restore the
  pre-migration snapshot or disposable database and verify the previous
  application release.
- These checks do not establish production readiness or external security
  assurance.
- API pilot remains opt-in and the legacy SQLite identity routes are unchanged.
- No merge, deployment, customer traffic cutover or production activation is
  included.
