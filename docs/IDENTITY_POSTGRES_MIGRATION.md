# AXIS identity PostgreSQL migration plan

**Status: schema foundation and CI isolation smoke test only — runtime remains SQLite pilot.**

## What v2.8 adds

- PostgreSQL target tables for tenants, global identity users, memberships, opaque sessions, invitations, email-verification tokens, password-recovery tokens and tenant-scoped identity audit events.
- SHA-256 token-hash columns with format constraints; raw invitation, verification and recovery tokens must never be persisted.
- Forced row-level security for tenant-owned tables, using transaction-local `axis.tenant_id`.
- Composite tenant/user membership foreign keys for sessions and email-verification tokens.
- Append-only database trigger for identity audit events.
- CI applies the migration and executes `tests/sql/identity_rls_smoke.sql` using a restricted, non-superuser, non-BYPASSRLS role.

## Important limitations

This migration does **not**:
- Copy any existing SQLite identity, membership, invitation, session, MFA or audit records.
- Change the FastAPI identity service to use PostgreSQL.
- Implement email delivery, verification-token issuance, password recovery endpoints or account-recovery abuse controls.
- Move global identity secrets or recovery-token access behind a dedicated identity service role.
- Replicate audit events to independent WORM/object-lock storage.
- Prove production-grade key management, database backup/restore, failover, privacy compliance or security assurance.

The SQLite implementation remains the active pilot implementation. Do not point customer traffic at the new schema until runtime repositories, migration tooling, rollback, integration tests and independent reviews are complete.

## Safe migration sequence

1. Provision managed PostgreSQL in a private network with TLS, restricted roles and audited secret delivery.
2. Apply numbered migrations with a schema-owner role.
3. Create separate runtime roles:
   - identity-plane role: narrowly scoped access to global `identity_users` and `identity_recovery_tokens`;
   - tenant API role: no direct global-user or recovery-token access; only explicitly granted tenant-scoped tables and operations.
4. Implement repository interfaces and PostgreSQL-backed identity operations; keep tenant context transaction-local and reject superuser/BYPASSRLS connections.
5. Implement email verification, one-time invitations, recovery tokens, expiry, consumption, rate limits and non-enumerating responses.
6. Build an audited, repeatable SQLite-to-PostgreSQL export/import with deterministic identity mapping, row counts, checksums, dry-run, conflict report and rollback plan. Do not copy raw session tokens; revoke existing sessions and require re-authentication.
7. Test concurrent login, membership revocation, session revocation, invitation races, token replay, tenant isolation, restore and failover.
8. Independently review the threat model, privacy impact, retention, operational runbooks and penetration-test findings.
9. Obtain explicit release approval before switching any production traffic.

## CI verification

The CI smoke test inserts two isolated tenants, memberships and audit events under the restricted application role, switches transaction-local tenant context, and asserts that each context can see only its own tenant-owned rows. This is a focused RLS test, not a substitute for full identity-service integration testing.
