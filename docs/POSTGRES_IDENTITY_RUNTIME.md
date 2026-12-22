# AXIS v2.11 — PostgreSQL identity runtime foundation

**Status: connection and transaction boundary implemented; identity service remains on SQLite.**
**No production traffic may use this module until the complete migration gates are met.**

## Added in v2.11 foundation

- PostgreSQL DSN normalization for `postgresql://` and `postgresql+psycopg://`.
- URL validation rejects non-PostgreSQL, incomplete, newline-containing and fragment-bearing URLs.
- Production mode requires `sslmode=verify-full`.
- Every connection checks that its database role is neither a PostgreSQL superuser nor `BYPASSRLS`.
- Tenant context is applied with transaction-local `set_config('axis.tenant_id', ..., true)`; it cannot intentionally persist beyond the transaction.
- Transaction context commits successful work, rolls back exceptions and closes the connection.
- CI integration coverage uses the existing restricted PostgreSQL test role and deliberately rolls back fixture rows.

## Explicitly not migrated

This is a safe connection boundary, not a complete identity runtime migration. The existing API still uses SQLite for registration, login, authentication, MFA, sessions, invitations, account tokens, membership administration and identity audit. Admin trust storage also remains SQLite.

The module is not yet called by API routes. No data is copied, no customer session is moved, and no production setting should point at it.

## Next required implementation stages

1. Implement PostgreSQL repositories for global users and tenant-scoped memberships/sessions.
2. Move registration, login, authentication, session revocation and membership administration behind those repositories.
3. Migrate MFA, invitations, email verification and recovery tokens with single-use/concurrency tests.
4. Add a dry-run SQLite export/import tool with deterministic mapping, counts, checksums, conflict reports and rollback; do not migrate raw bearer tokens.
5. Add full API integration tests, concurrency/race tests, backup/restore and failover evidence.
6. Independently review the threat model, privacy controls, operational runbooks and release configuration.

**Production status remains blocked until every stage is complete and explicitly approved.**
