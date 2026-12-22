# AXIS v2.12 — PostgreSQL identity migration contract

**Status:** Engineering migration contract; proposed, not production-ready.  
**Base:** v2.11 PostgreSQL identity runtime foundation.  
**Purpose:** define the safe boundary between the existing SQLite identity implementation and the PostgreSQL target before changing live identity routes.

## Verified repository state

The current identity implementation is SQLite-backed in `app/services/identity.py`. Account action tokens are persisted separately by `app/services/account_tokens.py`; MFA operations in `app/services/mfa.py` also call the SQLite identity connection. API routes pass `AXIS_IDENTITY_DB_PATH` to these services. The setting `AXIS_IDENTITY_DATABASE_URL` is reserved and is not yet wired into these routes.

The PostgreSQL schema in `db/migrations/postgresql/0002_identity_foundation.sql` is a target foundation, not a drop-in runtime replacement. A green v2.11 CI run validates the connection boundary and tenant-isolation tests only.

## Schema parity findings requiring resolution

| Existing SQLite behavior | PostgreSQL target status | Required work before cutover |
|---|---|---|
| Global users and password hashes | `axis.identity_users` exists | Define identity-service-only grants and repository mapping |
| Email verification flag | PostgreSQL uses `email_verified_at`; SQLite uses `email_verified` | Define one canonical UTC timestamp representation and safe backfill |
| MFA encrypted secrets, pending secret, enabled flag, recovery hashes and replay counter | Corresponding columns exist | Verify ciphertext compatibility, key versioning/rotation and atomic replay protection |
| Memberships and tenant-scoped sessions | Tables and composite session FK exist | Implement repositories and tenant transaction context on every access |
| Invitations | PostgreSQL invitation table has `consumed_at`; SQLite deletes consumed rows | Implement atomic consume-once semantics and preserve audit evidence |
| Email verification/password-reset actions | SQLite uses `identity_action_tokens`; PostgreSQL has separate email/recovery token tables | Select a single purpose-bound PostgreSQL representation and preserve purpose, expiry, consumption and anti-replay behavior |
| Platform roles | SQLite `platform_roles` exists; no matching PostgreSQL table is present in migration 0002 | Add a separately privileged global platform-role table and explicit grant policy |
| Identity audit | SQLite append-only events; PostgreSQL hash-chain fields exist | Define canonical hash serialization, concurrency-safe append and external WORM replication |
| Admin trust/review store | Separate SQLite database and service | Keep explicitly out of identity cutover; design a separate migration and review |

## Required architecture

1. **Repository boundary:** API routes must depend on identity service interfaces, not database paths or SQLite connection objects.
2. **PostgreSQL implementation:** use parameterized SQL and psycopg transactions. No interpolated user values or unscoped tenant queries.
3. **Role separation:** schema migration owner, identity-plane service role, and tenant-facing runtime role must be distinct. Runtime roles must be non-superuser and `NOBYPASSRLS`.
4. **Tenant context:** set `axis.tenant_id` transaction-locally on the same connection and transaction as each tenant-owned query. Never rely on a pooled connection's prior session state.
5. **Global identity access:** global user lookup and platform roles must be available only through a narrowly scoped identity service boundary. Tenant-facing handlers must not receive broad direct grants.
6. **Atomic security operations:** session issuance/revocation, MFA counter updates, invitation consumption, token consumption, password reset and audit append must commit or roll back as one transaction where logically coupled.
7. **Compatibility:** preserve current API response shapes and error semantics unless a separately reviewed API version changes them.
8. **Secrets:** raw bearer, invitation, verification and reset tokens must never be stored. MFA ciphertext must not be decrypted or re-encrypted without an approved key-version and rotation procedure.

## Delivery sequence

### v2.12 — contract and schema parity
- Resolve the parity items above in reviewed PostgreSQL migrations.
- Add migration tests that apply the complete ordered migration set to a clean PostgreSQL instance.
- Verify grants, forced RLS, cross-tenant denial, global-table restrictions and append-only audit behavior.
- Do not switch application routes.

### v2.13 — repository layer
- Introduce typed repository interfaces and PostgreSQL implementations.
- Add contract tests shared by SQLite compatibility and PostgreSQL implementations.
- Cover registration, login, membership selection, invitations, session validation/revocation, MFA and account action tokens.
- Keep PostgreSQL opt-in and fail closed if configured incorrectly.

### v2.14 — controlled data migration
- Build an explicit, resumable SQLite export/import tool with dry-run, counts, deterministic ID mapping, duplicate detection and redacted reports.
- Preserve password hashes only after compatibility tests; never export plaintext passwords or raw tokens.
- Do not copy active sessions by default. Require re-authentication unless a separately approved secure session migration is proven.
- Validate row counts, referential integrity, tenant ownership, MFA ciphertext/key compatibility, token invalidation and audit reconciliation.
- Require backup and restore rehearsal before any cutover.

### v2.15 — staged runtime cutover
- Canary only after migration and security gates pass.
- Use explicit feature configuration; never silently fall back from PostgreSQL to SQLite in production.
- Define rollback behavior that prevents split-brain writes and duplicate identity state.
- Monitor authentication failures, tenant isolation errors, transaction retries and database health.
- Obtain independent security review and explicit release approval before customer traffic.

## Mandatory acceptance tests

- A user in tenant A cannot read, mutate or infer tenant B memberships, sessions, invitations, tokens or audit records.
- Missing tenant context returns no tenant rows and cannot write tenant-owned rows.
- A connection reused from a pool cannot retain the previous tenant context.
- A restricted runtime role cannot bypass RLS or mutate/delete append-only audit records.
- Concurrent use of the same invitation, reset token, verification token or MFA counter succeeds at most once.
- Password reset revokes every session for the user across all tenants.
- Membership revocation invalidates access to that tenant without affecting unrelated memberships.
- Global user and platform-role access is denied to tenant-facing database roles.
- Migration can be safely rerun or fails with a clear, non-destructive versioning error.
- Backup restore and reconciliation evidence is retained before production cutover.

## Explicit non-goals and release blockers

This document does not implement PostgreSQL repositories, migrate SQLite records, change API routes, configure infrastructure, or authorize production traffic. Admin trust storage remains a separate SQLite-backed system. Independent threat modelling, penetration testing, privacy/legal review, operational DR exercises, managed PostgreSQL configuration, secret management and external immutable audit replication remain required.

**No production cutover is permitted on the basis of a green CI run alone.**
