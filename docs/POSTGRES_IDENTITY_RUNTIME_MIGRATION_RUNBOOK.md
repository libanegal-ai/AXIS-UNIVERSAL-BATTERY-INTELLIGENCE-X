# AXIS PostgreSQL Identity Runtime Migration Runbook

**Document ID:** AXIS-IDENTITY-PG-RUNBOOK-001  
**Version:** 1.0  
**Status:** Proposed migration plan — implementation and operational validation required  
**Scope:** Migration of identity and platform-trust runtime services from SQLite to PostgreSQL.

## 1. Executive status

The PostgreSQL identity foundation has passed its current automated checks on commit `439e1d22d16b1cb3cef398a5a06e8e482a073cfd`:

- PostgreSQL RLS migration and restricted-role provisioning
- Tenant-isolation integration test using the restricted runtime role
- Python compilation
- Pytest
- Ruff

This establishes a tested database foundation. It does **not** mean the application identity runtime has migrated. The current application still contains SQLite-backed identity and related service paths.

## 2. Runtime inventory and migration boundary

The following components must be migrated or explicitly retained behind a documented boundary before PostgreSQL can be called the identity system of record:

| Component | Current observed persistence | Required migration work |
|---|---|---|
| Company registration and tenant creation | SQLite in `app/services/identity.py` | PostgreSQL transaction covering tenant, user, membership, session and audit event |
| Login and membership selection | SQLite | Password verification, membership lookup, MFA consumption and session issuance in one safe transaction |
| Authentication / principal resolution | SQLite | Hash lookup, expiry, active-user and tenant-membership validation under tenant context |
| Invitations and acceptance | SQLite | Atomic, single-use invitation lifecycle and membership creation |
| Member listing and revocation | SQLite | Tenant-scoped queries and audit writes |
| Identity audit events | SQLite | Append-only PostgreSQL audit persistence and tenant isolation |
| Email verification and password reset tokens | SQLite in account-token service | Purpose-bound hashed token lifecycle, one-time consumption and password/session updates |
| Session inventory and revocation | SQLite | Tenant-aware session operations and revocation semantics |
| MFA state and replay protection | SQLite user fields | Encrypted secret persistence, replay-counter atomicity and recovery-code consumption |
| Platform roles / dataset-rights reviewer access | SQLite | Platform-scoped authorization with explicit isolation from tenant roles |
| Admin trust event chain | SQLite | Durable append-only PostgreSQL storage, integrity verification and signing-key controls |

The inventory is based on the current repository code inspection. Exact schema compatibility must be verified against the migrations and current deployed SQLite schema before any data movement.

## 3. Required design constraints

1. **No silent backend switching.** The application must select one explicit identity backend at startup. Production must fail closed if PostgreSQL is required but unavailable or misconfigured.
2. **No unsafe dual writes.** Do not write identity state to SQLite and PostgreSQL independently without a formally designed, tested consistency protocol. Prefer a controlled maintenance-window migration and a single authoritative backend.
3. **Tenant context is transaction-local.** Every tenant-owned operation must establish tenant context inside the same database transaction as its queries and writes. Context must not leak through pooled connections.
4. **RLS is defence in depth.** Application authorization remains mandatory; RLS is not a replacement for checking permissions and tenant membership.
5. **Platform-level roles are separate.** Platform security and dataset-rights roles must not be inferred from tenant membership roles.
6. **Tokens remain secret.** Persist only token digests; never log raw bearer, invitation, verification or recovery tokens.
7. **MFA remains atomic.** TOTP replay counters and one-time recovery-code consumption must be updated atomically to prevent concurrent reuse.
8. **Audit history is append-only.** Application roles must not update or delete audit records. Retention, backups and independent replication must be defined.
9. **Data rights remain enforced.** Migration fixtures and test datasets must be synthetic or demonstrably licensed for the intended use. Do not import third-party datasets or customer records without documented permission and an approved data-processing basis.
10. **No production claims before evidence.** Passing CI is not evidence of deployment, live SMTP delivery, operational backup recovery or independent security assurance.

## 4. Implementation sequence

### Phase A — schema and repository contract

- Compare every SQLite table and column used by identity, account-token, MFA, session and platform-role services with the PostgreSQL migrations.
- Record type conversions, nullability, uniqueness, foreign keys, indexes, defaults and deletion semantics.
- Define repository interfaces for users, tenants, memberships, sessions, invitations, action tokens, MFA state, platform roles and audit events.
- Keep password hashing, token hashing, permission policy and API response contracts independent from persistence.
- Add contract tests that can run against both the existing SQLite implementation and PostgreSQL implementation during the transition.

**Exit gate:** a reviewed schema mapping and passing repository contract tests; no API route has switched backend yet.

### Phase B — PostgreSQL service implementation

- Implement PostgreSQL repositories using parameterized SQL and explicit transaction boundaries.
- Add tenant-context handling to every tenant-owned transaction.
- Implement atomic login/MFA/session issuance, invitation acceptance, token consumption, password reset and session revocation.
- Implement platform-role checks and admin-trust persistence as distinct authorization domains.
- Ensure all failure paths roll back and all connections are returned safely to the pool.

**Exit gate:** service-level tests cover success, invalid credentials, expired/replayed tokens, duplicate memberships, disabled users, cross-tenant access, rollback and concurrent one-time-token/MFA use.

### Phase C — migration tooling and rehearsal

- Build a one-way, repeatable migration command with dry-run mode and explicit source/target identifiers.
- Take a consistent SQLite backup before migration.
- Preserve stable primary identifiers and relationships; normalize timestamps to UTC without losing original values.
- Migrate users, tenants, memberships, platform roles, sessions, invitations, outstanding action tokens, MFA state and audit history according to an approved mapping.
- Never export raw bearer tokens; sessions can only remain usable if their stored token digests are migrated intact and the target schema preserves their exact semantics.
- Verify row counts, foreign-key integrity, uniqueness, tenant ownership, audit sequence/integrity and representative record hashes.
- Rehearse rollback and re-run behavior using synthetic fixtures.

**Exit gate:** repeatable rehearsal with documented reconciliation results and no unexplained row-count or integrity differences.

### Phase D — controlled cutover

- Approve a maintenance window and communicate expected authentication interruption.
- Stop identity writes and prevent new sessions/invitations/tokens from being issued during the final snapshot.
- Take and checksum a final SQLite backup.
- Run the final migration and reconciliation.
- Deploy with PostgreSQL as the sole identity authority.
- Run smoke tests for registration, login, MFA, tenant switching, authentication, invitations, email verification, password reset, session revocation, audit access and platform-role authorization.
- Monitor authentication errors, database pool health, RLS denials and audit-write failures.
- Retain the source backup read-only under the approved retention policy.

**Exit gate:** signed cutover checklist, verified smoke tests, operational monitoring and tested restore procedure.

### Phase E — retirement of SQLite identity paths

- Remove SQLite identity writes only after the agreed rollback window closes.
- Keep any unrelated SQLite use explicitly documented; do not remove SQLite globally if other application components still depend on it.
- Update production readiness checks so they verify the actual runtime backend rather than the presence of a PostgreSQL URL alone.
- Update operator documentation and incident runbooks.

**Exit gate:** static search and runtime tests show no production identity path reaches SQLite; deployment evidence confirms PostgreSQL is authoritative.

## 5. Rollback principles

- Before cutover, PostgreSQL is non-authoritative and rollback means discarding the rehearsal target.
- After cutover, do not automatically switch back to an old SQLite snapshot if new identity writes have occurred; that would lose accounts, password changes, token consumption, membership changes and audit events.
- A post-cutover rollback requires a separately approved reverse-reconciliation plan or restoration of PostgreSQL service. Prefer forward-fix where data has changed.
- Never expose stale sessions or revive consumed verification/reset tokens during rollback.
- Preserve audit evidence across incident recovery.

## 6. Required test matrix

| Area | Minimum test cases |
|---|---|
| Tenant isolation | Tenant A cannot read or mutate Tenant B records; missing tenant context denies access |
| Registration | Atomic tenant/user/owner-membership/session/audit creation; duplicate email rollback |
| Login | Correct/incorrect password, disabled user, verified-email policy, multiple memberships |
| MFA | Valid/invalid TOTP, replay rejection, recovery-code single use, concurrent replay |
| Sessions | Expiry, tenant binding, list, single revoke, revoke-all and password-reset revocation |
| Invitations | Expiry, invalid token, duplicate acceptance, existing user, cross-tenant isolation |
| Account tokens | Purpose binding, expiry, single use, superseded token, concurrent consumption |
| Audit | Append-only enforcement, tenant scoping, rollback on audit failure |
| Platform trust | Platform-role boundary, signed event-chain verification, revocation |
| Operations | Pool exhaustion, database outage, TLS verification failure, backup restore |

## 7. Production acceptance checklist

Production cutover is blocked until all of the following are evidenced:

- [ ] PostgreSQL schema mapping reviewed and approved.
- [ ] All identity runtime services use PostgreSQL repositories.
- [ ] No production identity route uses SQLite.
- [ ] Restricted database role and RLS policies verified.
- [ ] Tenant-context transaction tests pass under concurrency.
- [ ] Migration rehearsal and reconciliation report approved.
- [ ] Backup and restore exercise completed.
- [ ] TLS certificate verification and secret management validated.
- [ ] MFA encryption key and rights-signing key managed outside source control.
- [ ] Email delivery, DNS authentication, bounce handling and monitoring validated.
- [ ] Security and privacy review completed.
- [ ] Production readiness checks reflect the actual runtime configuration.
- [ ] Cutover and rollback owners have approved the runbook.

## 8. Current decision

**Decision: continue implementation in staged pull requests; do not merge or deploy on the basis of the foundation CI alone.**

The next engineering PR should implement and test the PostgreSQL identity repository contract and the first complete service vertical slice (registration, login and authentication) before migrating the remaining account and platform-trust services.
