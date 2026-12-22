# AXIS PostgreSQL Identity API Cutover Design

**Document ID:** AXIS-IDENTITY-PG-CUTOVER-001  
**Status:** Proposed design; implementation and security review required  
**Baseline:** PR #15, commit `252bbb4fba544e4c54e669234d839d46294166da`

## 1. Purpose and non-goals

This document defines the safe sequence for moving AXIS identity API operations from SQLite to PostgreSQL. It does not authorize a production cutover, merge, data migration, or deployment.

The migration must preserve tenant isolation, account security, existing user sessions' expected behaviour, auditability, and the current email verification and recovery controls.

## 2. Current verified boundary

- PostgreSQL schema and restricted transaction foundation exist.
- PR #15 adds company registration and tenant-selected login service primitives.
- The primitives are not wired into FastAPI routes.
- Current API identity routes, bearer authentication, logout, invitations, email verification, password recovery, MFA, member management, platform roles and administrative trust still use SQLite.
- The PostgreSQL schema makes `identity_users` and `identity_recovery_tokens` global identity-plane records; tenant-owned tables use forced RLS.
- No SQLite records have been migrated and no production traffic has switched.

## 3. Required identity access model

Do not resolve a tenant by querying tenant-protected tables before a tenant context exists. Do not disable RLS, grant BYPASSRLS, use a superuser, or trust a caller-supplied tenant ID as proof of membership.

Introduce a narrowly scoped session-resolution boundary:

1. Receive the opaque bearer token.
2. Hash it using the existing token digest format; never persist or log the raw token.
3. Resolve only the session's tenant and user identifiers through a dedicated, reviewed identity-plane operation.
4. Validate session expiry, revocation state, active user state, and the session-to-membership relationship.
5. Establish the resolved tenant using transaction-local `axis.tenant_id`.
6. Re-read and authorize the membership under forced RLS before returning a principal.
7. Keep all tenant-owned reads/writes inside that tenant-scoped transaction.

The resolver must be implemented using one of these reviewed patterns, selected after security review:

- A separate, minimal identity-resolver database role with SELECT-only access to the minimum session lookup columns and no tenant data access; or
- A narrowly scoped PostgreSQL SECURITY DEFINER function with a fixed safe search_path, strict argument and output constraints, owner/privilege review, and EXECUTE granted only to the API runtime role.

Do not use an RLS-bypass role. Test that the resolver cannot enumerate users, memberships, sessions or tenants beyond its narrow contract. The resolver must not become a general-purpose global query interface.

## 4. Registration and login requirements

### Company registration

- Normalize and validate email/company/password before opening a transaction.
- Enforce global email uniqueness under concurrent registration (database unique constraint; handle conflict without leaking account details).
- Create tenant, user, owner membership, hashed session and audit event atomically.
- Respect `AXIS_REQUIRE_VERIFIED_EMAIL`: if verification is required, do not issue a usable session before email verification.
- Never return raw tokens from logs, traces or audit metadata.
- Add live PostgreSQL integration tests for success, duplicate email race, rollback at each insert stage, and RLS isolation.

### Login

- Select tenant only after an authenticated account has been identified through the approved identity-plane flow. A user-supplied tenant ID is a selector, not an authorization grant.
- Verify password using the existing hash format and constant-time comparison.
- Enforce email verification when configured.
- Complete PostgreSQL MFA using encrypted secrets, TOTP replay counter updates and one-time recovery-code consumption in a transaction. Until this is implemented, MFA-enabled users must fail closed; do not silently fall back to password-only login.
- Create a tenant-bound hashed session and append the audit event atomically.
- Apply Redis-backed login rate limits before expensive password verification.

## 5. Session and account lifecycle coverage

Before switching the API, implement and test PostgreSQL versions of:

- Bearer authentication and principal resolution.
- Logout, single-session revoke, revoke-all, session listing and expiry.
- MFA enrolment, confirmation, TOTP verification, replay protection and recovery codes.
- Invitation creation, acceptance, expiry and single-use consumption.
- Email verification issue/consume.
- Password recovery issue/consume, password update and session revocation.
- Membership listing/revocation and role authorization.
- Platform-role administration and dataset-rights reviewer checks.
- Tenant-scoped append-only audit writes and reads.

Preserve generic responses for account-existence-sensitive email request endpoints. Keep email delivery provider failures non-enumerating and do not claim delivery merely because a request was accepted.

## 6. Migration and compatibility

- Take an encrypted, access-controlled backup and verify restore before any migration.
- Inventory SQLite schemas and counts; define explicit field mapping and treatment of legacy rows.
- Preserve user IDs where possible; map tenant memberships, roles, email verification state, MFA state, recovery hashes, invitations, sessions and audit events.
- Do not migrate raw bearer tokens (only hashes exist); define a safe session invalidation or reauthentication plan for existing sessions.
- Validate row counts, uniqueness, foreign keys, role constraints, token expiry semantics and audit history after migration.
- Do not copy MFA secrets unless encryption keys, algorithms, nonce formats and key ownership are verified compatible. Otherwise require secure MFA re-enrolment.
- Do not silently discard records that cannot be mapped. Produce a reviewed exception report.
- Rehearse migration and rollback against a production-like, anonymized dataset whose use is authorized.

## 7. Cutover stages and rollback

1. Complete PostgreSQL service operations and integration tests while SQLite remains authoritative.
2. Run migration rehearsal and compare source/target invariants.
3. Deploy in dark mode with PostgreSQL health checks but no customer traffic routed to it.
4. Run controlled internal acceptance tests using synthetic accounts.
5. Obtain independent security review and explicit release approval.
6. Schedule a bounded cutover with backups, monitoring, incident owner and rollback window.
7. Switch identity writes and reads as one controlled operation; avoid unsafe dual-write unless an explicit consistency protocol is designed and tested.
8. Verify login, MFA, email verification, recovery, sessions, invitations, tenant isolation and audit trails.
9. Retain SQLite read-only for the approved rollback window; retire only after reconciliation and sign-off.

Rollback must not reactivate stale sessions, lose password resets, duplicate invitations, or create conflicting account state. Define how writes made after cutover are reconciled before rollback is permitted.

## 8. Mandatory test matrix

- Cross-tenant read/write attempts with no tenant context and wrong tenant context.
- Restricted runtime role is non-superuser and NOBYPASSRLS.
- Session lookup cannot enumerate tenant records.
- Concurrent duplicate registration.
- Transaction rollback at every registration/login write boundary.
- Password failure, inactive account, unverified email, invalid/expired/revoked session.
- MFA valid/invalid/replayed TOTP and single-use recovery code races.
- Invitation expiry/replay and unauthorized membership changes.
- Verification/recovery token expiry, replay and session invalidation.
- Audit append-only behaviour and hash verification.
- Redis unavailable/rate-limit fail-closed behaviour where required.
- Migration repeatability, restore, reconciliation and rollback rehearsal.

## 9. Release gates

No production cutover until all of the following are evidenced:

- All identity routes use the PostgreSQL implementation consistently.
- All lifecycle operations above have integration coverage against real PostgreSQL.
- MFA is fully implemented or a separately approved user-safe transition plan exists.
- Session tenant resolution has independent security review.
- Migration and rollback rehearsals pass.
- Production TLS uses `sslmode=verify-full`; runtime roles are least-privilege and NOBYPASSRLS.
- Email provider, delivery monitoring, secrets management, backup/restore and incident procedures are operational.
- CI passes on the exact release commit.
- A named release owner explicitly approves the cutover.

## 10. Evidence discipline

A passing CI run for PR #15 validates the checks executed by that workflow; it does not validate API integration, production security, migration correctness, external email delivery, or production readiness. This document is a proposed engineering plan, not an assurance report or certification.
