# Multi-Tenant Identity Recovery — Design Gate (v2.28)

## Status

**Design decision required; implementation is intentionally blocked.**

This document records a cross-tenant consistency question discovered while reviewing the opt-in PostgreSQL identity API. It does not change runtime behavior, database schema, migrations, production configuration, or customer traffic.

## Current identity model

The PostgreSQL identity model stores a user's password on the global `axis.identity_users` record. A user may have memberships and bearer sessions in more than one tenant.

The current password-recovery flow has these properties:

- Recovery tokens are stored in the global `axis.identity_recovery_tokens` table and are associated with a global user ID.
- The request API accepts a `tenant_id` and places it in the email link, but `issue_postgres_password_reset` currently issues a global user recovery token without binding that token to the supplied tenant.
- Confirmation requires a tenant ID and checks that the global user has a membership in that tenant.
- Password replacement updates the global user's password hash.
- Session deletion is scoped to the tenant supplied at confirmation.

## Consistency question

Because the password hash is global while session revocation is tenant-scoped, a successful reset in one tenant changes the password used by the same identity across every tenant, but leaves existing bearer sessions in other tenants active.

This may be an intentional account-recovery policy, but it must not be assumed. The product/security owner must explicitly choose whether password recovery is account-wide or tenant-local before the API pilot is considered production eligible.

The tenant ID in the request link must also have a clearly defined purpose. It currently does not bind the underlying recovery token at issuance.

## Decision options

### Option A — Account-wide recovery (recommended if passwords remain global)

- Treat password reset as a global identity security event.
- Bind the one-time recovery token to the global user identity.
- On successful reset, revoke all active sessions for that user across all tenant memberships.
- Perform password replacement, token consumption, session revocation and audit recording atomically.
- Do not present the email link as a tenant-only reset. If a tenant identifier is retained for UX, document that it is contextual only and cannot narrow the security effect.
- Add multi-tenant live PostgreSQL tests proving that sessions in every tenant are revoked and token replay is rejected.

### Option B — Tenant-local credentials

- Change the data model so credentials are tenant-scoped rather than stored on the global user.
- Bind recovery tokens, password changes and session revocation to the same tenant identity.
- Review login, MFA, invitations, email verification and account linking for consistency.
- This is a broader schema and migration project; it must not be approximated by changing only the reset endpoint.

### Option C — Keep global passwords with tenant-only session revocation

- This preserves the current behavior.
- It must be an explicit, documented policy decision with a clear user-facing explanation that sessions in other tenants remain active after a password change.
- It should not be selected by implication or treated as equivalent to account-wide recovery.

## Required validation before implementation approval

1. Register one global user and create memberships in at least two tenants.
2. Create independent bearer sessions for that user in both tenants.
3. Issue and consume a recovery token using the selected policy.
4. Verify the password-change scope and session-revocation scope match the approved policy.
5. Verify the token is single-use, expired tokens fail, concurrent consumption has one winner, and failed attempts do not partially change credentials or sessions.
6. Verify audit events are written for every affected tenant or through an explicitly designed global security audit record.
7. Verify all operations run using the restricted identity runtime role and do not require superuser or BYPASSRLS privileges.
8. Add endpoint-level tests for the request and confirmation routes, including tenant mismatch and multi-tenant behavior.

## Release gate

Until the policy is approved and the matching implementation and live PostgreSQL tests are complete:

- Keep `AXIS_POSTGRES_IDENTITY_API_ENABLED=false` outside controlled testing.
- Do not cut over the existing SQLite identity routes.
- Do not merge this design note as evidence of production readiness.
- Do not claim password recovery is globally session-revoking or tenant-isolated beyond the behavior proven by tests.

## Scope

This is a design and release-gate document only. It introduces no runtime code, migration, deployment, data change, or production activation.
