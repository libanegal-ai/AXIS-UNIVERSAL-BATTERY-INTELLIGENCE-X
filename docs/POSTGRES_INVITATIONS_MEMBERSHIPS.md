# PostgreSQL Invitations & Membership Management — v2.21

## Implemented service primitives

- Create a tenant-bound invitation with a random bearer token; persist only its SHA-256 digest.
- Re-issuing an invitation for the same tenant/email consumes earlier outstanding invitations.
- Invitation expiry is 48 hours, matching the existing AXIS invitation policy.
- Accept invitations using explicit `tenant_id` because invitation rows are protected by forced tenant RLS.
- Existing accounts must prove their current password before joining another tenant.
- New accounts are created with the invited email and a password hash; successful invitation acceptance verifies the invited address.
- Acceptance inserts the membership, consumes the invitation, creates a hashed bearer session and appends an audit event in one transaction.
- List members, update non-owner roles and revoke non-owner memberships within the authenticated tenant.
- Owner role assignment, owner role changes, owner revocation and self-revocation are blocked.

## Migration

Apply `db/migrations/postgresql/0006_identity_membership_service_grants.sql` using the schema migration owner. It grants SELECT/INSERT/UPDATE/DELETE on invitation and membership tables to the isolated `axis_identity_service` role. Existing forced tenant RLS policies remain in force.

## Security boundaries / limitations

- This module is not wired into FastAPI routes.
- Invitation delivery, rate limits, UI, invitation resend notifications and public API error shaping are not included.
- Invitation acceptance requires an explicit tenant ID; the API must obtain it from a trusted tenant selection/context, not by bypassing RLS.
- Platform-wide roles remain separate and are not assignable through tenant membership endpoints.
- No owner transfer workflow is implemented.
- Existing-account invitation acceptance verifies the password and, when MFA is enabled, requires and consumes a valid TOTP or recovery code in the same transaction before issuing a session. The API must pass the MFA code and encryption key securely.
- No live PostgreSQL concurrency/RLS integration test has been run in this change.

## Release gates

Test concurrent invitation acceptance (only one succeeds), expiry, replay, wrong-tenant attempts, duplicate membership, owner protection, tenant isolation, restricted-role grants and audit atomicity using real PostgreSQL roles. Complete route integration and API-level MFA/rate limiting before enabling customer traffic.
