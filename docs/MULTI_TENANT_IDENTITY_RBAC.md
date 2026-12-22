# AXIS v2.4 — Multi-tenant Identity & RBAC

**Status:** Engineering increment / controlled pilot foundation. Not production IAM.

## Tenant model
- Company registration creates a tenant and its first user as owner.
- Memberships associate users with company tenants; each bearer session is bound to exactly one tenant ID. Multi-company users must supply tenant_id at login.
- Opaque random bearer sessions are issued; only SHA-256 token hashes are stored.
- Sessions expire after 12 hours.
- Passwords use PBKDF2-HMAC-SHA256 with random per-user salt and 600,000 iterations; 12–256 characters required.
- Existing accounts must prove their existing password before accepting an invitation to another company.

## Roles
| Role | Permissions |
|---|---|
| owner | Company read/manage; members read/invite/revoke; battery read/analyse; audit read |
| admin | Company read/manage; members read/invite/revoke; battery read/analyse; audit read |
| analyst | Company read; members read; battery read/analyse |
| technician | Company read; battery read/analyse |
| viewer | Company read; battery read |

Only owner/admin can invite. Invitations can grant admin, analyst, technician or viewer, never owner. Invitation tokens are random, stored hashed and expire after 48 hours. A user cannot revoke their own membership or revoke an owner.

## API
- POST /api/v1/identity/register-company
- POST /api/v1/identity/login (tenant_id required when user belongs to multiple companies)
- POST /api/v1/identity/invitations/accept
- GET /api/v1/identity/me
- POST /api/v1/identity/invitations (owner/admin)
- GET /api/v1/identity/members (owner/admin/analyst)
- DELETE /api/v1/identity/members/{user_id} (owner/admin)
- GET /api/v1/identity/audit (owner/admin; tenant-scoped, maximum 500 events)
- POST /api/v1/admin/dataset-reviews (platform dataset-rights reviewer only)
- POST /api/v1/admin/dataset-reviews/revoke (platform dataset-rights reviewer only)
- GET /api/v1/admin/audit/verify (platform dataset-rights reviewer only)

Authenticated routes require Authorization: Bearer <access_token>. Invitation delivery is manual in this pilot; the API returns a one-time token. Do not send invitation tokens through public channels.

## Tenant audit trail
Registration, successful login, invitation creation/acceptance and membership revocation produce tenant-scoped audit events. Events are append-only at the SQLite trigger level; passwords, bearer tokens, invitation tokens and email addresses are not stored in event payloads. Company owners/admins can read only their own tenant's events. This is an application-level pilot log, not an independently immutable or tamper-proof compliance archive; production must export events to managed, access-separated immutable storage.

## Central platform privileges and dataset-rights administration

Dataset-rights administration no longer accepts the legacy `AXIS_ADMIN_API_TOKEN`. The admin routes now require a normal AXIS identity bearer session plus a global privilege recorded in `platform_roles`. Company owner/admin roles do not automatically grant platform-wide rights-review privileges.

Supported global roles:
- `dataset_rights_reviewer`: create and revoke dataset-rights approval records and verify the trust chain.
- `platform_security_admin`: same endpoint access for platform security operations.

Privileges are provisioned out-of-band by an authorized operations/database administrator only after identity verification and documented approval. There is deliberately no public HTTP endpoint to grant these roles. Example SQL after the intended staff member has registered and their account identity has been verified:

    INSERT INTO platform_roles (user_id, role, granted_by, granted_at)
    VALUES ('<verified-user-id>', 'dataset_rights_reviewer',
            '<authorizing-operator-id>', '<UTC-ISO-8601-timestamp>');

Record the grant in the organization's independent access-change register. Never allow company owners, API customers, or an unverified account to self-assign platform roles. The admin API records the authenticated identity's immutable user ID as the actor. The rights-signing key remains a separate server-side secret; it must be generated and managed outside the repository.

This is still a controlled pilot design: SQLite identity storage, manual privilege provisioning, no MFA/SSO, no role-grant/revoke API, and no independently immutable central audit archive. Dataset approval signing now fails closed unless the review contains complete source/version/file metadata, a valid SHA-256 digest, confirmed third-party and privacy/database checks, completed documented rights/legal review, a supported commercial licence or written commercial permission, and attribution for CC-BY-4.0. Exact source-file bytes are still checked at ingestion against the signed SHA-256. Public availability alone is never treated as permission. An administrative signature is not a legal opinion and does not create commercial rights.

## Production blockers
- OIDC/SSO, MFA/passkeys, verified email, password reset and secure account recovery.
- Login/invitation rate limits, abuse detection and breached-password checks.
- PostgreSQL tenant-aware enforcement (e.g. row-level security) and isolation tests for every customer data table.
- Session revocation/logout, refresh rotation, device management and key rotation.
- Audit events for logins, invitations, membership changes and account lifecycle, exported to independent immutable storage.
- Verified invitation email delivery and tenant selection for multi-company users.
- Privacy notices, retention/deletion workflows, contracts and independent security review.

This is not an enterprise identity provider or security certification. Dataset-rights endpoints now use centrally provisioned global identity roles, but their operational provisioning, MFA/SSO, managed identity database, external audit archive and key lifecycle remain production blockers.
