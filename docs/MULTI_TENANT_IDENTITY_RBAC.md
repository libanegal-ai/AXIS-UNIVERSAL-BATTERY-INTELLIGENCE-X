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

Authenticated routes require Authorization: Bearer <access_token>. Invitation delivery is manual in this pilot; the API returns a one-time token. Do not send invitation tokens through public channels.

## Tenant audit trail
Registration, successful login, invitation creation/acceptance and membership revocation produce tenant-scoped audit events. Events are append-only at the SQLite trigger level; passwords, bearer tokens, invitation tokens and email addresses are not stored in event payloads. Company owners/admins can read only their own tenant's events. This is an application-level pilot log, not an independently immutable or tamper-proof compliance archive; production must export events to managed, access-separated immutable storage.

## Production blockers
- OIDC/SSO, MFA/passkeys, verified email, password reset and secure account recovery.
- Login/invitation rate limits, abuse detection and breached-password checks.
- PostgreSQL tenant-aware enforcement (e.g. row-level security) and isolation tests for every customer data table.
- Session revocation/logout, refresh rotation, device management and key rotation.
- Audit events for logins, invitations, membership changes and account lifecycle, exported to independent immutable storage.
- Verified invitation email delivery and tenant selection for multi-company users.
- Privacy notices, retention/deletion workflows, contracts and independent security review.

This is not an enterprise identity provider or security certification. The separate dataset-rights admin endpoints still use the legacy single admin token and require migration to centrally managed privileged identity before production.
