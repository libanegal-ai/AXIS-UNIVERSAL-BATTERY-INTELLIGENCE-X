# PostgreSQL Email Verification & Password Recovery — v2.20

## Implemented primitives

- Email verification tokens are random, stored only as SHA-256 digests, bound to a tenant and expire after 30 minutes.
- Issuing a new verification token consumes earlier outstanding tokens for that user in that tenant.
- Verification uses `SELECT ... FOR UPDATE`, marks the token consumed once, sets `email_verified_at`, and appends a tenant audit event in one transaction.
- Password reset tokens are random, digest-only, single-use, and expire after 30 minutes.
- Password reset updates the password hash and revokes the user's sessions in the explicitly selected tenant in the same transaction.
- Unknown or inactive email accounts return `None` from issuance, supporting a generic API response.

## Privilege migration

Apply `db/migrations/postgresql/0005_identity_email_token_grants.sql` as the schema migration owner. It grants the dedicated identity role SELECT/INSERT/UPDATE on `axis.identity_email_tokens`; existing forced tenant RLS continues to apply.

## Important scope boundaries

- Email verification requires an explicit tenant ID because `identity_email_tokens` is tenant-RLS protected.
- Password reset issuance uses the global `identity_recovery_tokens` table, which is restricted to the dedicated identity service role.
- Password reset confirmation requires a tenant ID and revokes sessions only in that tenant. It does **not** claim cross-tenant session revocation. A safe global revocation flow requires a dedicated identity-plane transaction design and additional audit controls.
- Email delivery, rate limiting, anti-enumeration response shaping and public URL construction remain API/deployment responsibilities; these primitives do not send email.
- No FastAPI route is switched to PostgreSQL. The current production-facing identity endpoints remain on SQLite.

## Required validation before release

Run PostgreSQL integration tests with the actual restricted identity login role and the general tenant API role. Verify token expiry, single-use under concurrent requests, row locks, rollback, forced RLS, global recovery-token privilege isolation, password hash replacement, and tenant-scoped session revocation. Rehearse migration, backup/restore and key/credential rotation. Do not enable production cutover until invitations, role administration, session parity and all identity routes have equivalent implementations and tests.
