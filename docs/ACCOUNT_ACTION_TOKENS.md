# AXIS account action tokens

**Status: token service and pilot API endpoints implemented; email provider configuration and frontend pages remain deployment/integration tasks.**

## Included

- Separate, purpose-bound token types for email verification and password reset.
- Cryptographically random URL-safe bearer tokens; only SHA-256 digests are stored.
- 30-minute expiry, one-time consumption, and invalidation of earlier outstanding tokens for the same user and purpose.
- Unknown or inactive email addresses do not produce tokens from the service API.
- Email verification updates the account's `email_verified` flag.
- Password reset validates the new password using the existing identity password policy, replaces the password hash, revokes every session for the user, and writes tenant-scoped audit events.
- SQLite schema setup is idempotent for the current identity pilot database.


## API endpoints now included

- `POST /api/v1/identity/email-verification/request`
- `POST /api/v1/identity/email-verification/confirm`
- `POST /api/v1/identity/password-reset/request`
- `POST /api/v1/identity/password-reset/confirm`

Request endpoints return the same generic 202 response for known and unknown eligible addresses. Account-action request and consumption routes use the shared Redis rate limiter; in production, missing/unavailable Redis protection fails closed. Public email links use only the configured `AXIS_PUBLIC_APP_URL`, which must be an HTTPS origin. The links target frontend routes `/verify-email` and `/reset-password`; those frontend pages are not part of this API change.

SMTP submission failures are deliberately not exposed in the public response or logged with account/token data. Operational delivery monitoring and retry queues are not included yet. A 202 response means the request was accepted for processing, not that a message was delivered.

## Security notes

- Raw tokens must be delivered only over the configured TLS email transport and must never be logged, stored in analytics, or returned from public HTTP endpoints.
- Public request endpoints must return the same response for known and unknown email addresses.
- Apply shared account-and-network rate limits to both request endpoints. Production must fail closed if the configured Redis protection is unavailable.
- Completion endpoints must accept tokens only over HTTPS, avoid reflecting tokens into third-party resources, and never expose whether an account exists.
- A reset link should use a configured, trusted application origin; do not construct links from the inbound Host header.
- The `email_verified` flag is currently informational. Login and registration enforcement are intentionally not changed in this token-foundation PR.

## Explicit limitations

This change does not yet expose FastAPI routes, send verification or reset messages, enforce verified-email login, add a trusted public application URL, implement bounce/suppression handling, or migrate identity runtime from SQLite to PostgreSQL. It is not a production-ready account recovery system by itself. The production-readiness gate must remain blocked until the complete API workflow and independent security/privacy review are implemented and evidenced.
