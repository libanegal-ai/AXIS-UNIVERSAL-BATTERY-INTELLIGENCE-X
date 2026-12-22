# AXIS account action tokens

**Status: token persistence primitives implemented; API endpoints and outbound delivery integration are not yet implemented.**

## Included

- Separate, purpose-bound token types for email verification and password reset.
- Cryptographically random URL-safe bearer tokens; only SHA-256 digests are stored.
- 30-minute expiry, one-time consumption, and invalidation of earlier outstanding tokens for the same user and purpose.
- Unknown or inactive email addresses do not produce tokens from the service API.
- Email verification updates the account's `email_verified` flag.
- Password reset validates the new password using the existing identity password policy, replaces the password hash, revokes every session for the user, and writes tenant-scoped audit events.
- SQLite schema setup is idempotent for the current identity pilot database.

## Security notes

- Raw tokens must be delivered only over the configured TLS email transport and must never be logged, stored in analytics, or returned from public HTTP endpoints.
- Public request endpoints must return the same response for known and unknown email addresses.
- Apply shared account-and-network rate limits to both request endpoints. Production must fail closed if the configured Redis protection is unavailable.
- Completion endpoints must accept tokens only over HTTPS, avoid reflecting tokens into third-party resources, and never expose whether an account exists.
- A reset link should use a configured, trusted application origin; do not construct links from the inbound Host header.
- The `email_verified` flag is currently informational. Login and registration enforcement are intentionally not changed in this token-foundation PR.

## Explicit limitations

This change does not yet expose FastAPI routes, send verification or reset messages, enforce verified-email login, add a trusted public application URL, implement bounce/suppression handling, or migrate identity runtime from SQLite to PostgreSQL. It is not a production-ready account recovery system by itself. The production-readiness gate must remain blocked until the complete API workflow and independent security/privacy review are implemented and evidenced.
