# AXIS v2.6 — Rate Limiting and Account Recovery Design

**Status:** Redis-backed login and MFA rate limiting are implemented in the v2.6 branch; account recovery remains design-only and is not implemented.
**Branch:** `feature/v2.6-security-session-controls`
**Security posture:** Fail closed for protected authentication operations when required shared controls are unavailable.

## 1. Rate-limiting objectives

The current API uses FastAPI and a pilot SQLite identity store. A process-local counter is not an acceptable production control because multiple workers or replicas would each maintain independent counters.

### Required shared backend

Use Redis with TLS, authentication, network isolation and a deployment-managed secret. All application replicas must use the same Redis service. Do not silently fall back to in-memory counters in production.

### Proposed policy classes

These are initial engineering limits for load testing, not final customer-facing guarantees:

| Operation | Key dimensions | Initial limit | Response |
|---|---|---:|---|
| Login | normalized account identifier + trusted client network | 5 failures / 15 min per account; 30 attempts / 15 min per network | 429 + Retry-After |
| MFA challenge | account identifier + network | 5 failures / 15 min | 429 + Retry-After |
| Password recovery request | normalized account identifier + network | 3 requests / hour per account; 10 / hour per network | Uniform response; 202 |
| Recovery-token confirmation | token digest + network | 5 failures / 15 min | 429 |
| Invitation acceptance | token digest + network | 10 / 15 min | 429 |
| General authenticated API | tenant + principal + route class | route-specific; initially 120/min | 429 |

The exact limits must be tuned with representative load tests and abuse monitoring. Avoid permanent account lockouts that allow attackers to deny service to a victim. Apply progressive delays and temporary throttles instead.

### Implementation requirements

- Use an atomic Redis Lua script or equivalent atomic operation for each rate-limit decision.
- Use fixed, documented key namespaces and hash account identifiers before placing them in Redis keys.
- Return HTTP 429 and a bounded `Retry-After` value.
- Do not expose whether an email address exists.
- Record security events without passwords, bearer tokens, MFA secrets, recovery codes, raw reset tokens or full request bodies.
- Trust forwarded client IP headers only when requests arrive through explicitly configured trusted proxies. Otherwise use the direct peer address.
- Add tests for parallel requests, expiry, Redis outage, multi-instance consistency, key normalization and spoofed forwarding headers.
- In production, fail closed for login, MFA and recovery routes if the shared limiter is unavailable. Health checks should distinguish application liveness from dependency readiness.
- Set Redis memory, eviction and availability policies deliberately; rate-limit keys must not be evicted unpredictably under normal load.

## 2. Account recovery workflow

Account recovery must not be implemented as an endpoint that accepts an email address and immediately changes a password.

### Request phase

1. Accept a normalized email address.
2. Always return the same generic response, whether or not the account exists.
3. Apply account and network rate limits.
4. For an existing active account, generate a cryptographically random, single-use token with at least 256 bits of entropy.
5. Store only a keyed digest (HMAC-SHA-256) of the token, with a short expiry (recommended 15 minutes), purpose, user ID, creation time and consumed timestamp.
6. Send the raw token only through a configured, verified email delivery provider using a fixed, allow-listed HTTPS application origin.
7. Never place tokens in analytics, logs, referrers, third-party tracking URLs or support tickets.

### Confirmation phase

1. Accept token and new password over HTTPS.
2. Validate token digest, purpose, expiry and unused status in one database transaction.
3. Update the password hash using the existing password hashing policy.
4. Mark the token consumed atomically; concurrent replay attempts must not both succeed.
5. Revoke all active sessions for the user across all tenants, not only the currently selected tenant.
6. If MFA is enabled, do not disable or replace MFA as a side effect of password reset.
7. Notify the account's verified email address that the password was changed.
8. Record an audit event with identifiers and outcome only, never the token or password.

### High-risk recovery and MFA reset

Password recovery must not automatically reset MFA. Lost-MFA recovery requires a separate, stronger process:
- use a remaining one-time recovery code where available; or
- use a documented human-reviewed identity assurance process with dual control for privileged accounts.
- Apply a cooling-off period and notify existing verified channels before disabling MFA.
- Revoke all sessions and issue a security notification after a successful MFA reset.
- Do not allow support staff to view or retrieve MFA secrets or recovery codes.

## 3. Email-provider gate

Email verification and recovery delivery are not operational until a provider is selected and configured. Before enabling the flow, require:
- verified sending domain and SPF, DKIM and DMARC;
- TLS API credentials stored in a secret manager;
- provider webhook signature verification where webhooks are used;
- bounce, complaint and delivery-failure handling;
- template review and anti-phishing wording;
- delivery tests, retry policy and idempotency;
- a verified HTTPS application origin and allow-listed redirect destinations.

Do not simulate email delivery or mark an address verified merely because a message was queued.

## 4. Required test and release gates

- Redis integration tests run against a real disposable Redis service in CI.
- Multi-worker tests demonstrate shared limits.
- Redis outage tests verify the configured fail-closed behaviour for authentication and recovery.
- Enumeration tests confirm identical public responses for known and unknown email addresses.
- Recovery token tests cover expiry, replay, concurrent consumption, purpose mismatch and database rollback.
- Session revocation tests confirm that a password reset invalidates sessions across every tenant.
- Security tests verify no secrets appear in logs, error messages, audit metadata or response bodies.
- A production deployment must configure Redis, email delivery, TLS, trusted proxy boundaries and secret management before enabling these routes.

## 5. Current implementation boundary

As of this document:
- TOTP MFA and session controls are present in the v2.6 pull request but still require complete CI and security review.
- Redis-backed rate limiting is **not implemented or active**.
- Password/account recovery is **not implemented**.
- Verified email delivery is **not implemented**.
- External immutable audit storage and production backup/restore remain open.
- This design document does not establish production readiness or authorize deployment.
