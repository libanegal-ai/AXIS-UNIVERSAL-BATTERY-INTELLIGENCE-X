# AXIS v2.6 — Production Security & Data Governance

**Status:** Security-hardening increment in progress; not a production-readiness declaration.  
**Parent baseline:** v2.5 PostgreSQL tenant-isolation branch.  
**Branch:** `feature/v2.6-security-session-controls`

## Objectives

1. Stronger account assurance: verified email, MFA, recovery controls and secure enrollment.
2. Authentication abuse resistance: distributed rate limiting, credential-stuffing controls and API request protection.
3. Session lifecycle: inventory, targeted revocation, revoke-all, expiry and eventual refresh-token rotation.
4. Audit integrity: external append-only audit sink with integrity verification and retention controls.
5. Data resilience: encrypted backups, restore drills, retention policy and incident recovery.
6. Security assurance: dependency and secret scanning, threat modelling, penetration testing and deployment gates.

## Implemented in this increment

- TOTP-based MFA enrollment and login challenge using authenticator apps.
- MFA secrets are encrypted at rest with AES-GCM; setup fails closed unless `AXIS_MFA_ENCRYPTION_KEY` is configured (minimum 32 characters; store in a secrets manager).
- Ten one-time recovery codes are generated at activation; only SHA-256 hashes are stored and codes are consumed once.
- Accepted TOTP time steps are tracked to prevent replay within the same counter window.
- Authenticated session inventory scoped to the caller's user and tenant.
- Session metadata exposes only creation/expiry timestamps and whether the caller's token is current; token hashes and raw tokens are never returned.
- Revoke-all removes all sessions for the authenticated user in the authenticated tenant. The current session is also revoked, so the caller must sign in again.
- Unit and API tests cover inventory, tenant scoping and bulk revocation.

## Explicitly not yet implemented

- MFA, verified email, account recovery and refresh-token rotation.
- Distributed rate limiting. An in-process limiter is not an adequate multi-worker or multi-instance production control.
- External immutable audit storage. SQLite triggers are not an independent tamper-proof audit system.
- Production backup encryption, restore automation, incident-response runbooks or independent penetration testing.

## Security constraints

- Tenant authority must continue to derive only from the authenticated principal, never a caller-supplied tenant identifier on protected operations.
- Never store or log raw bearer tokens, passwords, MFA secrets or recovery codes.
- Revoke-all is tenant-scoped to avoid silently terminating a user's sessions in unrelated company workspaces.
- Reverse-proxy client IP headers must not be trusted until the deployment's trusted-proxy boundary is explicitly configured.
- No customer data migration or production deployment is authorized by this engineering branch.

## Acceptance gates

- Tests must pass, including PostgreSQL RLS integration tests.
- Ruff and compile checks must pass.
- MFA and email verification require a configured delivery/identity provider and negative-path tests.
- Rate limiting must use a shared backend such as Redis and be tested across multiple app instances.
- External audit storage must fail closed or explicitly queue events under a documented durability policy.
- Backup/restore must be demonstrated in a disposable environment before any production claim.
- Independent security review remains required before production use.

## MFA operational setup

Set `AXIS_MFA_ENCRYPTION_KEY` to a high-entropy secret of at least 32 characters in the deployment secret manager. Do not commit it, log it or reuse the dataset-rights signing key. Users enrol through `/api/v1/identity/mfa/enrol`, add the returned TOTP secret to an authenticator app, then confirm through `/api/v1/identity/mfa/confirm`. Recovery codes are shown once. Login then requires `mfa_code`; a recovery code is single-use. If the encryption key is lost, enrolled MFA secrets cannot be decrypted and an audited account recovery process is required (not yet implemented).

Email verification is deliberately not simulated: no trusted email delivery provider or verified-domain configuration exists in this branch. Registration and invitation email delivery remain pilot/manual workflows until a provider, abuse controls, token expiry, resend limits and delivery tests are configured.
