# PostgreSQL Identity Step-Up Authentication — Decision Proposal

**Status:** Proposed security policy; not implemented or approved for production.
**Scope:** Opt-in PostgreSQL identity pilot.
**Related tracking:** PR #36, PR #37, Issue #35.

## 1. Current observed behavior

The MFA enrollment endpoints currently require a valid bearer session. The visible HTTP handlers do not require a recent password re-entry or a separate step-up proof before creating a pending MFA secret or confirming MFA activation. A stolen but still-valid bearer token could therefore attempt to enrol an authenticator.

This is a bounded source observation, not an independent security audit.

## 2. Recommended policy

Require step-up authentication for all security-sensitive account changes, at minimum:

- Begin MFA enrollment.
- Confirm/activate MFA.
- Replace or disable MFA.
- Regenerate recovery codes.
- Change the primary email address or password from an authenticated session.
- Revoke all sessions or change privileged account recovery settings.

The step-up proof should require the current password and, when MFA is already enabled, a fresh TOTP or one unused recovery code. Recovery-code use must be atomic and one-time.

## 3. Proposed protocol

1. Client submits the bearer session plus password and any required existing second factor to a dedicated step-up endpoint.
2. Server verifies the session, current membership, password, and required factor.
3. Server creates a cryptographically random, short-lived challenge (recommended maximum lifetime: five minutes). Store only a digest.
4. Bind the challenge to the global user ID, tenant ID, current session digest, exact permitted action, issue time and expiry.
5. Consume the challenge exactly once in the same database transaction as the protected operation.
6. Reject expired, replayed, cross-tenant, cross-session, wrong-action and revoked-session challenges.
7. Rate-limit issuance and verification using a shared production rate-limit backend; audit success and failure without logging secrets or raw tokens.

## 4. Session lifecycle decision required

Recommended default: after MFA is activated or replaced, revoke all other active sessions for the global identity and require reauthentication on those sessions. The session performing the activation should also be rotated or explicitly reauthenticated before it can continue.

This behavior changes user experience across every tenant. It must be explicitly approved by the product owner and covered by live PostgreSQL tests before implementation.

## 5. Required tests before acceptance

- Stolen bearer token without password cannot start or confirm MFA enrollment.
- Incorrect password, invalid TOTP and invalid recovery code fail without creating a step-up challenge.
- A challenge is bound to user, tenant, session and action.
- Expired, replayed, cross-tenant, cross-session and wrong-action challenges fail.
- Concurrent attempts to consume one challenge have exactly one winner.
- MFA activation/replacement applies the approved session-revocation policy.
- Recovery-code consumption and protected action are atomic.
- No secret, raw challenge, password or recovery code appears in responses, logs or audit metadata.

## 6. Password-recovery token scope

The owner has approved account-wide password reset semantics: successful confirmation changes the global credential and invalidates sessions across tenants. The current reset token is global to the identity; tenant ID is confirmation context, not cryptographically bound at issuance. Confirmation must verify that the identity is currently a member of the supplied tenant and consume the token once.

A cross-tenant membership test is being added to verify that:
- A tenant without membership cannot consume the token.
- A tenant where the identity has membership can confirm the global reset.
- The successful reset invalidates old sessions across all tenants.
- A second confirmation cannot reuse the token.

This is a documented product/security design choice, not independent security assurance. Independent threat modelling must review membership changes, token forwarding and email-link handling.

## 7. Release boundary

This proposal does not implement step-up authentication and does not authorize production enablement. Implementation requires owner approval of the session lifecycle policy, live PostgreSQL tests, independent security review, production configuration review and a supervised non-production pilot.
