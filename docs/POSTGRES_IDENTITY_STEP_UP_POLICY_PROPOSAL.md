# PostgreSQL Identity Step-Up Authentication — Approved Product Policy

**Status:** Product-owner approved on 24 December 2026; implementation not yet complete.  
**Scope:** Opt-in PostgreSQL identity pilot.  
**Tracking:** [Issue #38](https://github.com/libanegal-ai/AXIS-UNIVERSAL-BATTERY-INTELLIGENCE-X/issues/38), PR #36, PR #37.

## 1. Current observed behavior

The MFA enrollment endpoints currently require a valid bearer session. The visible HTTP handlers do not require a recent password re-entry or a separate step-up proof before creating a pending MFA secret or confirming MFA activation. A stolen but still-valid bearer token could therefore attempt to enrol an authenticator.

This is a bounded source observation, not an independent security audit.

## 2. Approved policy

The product owner has approved the following policy:

- Require the current password for security-sensitive MFA operations.
- When MFA is already enabled, also require a fresh TOTP or one unused recovery code.
- Apply step-up authentication to MFA enrollment, activation, replacement, disablement, recovery-code regeneration, and other security-sensitive account changes as applicable.
- After MFA is activated or replaced, revoke other active sessions for the global identity across all tenants.
- The session performing the change must be rotated or explicitly reauthenticated before it can continue.

Recovery-code use must be atomic and one-time. This is a product decision and implementation requirement, not a security certification or approval for production deployment.

## 3. Required challenge protocol

1. Client submits the bearer session, current password and, when MFA is already enabled, the required existing second factor.
2. Server verifies the active session, current tenant membership, password and required factor.
3. Server creates a cryptographically random, short-lived challenge (maximum lifetime five minutes). Store only a digest.
4. Bind the challenge to the global user ID, tenant ID, current session digest, exact permitted action, issue time and expiry.
5. Consume the challenge exactly once in the same database transaction as the protected operation.
6. Reject expired, replayed, cross-tenant, cross-session, wrong-action and revoked-session challenges.
7. Rate-limit issuance and verification using a shared production-capable backend. Audit success and failure without logging passwords, MFA codes, recovery codes, raw bearer tokens or raw challenges.

## 4. Approved session lifecycle

After MFA is activated or replaced:

- Revoke all other active sessions for the global identity across every tenant.
- Rotate the session performing the change or require explicit reauthentication before it can continue.
- Ensure stale session rows cannot authenticate even if they remain physically present.
- Perform cross-tenant invalidation through a narrowly scoped, reviewed database capability that does not weaken tenant RLS for ordinary application roles.

The implementation must be tested against concurrent requests and tenant isolation boundaries.

## 5. Required tests before acceptance

- A stolen bearer token without the current password cannot start or confirm MFA enrollment.
- Incorrect password, invalid TOTP and invalid recovery code fail without creating a step-up challenge.
- A challenge is bound to user, tenant, session and action.
- Expired, replayed, cross-tenant, cross-session and wrong-action challenges fail.
- Concurrent attempts to consume one challenge have exactly one winner.
- MFA activation/replacement applies global session revocation and requires reauthentication or session rotation for the initiating session.
- Recovery-code consumption and the protected action are atomic.
- No secret, raw challenge, password or recovery code appears in responses, logs or audit metadata.
- Live PostgreSQL tests verify RLS, restricted-role behavior and cross-tenant session invalidation.

## 6. Password-recovery token scope

The owner has separately approved account-wide password reset semantics: successful confirmation changes the global credential and invalidates sessions across tenants. The reset token is global to the identity; tenant ID is confirmation context, not cryptographically bound at issuance. Confirmation must verify that the identity is currently a member of the supplied tenant and consume the token once.

This is a documented product/security design choice, not independent security assurance. Independent threat modelling must review membership changes, token forwarding and email-link handling.

## 7. Release boundary

This document records policy approval only. Step-up authentication and the approved MFA session lifecycle are **not yet implemented**. The PostgreSQL identity pilot remains opt-in and must not be represented as production-ready.

Before production use, require complete CI, live disposable PostgreSQL tests, migration and privilege review, independent security review, production configuration review and a supervised non-production pilot. The legacy SQLite identity routes are not replaced by this policy change.
