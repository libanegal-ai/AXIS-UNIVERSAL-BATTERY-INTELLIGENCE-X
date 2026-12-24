# PostgreSQL Identity API Pilot — current implementation status

## Scope

The separately namespaced PostgreSQL identity pilot is mounted at
`/api/v1/postgres-identity`. It runs alongside the existing SQLite identity
routes; it does not replace them and never silently falls back between stores.

The router is disabled by default. The disposable CI workflow applies
PostgreSQL migrations 0001–0009 and provisions a restricted identity runtime
role. This is CI evidence only; it is not a production migration or a production
role-provisioning runbook.

## Feature flags and configuration

- `AXIS_POSTGRES_IDENTITY_API_ENABLED=false` by default.
- `AXIS_IDENTITY_DATABASE_URL` must identify the dedicated PostgreSQL identity
  service connection.
- Production database URLs must use verified TLS (`sslmode=verify-full`).
- MFA operations require `AXIS_MFA_ENCRYPTION_KEY` of at least 32 characters.
- `AXIS_REQUIRE_VERIFIED_EMAIL` controls the verified-email gate.
- Rate limiting must use a shared, monitored production service.
- Secrets must be supplied through a managed secret store; no CI test value is
  suitable for production.

When the feature flag is false, pilot endpoints return 404. When enabled but
the DSN is absent, they fail closed with 503. There is no SQLite fallback.

## Implemented pilot endpoints

- POST `/register-company`
- POST `/login` (explicit tenant ID; MFA supported)
- GET `/me`
- POST `/invitations`
- POST `/invitations/accept` (explicit tenant ID; MFA supported)
- GET `/members`
- PATCH `/members/{user_id}/role`
- DELETE `/members/{user_id}`
- POST `/email-verification/request` and `/confirm`
- POST `/password-reset/request` and `/confirm`
- POST `/mfa/step-up` (current password and, when enabled, TOTP or one unused recovery code; returns a five-minute action-bound challenge)
- POST `/mfa/enrol` and `/mfa/confirm` (each consumes its matching challenge atomically; confirmation rotates the current session and advances the global auth version)
- POST `/mfa/disable` (step-up required; clears the MFA secret and recovery codes, invalidates all prior sessions and returns one replacement session)
- POST `/mfa/recovery-codes/regenerate` (step-up required; invalidates old recovery codes and sessions, then returns ten new codes once)
- GET `/sessions` (non-secret metadata for the authenticated user's sessions in the active tenant)
- POST `/sessions/revoke-current` (revoke the caller's current session)
- POST `/sessions/revoke-all`

The endpoint list describes the pilot router, not complete parity with the
legacy identity API or a production identity product.

## MFA step-up implementation boundary

The opt-in PostgreSQL pilot now implements a challenge flow for all four
sensitive MFA operations exposed by this router:

1. The authenticated client requests a challenge for the exact action
   (`mfa.enrol`, `mfa.confirm`, `mfa.disable` or `mfa.recovery.regenerate`) and supplies the current password.
2. If MFA is already enabled, the client must also supply a fresh TOTP or an
   unused recovery code. The factor reference is stored in the challenge; the
   factor itself is consumed only with the protected operation.
3. The server stores only a SHA-256 digest of a cryptographically random
   challenge. It is bound to global user ID, tenant ID, session digest, action,
   MFA-state digest and a five-minute expiry.
4. The MFA operation consumes the challenge once in the same PostgreSQL
   transaction as the protected change. Expired, replayed, cross-tenant,
   cross-session, wrong-action and revoked-session challenges are rejected.
5. MFA activation/replacement increments the global `auth_version`, which
   invalidates every prior tenant session. The confirming client receives a
   newly issued session token; it must replace the old token.

The migration adds a forced-RLS challenge table and grants access only through
the dedicated identity-service role. Step-up issuance and protected operations
are rate-limited through the shared Redis-backed limiter. Successful and failed
MFA operations emit secret-free audit events; passwords, MFA codes, recovery
codes, raw bearer tokens and raw challenges are never written to audit metadata
or application logs.

**Protected endpoints now exposed:** MFA disable and recovery-code regeneration both require action-bound step-up challenges, current password and an existing MFA factor. Each operation consumes the challenge and factor atomically, advances the global auth version, invalidates all existing tenant sessions, and returns one replacement session. Recovery-code regeneration returns the new codes once; old codes are invalidated. This implementation is not an independent security review or production approval.

## Password-recovery semantics — important

The current PostgreSQL schema stores each user's password on a global identity
record. The current recovery implementation therefore treats a successful
password reset as an account-wide credential change:

- A reset request issues a single-use recovery token for the global identity.
- The email link carries a tenant ID as the confirmation context.
- Confirmation requires the identity to have membership in that tenant.
- A successful reset updates the global password and increments the global
  `auth_version`.
- Bearer sessions issued at an older auth version are rejected across all
  tenants, even if a stale session row remains in another tenant.

The tenant ID is currently confirmation context; it is **not cryptographically
bound into the recovery-token record at issuance**. This distinction must remain
visible in product and security documentation. The project owner explicitly
approved account-wide recovery semantics on 23 December 2026; the decision is
recorded in PR #31. This closes the product-policy choice only. It does not
close the independent security, operational, privacy or production-release
gates listed below. If tenant-local recovery is required in a future version,
credentials and recovery tokens need a tenant-scoped data-model redesign rather
than a route-only adjustment.

## Security boundaries

- Tenant-owned operations use explicit tenant context and forced PostgreSQL RLS.
- The identity runtime role is separate from the tenant application role and
  must remain non-superuser and NOBYPASSRLS.
- Raw bearer, invitation and recovery tokens are returned only to their
  trusted delivery boundary; persisted token values are digests.
- MFA secrets are encrypted; the encryption key is never accepted from clients.
- Platform roles are distinct from tenant membership roles.
- The router does not replace existing SQLite routes or mix their sessions.
- Error responses must not expose database exception details.
- AXIS does not replace a BMS, OEM protection system or accredited test lab.

## Validation evidence

The repository includes:
- Unit tests for identity, tokens, MFA, memberships and endpoint dispatch.
- Disposable PostgreSQL 16 integration tests for migrations, RLS, restricted
  role attributes, registration/login, MFA replay, recovery, invitation
  concurrency, sessions and tenant boundaries.
- A live HTTP-to-PostgreSQL integration test for company registration, login,
  bearer principal resolution, invitation acceptance, member role change and
  revocation, password reset and stale-session rejection.

A green CI run proves only the paths exercised by that run. It is not an
independent security review, penetration test, formal cryptographic review or
proof of every concurrent interleaving.

## Production release blockers

Do not enable this API for customer traffic until all applicable gates are
closed with retained evidence:

1. Explicit product/security approval of account-wide password recovery and
   confirmation-context semantics.
2. Complete HTTP-to-PostgreSQL coverage for every endpoint, including email
   verification, MFA, revoke-all, error cases and concurrency-sensitive flows.
3. Migration rehearsal from a representative pre-migration snapshot, with
   independently verified backup, restore and rollback procedure.
4. Production role provisioning reviewed against actual PostgreSQL grants,
   RLS policies and least-privilege requirements.
5. SMTP delivery, verified public origin, bounce/suppression handling and
   account-action abuse controls validated.
6. Shared rate-limit service, Redis TLS/ACL, outage behavior and monitoring
   validated.
7. Independent threat model, code review, dependency/SAST checks and
   penetration test.
8. Redacted logs, security audit retention, alerting, incident response,
   operational ownership and recovery objectives.
9. Legal/privacy review, data retention/deletion policy and applicable
   processor agreements.
10. Controlled non-production pilot, acceptance criteria and tested rollback.

No migrations are automatically applied by the router. CI uses disposable
synthetic data only. No production database, customer traffic, deployment or
identity cutover is included.
