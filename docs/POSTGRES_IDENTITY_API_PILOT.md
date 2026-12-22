# PostgreSQL Identity API Pilot — v2.23

## Scope

This change mounts a separately namespaced PostgreSQL identity pilot API at
`/api/v1/postgres-identity`. It does not replace the existing SQLite identity
routes and does not silently fall back between databases.

The router is disabled by default. Enable it only in a controlled non-production
environment after migrations 0001–0007 have been reviewed and applied, the
restricted identity service role has been provisioned, and the deployment has
verified that this process connects with the intended role.

## Feature flags and configuration

- `AXIS_POSTGRES_IDENTITY_API_ENABLED=false` by default.
- `AXIS_IDENTITY_DATABASE_URL` must point to the dedicated PostgreSQL identity
  service connection.
- Production URLs must satisfy the existing `sslmode=verify-full` requirement.
- MFA operations require `AXIS_MFA_ENCRYPTION_KEY` of at least 32 characters.
- `AXIS_REQUIRE_VERIFIED_EMAIL` controls the existing verified-email gate.
- Rate limiting continues to use the configured shared rate-limit service.

When the feature flag is false, the namespaced endpoints return 404. When the
flag is true but the DSN is absent, they return 503. No request falls back to
SQLite.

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
- POST `/password-reset/request` (email and tenant_id required) and `/confirm`
- POST `/mfa/enrol` and `/confirm`
- POST `/sessions/revoke-all`

Password-reset completion revokes sessions only in the explicitly selected
tenant, matching the underlying service contract. It does not claim global
cross-tenant session revocation.

## Security boundaries

- Tenant IDs are explicit on login, invitation acceptance, verification and
  password-reset operations because tenant-owned tables use forced RLS. Account-action
  emails carry the tenant ID needed by the confirmation page.
- The API never accepts the MFA encryption key from a client.
- Platform roles remain separate from tenant membership roles.
- Global identity tables are sensitive. This API must run as the isolated
  identity control-plane workload; do not reuse its database credentials in
  tenant APIs, battery workers or general-purpose services.
- Error responses do not return database exception details.
- The existing SQLite routes remain unchanged; do not mix sessions from the
  two backends.

## Not a production cutover

This is a parallel, opt-in pilot API, not a completed identity migration.
Before any production cutover, complete:
1. Live PostgreSQL integration tests for every endpoint.
2. RLS and wrong-tenant negative tests.
3. Concurrency/replay tests for invitation, email token, recovery token and MFA.
4. Migration and rollback rehearsal on a disposable PostgreSQL instance.
5. SMTP delivery and rate-limit verification.
6. Independent security review of identity-role isolation and session handling.
7. API parity for audit listing, individual session revocation, logout,
   account-wide recovery policy and platform-role administration.
8. A controlled pilot with monitored rollback.

No migrations are automatically applied by this router. No deployment, merge,
or production activation is included in this change.
