# PostgreSQL MFA Runtime — v2.17

## Scope
This change adds PostgreSQL MFA enrollment and verification primitives using the existing axis.identity_users MFA columns. It does not change FastAPI routes or make PostgreSQL the live identity store.

## Implemented
- Pending TOTP secret is encrypted using the existing AES-GCM format and axis-mfa-v1 associated data.
- Enrollment confirmation validates a time-based authenticator code and stores only hashes of ten one-time recovery codes.
- TOTP verification locks the user row and advances mfa_last_counter to prevent replay.
- Recovery-code verification removes the matched hash in the same caller transaction.
- MFA verification is deliberately exposed as a transaction-level primitive so login can verify MFA and create its session atomically.

## Required integration contract
The login implementation must:
1. Verify the password before invoking MFA verification.
2. Invoke consume_postgres_mfa_code using the same PostgreSQL transaction that creates the session.
3. Roll back the transaction on invalid MFA.
4. Never return or log recovery-code hashes, encrypted secrets, or raw TOTP secrets.
5. Preserve the existing Redis-backed login/MFA rate limits.
6. Fail closed if MFA is enabled and no valid code is supplied.

## Security and operational requirements
- The current CI runtime role (axis_app) explicitly has ALL privileges revoked on axis.identity_users and axis.identity_recovery_tokens. Therefore these MFA primitives cannot run with that role as provisioned today. Before integration, provision a separate identity-service runtime role with only the required identity-plane privileges, keep it non-superuser and NOBYPASSRLS, protect its credentials separately, and scope access to the identity service. Do not silently grant these global-table privileges to the general tenant API role.
- The identity_users table is global and is not protected by tenant RLS in the current schema. Access must be limited to the dedicated identity service boundary and independently security-reviewed.
- MFA encryption key continuity and rotation require a documented key-management plan before migration.
- Enrollment should require recent re-authentication and a second factor to disable or replace MFA; these API controls are not part of this primitive.
- Verify transaction locking and replay behavior against the actual supported PostgreSQL version and restricted runtime role.

## Explicit non-goals
- No FastAPI endpoint integration.
- No SQLite-to-PostgreSQL MFA secret migration.
- No production traffic cutover.
- No assertion of production readiness or independent security assurance.
