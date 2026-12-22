# PostgreSQL MFA-Gated Login — v2.19

## Change

`login_postgres` now accepts an optional MFA code and optional verified-email enforcement. For MFA-enabled accounts, a valid TOTP or one-time recovery code is mandatory. The MFA verification primitive, session insert and login audit event execute inside the same `identity_transaction`.

## Authentication sequence

1. Normalize the email and require an explicit tenant ID.
2. Resolve the global identity record and verify the password.
3. If configured, require `email_verified_at` to be set.
4. If MFA is enabled, consume a valid TOTP/recovery code using the same database connection and transaction.
5. Re-check tenant membership under the transaction-local tenant context and forced RLS.
6. Create the hashed bearer session and append the login audit event.
7. Commit only if all checks succeed. Any exception rolls back MFA counter/recovery-code consumption and prevents session creation.

An MFA code supplied for an account without MFA is rejected. An MFA-enabled account without a valid second factor fails closed.

## Configuration contract

The isolated identity-service deployment must supply its PostgreSQL connection URL and the existing MFA encryption key through its secret manager. The key is passed as `mfa_encryption_key`; it is never stored in source control. Production must use `sslmode=verify-full`.

Set `require_verified_email=True` only after the PostgreSQL email verification flow is implemented and operational. This change does not itself issue or consume email verification tokens.

## Tests added

- MFA-enabled login without a code is rejected and no session is inserted.
- Valid second-factor path invokes the PostgreSQL MFA consumer before session insertion.
- Invalid MFA does not insert a session.
- Verified-email enforcement blocks login before MFA.
- Supplying an MFA code for an account without MFA is rejected.

These are unit tests using a fake connection. They do not replace PostgreSQL integration tests for actual row locks, rollback, RLS or restricted-role grants.

## Limitations

- FastAPI routes remain on the existing SQLite identity implementation.
- Registration still issues a session without an email-verification workflow in PostgreSQL; do not expose it as production registration until that flow is complete.
- Invitations, email verification token issuance/consumption, password recovery, role administration and platform roles remain to be ported and tested.
- No SQLite migration, production cutover or security assurance is claimed.
