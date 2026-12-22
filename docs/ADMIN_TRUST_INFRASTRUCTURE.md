# AXIS Admin & Trust Infrastructure — v2.3

**Status:** Controlled engineering increment; not production identity or legal approval infrastructure.

## Included controls

- Protected administrative API surface using a server-configured, high-entropy bearer token.
- Server-side actor identity (ADMIN_ACTOR_ID); callers cannot choose their reviewer identity.
- Commercial-rights review signing using the existing HMAC-SHA256 approval format.
- Append-only SQLite audit events with a hash chain and HMAC authentication.
- Database triggers reject ordinary UPDATE and DELETE operations on audit events.
- Audit-chain verification detects altered payloads, event ordering and invalid hashes.
- Rights revocation is represented by a new event; historical approval events are never rewritten.

## Configuration

Set secrets only in the deployment secret manager/environment, never in Git:

- AXIS_ADMIN_API_TOKEN: unique random token, at least 32 bytes of entropy.
- AXIS_RIGHTS_SIGNING_KEY: independent random secret, at least 32 bytes.
- AXIS_ADMIN_ACTOR_ID: stable authenticated operator identifier, e.g. axis-admin-01.
- AXIS_ADMIN_DB_PATH: durable private database path; defaults to ./axis_admin_trust.sqlite3.

The admin token and signing key must be different. Rotate them through an operational procedure and preserve the ability to verify historical events. Do not use the test key from tests.

## API

- POST /api/v1/admin/dataset-reviews — sign and record an admin-attested commercial rights review.
- POST /api/v1/admin/dataset-reviews/revoke — append a revocation event.
- GET /api/v1/admin/audit/verify — verify the complete audit chain.

All endpoints require Authorization: Bearer <AXIS_ADMIN_API_TOKEN>. If the admin token, actor ID or signing key is absent, access is denied or unavailable. Only the server-configured actor ID is recorded.

A review request must include the exact source SHA-256, filename, source URL, version, licence evidence, attribution where required, checks for third-party/privacy/database rights, commercial purpose, reviewer date and explicit COMMERCIAL_APPROVED status. The endpoint records an administrator's attestation; it does not independently determine whether a licence grants commercial rights. Reviewers must inspect the dataset record, file-level terms, notices, privacy and third-party rights before approving.

## Important limitations / production blockers

This increment is a controlled pilot foundation, not a full IAM system:
- One configured admin bearer token; no OIDC/SSO, MFA, individual user lifecycle, granular roles, scoped sessions or tenant isolation.
- SQLite is suitable only for a controlled single-instance pilot. Production needs managed transactional storage, backups, restricted access and off-host immutable/WORM audit replication.
- Database triggers and an HMAC chain are tamper-evident controls, not protection against a fully privileged database/key administrator. Export/replicate audit events to an independent security account.
- Key rotation/revocation and historical key-version management need a formal KMS-backed implementation.
- Revocation events are recorded, but callers of dataset adapters must also consult a trusted current approval/revocation registry before use. The existing adapter's standalone signed-review check does not automatically query this registry.
- No legal opinion, certification, dataset licence guarantee or regulatory approval is provided.

Never approve a dataset merely because it is publicly downloadable. If commercial rights are unclear, keep it pending and exclude it from commercial use.
