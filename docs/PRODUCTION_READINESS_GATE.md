# AXIS v2.7 — Production hardening and release gates

**Status: hardening work in progress; NOT production-ready.**  
**Base:** v2.6.1 real-Redis integration branch.  
**Purpose:** make readiness explicit, prevent a pilot deployment from being mistaken for a production service, and document the remaining engineering and operational controls.

## Implemented in this increment

- Separate liveness (`GET /health/live`) from readiness (`GET /health/ready`).
- Readiness returns HTTP 503 with non-secret blocker descriptions when mandatory production controls are absent.
- In production mode, readiness checks the lifespan-managed Redis connection with `PING`.
- The legacy `GET /health` remains a liveness alias only. Load balancers must use `/health/ready` for traffic admission.

## Current hard blockers — do not deploy customer traffic

The current repository still has pilot-grade components that must be replaced or independently validated:

1. Identity, memberships, invitations and identity audit use SQLite. They need a supported PostgreSQL production design, migrations, transactional concurrency tests, backup/restore and tenant isolation validation.
2. Admin trust/review storage uses SQLite and is not independent immutable audit storage.
3. Email-verification and password-recovery token services and API routes now exist, but they are not production-complete: login does not enforce verified email, first-party verification/reset pages now exist, invitation delivery remains manual, and provider delivery monitoring/bounce handling are outstanding.
4. The API has not had an independent threat model, code review or penetration test.
5. No production infrastructure, secret manager, TLS termination, WAF/rate-based edge controls, managed Redis or managed PostgreSQL have been provisioned or validated.
6. No tested deployment, rollback, incident response, disaster recovery, RPO/RTO or on-call process has been approved.
7. No production data-protection impact assessment, retention schedule, processor agreements or jurisdiction-specific legal review has been completed.

## Required production configuration

Supply all secrets through a secret manager. Never commit real values:

- `ENVIRONMENT=production`
- `AXIS_REDIS_URL`: managed Redis endpoint using TLS and ACL credentials.
- `AXIS_MFA_ENCRYPTION_KEY`: high-entropy key stored and rotated through a key-management process.
- `AXIS_RIGHTS_SIGNING_KEY`: high-entropy signing key held separately from the database.
- `API_KEY`: only if the API-key pilot endpoint remains enabled; prefer scoped, revocable credentials before customer launch.
- `AXIS_TENANT_DATABASE_URL`: managed PostgreSQL URL with a restricted non-owner, non-superuser, non-BYPASSRLS role.
- `AXIS_PUBLIC_APP_URL`: trusted HTTPS application origin used for account-action links; never derive it from request headers.
- `AXIS_EMAIL_SMTP_HOST`, `AXIS_EMAIL_SMTP_PORT`, `AXIS_EMAIL_FROM`, exactly one of `AXIS_EMAIL_USE_SSL` / `AXIS_EMAIL_USE_STARTTLS`, and paired SMTP credentials if authentication is required.
- `AXIS_IDENTITY_DB_PATH` and `AXIS_ADMIN_DB_PATH`: currently SQLite pilot paths; production readiness must remain blocked until the SQLite-backed stores are migrated and verified.

See `.env.production.example` for names only. Do not copy placeholder values into a live environment.

## Release gates

| Gate | Required evidence | Status |
|---|---|---|
| Unit and integration CI | Green required workflows | v2.6.1 passed; re-run on this branch |
| Redis atomic limiter | Real Redis tests, TLS/ACL, outage and failover tests | Partial |
| Identity persistence | PostgreSQL migration, concurrency, tenant isolation, restore tests | Blocked |
| Admin audit | External append-only/WORM audit destination and verification | Blocked |
| Secrets and key lifecycle | Secret manager, rotation, access audit, recovery procedure | Blocked |
| API edge | TLS, trusted proxy boundary, host allow-list, request limits, WAF policy | Blocked |
| Observability | Structured redacted logs, metrics, traces, alerting and dashboards | Blocked |
| Operations | Deployment, rollback, backup/restore, incident and DR exercises | Blocked |
| Security assurance | Threat model, SAST/dependency scan, independent penetration test | Blocked |
| Privacy and legal | Data map, retention, DPIA where applicable, processor contracts, legal review | Blocked |
| Safety validation | Chemistry/application-specific validation and human escalation review | Blocked |

## Operational rule

A green CI run proves only that the tested code passed those tests. It does not prove that the cloud environment, identity provider, managed databases, keys, monitoring, legal obligations or safety processes are production-ready.

**No production traffic is permitted until every release gate is evidenced, reviewed and explicitly approved.**


## CI correction note

The first v2.7 CI attempt passed compilation and all tests (100 passed, 5 skipped) but Ruff identified import ordering and an overly broad Redis exception handler. Both findings were corrected in the subsequent commit. A fresh CI run on the corrected head is required before accepting this PR.


## v2.10 account email workflow update

The repository now contains purpose-bound single-use verification and password-reset tokens, rate-limited API request/confirmation endpoints, and TLS SMTP link submission. This is a functional pilot foundation, not a production identity release. The readiness gate now checks the HTTPS public origin, SMTP host/sender, TLS-mode selection, and paired SMTP credentials. Verified-email login enforcement, frontend pages, provider monitoring, bounce/suppression handling, PostgreSQL identity runtime, and independent review remain release blockers.
