# PostgreSQL Dedicated Identity Service Role — v2.18

## Purpose

Create a separate PostgreSQL privilege boundary for identity operations. The general tenant API role (`axis_app`) must not gain direct access to the global `axis.identity_users` or `axis.identity_recovery_tokens` tables.

## Migration

Apply `db/migrations/postgresql/0004_dedicated_identity_service_role.sql` using the schema-migration owner.

The migration creates or hardens `axis_identity_service` as a **NOLOGIN, NOSUPERUSER, NOBYPASSRLS** group role. It grants only the table operations needed by the staged identity service:

- `identity_users`: SELECT, INSERT, UPDATE
- `identity_recovery_tokens`: SELECT, INSERT, UPDATE, DELETE
- `tenants`: SELECT
- `identity_memberships`: SELECT
- `identity_sessions`: SELECT, INSERT, UPDATE, DELETE
- `identity_audit_events`: SELECT, INSERT

The tenant-owned tables retain their existing forced RLS policies. The service must set `axis.tenant_id` with transaction-local `set_config(..., true)` before tenant-scoped operations. This migration does not disable RLS and does not grant BYPASSRLS.

## Deployment procedure

1. Create a dedicated LOGIN principal using the organization's secret manager; do not put a password in this repository or migration.
2. Grant membership in `axis_identity_service` to that LOGIN principal using a DBA-controlled deployment step.
3. Store the credential separately from `axis_app`; restrict network access and workload identity to the identity-service deployment.
4. Keep the identity service isolated from battery-processing workers and general tenant API workloads.
5. Verify at runtime that the login principal is non-superuser and NOBYPASSRLS.
6. Run positive and negative privilege tests as both roles before enabling any identity endpoint.
7. Rotate credentials and document emergency revocation.

Example DBA-only provisioning (replace the placeholder with a deployment-managed role name; supply credentials out of band):

```sql
-- Run only in the deployment environment, not in a checked-in migration.
CREATE ROLE axis_identity_runtime LOGIN NOSUPERUSER NOBYPASSRLS;
GRANT axis_identity_service TO axis_identity_runtime;
```

The example intentionally contains no password. Use the approved secret manager / managed identity mechanism to provision authentication.

## Critical security boundary

`axis.identity_users` is global and is not protected by tenant RLS in the current schema. A role that can read it can potentially enumerate users across tenants. Therefore:

- Only the dedicated identity-service workload may hold this role.
- Do not grant it to `axis_app`, analytics, AI agents, support tooling, or battery data workers.
- Do not expose raw user records, password hashes, MFA ciphertext, recovery hashes, or session hashes through API responses or logs.
- Review email lookup, registration uniqueness, password reset, MFA and session operations as a single identity-plane threat model.
- A dedicated role is a privilege boundary, not proof of complete tenant isolation for global identity records.

## Scope and non-goals

This migration does not change FastAPI routing, does not switch authentication from SQLite, does not migrate existing users or MFA keys, and does not establish production readiness. PostgreSQL integration tests using the exact restricted roles, role-membership tests, RLS tests, backup/restore rehearsal, key-rotation plan and independent security review remain release gates.
