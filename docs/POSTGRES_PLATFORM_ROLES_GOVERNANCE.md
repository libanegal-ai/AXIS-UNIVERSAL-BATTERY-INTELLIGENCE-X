# PostgreSQL Platform Roles & Permission Governance — v2.22

## Purpose

This phase adds a PostgreSQL global platform-role registry that is deliberately
separate from tenant membership roles. Tenant roles (owner, admin, analyst,
technician, viewer) continue to authorize work inside one company. Platform
roles authorize narrowly scoped duties across the AXIS control plane.

## Platform roles

- platform_security_admin: control-plane security authority. Initial
  provisioning and revocation are break-glass, out-of-band operations performed
  by an authorized database/security operator. It cannot be granted through
  the application service workflow.
- dataset_rights_reviewer: may be assigned/revoked by an authenticated
  platform_security_admin through the isolated identity control-plane service.

Unknown roles fail closed. A tenant owner/admin does not become a platform
administrator by virtue of their tenant role.

## Database boundary

Migration 0007_platform_roles_governance.sql creates:

- axis.identity_platform_roles: global role assignments with grant and
  revocation metadata.
- axis.identity_platform_audit_events: append-only global audit events.

These tables are not tenant-RLS scoped because platform roles are global.
Their privileges are revoked from PUBLIC and the general axis_app role.
Only the isolated axis_identity_service role receives the required access.
Do not attach this role to battery workers or ordinary tenant API workloads.

## Service primitives

app/services/postgres_platform_roles.py provides:

- active role lookup and explicit role requirement;
- reviewer grant with active-user validation;
- reviewer revocation;
- actor authorization through platform_security_admin;
- prevention of self-grant and self-revocation;
- transactional append-only platform audit events.

The functions are not wired to FastAPI routes. The actor_user_id argument must
be derived only from a server-validated identity session; never accept it from a
request body or other caller-controlled field. Do not expose these functions until
a separate control-plane API, strong administrator authentication, MFA enforcement,
rate limiting, approval policy and operational alerting are implemented.

## Bootstrap procedure

The first platform_security_admin must be provisioned out-of-band by an
authorized database operator after independently verifying the user's identity.
Record the approval in the organization's change-management system. Example
SQL (replace both UUIDs only after verification):

```sql
INSERT INTO axis.identity_platform_roles
    (user_id, role, granted_by, granted_at)
VALUES
    ('VERIFIED_USER_UUID', 'platform_security_admin',
     'APPROVING_OPERATOR_USER_UUID', now());
```

Do not put real user identifiers, secrets or production credentials in source
control. Revocation of a platform security administrator is also an
out-of-band break-glass operation with independent approval.

## Limitations and release gates

- No FastAPI/control-plane routes or UI are included.
- No live PostgreSQL migration, privilege, tenant isolation or concurrency
  tests have been run by this change.
- The platform identity workload must be isolated from tenant APIs and battery
  processing workloads despite sharing the restricted identity role group.
- External immutable/WORM audit replication, alerting and access reviews remain
  production release gates.
- This phase does not grant any dataset or content rights. All AXIS datasets,
  models, code and third-party assets still require documented permission for
  the intended commercial use.
