-- AXIS v2.18: dedicated, non-login identity-service privilege boundary.
-- Apply as the schema migration owner. Never use this role as an application
-- login directly; provision a separate LOGIN principal and grant membership
-- only to the isolated identity-service deployment.
--
-- identity_users and identity_recovery_tokens are global identity-plane
-- tables (not tenant-RLS protected). Their access is intentionally limited to
-- this dedicated role. Tenant-facing axis_app must not receive these grants.

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'axis_identity_service') THEN
        EXECUTE 'CREATE ROLE axis_identity_service
            NOLOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS';
    END IF;
END
$$;

ALTER ROLE axis_identity_service
    NOLOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;

GRANT USAGE ON SCHEMA axis TO axis_identity_service;

REVOKE ALL ON axis.identity_users FROM PUBLIC;
REVOKE ALL ON axis.identity_recovery_tokens FROM PUBLIC;

-- Global identity-plane access. This role is for the isolated identity
-- service only; it is not a general-purpose tenant API role.
GRANT SELECT, INSERT, UPDATE ON axis.identity_users TO axis_identity_service;
GRANT SELECT, INSERT, UPDATE, DELETE
    ON axis.identity_recovery_tokens TO axis_identity_service;

-- Tenant-owned data remains subject to the tables' existing forced RLS
-- policies. The service must set axis.tenant_id transaction-locally.
GRANT SELECT, INSERT ON axis.tenants TO axis_identity_service;
GRANT SELECT ON axis.identity_memberships TO axis_identity_service;
GRANT SELECT, INSERT, UPDATE, DELETE
    ON axis.identity_sessions TO axis_identity_service;
GRANT SELECT, INSERT ON axis.identity_audit_events TO axis_identity_service;

-- Explicitly remove any accidental global-table access from the general API
-- role if it exists. Do not alter its tenant-scoped grants.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'axis_app') THEN
        EXECUTE 'REVOKE ALL ON axis.identity_users FROM axis_app';
        EXECUTE 'REVOKE ALL ON axis.identity_recovery_tokens FROM axis_app';
    END IF;
END
$$;

COMMENT ON ROLE axis_identity_service IS
    'Dedicated non-login privilege group for isolated AXIS identity service; global identity table access is security-sensitive.';
