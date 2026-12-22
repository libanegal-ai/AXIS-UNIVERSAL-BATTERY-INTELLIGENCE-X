-- AXIS v2.22: global platform roles are separate from tenant memberships.
-- Apply using the schema migration owner. These tables are intentionally not
-- tenant-RLS scoped; only the isolated identity control-plane role may access
-- them. Never grant this access to the general tenant API or battery workers.

CREATE TABLE IF NOT EXISTS axis.identity_platform_roles (
    user_id UUID NOT NULL REFERENCES axis.identity_users(id) ON DELETE RESTRICT,
    role TEXT NOT NULL CHECK (
        role IN ('dataset_rights_reviewer', 'platform_security_admin')
    ),
    granted_by UUID NOT NULL REFERENCES axis.identity_users(id) ON DELETE RESTRICT,
    granted_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    revoked_at TIMESTAMPTZ,
    revoked_by UUID REFERENCES axis.identity_users(id) ON DELETE RESTRICT,
    PRIMARY KEY (user_id, role),
    CONSTRAINT ck_identity_platform_role_revocation_pair
      CHECK ((revoked_at IS NULL) = (revoked_by IS NULL))
);

CREATE INDEX IF NOT EXISTS ix_identity_platform_roles_active
    ON axis.identity_platform_roles(role, user_id)
    WHERE revoked_at IS NULL;

CREATE TABLE IF NOT EXISTS axis.identity_platform_audit_events (
    event_id UUID PRIMARY KEY,
    actor_user_id UUID NOT NULL REFERENCES axis.identity_users(id) ON DELETE RESTRICT,
    subject_user_id UUID NOT NULL REFERENCES axis.identity_users(id) ON DELETE RESTRICT,
    role TEXT NOT NULL CHECK (
        role IN ('dataset_rights_reviewer', 'platform_security_admin')
    ),
    action TEXT NOT NULL CHECK (action IN ('platform_role.granted', 'platform_role.revoked')),
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb
);

CREATE INDEX IF NOT EXISTS ix_identity_platform_audit_time
    ON axis.identity_platform_audit_events(occurred_at DESC);

CREATE OR REPLACE FUNCTION axis.reject_platform_audit_mutation()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'platform audit events are append-only';
END;
$$;

DROP TRIGGER IF EXISTS identity_platform_audit_no_mutation
    ON axis.identity_platform_audit_events;
CREATE TRIGGER identity_platform_audit_no_mutation
BEFORE UPDATE OR DELETE ON axis.identity_platform_audit_events
FOR EACH ROW EXECUTE FUNCTION axis.reject_platform_audit_mutation();

REVOKE ALL ON axis.identity_platform_roles FROM PUBLIC;
REVOKE ALL ON axis.identity_platform_audit_events FROM PUBLIC;

GRANT SELECT, INSERT, UPDATE
    ON axis.identity_platform_roles TO axis_identity_service;
GRANT SELECT, INSERT
    ON axis.identity_platform_audit_events TO axis_identity_service;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'axis_app') THEN
        EXECUTE 'REVOKE ALL ON axis.identity_platform_roles FROM axis_app';
        EXECUTE 'REVOKE ALL ON axis.identity_platform_audit_events FROM axis_app';
        EXECUTE 'REVOKE axis_identity_service FROM axis_app';
    END IF;
END
$$;

COMMENT ON TABLE axis.identity_platform_roles IS
  'Global platform roles, distinct from tenant memberships; restricted to isolated identity control plane.';
COMMENT ON TABLE axis.identity_platform_audit_events IS
  'Append-only global audit trail for platform-role grants and revocations.';
