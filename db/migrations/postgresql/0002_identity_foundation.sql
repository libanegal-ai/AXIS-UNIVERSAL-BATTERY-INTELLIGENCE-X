-- AXIS v2.8 identity foundation for PostgreSQL.
-- Apply with a dedicated schema-migration owner, never the runtime role.
-- Runtime roles must be non-superuser and NOBYPASSRLS.
-- This creates the target schema only; it does NOT migrate SQLite records
-- or switch the application runtime. See docs/IDENTITY_POSTGRES_MIGRATION.md.

CREATE TABLE IF NOT EXISTS axis.tenants (
    id UUID PRIMARY KEY,
    name TEXT NOT NULL CHECK (length(trim(name)) BETWEEN 1 AND 200),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS axis.identity_users (
    id UUID PRIMARY KEY,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    email_verified_at TIMESTAMPTZ,
    mfa_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    mfa_secret_ciphertext TEXT,
    mfa_pending_secret_ciphertext TEXT,
    mfa_recovery_hashes JSONB NOT NULL DEFAULT '[]'::jsonb,
    mfa_last_counter BIGINT NOT NULL DEFAULT -1,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT ck_identity_users_email_length CHECK (length(email) BETWEEN 3 AND 254),
    CONSTRAINT ck_identity_users_recovery_array CHECK (jsonb_typeof(mfa_recovery_hashes) = 'array')
);

CREATE TABLE IF NOT EXISTS axis.identity_memberships (
    tenant_id UUID NOT NULL REFERENCES axis.tenants(id) ON DELETE RESTRICT,
    user_id UUID NOT NULL REFERENCES axis.identity_users(id) ON DELETE RESTRICT,
    role TEXT NOT NULL CHECK (role IN ('owner','admin','analyst','technician','viewer')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, user_id)
);

CREATE TABLE IF NOT EXISTS axis.identity_sessions (
    token_hash CHAR(64) PRIMARY KEY,
    tenant_id UUID NOT NULL,
    user_id UUID NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT fk_identity_sessions_membership
      FOREIGN KEY (tenant_id,user_id)
      REFERENCES axis.identity_memberships(tenant_id,user_id) ON DELETE CASCADE,
    CONSTRAINT ck_identity_sessions_token_hash CHECK (token_hash ~ '^[0-9a-f]{64}$')
);

CREATE TABLE IF NOT EXISTS axis.identity_invitations (
    token_hash CHAR(64) PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES axis.tenants(id) ON DELETE RESTRICT,
    email TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('admin','analyst','technician','viewer')),
    expires_at TIMESTAMPTZ NOT NULL,
    created_by UUID NOT NULL REFERENCES axis.identity_users(id) ON DELETE RESTRICT,
    consumed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT ck_identity_invitations_token_hash CHECK (token_hash ~ '^[0-9a-f]{64}$')
);

CREATE TABLE IF NOT EXISTS axis.identity_email_tokens (
    token_hash CHAR(64) PRIMARY KEY,
    tenant_id UUID NOT NULL,
    user_id UUID NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (tenant_id,user_id)
      REFERENCES axis.identity_memberships(tenant_id,user_id) ON DELETE CASCADE,
    CONSTRAINT ck_identity_email_tokens_hash CHECK (token_hash ~ '^[0-9a-f]{64}$')
);

CREATE TABLE IF NOT EXISTS axis.identity_recovery_tokens (
    token_hash CHAR(64) PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES axis.identity_users(id) ON DELETE CASCADE,
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT ck_identity_recovery_tokens_hash CHECK (token_hash ~ '^[0-9a-f]{64}$')
);

CREATE TABLE IF NOT EXISTS axis.identity_audit_events (
    event_id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES axis.tenants(id) ON DELETE RESTRICT,
    actor_user_id UUID NOT NULL,
    action TEXT NOT NULL,
    subject_user_id UUID,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    previous_hash CHAR(64),
    event_hash CHAR(64) NOT NULL,
    CONSTRAINT ck_identity_audit_hash CHECK (event_hash ~ '^[0-9a-f]{64}$'),
    CONSTRAINT ck_identity_audit_previous_hash
      CHECK (previous_hash IS NULL OR previous_hash ~ '^[0-9a-f]{64}$')
);

CREATE INDEX IF NOT EXISTS ix_identity_memberships_user
    ON axis.identity_memberships(user_id);
CREATE INDEX IF NOT EXISTS ix_identity_sessions_user_tenant
    ON axis.identity_sessions(user_id,tenant_id);
CREATE INDEX IF NOT EXISTS ix_identity_sessions_expiry
    ON axis.identity_sessions(expires_at);
CREATE INDEX IF NOT EXISTS ix_identity_invitations_tenant_email
    ON axis.identity_invitations(tenant_id,email);
CREATE INDEX IF NOT EXISTS ix_identity_email_tokens_user
    ON axis.identity_email_tokens(user_id);
CREATE INDEX IF NOT EXISTS ix_identity_recovery_tokens_user
    ON axis.identity_recovery_tokens(user_id);
CREATE INDEX IF NOT EXISTS ix_identity_audit_tenant_time
    ON axis.identity_audit_events(tenant_id,occurred_at DESC);

-- Users and recovery tokens are global identity-plane records. Restrict them
-- to a dedicated identity service role; tenant-facing API roles must not get
-- direct table grants. All tenant-owned records below use forced RLS.
DO $$
DECLARE table_name TEXT;
BEGIN
  FOREACH table_name IN ARRAY ARRAY[
    'identity_memberships','identity_sessions','identity_invitations',
    'identity_email_tokens','identity_audit_events'
  ] LOOP
    EXECUTE format('ALTER TABLE axis.%I ENABLE ROW LEVEL SECURITY', table_name);
    EXECUTE format('ALTER TABLE axis.%I FORCE ROW LEVEL SECURITY', table_name);
    EXECUTE format('DROP POLICY IF EXISTS %I ON axis.%I',
                   table_name || '_tenant_isolation', table_name);
    EXECUTE format(
      'CREATE POLICY %I ON axis.%I USING (tenant_id = NULLIF(current_setting(''axis.tenant_id'', true), '''')::uuid) WITH CHECK (tenant_id = NULLIF(current_setting(''axis.tenant_id'', true), '''')::uuid)',
      table_name || '_tenant_isolation', table_name
    );
  END LOOP;
END $$;

ALTER TABLE axis.tenants ENABLE ROW LEVEL SECURITY;
ALTER TABLE axis.tenants FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenants_tenant_isolation ON axis.tenants;
CREATE POLICY tenants_tenant_isolation ON axis.tenants
  USING (id = NULLIF(current_setting('axis.tenant_id', true), '')::uuid)
  WITH CHECK (id = NULLIF(current_setting('axis.tenant_id', true), '')::uuid);

CREATE OR REPLACE FUNCTION axis.reject_identity_audit_mutation()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'identity audit events are append-only';
END;
$$;

DROP TRIGGER IF EXISTS identity_audit_no_update ON axis.identity_audit_events;
CREATE TRIGGER identity_audit_no_update
BEFORE UPDATE OR DELETE ON axis.identity_audit_events
FOR EACH ROW EXECUTE FUNCTION axis.reject_identity_audit_mutation();

COMMENT ON TABLE axis.identity_users IS
  'Global identity-plane table; grant only to a dedicated identity service role.';
COMMENT ON TABLE axis.identity_recovery_tokens IS
  'Global single-use recovery token hashes; never store raw recovery tokens.';
COMMENT ON TABLE axis.identity_audit_events IS
  'Tenant-scoped append-only identity audit events; replicate to external WORM storage before production.';
