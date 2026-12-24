-- Action-bound, single-use step-up challenges for the PostgreSQL identity pilot.
-- Challenge rows contain only digests/references, never raw challenge strings or MFA codes.
CREATE TABLE IF NOT EXISTS axis.identity_step_up_challenges (
    challenge_hash CHAR(64) PRIMARY KEY,
    tenant_id UUID NOT NULL,
    user_id UUID NOT NULL,
    session_hash CHAR(64) NOT NULL,
    action TEXT NOT NULL CHECK (action IN ('mfa.enrol','mfa.confirm','mfa.disable','mfa.recovery.regenerate')),
    factor_kind TEXT CHECK (factor_kind IN ('totp','recovery') OR factor_kind IS NULL),
    factor_value TEXT,
    mfa_state_hash CHAR(64) NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (tenant_id,user_id)
      REFERENCES axis.identity_memberships(tenant_id,user_id) ON DELETE CASCADE,
    CONSTRAINT ck_identity_step_up_challenge_hash CHECK (challenge_hash ~ '^[0-9a-f]{64}$'),
    CONSTRAINT ck_identity_step_up_session_hash CHECK (session_hash ~ '^[0-9a-f]{64}$'),
    CONSTRAINT ck_identity_step_up_state_hash CHECK (mfa_state_hash ~ '^[0-9a-f]{64}$')
);

CREATE INDEX IF NOT EXISTS ix_identity_step_up_user_action
    ON axis.identity_step_up_challenges(user_id,tenant_id,action,expires_at);

ALTER TABLE axis.identity_step_up_challenges ENABLE ROW LEVEL SECURITY;
ALTER TABLE axis.identity_step_up_challenges FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS identity_step_up_challenges_tenant_isolation
    ON axis.identity_step_up_challenges;
CREATE POLICY identity_step_up_challenges_tenant_isolation
    ON axis.identity_step_up_challenges
    USING (tenant_id = NULLIF(current_setting('axis.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('axis.tenant_id', true), '')::uuid);

GRANT SELECT, INSERT, UPDATE, DELETE
    ON axis.identity_step_up_challenges TO axis_identity_service;

COMMENT ON TABLE axis.identity_step_up_challenges IS
    'Tenant-scoped, action/session-bound one-time step-up challenge digests for the isolated identity service.';
