-- AXIS identity security: invalidate existing sessions globally after
-- a password change without bypassing tenant RLS or deleting cross-tenant rows.
ALTER TABLE axis.identity_users
    ADD COLUMN IF NOT EXISTS auth_version BIGINT NOT NULL DEFAULT 0;

ALTER TABLE axis.identity_sessions
    ADD COLUMN IF NOT EXISTS auth_version BIGINT NOT NULL DEFAULT 0;

COMMENT ON COLUMN axis.identity_users.auth_version IS
    'Global authentication epoch; incrementing it invalidates every prior tenant session.';
COMMENT ON COLUMN axis.identity_sessions.auth_version IS
    'Authentication epoch captured at issuance; must match the global user epoch.';
