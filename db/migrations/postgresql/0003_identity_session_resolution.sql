-- AXIS v2.15: narrowly scoped bearer-session tenant resolution.
-- Apply with the schema migration owner. Runtime roles remain non-superuser,
-- NOBYPASSRLS, and retain ordinary table grants only.
--
-- A caller may set axis.session_token_hash to a candidate SHA-256 digest.
-- This SELECT-only policy exposes at most the matching session row; the
-- application must then set axis.tenant_id and re-check membership under the
-- existing forced tenant RLS policy. It does not grant cross-tenant access.

DROP POLICY IF EXISTS identity_sessions_token_resolution
    ON axis.identity_sessions;

CREATE POLICY identity_sessions_token_resolution
    ON axis.identity_sessions
    FOR SELECT
    USING (
        token_hash = NULLIF(
            current_setting('axis.session_token_hash', true), ''
        )::CHAR(64)
    );

COMMENT ON POLICY identity_sessions_token_resolution
    ON axis.identity_sessions IS
    'Allows lookup of one bearer session by its SHA-256 digest only; tenant authorization must still be rechecked under axis.tenant_id RLS.';
