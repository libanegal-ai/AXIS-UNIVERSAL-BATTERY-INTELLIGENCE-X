-- AXIS v2.20: grant the isolated identity service access to tenant-bound
-- email-verification token hashes. Existing forced tenant RLS remains enabled.
GRANT SELECT, INSERT, UPDATE ON axis.identity_email_tokens TO axis_identity_service;
