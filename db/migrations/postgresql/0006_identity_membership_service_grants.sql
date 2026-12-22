-- v2.21: least-privilege DML for isolated identity-service membership workflows.
-- Existing forced tenant RLS policies remain the isolation boundary.
GRANT SELECT, INSERT, UPDATE, DELETE
    ON axis.identity_invitations TO axis_identity_service;
GRANT SELECT, INSERT, UPDATE, DELETE
    ON axis.identity_memberships TO axis_identity_service;
