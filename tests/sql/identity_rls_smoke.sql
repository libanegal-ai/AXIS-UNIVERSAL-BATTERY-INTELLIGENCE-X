-- Executed by CI as the restricted axis_app role after both migrations.
BEGIN;
SET LOCAL ROLE axis_app;

INSERT INTO axis.identity_users (id,email,password_hash)
VALUES
 ('aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa','rls-a@example.invalid','test-hash-a'),
 ('bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb','rls-b@example.invalid','test-hash-b')
ON CONFLICT (id) DO NOTHING;

SELECT set_config('axis.tenant_id','11111111-1111-4111-8111-111111111111',true);
INSERT INTO axis.tenants(id,name)
VALUES ('11111111-1111-4111-8111-111111111111','RLS Tenant A')
ON CONFLICT (id) DO NOTHING;
INSERT INTO axis.identity_memberships(tenant_id,user_id,role)
VALUES ('11111111-1111-4111-8111-111111111111','aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa','owner')
ON CONFLICT DO NOTHING;
INSERT INTO axis.identity_audit_events(event_id,tenant_id,actor_user_id,action,event_hash)
VALUES ('a1111111-1111-4111-8111-111111111111','11111111-1111-4111-8111-111111111111',
        'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa','ci.identity.created',repeat('a',64));

SELECT set_config('axis.tenant_id','22222222-2222-4222-8222-222222222222',true);
INSERT INTO axis.tenants(id,name)
VALUES ('22222222-2222-4222-8222-222222222222','RLS Tenant B')
ON CONFLICT (id) DO NOTHING;
INSERT INTO axis.identity_memberships(tenant_id,user_id,role)
VALUES ('22222222-2222-4222-8222-222222222222','bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb','owner')
ON CONFLICT DO NOTHING;
INSERT INTO axis.identity_audit_events(event_id,tenant_id,actor_user_id,action,event_hash)
VALUES ('b2222222-2222-4222-8222-222222222222','22222222-2222-4222-8222-222222222222',
        'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb','ci.identity.created',repeat('b',64));

-- Cross-tenant writes must fail even when the caller supplies another tenant ID.
SELECT set_config('axis.tenant_id','11111111-1111-4111-8111-111111111111',true);
DO $
BEGIN
  BEGIN
    INSERT INTO axis.tenants(id,name)
    VALUES ('33333333-3333-4333-8333-333333333333','Forbidden cross-tenant write');
    RAISE EXCEPTION 'cross-tenant write unexpectedly succeeded';
  EXCEPTION WHEN insufficient_privilege THEN
    NULL;
  END;
END $;

DO $
DECLARE visible_tenants INTEGER;
DECLARE visible_memberships INTEGER;
DECLARE visible_events INTEGER;
BEGIN
  SELECT count(*) INTO visible_tenants FROM axis.tenants;
  SELECT count(*) INTO visible_memberships FROM axis.identity_memberships;
  SELECT count(*) INTO visible_events FROM axis.identity_audit_events;
  IF visible_tenants <> 1 OR visible_memberships <> 1 OR visible_events <> 1 THEN
    RAISE EXCEPTION 'tenant RLS isolation failed: tenants %, memberships %, audit %',
      visible_tenants, visible_memberships, visible_events;
  END IF;
END $$;

ROLLBACK;
