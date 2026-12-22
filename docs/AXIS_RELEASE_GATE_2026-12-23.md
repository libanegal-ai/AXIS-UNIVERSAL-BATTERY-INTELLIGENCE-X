# AXIS Release Gate — engineering status and remaining acceptance work

**Assessment:** 23 December 2026  
**Release classification:** Engineering prototype / opt-in identity pilot. Not approved for general commercial production.  
**Repository:** `AXIS-UNIVERSAL-BATTERY-INTELLIGENCE-X`

## 1. What the repository currently evidences

The repository contains an early battery/mobility telemetry API and an evolving
identity/security foundation. The current identity work is a parallel,
opt-in PostgreSQL pilot; the legacy SQLite identity routes have not been cut
over.

The latest validated identity work covers:
- PostgreSQL 16 migration chain through migration 0008 in disposable CI.
- Separate tenant application and identity runtime roles.
- Forced RLS and cross-tenant isolation checks.
- Registration, login and bearer-session resolution.
- MFA enrollment/confirmation, TOTP replay rejection and one-time recovery
  code consumption.
- Password-reset token digest storage and account-wide session invalidation
  through global `auth_version`.
- Invitation single-winner concurrency and session lifecycle tests.
- FastAPI endpoint dispatch tests and live HTTP-to-PostgreSQL lifecycle
  coverage. On release-candidate commit `67ab9a85ab31ff3e4ac4b1eb6eed87fc84369cd0`, disposable PostgreSQL 16 CI completed successfully: **201 passed, 5 skipped, 1 warning**; Ruff reported `All checks passed!`.

These are bounded engineering results from synthetic/disposable CI. The test
run also emitted one pytest warning (Starlette/httpx deprecation) and a
PostgreSQL role-membership warning during role provisioning; CI completed
successfully, but these warnings should be reviewed before a production pilot.
They do not establish production security assurance, regulatory compliance,
certified battery measurements or commercial readiness.

## 2. Work not represented as implemented

The following remain proposed architecture or future product work unless
separately evidenced by code, tests and a release record:

- The complete set of 30 intelligence engines and 16 AI agents.
- All planned product surfaces and global mobility domain integrations.
- Production-grade battery model validation across chemistries, OEMs, vehicle
  types, environmental conditions and operating profiles.
- AXIS Skills registry, signed package provenance, sandboxed execution,
  permission enforcement, usage metering, creator settlement and marketplace.
- Enterprise billing, subscription management, invoicing, tax and refunds.
- Full GCTI controls, evidence registry, consent/data-permission service and
  regulatory change management.
- Production-grade web/mobile clients, developer portal and enterprise console.
- Global Mobility Data Exchange, fleet/charging integrations and production
  event infrastructure.

No product catalogue count or architecture diagram should be presented as
evidence that those capabilities are already operational.

## 3. Identity release gates

Before PostgreSQL identity can be enabled for customer traffic:

1. **Product-policy decision recorded (23 December 2026):** the project
   owner approved account-wide password recovery for the current global-identity
   model. A successful reset advances the global auth version and invalidates
   old sessions across tenants. The tenant ID in the email link remains
   confirmation context and is not currently cryptographically bound to the
   recovery token at issuance. The approval is recorded in PR #31. This closes
   the policy-choice gate, but does not constitute independent security
   assurance or production-release approval.
2. Complete live HTTP-to-PostgreSQL tests for every route and negative case.
3. Review actual production database grants, RLS policies and runtime role
   provisioning.
4. Rehearse migration from a representative snapshot and prove restore and
   rollback.
5. Verify SMTP, trusted HTTPS origin, rate limiting, Redis TLS/ACL and failure
   behavior.
6. Complete independent threat modelling, code review, SAST/dependency review
   and penetration testing.
7. Complete operational logging, alerting, incident response, backup/restore
   and recovery objectives.
8. Complete privacy, data-retention, deletion and contract reviews.
9. Run a supervised non-production pilot with written acceptance criteria.

The opt-in feature flag must remain disabled in production until the release
owner signs off these gates.

## 4. Battery and mobility product gates

Before a supervised battery pilot:
- Define one supported battery chemistry, vehicle/application class and data
  acquisition path.
- Confirm the licence and documented permission for every dataset and file,
  including commercial use and attribution/share-alike obligations.
- Use a written test protocol and calibrated equipment.
- Compare estimates with independent reference measurements.
- Publish error bounds, known failure modes and out-of-distribution behavior.
- Keep human review for consequential decisions.
- Do not issue safety-critical control commands or override BMS/OEM protection.

A battery health estimate derived from telemetry is not a certified SOH result.
AXIS does not replace a BMS, manufacturer protection system or accredited
testing laboratory.

## 5. Skills and marketplace gates

Before accepting paid third-party Skills:
- Define a signed Skill manifest and immutable version identity.
- Validate schemas, permissions and dependency provenance.
- Execute Skills in a resource-limited sandbox with network and filesystem
  controls.
- Enforce tenant isolation, secrets isolation and prompt-injection boundaries.
- Record metering, pricing, refunds, audit evidence and creator settlement.
- Establish malware review, revocation, incident response and dispute handling.
- Clear licences and ownership for every bundled or distributed asset.

Public availability is not permission. Materials with unclear rights must be
excluded until written permission or an appropriate licence is verified.

## 6. Deployment and merge boundary

A green CI run validates only the code and environment exercised by that run.
It does not prove production infrastructure, legal rights, security assurance,
battery accuracy or service operations.

No production migration, deployment, traffic cutover or merge is implied by
this document. Pull requests remain subject to code review and explicit
release-owner approval.
