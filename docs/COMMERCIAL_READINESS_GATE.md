# AXIS Commercial Readiness Gate

**Assessment date:** 22 December 2026  
**Current release classification:** Engineering prototype / controlled pilot candidate — NOT production-commercial-ready  
**Scope assessed:** Repository state on `feature/v2.2-dataset-adapters`. This assessment does not describe every proposed AXIS platform capability as implemented.

## Executive decision

AXIS must not be marketed as a fully operational, production-ready global battery intelligence platform at this stage. The repository contains a working telemetry analysis core and an emerging commercial dataset-ingestion control, but it does not yet contain the operational, legal, security, product, and validation systems required for general commercial launch.

A narrowly scoped, supervised pilot may be considered only after the blocking items below are completed and a named customer, data source, vehicle type, deployment environment, and acceptance protocol are agreed in writing.

## Readiness matrix

| Area | Current evidence | Status | Required before commercial launch |
|---|---|---|---|
| Telemetry analysis | Python calculation core; unit tests on synthetic examples | Partial | Independent numerical review, boundary/property tests, reference-capacity comparisons |
| CSV ingestion | Explicit mapping, units/scaling, current sign, finite-value checks, timestamp checks, resource limits | Partial | Source-specific adapters, schema/version registry, malformed-file and adversarial testing |
| Dataset rights | Fail-closed review, SHA-256 binding, HMAC signature verification | Partial | Trusted admin approval service, reviewer authentication, key management/rotation, revocation, immutable audit records, exact file-level legal review |
| Dataset commercial permission | Leeds and KU Leuven listed as candidates only | Blocked | Acquire only after exact file/version and licence/third-party/privacy rights review; store evidence and attribution |
| Real vehicle validation | No downloaded publisher data or real vehicle test evidenced in this PR | Blocked | Controlled EV and Hybrid test programme with vehicle identification, test protocol, calibrated equipment, raw data and independent reference measurements |
| SOH claims | Capacity ratio estimate from supplied export | Restricted | Matched full/usable capacity reference tests across chemistries, temperatures, age and operating conditions; validated error bounds before any accuracy claim |
| API/product | Authenticated, bounded CSV telemetry analysis pilot endpoint; no accounts, persistence or tenant model | Partial | Customer workflows, managed identity, scoped authorisation, tenant isolation, data governance and production persistence/deletion controls |
| Application security | No production identity/tenant model evidenced | Blocked | Threat model, secure secrets, encryption, dependency scanning, SAST, penetration test, incident response |
| Privacy | No production privacy workflow evidenced | Blocked | Data inventory, lawful basis, privacy notices, retention/deletion, processor terms, DPIA where required, cross-border transfer review |
| Legal/commercial | No repository licence file found on the assessed branch; no customer contract pack evidenced | Blocked | Confirm ownership and contributor rights; choose a repository/software licence; Terms, Privacy Notice, DPA, customer and data-provider agreements; insurance review |
| Operations | CI workflow runs tests/lint only; no production deployment evidence | Blocked | Managed deployment, monitoring, alerting, backups, restore drills, disaster recovery, support and change management |
| Safety/regulatory | Software-only boundary is documented | Partial | Jurisdiction/product classification review, safety case for each intended use, human escalation, claims review; never override BMS/OEM protections |
| Billing/marketplace | Not evidenced as implemented | Blocked | Pricing, metering, invoicing, refunds, tax, fraud controls and support before paid self-service launch |

## Current technical controls

- Telemetry analysis rejects non-finite values, non-positive voltage, and non-monotonic timestamps.
- Charge/discharge integration uses trapezoidal integration and handles current zero crossings.
- SOH is labelled as an estimate derived from the supplied export; it is not a certified laboratory result.
- CSV ingestion requires explicit source mappings and an approved rights review.
- Dataset review is bound to exact file bytes by SHA-256 and protected by HMAC-SHA256 verification.
- CSV ingestion has default file-size and sample-count limits.
- Non-commercial or unclear rights remain denied by default.
- The software does not replace a BMS, OEM protection, vehicle control, or accredited laboratory testing.

## Production blockers — release must remain blocked until closed

1. **Rights administration:** implement authenticated reviewer roles, approval workflow, secure key storage/rotation, revocation and immutable audit trail. The current HMAC helper is a code-level control, not an approval service. The test key is public and must never be used in production.
2. **Dataset clearance:** complete file-level legal and technical review for every dataset actually acquired. No candidate dataset is currently declared production-approved.
3. **Real-world validation:** run a documented EV and Hybrid validation programme. Synthetic unit tests are not real-vehicle validation.
4. **Customer security:** implement identity, RBAC/ABAC, tenant isolation, encryption, audit, rate limiting and security testing before accepting customer data.
5. **Privacy and contracts:** obtain qualified legal review of privacy, data processing, IP ownership, software licensing, customer terms and supplier permissions.
6. **Production operations:** deploy to a controlled environment with monitoring, backups, recovery, vulnerability management and support.
7. **Product completeness:** build and test the customer-facing workflow and define precisely which features are included in the paid release.
8. **Claims control:** prohibit unsupported claims about certified SOH, safety prediction, OEM compatibility, regulatory compliance or validated coverage.

## Release stages and acceptance

### Stage A — Engineering alpha
- CI compilation, unit tests and Ruff pass on the exact release commit.
- Security/resource-boundary tests pass.
- Rights gate fail-closed tests pass.
- API and supported input/output schemas are documented.

### Stage B — Controlled technical pilot
- Exact dataset rights evidence approved.
- EV and Hybrid tests completed under a written protocol.
- Independent reference measurements retained.
- Known limitations, failure modes and acceptance thresholds agreed with the pilot customer.
- Human review required for consequential outputs.

### Stage C — Limited commercial release
- Production identity, tenancy, privacy, contracts, monitoring, backups and incident response are operational.
- Security assessment and legal review are closed.
- Product claims and marketing materials are evidence-backed.
- Customer support, service levels, pricing and billing are tested.

### Stage D — Scaled commercial platform
- Multi-customer isolation and capacity/performance tests pass.
- Model monitoring, drift management, rollback and audit are operational.
- Additional chemistries, OEMs, vehicle classes and regions are released only after their own validation and rights gates.

## Release rule

A release is not commercially approved because its code compiles or its unit tests pass. The release owner must sign off every applicable blocker using retained evidence. Any open blocker affecting legal rights, customer data security, safety, or claims keeps the release blocked.

**Current decision: NOT APPROVED for general commercial production launch.** The code may continue through engineering alpha and, after the required controls, a narrowly scoped supervised pilot.