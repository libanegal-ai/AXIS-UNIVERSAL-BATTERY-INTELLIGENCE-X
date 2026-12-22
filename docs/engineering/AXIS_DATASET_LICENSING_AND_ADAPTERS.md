# AXIS v2.2 — Commercial Dataset Screening and CSV Adapter Guide

**Status:** Preliminary licence screening and generic adapter implementation. This document is not legal advice and does not claim real-vehicle validation.

## 1. Commercial-use policy

AXIS is intended for commercial use. Therefore, the default decision for any external dataset is **NOT APPROVED** until the exact dataset version and files have been reviewed and the commercial-use basis has been recorded.

Do not download into the project, commit, bundle, adapt, train on, or process a dataset for a commercial AXIS workflow where:
- the licence is non-commercial (NC);
- the licence is missing, unclear, or inconsistent across the record and files;
- third-party, privacy, database, contractual, or other restrictions have not been checked;
- required attribution or other licence conditions cannot be met.

Public availability is not commercial permission. Written permission must be retained where a licence does not clearly authorise the intended commercial use.

## 2. Candidate sources — not yet production-approved

| Dataset | Data description | Publicly stated licence | AXIS decision |
|---|---|---|---|
| University of Leeds Toyota Prius Gen 3, DOI 10.5518/67 | Hybrid vehicle CAN/GPS and energy data | CC BY 4.0 stated by repository | Candidate only. Verify the exact downloaded file/version, attribution, third-party rights and signal suitability before commercial acquisition or use. |
| KU Leuven EV charging, DOI 10.48804/C5PT0R | EV charging sessions; repository record describes voltage/current/temperature and multiple formats | CC BY 4.0 stated by repository record | Candidate only. Verify each file's own notices, terms, rights, attribution and signal semantics before commercial acquisition or use. |
| KU Leuven BEV Energy Dynamics, DOI 10.48804/8KPDTW | BEV driving, charging and parking data | CC BY 4.0 stated by repository record | Candidate only. Verify each file's own notices, terms, rights, attribution and signal semantics before commercial acquisition or use. |

These entries are **not blanket legal clearance**. Until the required checks are completed and documented, treat each source as PERMISSION_PENDING and do not use it in a commercial build.

## 3. Excluded sources

The following sources and source-specific integrations are excluded from the commercial AXIS code and workflow unless separate written commercial permission is obtained and reviewed:

- Stanford/Mendeley EV field dataset — CC BY-NC 3.0.
- TUMFTM EV UDS — CC BY-NC 4.0.
- Translab-SCUT EV operation data — no sufficiently clear commercial licence identified.
- INL datasets — permissions and terms are record-specific and have not been cleared.

No source files from these datasets should be included in an AXIS repository, package, model-training corpus, test fixture or commercial service without documented permission.

## 4. Adapter implementation

The current app.services.dataset_adapters.load_mapped_csv function is a generic CSV normaliser. It does not contain source-specific adapters for the excluded datasets and does not grant rights to any source.

Callers must supply an explicit mapping for:
- timestamp_s
- pack_voltage_v
- pack_current_a
- pack_temperature_c

The adapter checks duplicate/missing headers, finite numeric values, positive voltage values and strictly increasing timestamps. The caller remains responsible for verifying source headers, units, temperature meaning, current polarity, data rights and permission evidence.

Do not map ambient or coolant temperature as battery-pack temperature. Do not infer missing signals, fabricate values, or assume charger-side measurements are pack-side measurements.

## 5. Commercial approval evidence

Before any external dataset is used commercially, maintain a review record containing:
- publisher and dataset title;
- DOI or canonical source URL;
- exact dataset version and file names;
- exact licence name, version and file-level notice;
- source SHA-256 after lawful acquisition;
- required attribution and licence notices;
- third-party, privacy, database and contractual-rights review;
- written permission reference where needed;
- reviewer, review date and approved commercial purpose.

If any required item is missing, status remains PERMISSION_PENDING and commercial use is blocked.

## 6. Validation boundary

A dataset licence does not prove technical suitability. A real-vehicle dataset is not automatically a battery capacity test. Do not infer cell voltages from pack voltage, battery temperature from ambient/coolant temperature, or current polarity from a column name. SOH accuracy claims require matched, documented reference capacity measurements.

No OEM endorsement, certification, safety clearance, or vehicle-specific compatibility claim is established by this adapter or register.

## 7. Primary candidate source records

- Leeds Prius: https://archive.researchdata.leeds.ac.uk/57/
- Leeds testing method: https://archive.researchdata.leeds.ac.uk/57/2/Testing_Method.pdf
- KU Leuven EV charging: https://rdr.kuleuven.be/dataset.xhtml?persistentId=doi:10.48804/C5PT0R
- KU Leuven BEV Energy Dynamics: https://rdr.kuleuven.be/dataset.xhtml?persistentId=doi:10.48804/8KPDTW

*This is an engineering screening control, not a legal opinion or guarantee. Obtain qualified legal review for material commercial deployments.*


## 8. Runtime commercial rights gate

The adapter defaults to deny. Every CSV import must supply a complete rights review and a server-held signing key. A missing review, missing key, unknown status, unapproved licence, incomplete evidence, malformed digest, signature mismatch, filename mismatch or source-byte mismatch blocks ingestion.

The review must:
- identify the exact dataset version, source URL and filename;
- identify the licence and licence URL;
- record attribution for CC-BY-4.0;
- confirm third-party and privacy/database rights checks;
- record the intended commercial purpose, reviewer and review date;
- include the exact source-file SHA-256;
- carry a valid HMAC-SHA256 approval signature.

The signing key must contain at least 32 bytes, be held only by a trusted backend/admin workflow and stored in a managed secret store or protected deployment secret. Never commit it, include it in a ZIP/package, expose it to clients, or use the synthetic test key outside automated tests. Production signing must be performed only after a documented human rights review. Key rotation, reviewer identity, access control, revocation and immutable audit retention still require a production administrative service.

The default licence allow-list is deliberately narrow: CC-BY-4.0 and CC0-1.0. Other licence types, including non-commercial licences, are denied unless separate written commercial permission and completed legal review are recorded. This exception is not automatic approval: evidence must be independently assessed before a COMMERCIAL_APPROVED review is signed.

The SHA-256 check binds approval to exact file bytes. Any changed file requires a new review. The HMAC prevents callers without the trusted key from fabricating or altering an approval record, but it does not establish that the underlying legal review was correct. The gate is an engineering safeguard, not a legal opinion or guarantee.

The generic CSV adapter enforces a default 50 MiB file-size limit and 500,000-sample limit. Deployments must review these limits against their operational requirements. The source mapping must contain exactly the required AXIS pack fields, use distinct source columns and keep cell-voltage channels separate.

Synthetic test fixtures use a test-only signing key in automated tests. That key is public in source and has no production authority.