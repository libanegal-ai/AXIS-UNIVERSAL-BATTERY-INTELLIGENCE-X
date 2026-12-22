# AXIS EV & Hybrid Dataset Register

**Review date:** 2026-12-22  
**Purpose:** screen public EV/Hybrid datasets for possible future commercial AXIS use.

## 1. Commercial-use rule

AXIS is intended for commercial use. Dataset use is **default-deny**: no dataset may be downloaded into the project, committed, bundled, adapted, used for model training, or processed in a commercial AXIS workflow until the exact dataset version and files have been reviewed and the commercial-use basis documented.

A public repository page or a general licence statement is not sufficient by itself. Confirm file-level notices, third-party rights, privacy/database restrictions, attribution requirements and the intended commercial use. If any point is unclear, status is PERMISSION_PENDING and the source must not be used commercially.

## 2. Candidate sources — not production-approved

| Dataset | Vehicle/data type | Publicly stated licence | AXIS status |
|---|---|---|---|
| University of Leeds, third-generation Toyota Prius, DOI 10.5518/67 | Real 2009 Prius Gen 3 hybrid; CAN/GPS and energy data. Repository documentation identifies traction-battery current, voltage and SOC. The listed temperature channels include ambient and engine coolant temperature, not traction-battery temperature. | CC BY 4.0 stated for repository data files | Candidate only. Verify the exact acquired file/version, notices, attribution, third-party rights and signal suitability. Do not substitute ambient/coolant temperature for pack temperature. |
| KU Leuven EV charging, DOI 10.48804/C5PT0R | EV charging sessions; repository record describes battery voltage/current/temperature and multiple formats | CC BY 4.0 stated on repository record | Candidate only. Verify each selected file's licence, notices, rights, attribution, units and signal semantics. |
| KU Leuven BEV Energy Dynamics, DOI 10.48804/8KPDTW | BEV driving, charging and parking sessions | CC BY 4.0 stated on repository record | Candidate only. Verify each selected file's licence, notices, rights, attribution, units and signal semantics. |

These are not blanket approvals. Do not acquire or use them commercially until the required file-level review and evidence record are complete.

## 3. Excluded sources

- Stanford/Mendeley EV field dataset, CC BY-NC 3.0: excluded from commercial use unless separate written commercial permission is obtained and reviewed.
- TUMFTM EV UDS, CC BY-NC 4.0: excluded from commercial use unless separate written commercial permission is obtained and reviewed.
- Translab-SCUT EV operation data: excluded while no sufficiently clear commercial licence is identified.
- INL datasets: excluded until the specific dataset's terms and permissions are reviewed; permissions are record-specific.

Do not include source files, extracted data, derived training data, or source-specific integrations from excluded datasets in commercial AXIS packages or services without documented permission.

## 4. Source records

- Leeds Prius: https://archive.researchdata.leeds.ac.uk/57/
- Leeds testing method: https://archive.researchdata.leeds.ac.uk/57/2/Testing_Method.pdf
- KU Leuven EV charging: https://rdr.kuleuven.be/dataset.xhtml?persistentId=doi:10.48804/C5PT0R
- KU Leuven BEV Energy Dynamics: https://rdr.kuleuven.be/dataset.xhtml?persistentId=doi:10.48804/8KPDTW

## 5. Adapter and technical constraints

AXIS provides a generic CSV adapter with explicit source-to-AXIS column mapping. It is not a dataset licence check and does not grant permission to use a source.

Before mapping any file, verify:
- exact source headers and units;
- battery-side rather than charger-side measurements;
- temperature signal meaning;
- current polarity and time base;
- whether required channels are actually present.

Never infer cell voltages from pack voltage, battery temperature from ambient/coolant temperature, or current polarity from a column name. Do not fabricate or silently impute missing signals. The current analyser requires pack voltage, current and pack temperature; a dataset lacking a valid required channel must not be forced into that schema.

## 6. Evidence record required before commercial use

Record publisher, title, DOI/source URL, exact version and file names, licence and file-level notices, attribution text, source SHA-256 after lawful acquisition, third-party/privacy/database review, written permission reference where applicable, reviewer, review date and approved purpose.

A dataset licence does not establish technical validation. Real-vehicle validation and SOH accuracy claims require suitable data, verified mappings and, where relevant, matched reference capacity measurements.

*This register is an engineering screening document, not legal advice or a guarantee of commercial clearance.*
