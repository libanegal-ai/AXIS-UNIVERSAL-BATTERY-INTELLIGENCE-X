# AXIS v2.2 — Research Dataset Register and Adapter Guide

**Status:** Research register and adapter implementation increment. Not a real-vehicle validation result.

## Dataset register and commercial-use decision

| Dataset | Vehicle/data | Published licence | Commercial-use decision | Adapter status |
|---|---|---|---|---|
| University of Leeds, DOI 10.5518/67 | Third-generation Toyota Prius, CAN/GPS, about 480 miles, about 40 parameters | CC BY 4.0 on repository record and data files | Permitted with attribution and licence compliance | Generic mapped-CSV adapter; verify downloaded headers |
| KU Leuven EV charging, DOI 10.48804/C5PT0R | Real EV charging; voltage/current/temperature; CSV/MF4/TXT; some 1-second data | CC BY 4.0 | Permitted with attribution and licence compliance | Generic mapped-CSV adapter for CSV |
| KU Leuven BEV energy dynamics, DOI 10.48804/8KPDTW | Real BEV charging/driving/parking, 1-second time series | CC BY 4.0 | Permitted with attribution and licence compliance | Generic mapped-CSV adapter; inspect README and headers |
| Stanford/Mendeley, DOI 10.17632/7vdkzpnjgj.2 | Real-world EV Drive/Charge; MAT signals TimeCurr/Curr, TimeVolt/Volt, TimeTemp/Temp, optional SOC | CC BY-NC 3.0 | Do not use commercially without separate written permission | Optional MAT adapter implemented |
| TUMFTM EV UDS, DOI 10.5281/zenodo.17532823 | EV UDS logs / battery ageing research | CC BY-NC 4.0 in repository LICENSE | Do not use commercially without separate written permission | Not yet adapted; UDS decoding and signal mapping require documentation |

This is a preliminary engineering licence review, not legal advice. Confirm the exact licence for each downloaded version/file, terms, third-party rights, privacy restrictions and attribution before redistribution or commercial deployment. A data reuse licence does not automatically permit bundling original files in a commercial AXIS package.

## Verified source links

- Leeds Prius: https://archive.researchdata.leeds.ac.uk/57/
- KU Leuven EV charging: https://doi.org/10.48804/C5PT0R
- KU Leuven BEV energy dynamics: https://doi.org/10.48804/8KPDTW
- Stanford EV field data: https://data.mendeley.com/datasets/7vdkzpnjgj/2
- TUMFTM EV UDS: https://zenodo.org/records/17532823
- TUMFTM licence: https://github.com/TUMFTM/electric-vehicle-uds-dataset/blob/main/LICENSE

## Adapter design

The adapter layer is explicit. It does not guess source headers, units, CAN IDs or current sign. CSV callers must supply a reviewed source-column mapping, optional unit scale factors, cell-voltage columns and current sign multiplier. The output is normalized TelemetrySample rows for the AXIS analysis service.

The Stanford MAT adapter reads the documented V2 signal names. Current, voltage and temperature have separate time arrays; voltage and temperature are linearly interpolated onto current timestamps only over the shared interval. No extrapolation is performed. Source current sign is retained and must be checked against each Drive/Charge session. Optional SOC is not represented in the current TelemetrySample schema.

## Usage: Leeds Prius and KU Leuven CSV

Inspect the downloaded headers and confirm units before setting the mapping:

\`\`\`python
from app.services.dataset_adapters import load_mapped_csv

dataset = load_mapped_csv(
    "source_export.csv",
    dataset_id="leeds-prius-10.5518-67",
    columns={
        "timestamp_s": "REPLACE_WITH_VERIFIED_TIME_HEADER",
        "pack_voltage_v": "REPLACE_WITH_VERIFIED_PACK_VOLTAGE_HEADER",
        "pack_current_a": "REPLACE_WITH_VERIFIED_PACK_CURRENT_HEADER",
        "pack_temperature_c": "REPLACE_WITH_VERIFIED_PACK_TEMPERATURE_HEADER",
    },
    current_sign=1.0,  # verify source sign first
)
\`\`\`

Do not use placeholders in a production mapping. If a source does not provide pack temperature or pack voltage, it does not satisfy the current AXIS v2.1 contract; do not fabricate values.

## Usage: Stanford MAT

Install optional dependencies:

\`\`\`bash
python -m pip install -e ".[research,dev]"
\`\`\`

\`\`\`python
from app.services.dataset_adapters import load_stanford_ev_mat
from app.services.vehicle_validation import analyse_telemetry

adapted = load_stanford_ev_mat("Drive/session.mat")
report = analyse_telemetry(adapted.samples)
\`\`\`

## Provenance requirements

For every dataset run, retain the untouched source file and record dataset DOI/version, download URL/date, exact licence, source SHA-256, filename, vehicle/session metadata, source-to-AXIS mapping, units/scales, current sign, adapter version, transformation log, code commit and report hash.

Never package NC datasets in a commercial AXIS product without written permission. Do not describe public datasets as AXIS-run vehicle tests. Results apply only to the supplied sessions and do not validate an entire vehicle model or OEM.
