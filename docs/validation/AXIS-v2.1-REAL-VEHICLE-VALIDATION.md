# AXIS v2.1 — Real Vehicle Validation Edition

**Status:** Engineering implementation increment; validation protocol proposed.  
**Scope:** EV and Hybrid battery telemetry exports.  
**Safety boundary:** AXIS is a read-only analysis layer. It does not replace or control a BMS, vehicle ECU, contactors, thermal management, OEM protection logic, or accredited battery laboratory.

## What this increment implements

- CSV ingestion for timestamp, pack voltage, pack current and pack temperature.
- Optional cell-voltage channels named `cell_voltage_1_v`, `cell_voltage_2_v`, etc.
- Input validation, finite-number checks and monotonic timestamp checks.
- Trapezoidal integration of charge/discharge ampere-hours and watt-hours.
- Cell-voltage minimum, maximum and observed spread where channels are supplied.
- Optional capacity-ratio SOH estimate when a rated capacity is explicitly supplied.
- Explicit data-quality warnings and assumptions in JSON reports.

## What it does not establish

This code does not establish that a particular Tesla, BYD, Nissan, Toyota, Honda or other vehicle has been tested. It does not decode proprietary CAN signals or OEM DTCs, establish chemistry-specific safety limits, measure laboratory capacity, estimate internal resistance without a controlled test protocol, or certify a battery.

An SOH percentage derived from an arbitrary telemetry window is not a validated capacity test. For a defensible capacity test, the input must represent a documented, sufficiently complete discharge test with calibrated current measurement, defined temperature and load conditions, known usable-capacity basis, and OEM/lab-approved procedure. The report labels this value as an estimate and preserves the source assumptions.

## CSV contract

Required columns:

| Column | Unit | Meaning |
|---|---|---|
| `timestamp_s` | seconds | Monotonic elapsed time |
| `pack_voltage_v` | V | Pack voltage |
| `pack_current_a` | A | Positive = discharge; negative = charge |
| `pack_temperature_c` | °C | Reported pack temperature |

Optional cell columns: `cell_voltage_1_v`, `cell_voltage_2_v`, etc. Keep the same cell-channel count for every row. The current implementation reports a warning if counts vary.

## Running tests

Install development dependencies and run:

```bash
python -m pip install -e ".[dev]"
pytest -q
```

## Real-vehicle validation protocol

1. Identify vehicle make, model, model year, battery chemistry and pack configuration from reliable vehicle documentation.
2. Record the data source: OEM service export, approved diagnostic tool, fleet logger or research dataset. Preserve source file hash, acquisition date, units, sampling interval and permission/licence.
3. Verify signal definitions, scaling, sign conventions, calibration and missing-data behaviour before analysis.
4. Keep raw files immutable. Store a separate normalised export and a transformation log.
5. Run schema and data-quality checks before calculating metrics.
6. Compare capacity estimates only with a documented reference capacity and matched test conditions.
7. Have an appropriately qualified technician review any safety-related anomaly. Never use this software output to override vehicle warnings or protection systems.
8. Record results by vehicle and test session; do not generalise one vehicle's results to an entire model or chemistry.

## Acceptance gates before claiming a real vehicle has passed

- Source provenance and permission documented.
- Vehicle and battery configuration independently identified.
- Signal mapping and units reviewed.
- Data quality report has no unresolved critical errors.
- Reference measurement and test protocol documented for any accuracy claim.
- Results independently reviewed and reproducible from the retained source file.
- No unsupported claim of OEM endorsement, certification or safety clearance.

## Current verification status

The repository change provides code and unit-test definitions. It is **not** evidence that the tests have been executed or that real EV/Hybrid vehicle data has been processed. A GitHub Actions run or local test log and genuine, licensed telemetry files are required before reporting execution results.
