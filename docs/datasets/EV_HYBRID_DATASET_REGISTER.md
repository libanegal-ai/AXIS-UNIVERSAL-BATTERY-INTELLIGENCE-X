# AXIS EV & Hybrid Dataset Register and Adapter Plan

**Review date:** 2026-12-22  
**Target branch:** `feature/v2.1-real-vehicle-validation`  
**Purpose:** identify real-vehicle datasets, document reuse terms, and normalise approved CSV exports into the AXIS v2.1 telemetry contract.

## 1. Dataset register

| Dataset | Vehicle/data type | Useful signals | Licence / commercial decision | AXIS use |
|---|---|---|---|---|
| University of Leeds, third-generation Toyota Prius | Real 2009 Toyota Prius Gen 3 HEV road/CAN and GPS data; 72 trips, about 780 km, 26 HEM parameters | Testing-method document explicitly lists elapsed time, traction-battery current, traction-battery voltage and SOC; also ambient and engine coolant temperatures, but no traction-battery temperature signal in the listed 26 parameters. Battery: NiMH, 168 cells, 201.6 V, 6.5 Ah. | **CC BY 4.0** is stated for the data files. Commercial reuse is generally permitted subject to attribution and other applicable rights. | Best commercially reusable Hybrid candidate found. Useful real pack V/I data, but it cannot pass the current AXIS v2.1 schema without a verified battery-temperature signal or a deliberate schema extension that marks temperature unavailable; do not substitute ambient/coolant temperature. |
| KU Leuven, EV charging datasets (DOI 10.48804/C5PT0R) | Real EV charging sessions; CSV/MF4/TXT; includes battery voltage, current, temperature and charger power; some 1-second raw data | Pack V/I/temperature and charging power | **CC BY 4.0** on repository record. Commercial reuse generally permitted with attribution. Check file-level notices and paper citation. | Priority commercial-use EV CSV source after header inspection. |
| KU Leuven, BEV Energy Dynamics (DOI 10.48804/8KPDTW) | Real BEV drive, charge and parking sessions; about 2,310 files | High-resolution energy behaviour; raw/preprocessed examples, DBC and processing scripts | **CC BY 4.0** on repository record. Commercial reuse generally permitted with attribution. | Priority EV operational dataset; map only verified battery signals. |
| University of Leeds Prius dataset | Real Toyota Prius Gen 3 | CAN, vehicle fuel consumption and electrical energy flows; exact battery signals depend on HEM/combined files | **CC BY 4.0** | Hybrid drive-cycle and energy-flow validation; cell-level battery validation is not established by the catalogue description. |

### Primary sources

- Leeds dataset and file-level CC BY 4.0 notices: https://archive.researchdata.leeds.ac.uk/57/\n- Leeds Prius testing method and exact battery signals/specification: https://archive.researchdata.leeds.ac.uk/57/2/Testing_Method.pdf
- KU Leuven EV charging dataset: https://rdr.kuleuven.be/dataset.xhtml?persistentId=doi:10.48804/C5PT0R
- KU Leuven BEV Energy Dynamics: https://rdr.kuleuven.be/dataset.xhtml?persistentId=doi:10.48804/8KPDTW

**Licence caution:** CC BY 4.0 generally permits commercial reuse with attribution and compliance with its terms. CC BY-NC 3.0/4.0 is not cleared for commercial AXIS use. Public accessibility is not the same as a commercial licence. Keep source attribution, dataset version, licence text, and any additional terms with each retained source file. This register is a technical screening, not legal advice.

## 2. Adapter implementation

The new module `app/services/dataset_adapters.py` provides an explicit CSV-to-AXIS normaliser.

It supports:
- Explicit source-column mapping to `timestamp_s`, `pack_voltage_v`, `pack_current_a`, and `pack_temperature_c`.
- Explicit time, voltage and current unit multipliers.
- Explicit current sign conversion; positive AXIS current means discharge.
- Explicit Celsius offset for source temperature in Kelvin.
- Optional ordered cell-voltage source columns.
- Duplicate/absent column checks, finite-number checks, positive voltage checks and monotonic timestamp checks.
- SHA-256 of the original file and a JSON provenance sidecar.
- No guessed signal mapping, interpolation, or silent imputation.

### Example

```python
from app.services.dataset_adapters import CsvSignalMapping, normalize_csv

mapping = CsvSignalMapping(
    timestamp="elapsed_seconds",       # confirm against actual source header
    pack_voltage="battery_voltage_v",  # confirm against actual source header
    pack_current="battery_current_a",  # confirm polarity in source documentation
    pack_temperature="battery_temp_c", # confirm unit in source documentation
    current_sign_multiplier=1.0,       # set -1 only after reviewing source convention
)

normalize_csv(
    "source_export.csv",
    "axis_normalised.csv",
    mapping,
    dataset_name="Dataset name and version",
    source_url="https://publisher.example/dataset",
    source_license="CC BY 4.0",
    acquisition_date="YYYY-MM-DD",
    permission_basis="Licence and permission review reference",
)
```

Then load the normalised file using `load_telemetry_csv` from `app.services.vehicle_validation`.

## 3. Dataset-specific integration sequence

1. **Leeds Prius HEV:** the testing-method PDF confirms a 2009 Prius Gen 3 with a 201.6 V, 6.5 Ah NiMH traction battery and records elapsed time, traction-battery current, traction-battery voltage and SOC. It lists ambient and engine coolant temperatures, not battery temperature. Do not map either of those temperatures as pack temperature. Either source a valid battery-temperature channel or extend the AXIS schema to represent missing battery temperature explicitly before importing this dataset into the v2.1 analyser. Inspect `header.csv`, `Data Overview.csv`, and HEM/Combined_Data files before setting exact source column names.
2. **KU Leuven EV charging:** inspect the preprocessed CSV and raw-file column dictionary; confirm whether the selected file has a single aligned time base and battery-side (not charger-side) voltage/current. Build a mapping for each verified file schema.
3. **KU Leuven BEV Energy Dynamics:** use the provided example preprocessed CSV and DBC as schema evidence; do not decode raw CAN without validating the DBC version, scaling, byte order, and signal semantics.
6. **INL:** use as a reference dataset only after identifying a specific record, test protocol, chemistry, capacity basis, and record-level licence.

## 4. Validation boundaries

- A real vehicle dataset is not automatically a battery capacity test.
- Do not infer cell voltages from pack voltage.
- Do not infer pack current from charger-side power without a validated conversion and measurement boundary.
- Do not infer battery temperature from ambient or coolant temperature.
- Do not infer current polarity from column names.
- Do not combine asynchronous signals without a documented alignment method.
- SOH accuracy claims require a matched, documented reference capacity test.
- No OEM endorsement, certification, safety clearance, or vehicle-specific compatibility claim is established by these adapters.

## 5. Current status

- Dataset screening retained only sources with a stated CC BY 4.0 commercial-use licence; exact file-level terms still require verification.
- One reusable, explicit CSV adapter and provenance sidecar implemented.
- Automated adapter tests added.
- Dataset archives have **not** yet been downloaded, mapped, or run through AXIS in this increment.
- Real EV/Hybrid validation remains pending until the source files, mappings, permissions and (where relevant) reference measurements are processed.
