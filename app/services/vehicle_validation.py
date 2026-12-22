"""Evidence-led analysis of exported battery telemetry.

This module analyses user-supplied CSV exports. It does not connect to vehicles,
interpret proprietary DTCs, certify battery safety, or replace an OEM BMS.
Current sign convention: positive current means discharge; negative means charge.
"""
from __future__ import annotations

import csv
import json
import math
import re
from collections.abc import Iterable
from dataclasses import asdict, dataclass
from pathlib import Path


@dataclass(frozen=True)
class TelemetrySample:
    timestamp_s: float
    pack_voltage_v: float
    pack_current_a: float
    pack_temperature_c: float
    cell_voltages_v: tuple[float, ...] = ()


@dataclass(frozen=True)
class ValidationReport:
    sample_count: int
    duration_s: float
    data_quality: str
    warnings: tuple[str, ...]
    min_pack_voltage_v: float
    max_pack_voltage_v: float
    min_temperature_c: float
    max_temperature_c: float
    min_cell_voltage_v: float | None
    max_cell_voltage_v: float | None
    max_cell_spread_v: float | None
    discharge_capacity_ah: float
    charge_capacity_ah: float
    discharge_energy_wh: float
    charge_energy_wh: float
    soh_percent: float | None
    soh_status: str
    assumptions: tuple[str, ...]


REQUIRED_COLUMNS = {
    "timestamp_s", "pack_voltage_v", "pack_current_a", "pack_temperature_c"
}


def _finite_number(value: str, field: str, row_number: int) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Row {row_number}: {field} must be numeric") from exc
    if not math.isfinite(number):
        raise ValueError(f"Row {row_number}: {field} must be finite")
    return number


def load_telemetry_csv(
    source: str | Path,
    *,
    max_file_bytes: int = 50 * 1024 * 1024,
    max_samples: int = 500_000,
) -> list[TelemetrySample]:
    """Load a bounded CSV with required pack columns and optional cell channels."""
    path = Path(source)
    if max_file_bytes <= 0 or max_samples <= 0:
        raise ValueError("CSV safety limits must be positive")
    if path.stat().st_size > max_file_bytes:
        raise ValueError("CSV exceeds the configured maximum file size")
    with open(path, newline="", encoding="utf-8-sig") as handle:
        reader = csv.DictReader(handle)
        headers = reader.fieldnames or []
        if len(headers) != len(set(headers)):
            raise ValueError("CSV contains duplicate column names")
        columns = set(headers)
        missing = REQUIRED_COLUMNS - columns
        if missing:
            raise ValueError("Missing required columns: " + ", ".join(sorted(missing)))
        malformed_cell_columns = [
            name for name in columns
            if name.startswith("cell_voltage_") and not re.fullmatch(r"cell_voltage_\d+_v", name)
        ]
        if malformed_cell_columns:
            raise ValueError(
                "Invalid cell-voltage column names: " + ", ".join(sorted(malformed_cell_columns))
            )
        cell_columns = sorted(
            (name for name in columns if re.fullmatch(r"cell_voltage_\d+_v", name)),
            key=lambda name: int(name.removeprefix("cell_voltage_").removesuffix("_v")),
        )
        samples: list[TelemetrySample] = []
        for row_number, row in enumerate(reader, start=2):
            if row_number - 1 > max_samples:
                raise ValueError("CSV exceeds the configured maximum sample count")
            cells = tuple(_finite_number(row[name], name, row_number) for name in cell_columns
                          if row.get(name, "").strip())
            sample = TelemetrySample(
                timestamp_s=_finite_number(row["timestamp_s"], "timestamp_s", row_number),
                pack_voltage_v=_finite_number(row["pack_voltage_v"], "pack_voltage_v", row_number),
                pack_current_a=_finite_number(row["pack_current_a"], "pack_current_a", row_number),
                pack_temperature_c=_finite_number(row["pack_temperature_c"], "pack_temperature_c", row_number),
                cell_voltages_v=cells,
            )
            if sample.pack_voltage_v <= 0:
                raise ValueError(f"Row {row_number}: pack_voltage_v must be > 0")
            if any(v <= 0 for v in cells):
                raise ValueError(f"Row {row_number}: cell voltages must be > 0")
            samples.append(sample)
    if len(samples) < 2:
        raise ValueError("At least two telemetry samples are required")
    return samples


def analyse_telemetry(
    samples: Iterable[TelemetrySample],
    rated_capacity_ah: float | None = None,
) -> ValidationReport:
    rows = list(samples)
    if len(rows) < 2:
        raise ValueError("At least two telemetry samples are required")
    if rated_capacity_ah is not None and (
        not math.isfinite(rated_capacity_ah) or rated_capacity_ah <= 0
    ):
        raise ValueError("rated_capacity_ah must be a finite positive number")

    warnings: list[str] = []
    for index, sample in enumerate(rows):
        values = (sample.timestamp_s, sample.pack_voltage_v,
                  sample.pack_current_a, sample.pack_temperature_c)
        if not all(math.isfinite(value) for value in values):
            raise ValueError(f"Sample {index} contains a non-finite value")
        if sample.pack_voltage_v <= 0:
            raise ValueError(f"Sample {index} has non-positive pack voltage")
        if any(not math.isfinite(cell) for cell in sample.cell_voltages_v):
            raise ValueError(f"Sample {index} contains a non-finite cell voltage")
        if any(cell <= 0 for cell in sample.cell_voltages_v):
            raise ValueError(f"Sample {index} contains a non-positive cell voltage")
        if index and sample.timestamp_s <= rows[index - 1].timestamp_s:
            raise ValueError("Timestamps must be strictly increasing")
        if index and sample.timestamp_s - rows[index - 1].timestamp_s > 10:
            warnings.append(f"Telemetry gap greater than 10 seconds before sample {index}")

    durations = [rows[i + 1].timestamp_s - rows[i].timestamp_s for i in range(len(rows) - 1)]
    discharge_ah = charge_ah = discharge_wh = charge_wh = 0.0

    def integrate_signed_linear(start: float, end: float, duration: float) -> tuple[float, float]:
        """Return positive and absolute-negative areas under a linearly sampled signal."""
        scale = duration / 3600
        if start >= 0 and end >= 0:
            return (start + end) * 0.5 * scale, 0.0
        if start <= 0 and end <= 0:
            return 0.0, -(start + end) * 0.5 * scale
        # Split the interval at the linearly interpolated zero crossing.
        fraction = abs(start) / (abs(start) + abs(end))
        triangle = 0.5 * abs(start) * duration * fraction / 3600
        other_triangle = 0.5 * abs(end) * duration * (1 - fraction) / 3600
        return (triangle, other_triangle) if start > 0 else (other_triangle, triangle)

    for i, dt in enumerate(durations):
        a, b = rows[i], rows[i + 1]
        discharge, charge = integrate_signed_linear(a.pack_current_a, b.pack_current_a, dt)
        discharge_ah += discharge
        charge_ah += charge
        power_a = a.pack_voltage_v * a.pack_current_a
        power_b = b.pack_voltage_v * b.pack_current_a
        discharge_energy, charge_energy = integrate_signed_linear(power_a, power_b, dt)
        discharge_wh += discharge_energy
        charge_wh += charge_energy

    cell_values = [v for row in rows for v in row.cell_voltages_v]
    if cell_values and any(len(row.cell_voltages_v) != len(rows[0].cell_voltages_v) for row in rows):
        warnings.append("Cell-voltage channel count changes between samples")
    min_cell = min(cell_values) if cell_values else None
    max_cell = max(cell_values) if cell_values else None
    max_spread = max(
        max(row.cell_voltages_v) - min(row.cell_voltages_v)
        for row in rows if row.cell_voltages_v
    ) if any(row.cell_voltages_v for row in rows) else None

    soh = (discharge_ah / rated_capacity_ah * 100) if rated_capacity_ah else None
    if soh is not None and soh > 120:
        warnings.append("Calculated capacity ratio exceeds 120%; verify rated capacity, test protocol and current calibration")
    if soh is not None and soh < 0:
        warnings.append("Calculated capacity ratio is negative; inspect current sign convention")
    if not cell_values:
        warnings.append("No cell-level voltage channels supplied; cell imbalance was not assessed")
    quality = "REVIEW_REQUIRED" if warnings else "STRUCTURALLY_VALID"
    return ValidationReport(
        sample_count=len(rows),
        duration_s=rows[-1].timestamp_s - rows[0].timestamp_s,
        data_quality=quality,
        warnings=tuple(dict.fromkeys(warnings)),
        min_pack_voltage_v=min(row.pack_voltage_v for row in rows),
        max_pack_voltage_v=max(row.pack_voltage_v for row in rows),
        min_temperature_c=min(row.pack_temperature_c for row in rows),
        max_temperature_c=max(row.pack_temperature_c for row in rows),
        min_cell_voltage_v=min_cell,
        max_cell_voltage_v=max_cell,
        max_cell_spread_v=max_spread,
        discharge_capacity_ah=discharge_ah,
        charge_capacity_ah=charge_ah,
        discharge_energy_wh=discharge_wh,
        charge_energy_wh=charge_wh,
        soh_percent=soh,
        soh_status="ESTIMATED_FROM_THIS_EXPORT" if soh is not None else "NOT_ASSESSED",
        assumptions=(
            "Positive current is treated as discharge; negative current as charge.",
            "Capacity is integrated from sampled current using trapezoidal integration.",
            "SOH is a capacity ratio only when a rated capacity is supplied.",
            "This export analysis is not an OEM diagnostic, laboratory capacity test, or safety certification.",
        ),
    )


def report_to_json(report: ValidationReport) -> str:
    return json.dumps(asdict(report), indent=2, allow_nan=False)
