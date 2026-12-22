"""Explicit adapters for published research datasets."""
from __future__ import annotations

import csv
import math
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping, Sequence

from app.services.vehicle_validation import TelemetrySample


@dataclass(frozen=True)
class AdaptedDataset:
    dataset_id: str
    source_format: str
    samples: tuple[TelemetrySample, ...]
    notes: tuple[str, ...]


def _number(value: object, field: str, row: int) -> float:
    try:
        result = float(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Row {row}: {field} must be numeric") from exc
    if not math.isfinite(result):
        raise ValueError(f"Row {row}: {field} must be finite")
    return result


def load_mapped_csv(
    source: str | Path,
    *,
    dataset_id: str,
    columns: Mapping[str, str],
    cell_voltage_columns: Sequence[str] = (),
    scales: Mapping[str, float] | None = None,
    current_sign: float = 1.0,
) -> AdaptedDataset:
    """Load CSV with an explicit source-to-AXIS column mapping.

    Required mapping keys: timestamp_s, pack_voltage_v, pack_current_a,
    pack_temperature_c. Scale factors multiply source values. current_sign
    normalizes source current to AXIS convention (positive = discharge).
    """
    required = {"timestamp_s", "pack_voltage_v", "pack_current_a", "pack_temperature_c"}
    missing = required - set(columns)
    if missing:
        raise ValueError("Missing AXIS column mappings: " + ", ".join(sorted(missing)))
    if current_sign not in (-1.0, 1.0):
        raise ValueError("current_sign must be +1.0 or -1.0")
    scale_map = dict(scales or {})
    for key, factor in scale_map.items():
        if key not in required and key != "cell_voltage":
            raise ValueError(f"Unsupported scale key: {key}")
        if not math.isfinite(factor) or factor == 0:
            raise ValueError(f"Scale for {key} must be finite and non-zero")

    samples: list[TelemetrySample] = []
    with open(source, newline="", encoding="utf-8-sig") as handle:
        reader = csv.DictReader(handle)
        headers = reader.fieldnames or []
        if len(headers) != len(set(headers)):
            raise ValueError("CSV contains duplicate column names")
        absent = (set(columns.values()) | set(cell_voltage_columns)) - set(headers)
        if absent:
            raise ValueError("Source columns not found: " + ", ".join(sorted(absent)))
        for row_number, row in enumerate(reader, start=2):
            values = {
                key: _number(row[name], key, row_number) * scale_map.get(key, 1.0)
                for key, name in columns.items()
            }
            cells = tuple(
                _number(row[name], name, row_number) * scale_map.get("cell_voltage", 1.0)
                for name in cell_voltage_columns
            )
            values["pack_current_a"] *= current_sign
            if values["pack_voltage_v"] <= 0 or any(value <= 0 for value in cells):
                raise ValueError(f"Row {row_number}: voltage values must be positive")
            samples.append(TelemetrySample(
                timestamp_s=values["timestamp_s"],
                pack_voltage_v=values["pack_voltage_v"],
                pack_current_a=values["pack_current_a"],
                pack_temperature_c=values["pack_temperature_c"],
                cell_voltages_v=cells,
            ))
    if len(samples) < 2:
        raise ValueError("At least two data rows are required")
    if any(b.timestamp_s <= a.timestamp_s for a, b in zip(samples, samples[1:])):
        raise ValueError("Mapped CSV timestamps must be strictly increasing")
    return AdaptedDataset(
        dataset_id=dataset_id,
        source_format="csv",
        samples=tuple(samples),
        notes=(
            "Source headers and units must be verified by the caller.",
            "Current normalized to AXIS convention: positive = discharge.",
            "No CAN decoding or OEM signal interpretation was performed.",
        ),
    )


def load_stanford_ev_mat(source: str | Path) -> AdaptedDataset:
    """Adapt Stanford/Mendeley EV V2 Drive or Charge MAT files.

    Requires optional numpy and scipy. Independent voltage and temperature
    signals are interpolated to current timestamps within their shared interval.
    """
    try:
        import numpy as np
        from scipy.io import loadmat
    except ImportError as exc:
        raise RuntimeError(
            "Install optional dependencies with: pip install -e '.[research]'"
        ) from exc

    raw = loadmat(source, squeeze_me=True)
    required = ("TimeCurr", "Curr", "TimeVolt", "Volt", "TimeTemp", "Temp")
    missing = [key for key in required if key not in raw]
    if missing:
        raise ValueError("MAT file missing signals: " + ", ".join(missing))

    def vector(key: str):
        values = np.asarray(raw[key], dtype=float).reshape(-1)
        if values.size < 2 or not np.isfinite(values).all():
            raise ValueError(f"MAT signal {key} must contain at least two finite values")
        return values

    ti, current = vector("TimeCurr"), vector("Curr")
    tv, voltage = vector("TimeVolt"), vector("Volt")
    tt, temperature = vector("TimeTemp"), vector("Temp")
    for label, times, values in (
        ("current", ti, current), ("voltage", tv, voltage),
        ("temperature", tt, temperature),
    ):
        if len(times) != len(values) or np.any(np.diff(times) <= 0):
            raise ValueError(f"MAT {label} arrays must align and timestamps must increase")

    start, end = max(ti[0], tv[0], tt[0]), min(ti[-1], tv[-1], tt[-1])
    mask = (ti >= start) & (ti <= end)
    master = ti[mask]
    if master.size < 2:
        raise ValueError("MAT signals have fewer than two samples in common")
    aligned_voltage = np.interp(master, tv, voltage)
    aligned_temperature = np.interp(master, tt, temperature)
    if np.any(aligned_voltage <= 0):
        raise ValueError("MAT pack voltage must be positive")
    samples = tuple(
        TelemetrySample(float(t - master[0]), float(v), float(i), float(temp))
        for t, v, i, temp in zip(master, aligned_voltage, current[mask], aligned_temperature)
    )
    return AdaptedDataset(
        dataset_id="mendeley-7vdkzpnjgj-v2",
        source_format="mat",
        samples=samples,
        notes=(
            "Stanford/Mendeley V2 signal names were used.",
            "Voltage and temperature interpolated to current timestamps within overlap only.",
            "Source current sign retained; confirm each session's charge/discharge semantics.",
            "Optional SOC is not represented by the current AXIS TelemetrySample schema.",
            "CC BY-NC 3.0: commercial use requires separate permission.",
        ),
    )
