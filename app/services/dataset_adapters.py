"""Explicit adapters for published research datasets."""
from __future__ import annotations

import csv
import math
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from itertools import pairwise
from pathlib import Path

from app.services.admin_trust import AdminTrustError, assert_approval_active
from app.services.dataset_licensing import (
    DatasetRightsReview,
    assert_commercial_use_allowed,
)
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
    rights_review: DatasetRightsReview | None = None,
    rights_signing_key: bytes | None = None,
    rights_registry_db_path: str | Path | None = None,
    max_file_bytes: int = 50 * 1024 * 1024,
    max_samples: int = 500_000,
) -> AdaptedDataset:
    """Load CSV with an explicit source mapping and commercial rights gate.

    Required mapping keys: timestamp_s, pack_voltage_v, pack_current_a,
    pack_temperature_c. Scale factors multiply source values. current_sign
    normalizes source current to AXIS convention (positive = discharge).
    """
    required = {"timestamp_s", "pack_voltage_v", "pack_current_a", "pack_temperature_c"}
    missing = required - set(columns)
    extra = set(columns) - required
    if missing:
        raise ValueError("Missing AXIS column mappings: " + ", ".join(sorted(missing)))
    if extra:
        raise ValueError("Unsupported AXIS column mappings: " + ", ".join(sorted(extra)))
    if len(set(columns.values())) != len(columns):
        raise ValueError("Each AXIS field must map to a distinct source column")
    if set(columns.values()) & set(cell_voltage_columns):
        raise ValueError("Cell-voltage columns cannot duplicate pack-level mappings")
    path = Path(source)
    if max_file_bytes <= 0 or max_samples <= 0:
        raise ValueError("CSV safety limits must be positive")
    if path.stat().st_size > max_file_bytes:
        raise ValueError("CSV exceeds the configured maximum file size")
    assert_commercial_use_allowed(path, rights_review, rights_signing_key)
    if rights_registry_db_path is None:
        from app.services.dataset_licensing import CommercialUseDenied
        raise CommercialUseDenied("Trusted approval registry is required; commercial use denied")
    try:
        assert_approval_active(
            rights_registry_db_path,
            rights_signing_key,
            rights_review.approval_signature,
        )
    except AdminTrustError as exc:
        from app.services.dataset_licensing import CommercialUseDenied
        raise CommercialUseDenied(str(exc)) from exc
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
            if row_number - 1 > max_samples:
                raise ValueError("CSV exceeds the configured maximum sample count")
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
    if any(b.timestamp_s <= a.timestamp_s for a, b in pairwise(samples)):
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
