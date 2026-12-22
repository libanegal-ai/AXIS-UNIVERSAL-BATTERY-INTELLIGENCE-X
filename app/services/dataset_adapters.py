"""Explicit, provenance-preserving CSV adapters for external vehicle datasets.

No source signal names, units, current polarity, or calibration are guessed.
A caller must supply a reviewed mapping before data can be normalised.
"""
from __future__ import annotations

import csv
import hashlib
import json
import math

from dataclasses import dataclass
from pathlib import Path


TARGET_COLUMNS = (
    "timestamp_s",
    "pack_voltage_v",
    "pack_current_a",
    "pack_temperature_c",
)


@dataclass(frozen=True)
class CsvSignalMapping:
    """Reviewed source-to-AXIS mapping and explicit unit/sign transformations."""

    timestamp: str
    pack_voltage: str
    pack_current: str
    pack_temperature: str
    time_to_seconds: float = 1.0
    voltage_to_volts: float = 1.0
    current_to_amperes: float = 1.0
    temperature_offset_c: float = 0.0
    current_sign_multiplier: float = 1.0
    cell_voltage_columns: tuple[str, ...] = ()
    cell_voltage_to_volts: float = 1.0

    def validate(self) -> None:
        numeric = (
            self.time_to_seconds,
            self.voltage_to_volts,
            self.current_to_amperes,
            self.temperature_offset_c,
            self.current_sign_multiplier,
            self.cell_voltage_to_volts,
        )
        if not all(math.isfinite(value) for value in numeric):
            raise ValueError("Mapping transformations must be finite numbers")
        scales = (
            self.time_to_seconds,
            self.voltage_to_volts,
            self.current_to_amperes,
            self.current_sign_multiplier,
            self.cell_voltage_to_volts,
        )
        if any(value == 0 for value in scales):
            raise ValueError("Scale and sign multipliers must be non-zero")
        names = [self.timestamp, self.pack_voltage, self.pack_current, self.pack_temperature]
        names.extend(self.cell_voltage_columns)
        if any(not name.strip() for name in names):
            raise ValueError("Source column names must be non-empty")
        if len(names) != len(set(names)):
            raise ValueError("A source column may only be mapped once")


def sha256_file(path: str | Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def normalize_csv(
    source: str | Path,
    destination: str | Path,
    mapping: CsvSignalMapping,
    *,
    dataset_name: str,
    source_url: str,
    source_license: str,
    acquisition_date: str,
    permission_basis: str,
) -> dict[str, object]:
    """Convert a CSV using an explicit reviewed mapping and write a provenance sidecar.

    This function does not infer units, align asynchronous signals, interpolate missing
    samples, or establish that source data represent a complete capacity test.
    """
    mapping.validate()
    source_path = Path(source)
    destination_path = Path(destination)
    required_sources = {
        mapping.timestamp,
        mapping.pack_voltage,
        mapping.pack_current,
        mapping.pack_temperature,
        *mapping.cell_voltage_columns,
    }
    rows_written = 0
    previous_timestamp: float | None = None
    destination_path.parent.mkdir(parents=True, exist_ok=True)

    with source_path.open(newline="", encoding="utf-8-sig") as src:
        reader = csv.DictReader(src)
        headers = reader.fieldnames or []
        if len(headers) != len(set(headers)):
            raise ValueError("Source CSV contains duplicate column names")
        missing = required_sources - set(headers)
        if missing:
            raise ValueError("Mapped source columns not found: " + ", ".join(sorted(missing)))

        with destination_path.open("w", newline="", encoding="utf-8") as dst:
            fields = list(TARGET_COLUMNS) + [
                f"cell_voltage_{index}_v"
                for index in range(1, len(mapping.cell_voltage_columns) + 1)
            ]
            writer = csv.DictWriter(dst, fieldnames=fields)
            writer.writeheader()
            for row_number, row in enumerate(reader, start=2):
                def number(column: str, source_row=row, line_number=row_number) -> float:
                    try:
                        value = float(source_row[column])
                    except (TypeError, ValueError) as exc:
                        raise ValueError(
                            f"Row {line_number}: {column} must be numeric"
                        ) from exc
                    if not math.isfinite(value):
                        raise ValueError(f"Row {line_number}: {column} must be finite")
                    return value

                timestamp = number(mapping.timestamp) * mapping.time_to_seconds
                if previous_timestamp is not None and timestamp <= previous_timestamp:
                    raise ValueError("Normalised timestamps must be strictly increasing")
                previous_timestamp = timestamp
                voltage = number(mapping.pack_voltage) * mapping.voltage_to_volts
                current = (
                    number(mapping.pack_current)
                    * mapping.current_to_amperes
                    * mapping.current_sign_multiplier
                )
                temperature = number(mapping.pack_temperature) + mapping.temperature_offset_c
                if voltage <= 0:
                    raise ValueError(f"Row {row_number}: normalised pack voltage must be > 0")
                output: dict[str, float] = {
                    "timestamp_s": timestamp,
                    "pack_voltage_v": voltage,
                    "pack_current_a": current,
                    "pack_temperature_c": temperature,
                }
                for index, column in enumerate(mapping.cell_voltage_columns, start=1):
                    cell_voltage = number(column) * mapping.cell_voltage_to_volts
                    if cell_voltage <= 0:
                        raise ValueError(
                            f"Row {row_number}: normalised cell voltage must be > 0"
                        )
                    output[f"cell_voltage_{index}_v"] = cell_voltage
                writer.writerow(output)
                rows_written += 1

    if rows_written < 2:
        destination_path.unlink(missing_ok=True)
        raise ValueError("At least two source rows are required")

    provenance: dict[str, object] = {
        "dataset_name": dataset_name,
        "source_url": source_url,
        "source_license": source_license,
        "acquisition_date": acquisition_date,
        "permission_basis": permission_basis,
        "source_file": source_path.name,
        "source_sha256": sha256_file(source_path),
        "normalised_file": destination_path.name,
        "normalised_rows": rows_written,
        "mapping": {
            "timestamp": mapping.timestamp,
            "pack_voltage": mapping.pack_voltage,
            "pack_current": mapping.pack_current,
            "pack_temperature": mapping.pack_temperature,
            "time_to_seconds": mapping.time_to_seconds,
            "voltage_to_volts": mapping.voltage_to_volts,
            "current_to_amperes": mapping.current_to_amperes,
            "temperature_offset_c": mapping.temperature_offset_c,
            "current_sign_multiplier": mapping.current_sign_multiplier,
            "cell_voltage_columns": list(mapping.cell_voltage_columns),
            "cell_voltage_to_volts": mapping.cell_voltage_to_volts,
        },
        "limitations": [
            "Source file retained separately; normalisation does not modify it.",
            "No signal interpolation or asynchronous timestamp alignment is performed.",
            "No OEM signal decoding, calibration verification, or capacity-test validation is implied.",
            "Source licence and permission must be checked for the intended use.",
        ],
    }
    sidecar = destination_path.with_suffix(destination_path.suffix + ".provenance.json")
    sidecar.write_text(json.dumps(provenance, indent=2, allow_nan=False), encoding="utf-8")
    return provenance
