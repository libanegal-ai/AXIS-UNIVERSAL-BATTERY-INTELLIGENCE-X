import csv
import json

import pytest

from app.services.dataset_adapters import CsvSignalMapping, normalize_csv


def test_normalize_csv_writes_axis_schema_and_provenance(tmp_path):
    source = tmp_path / "source.csv"
    source.write_text(
        "elapsed,voltage,current,temp,c1,c2\n"
        "0,360,10,24,3.60,3.61\n"
        "1,359,11,25,3.59,3.60\n",
        encoding="utf-8",
    )
    output = tmp_path / "axis.csv"
    mapping = CsvSignalMapping(
        timestamp="elapsed",
        pack_voltage="voltage",
        pack_current="current",
        pack_temperature="temp",
        cell_voltage_columns=("c1", "c2"),
    )
    provenance = normalize_csv(
        source,
        output,
        mapping,
        dataset_name="fixture",
        source_url="https://example.invalid/dataset",
        source_license="CC BY 4.0",
        acquisition_date="2026-12-22",
        permission_basis="Test fixture only",
    )
    with output.open(newline="", encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    assert rows[0]["timestamp_s"] == "0.0"
    assert rows[0]["pack_current_a"] == "10.0"
    assert rows[0]["cell_voltage_2_v"] == "3.61"
    sidecar = json.loads(output.with_suffix(".csv.provenance.json").read_text())
    assert sidecar["source_sha256"] == provenance["source_sha256"]
    assert sidecar["normalised_rows"] == 2


def test_normalize_csv_applies_explicit_time_and_current_sign_mapping(tmp_path):
    source = tmp_path / "source.csv"
    source.write_text(
        "time_ms,v_mv,i_ma,t_k\n0,360000,10000,298.15\n1000,359000,10000,299.15\n",
        encoding="utf-8",
    )
    output = tmp_path / "axis.csv"
    normalize_csv(
        source,
        output,
        CsvSignalMapping(
            timestamp="time_ms",
            pack_voltage="v_mv",
            pack_current="i_ma",
            pack_temperature="t_k",
            time_to_seconds=0.001,
            voltage_to_volts=0.001,
            current_to_amperes=0.001,
            temperature_offset_c=-273.15,
            current_sign_multiplier=-1,
        ),
        dataset_name="fixture",
        source_url="https://example.invalid",
        source_license="CC BY 4.0",
        acquisition_date="2026-12-22",
        permission_basis="Test fixture only",
    )
    with output.open(newline="", encoding="utf-8") as handle:
        row = next(csv.DictReader(handle))
    assert float(row["timestamp_s"]) == pytest.approx(0)
    assert float(row["pack_voltage_v"]) == pytest.approx(360)
    assert float(row["pack_current_a"]) == pytest.approx(-10)
    assert float(row["pack_temperature_c"]) == pytest.approx(25)


def test_normalize_csv_rejects_non_monotonic_timestamps(tmp_path):
    source = tmp_path / "source.csv"
    source.write_text(
        "t,v,i,temp\n0,360,1,25\n0,360,1,25\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="strictly increasing"):
        normalize_csv(
            source,
            tmp_path / "axis.csv",
            CsvSignalMapping("t", "v", "i", "temp"),
            dataset_name="fixture",
            source_url="https://example.invalid",
            source_license="CC BY 4.0",
            acquisition_date="2026-12-22",
            permission_basis="Test fixture only",
        )


def test_mapping_rejects_duplicate_source_columns():
    with pytest.raises(ValueError, match="only be mapped once"):
        CsvSignalMapping("t", "v", "i", "t").validate()
