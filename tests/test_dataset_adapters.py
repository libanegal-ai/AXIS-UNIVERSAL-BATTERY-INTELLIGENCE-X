import pytest

from app.services.dataset_adapters import load_mapped_csv


def mapping():
    return {
        "timestamp_s": "t",
        "pack_voltage_v": "v",
        "pack_current_a": "i",
        "pack_temperature_c": "temp",
    }


def test_mapped_csv_normalizes_columns_and_current_sign(tmp_path):
    path = tmp_path / "source.csv"
    path.write_text(
        "time,voltage,current,temp,c1,c2\n"
        "10,360,-5,24,3.60,3.61\n"
        "11,359,-6,25,3.59,3.60\n",
        encoding="utf-8",
    )
    adapted = load_mapped_csv(
        path, dataset_id="test-hybrid",
        columns={**mapping(), "timestamp_s": "time", "pack_voltage_v": "voltage",
                 "pack_current_a": "current", "pack_temperature_c": "temp"},
        cell_voltage_columns=("c1", "c2"), current_sign=-1.0,
    )
    assert adapted.samples[0].timestamp_s == 10
    assert adapted.samples[0].pack_current_a == 5
    assert adapted.samples[0].cell_voltages_v == (3.6, 3.61)


def test_mapped_csv_applies_unit_scales(tmp_path):
    path = tmp_path / "source.csv"
    path.write_text("t,v,i,temp\n0,360000,10000,250\n1,359000,10000,260\n", encoding="utf-8")
    adapted = load_mapped_csv(
        path, dataset_id="scaled", columns=mapping(),
        scales={"pack_voltage_v": 0.001, "pack_current_a": 0.001,
                "pack_temperature_c": 0.1},
    )
    assert adapted.samples[0].pack_voltage_v == 360
    assert adapted.samples[0].pack_current_a == 10
    assert adapted.samples[0].pack_temperature_c == 25


def test_mapped_csv_rejects_missing_source_column(tmp_path):
    path = tmp_path / "source.csv"
    path.write_text("t,v\n0,360\n1,359\n", encoding="utf-8")
    with pytest.raises(ValueError, match="Source columns not found"):
        load_mapped_csv(path, dataset_id="bad", columns=mapping())


def test_mapped_csv_rejects_non_monotonic_timestamps(tmp_path):
    path = tmp_path / "source.csv"
    path.write_text("t,v,i,temp\n0,360,1,25\n0,359,1,25\n", encoding="utf-8")
    with pytest.raises(ValueError, match="strictly increasing"):
        load_mapped_csv(path, dataset_id="bad-time", columns=mapping())


def test_mapped_csv_rejects_unsupported_current_sign(tmp_path):
    path = tmp_path / "source.csv"
    path.write_text("t,v,i,temp\n0,360,1,25\n1,359,1,25\n", encoding="utf-8")
    with pytest.raises(ValueError, match="current_sign"):
        load_mapped_csv(path, dataset_id="bad-sign", columns=mapping(), current_sign=0)
