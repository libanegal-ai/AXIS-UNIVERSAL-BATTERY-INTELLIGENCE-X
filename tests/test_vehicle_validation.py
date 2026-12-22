import pytest

from app.services.vehicle_validation import TelemetrySample, analyse_telemetry


def sample(t, current=10.0, voltage=360.0, temp=25.0, cells=(3.6, 3.61)):
    return TelemetrySample(t, voltage, current, temp, cells)


def test_discharge_capacity_and_soh_are_integrated():
    # 10 A for 360 seconds = 1 Ah.
    report = analyse_telemetry([sample(0), sample(360)], rated_capacity_ah=2.0)
    assert report.discharge_capacity_ah == pytest.approx(1.0)
    assert report.soh_percent == pytest.approx(50.0)
    assert report.soh_status == "ESTIMATED_FROM_THIS_EXPORT"


def test_charge_current_uses_negative_sign_convention():
    report = analyse_telemetry([sample(0, -5), sample(720, -5)])
    assert report.charge_capacity_ah == pytest.approx(1.0)
    assert report.discharge_capacity_ah == 0


def test_cell_spread_is_reported():
    report = analyse_telemetry([
        sample(0, cells=(3.50, 3.60)),
        sample(1, cells=(3.52, 3.62)),
    ])
    assert report.max_cell_spread_v == pytest.approx(0.10)


def test_non_monotonic_timestamps_rejected():
    with pytest.raises(ValueError, match="strictly increasing"):
        analyse_telemetry([sample(1), sample(1)])


def test_invalid_rated_capacity_rejected():
    with pytest.raises(ValueError, match="finite positive"):
        analyse_telemetry([sample(0), sample(1)], rated_capacity_ah=0)


def test_missing_cell_channels_are_explicitly_flagged():
    report = analyse_telemetry([
        TelemetrySample(0, 360, 2, 22),
        TelemetrySample(1, 360, 2, 22),
    ])
    assert report.min_cell_voltage_v is None
    assert any("No cell-level" in warning for warning in report.warnings)


def test_trapezoidal_integration_uses_changing_current_and_voltage():
    report = analyse_telemetry(
        [sample(0, current=10, voltage=360), sample(360, current=20, voltage=360)],
        rated_capacity_ah=3.0,
    )
    assert report.discharge_capacity_ah == pytest.approx(1.5)
    assert report.discharge_energy_wh == pytest.approx(540.0)
    assert report.soh_percent == pytest.approx(50.0)


def test_csv_loader_reads_pack_and_cell_channels(tmp_path):
    from app.services.vehicle_validation import load_telemetry_csv

    path = tmp_path / "telemetry.csv"
    path.write_text(
        "timestamp_s,pack_voltage_v,pack_current_a,pack_temperature_c,cell_voltage_1_v,cell_voltage_2_v\n"
        "0,360,10,24,3.60,3.61\n"
        "1,359,11,25,3.59,3.60\n",
        encoding="utf-8",
    )
    rows = load_telemetry_csv(path)
    assert len(rows) == 2
    assert rows[0].cell_voltages_v == (3.60, 3.61)


def test_csv_loader_rejects_missing_required_columns(tmp_path):
    from app.services.vehicle_validation import load_telemetry_csv

    path = tmp_path / "bad.csv"
    path.write_text("timestamp_s,pack_voltage_v\n0,360\n1,359\n", encoding="utf-8")
    with pytest.raises(ValueError, match="Missing required columns"):
        load_telemetry_csv(path)


def test_csv_loader_rejects_non_finite_measurements(tmp_path):
    from app.services.vehicle_validation import load_telemetry_csv

    path = tmp_path / "nan.csv"
    path.write_text(
        "timestamp_s,pack_voltage_v,pack_current_a,pack_temperature_c\n"
        "0,360,10,24\n"
        "1,nan,10,24\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="must be finite"):
        load_telemetry_csv(path)


def test_large_telemetry_gap_requires_review():
    report = analyse_telemetry([sample(0), sample(12)])
    assert report.data_quality == "REVIEW_REQUIRED"
    assert any("gap greater than 10 seconds" in warning for warning in report.warnings)


def test_cell_channel_count_change_requires_review():
    report = analyse_telemetry([
        sample(0, cells=(3.60, 3.61)),
        sample(1, cells=(3.59,)),
    ])
    assert report.data_quality == "REVIEW_REQUIRED"
    assert any("channel count changes" in warning for warning in report.warnings)


def test_capacity_ratio_above_120_percent_is_flagged():
    report = analyse_telemetry(
        [sample(0, current=10), sample(360, current=10)],
        rated_capacity_ah=0.5,
    )
    assert report.soh_percent == pytest.approx(200.0)
    assert report.data_quality == "REVIEW_REQUIRED"
    assert any("exceeds 120%" in warning for warning in report.warnings)


def test_report_json_is_valid_and_contains_assumptions():
    import json

    from app.services.vehicle_validation import report_to_json

    report = analyse_telemetry([sample(0), sample(1)])
    payload = json.loads(report_to_json(report))
    assert payload["sample_count"] == 2
    assert "assumptions" in payload


def test_zero_crossing_separates_charge_and_discharge_capacity():
    report = analyse_telemetry([sample(0, current=10), sample(360, current=-10)])
    assert report.discharge_capacity_ah == pytest.approx(0.25)
    assert report.charge_capacity_ah == pytest.approx(0.25)


def test_zero_crossing_separates_charge_and_discharge_energy():
    report = analyse_telemetry([
        sample(0, current=10, voltage=360),
        sample(360, current=-10, voltage=360),
    ])
    assert report.discharge_energy_wh == pytest.approx(90.0)
    assert report.charge_energy_wh == pytest.approx(90.0)


@pytest.mark.parametrize("cells", [(float("nan"), 3.6), (float("inf"), 3.6)])
def test_analysis_rejects_non_finite_cell_voltages(cells):
    with pytest.raises(ValueError, match="non-finite cell voltage"):
        analyse_telemetry([sample(0, cells=cells), sample(1, cells=cells)])


def test_analysis_rejects_non_positive_cell_voltages():
    with pytest.raises(ValueError, match="non-positive cell voltage"):
        analyse_telemetry([
            sample(0, cells=(3.6, 0.0)),
            sample(1, cells=(3.6, 0.0)),
        ])


def test_csv_loader_rejects_duplicate_headers(tmp_path):
    from app.services.vehicle_validation import load_telemetry_csv

    path = tmp_path / "duplicate.csv"
    path.write_text(
        "timestamp_s,pack_voltage_v,pack_current_a,pack_temperature_c,pack_voltage_v\n"
        "0,360,10,24,360\n1,359,10,24,359\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="duplicate column names"):
        load_telemetry_csv(path)


def test_csv_loader_rejects_malformed_cell_channel_name(tmp_path):
    from app.services.vehicle_validation import load_telemetry_csv

    path = tmp_path / "bad_cell_header.csv"
    path.write_text(
        "timestamp_s,pack_voltage_v,pack_current_a,pack_temperature_c,cell_voltage_bad_v\n"
        "0,360,10,24,3.6\n1,359,10,24,3.6\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="Invalid cell-voltage column names"):
        load_telemetry_csv(path)



def test_csv_loader_enforces_file_size_limit(tmp_path):
    from app.services.vehicle_validation import load_telemetry_csv

    path = tmp_path / "large.csv"
    path.write_text(
        "timestamp_s,pack_voltage_v,pack_current_a,pack_temperature_c\n"
        "0,360,10,24\n1,359,10,24\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="maximum file size"):
        load_telemetry_csv(path, max_file_bytes=5)


def test_csv_loader_enforces_sample_count_limit(tmp_path):
    from app.services.vehicle_validation import load_telemetry_csv

    path = tmp_path / "many.csv"
    path.write_text(
        "timestamp_s,pack_voltage_v,pack_current_a,pack_temperature_c\n"
        "0,360,10,24\n1,359,10,24\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="maximum sample count"):
        load_telemetry_csv(path, max_samples=1)
