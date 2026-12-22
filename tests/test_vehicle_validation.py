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
