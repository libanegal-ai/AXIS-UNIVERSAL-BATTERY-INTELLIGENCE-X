import hashlib

import pytest

from app.services.dataset_adapters import load_mapped_csv
from app.services.dataset_licensing import DatasetRightsReview, RightsStatus


def approved_review(path):
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    return DatasetRightsReview(
        status=RightsStatus.COMMERCIAL_APPROVED,
        dataset_title="Synthetic test fixture",
        source_url="https://example.invalid/test-fixture",
        dataset_version="test-v1",
        file_names=(path.name,),
        licence_id="CC-BY-4.0",
        licence_url="https://creativecommons.org/licenses/by/4.0/",
        attribution_text="Synthetic test fixture attribution",
        source_sha256=digest,
        third_party_rights_checked=True,
        privacy_and_database_rights_checked=True,
        commercial_purpose="Automated unit testing only",
        reviewer="AXIS test suite",
        reviewed_at="2026-12-22",
    )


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
        path,
        dataset_id="test-hybrid",
        columns={
            **mapping(),
            "timestamp_s": "time",
            "pack_voltage_v": "voltage",
            "pack_current_a": "current",
            "pack_temperature_c": "temp",
        },
        cell_voltage_columns=("c1", "c2"),
        current_sign=-1.0,
        rights_review=approved_review(path),
    )
    assert adapted.samples[0].timestamp_s == 10
    assert adapted.samples[0].pack_current_a == 5
    assert adapted.samples[0].cell_voltages_v == (3.6, 3.61)


def test_mapped_csv_applies_unit_scales(tmp_path):
    path = tmp_path / "source.csv"
    path.write_text(
        "t,v,i,temp\n0,360000,10000,250\n1,359000,10000,260\n",
        encoding="utf-8",
    )
    adapted = load_mapped_csv(
        path,
        dataset_id="scaled",
        columns=mapping(),
        scales={
            "pack_voltage_v": 0.001,
            "pack_current_a": 0.001,
            "pack_temperature_c": 0.1,
        },
        rights_review=approved_review(path),
    )
    assert adapted.samples[0].pack_voltage_v == 360
    assert adapted.samples[0].pack_current_a == 10
    assert adapted.samples[0].pack_temperature_c == 25


def test_mapped_csv_rejects_missing_source_column(tmp_path):
    path = tmp_path / "source.csv"
    path.write_text("t,v\n0,360\n1,359\n", encoding="utf-8")
    with pytest.raises(ValueError, match="Source columns not found"):
        load_mapped_csv(
            path,
            dataset_id="bad",
            columns=mapping(),
            rights_review=approved_review(path),
        )


def test_mapped_csv_rejects_non_monotonic_timestamps(tmp_path):
    path = tmp_path / "source.csv"
    path.write_text(
        "t,v,i,temp\n0,360,1,25\n0,359,1,25\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="strictly increasing"):
        load_mapped_csv(
            path,
            dataset_id="bad-time",
            columns=mapping(),
            rights_review=approved_review(path),
        )


def test_mapped_csv_rejects_unsupported_current_sign(tmp_path):
    path = tmp_path / "source.csv"
    path.write_text(
        "t,v,i,temp\n0,360,1,25\n1,359,1,25\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="current_sign"):
        load_mapped_csv(
            path,
            dataset_id="bad-sign",
            columns=mapping(),
            current_sign=0,
            rights_review=approved_review(path),
        )


def test_commercial_adapter_denies_missing_rights_review(tmp_path):
    path = tmp_path / "source.csv"
    path.write_text(
        "t,v,i,temp\n0,360,1,25\n1,359,1,25\n",
        encoding="utf-8",
    )
    with pytest.raises(PermissionError, match="No dataset rights review"):
        load_mapped_csv(path, dataset_id="unapproved", columns=mapping())


def test_commercial_adapter_denies_hash_mismatch(tmp_path):
    path = tmp_path / "source.csv"
    path.write_text(
        "t,v,i,temp\n0,360,1,25\n1,359,1,25\n",
        encoding="utf-8",
    )
    review = approved_review(path)
    path.write_text(path.read_text() + "2,358,1,25\n", encoding="utf-8")
    with pytest.raises(PermissionError, match="SHA-256"):
        load_mapped_csv(
            path,
            dataset_id="tampered",
            columns=mapping(),
            rights_review=review,
        )


def test_commercial_adapter_denies_research_only_status(tmp_path):
    path = tmp_path / "source.csv"
    path.write_text(
        "t,v,i,temp\n0,360,1,25\n1,359,1,25\n",
        encoding="utf-8",
    )
    review = approved_review(path)
    review = DatasetRightsReview(
        **{**review.__dict__, "status": RightsStatus.RESEARCH_ONLY}
    )
    with pytest.raises(PermissionError, match="not approved"):
        load_mapped_csv(
            path,
            dataset_id="research-only",
            columns=mapping(),
            rights_review=review,
        )


def test_commercial_adapter_denies_noncommercial_licence(tmp_path):
    path = tmp_path / "source.csv"
    path.write_text(
        "t,v,i,temp\n0,360,1,25\n1,359,1,25\n",
        encoding="utf-8",
    )
    review = approved_review(path)
    review = DatasetRightsReview(**{**review.__dict__, "licence_id": "CC-BY-NC-4.0"})
    with pytest.raises(PermissionError, match="written commercial permission"):
        load_mapped_csv(
            path,
            dataset_id="nc-dataset",
            columns=mapping(),
            rights_review=review,
        )


def test_commercial_adapter_denies_unrecognized_status(tmp_path):
    path = tmp_path / "source.csv"
    path.write_text(
        "t,v,i,temp\n0,360,1,25\n1,359,1,25\n",
        encoding="utf-8",
    )
    review = approved_review(path)
    review = DatasetRightsReview(**{**review.__dict__, "status": "COMMERCIAL_APPROVED"})
    with pytest.raises(PermissionError, match="recognized RightsStatus"):
        load_mapped_csv(
            path,
            dataset_id="invalid-status",
            columns=mapping(),
            rights_review=review,
        )


def test_commercial_adapter_denies_malformed_hash(tmp_path):
    path = tmp_path / "source.csv"
    path.write_text(
        "t,v,i,temp\n0,360,1,25\n1,359,1,25\n",
        encoding="utf-8",
    )
    review = approved_review(path)
    review = DatasetRightsReview(**{**review.__dict__, "source_sha256": "not-a-hash"})
    with pytest.raises(PermissionError, match="valid SHA-256"):
        load_mapped_csv(
            path,
            dataset_id="bad-hash",
            columns=mapping(),
            rights_review=review,
        )
