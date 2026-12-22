import hashlib

import pytest

from app.services.admin_trust import append_trust_event
from app.services.dataset_adapters import load_mapped_csv
from app.services.dataset_licensing import (
    DatasetRightsReview,
    RightsStatus,
    sign_rights_review,
)

TEST_SIGNING_KEY = b"synthetic-test-signing-key-32-bytes-minimum"


def approved_review(path):
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    review = DatasetRightsReview(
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
    return sign_rights_review(review, TEST_SIGNING_KEY)


def mapping():
    return {
        "timestamp_s": "t",
        "pack_voltage_v": "v",
        "pack_current_a": "i",
        "pack_temperature_c": "temp",
    }


def load(path, **kwargs):
    review = kwargs.pop("rights_review", approved_review(path))
    signing_key = kwargs.pop("rights_signing_key", TEST_SIGNING_KEY)
    registry_path = kwargs.pop(
        "rights_registry_db_path", path.parent / "rights-audit.sqlite3"
    )
    if review is not None and signing_key and len(signing_key) >= 32:
        append_trust_event(
            registry_path,
            signing_key,
            event_type="DATASET_RIGHTS_APPROVED",
            actor_id="test-admin",
            payload={"approval_signature": review.approval_signature},
        )
    return load_mapped_csv(
        path,
        dataset_id=kwargs.pop("dataset_id", "test"),
        columns=kwargs.pop("columns", mapping()),
        rights_review=review,
        rights_signing_key=signing_key,
        rights_registry_db_path=registry_path,
        **kwargs,
    )


def test_mapped_csv_normalizes_columns_and_current_sign(tmp_path):
    path = tmp_path / "source.csv"
    path.write_text(
        "time,voltage,current,temp,c1,c2\n"
        "10,360,-5,24,3.60,3.61\n"
        "11,359,-6,25,3.59,3.60\n",
        encoding="utf-8",
    )
    adapted = load(
        path,
        dataset_id="test-hybrid",
        columns={
            "timestamp_s": "time",
            "pack_voltage_v": "voltage",
            "pack_current_a": "current",
            "pack_temperature_c": "temp",
        },
        cell_voltage_columns=("c1", "c2"),
        current_sign=-1.0,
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
    adapted = load(
        path,
        dataset_id="scaled",
        scales={
            "pack_voltage_v": 0.001,
            "pack_current_a": 0.001,
            "pack_temperature_c": 0.1,
        },
    )
    assert adapted.samples[0].pack_voltage_v == 360
    assert adapted.samples[0].pack_current_a == 10
    assert adapted.samples[0].pack_temperature_c == 25


def test_mapped_csv_rejects_missing_source_column(tmp_path):
    path = tmp_path / "source.csv"
    path.write_text("t,v\n0,360\n1,359\n", encoding="utf-8")
    with pytest.raises(ValueError, match="Source columns not found"):
        load(path)


def test_mapped_csv_rejects_non_monotonic_timestamps(tmp_path):
    path = tmp_path / "source.csv"
    path.write_text("t,v,i,temp\n0,360,1,25\n0,359,1,25\n", encoding="utf-8")
    with pytest.raises(ValueError, match="strictly increasing"):
        load(path)


def test_mapped_csv_rejects_unsupported_current_sign(tmp_path):
    path = tmp_path / "source.csv"
    path.write_text("t,v,i,temp\n0,360,1,25\n1,359,1,25\n", encoding="utf-8")
    with pytest.raises(ValueError, match="current_sign"):
        load(path, current_sign=0)


def test_commercial_adapter_denies_missing_rights_review(tmp_path):
    path = tmp_path / "source.csv"
    path.write_text("t,v,i,temp\n0,360,1,25\n1,359,1,25\n", encoding="utf-8")
    with pytest.raises(PermissionError, match="No dataset rights review"):
        load_mapped_csv(
            path,
            dataset_id="unapproved",
            columns=mapping(),
            rights_signing_key=TEST_SIGNING_KEY,
        )


def test_commercial_adapter_denies_missing_signing_key(tmp_path):
    path = tmp_path / "source.csv"
    path.write_text("t,v,i,temp\n0,360,1,25\n1,359,1,25\n", encoding="utf-8")
    with pytest.raises(PermissionError, match="signing key is unavailable"):
        load(path, rights_signing_key=None)


def test_commercial_adapter_denies_hash_mismatch(tmp_path):
    path = tmp_path / "source.csv"
    path.write_text("t,v,i,temp\n0,360,1,25\n1,359,1,25\n", encoding="utf-8")
    review = approved_review(path)
    path.write_text(path.read_text() + "2,358,1,25\n", encoding="utf-8")
    with pytest.raises(PermissionError, match="SHA-256"):
        load(path, rights_review=review)


def test_commercial_adapter_denies_research_only_status(tmp_path):
    path = tmp_path / "source.csv"
    path.write_text("t,v,i,temp\n0,360,1,25\n1,359,1,25\n", encoding="utf-8")
    review = approved_review(path)
    review = sign_rights_review(
        DatasetRightsReview(**{**review.__dict__, "status": RightsStatus.RESEARCH_ONLY}),
        TEST_SIGNING_KEY,
    )
    with pytest.raises(PermissionError, match="not approved"):
        load(path, rights_review=review)


def test_commercial_adapter_denies_noncommercial_licence(tmp_path):
    path = tmp_path / "source.csv"
    path.write_text("t,v,i,temp\n0,360,1,25\n1,359,1,25\n", encoding="utf-8")
    review = approved_review(path)
    review = sign_rights_review(
        DatasetRightsReview(
            **{
                **review.__dict__,
                "licence_id": "CC-BY-NC-4.0",
                "approval_signature": "",
            }
        ),
        TEST_SIGNING_KEY,
    )
    with pytest.raises(PermissionError, match="written commercial permission"):
        load(path, rights_review=review)


def test_commercial_adapter_denies_unrecognized_status(tmp_path):
    path = tmp_path / "source.csv"
    path.write_text("t,v,i,temp\n0,360,1,25\n1,359,1,25\n", encoding="utf-8")
    review = approved_review(path)
    review = DatasetRightsReview(**{**review.__dict__, "status": "COMMERCIAL_APPROVED"})
    with pytest.raises(PermissionError, match="recognized RightsStatus"):
        load(path, rights_review=review)


def test_commercial_adapter_denies_malformed_hash(tmp_path):
    path = tmp_path / "source.csv"
    path.write_text("t,v,i,temp\n0,360,1,25\n1,359,1,25\n", encoding="utf-8")
    review = approved_review(path)
    review = sign_rights_review(
        DatasetRightsReview(
            **{
                **review.__dict__,
                "source_sha256": "not-a-hash",
                "approval_signature": "",
            }
        ),
        TEST_SIGNING_KEY,
    )
    with pytest.raises(PermissionError, match="valid SHA-256"):
        load(path, rights_review=review)


def test_commercial_adapter_denies_tampered_approval_record(tmp_path):
    path = tmp_path / "source.csv"
    path.write_text("t,v,i,temp\n0,360,1,25\n1,359,1,25\n", encoding="utf-8")
    review = approved_review(path)
    altered = DatasetRightsReview(**{**review.__dict__, "commercial_purpose": "Changed"})
    with pytest.raises(PermissionError, match="signature is invalid"):
        load(path, rights_review=altered)


def test_commercial_adapter_denies_short_signing_key(tmp_path):
    path = tmp_path / "source.csv"
    path.write_text("t,v,i,temp\n0,360,1,25\n1,359,1,25\n", encoding="utf-8")
    with pytest.raises(PermissionError, match="signing key is unavailable"):
        load(path, rights_signing_key=b"short")



def test_mapped_csv_enforces_file_size_limit(tmp_path):
    path = tmp_path / "large.csv"
    path.write_text("t,v,i,temp\n0,360,1,25\n1,359,1,25\n", encoding="utf-8")
    with pytest.raises(ValueError, match="maximum file size"):
        load(path, max_file_bytes=5)


def test_mapped_csv_enforces_sample_count_limit(tmp_path):
    path = tmp_path / "many.csv"
    path.write_text("t,v,i,temp\n0,360,1,25\n1,359,1,25\n", encoding="utf-8")
    with pytest.raises(ValueError, match="maximum sample count"):
        load(path, max_samples=1)



def test_commercial_adapter_requires_trusted_registry(tmp_path):
    path = tmp_path / "source.csv"
    path.write_text("t,v,i,temp\\n0,360,1,25\\n1,359,1,25\\n", encoding="utf-8")
    review = approved_review(path)
    with pytest.raises(PermissionError, match="Trusted approval registry is required"):
        load_mapped_csv(
            path,
            dataset_id="no-registry",
            columns=mapping(),
            rights_review=review,
            rights_signing_key=TEST_SIGNING_KEY,
        )


def test_commercial_adapter_denies_revoked_approval(tmp_path):
    path = tmp_path / "source.csv"
    path.write_text("t,v,i,temp\\n0,360,1,25\\n1,359,1,25\\n", encoding="utf-8")
    review = approved_review(path)
    registry = tmp_path / "rights-audit.sqlite3"
    append_trust_event(
        registry,
        TEST_SIGNING_KEY,
        event_type="DATASET_RIGHTS_APPROVED",
        actor_id="test-admin",
        payload={"approval_signature": review.approval_signature},
    )
    append_trust_event(
        registry,
        TEST_SIGNING_KEY,
        event_type="DATASET_RIGHTS_REVOKED",
        actor_id="test-admin",
        payload={
            "approval_signature": review.approval_signature,
            "reason": "Test revocation",
        },
    )
    with pytest.raises(PermissionError, match="absent or revoked"):
        load_mapped_csv(
            path,
            dataset_id="revoked",
            columns=mapping(),
            rights_review=review,
            rights_signing_key=TEST_SIGNING_KEY,
            rights_registry_db_path=registry,
        )
