# ruff: noqa: I001
from dataclasses import replace

import pytest

from app.services.admin_trust import (
    AdminTrustError,
    append_trust_event,
    issue_dataset_approval,
    revoke_dataset_approval,
    verify_trust_chain,
)
from app.services.dataset_licensing import DatasetRightsReview, RightsStatus


# Synthetic-only key; never use this value outside tests.
KEY = b"test-only-secret-key-material-32bytes!!"


def review():
    return DatasetRightsReview(
        status=RightsStatus.COMMERCIAL_APPROVED,
        dataset_title="Synthetic test fixture",
        source_url="https://example.invalid/dataset",
        dataset_version="test-v1",
        file_names=("synthetic.csv",),
        licence_id="CC0-1.0",
        licence_url="https://creativecommons.org/publicdomain/zero/1.0/",
        attribution_text="",
        source_sha256="a" * 64,
        third_party_rights_checked=True,
        privacy_and_database_rights_checked=True,
        commercial_purpose="Automated test only",
        reviewer="trusted-admin",
        reviewed_at="2026-12-22T00:00:00Z",
        legal_review_completed=True,
    )


def test_signed_approval_is_audited_and_chain_verifies(tmp_path):
    db = tmp_path / "trust.sqlite3"
    signed = issue_dataset_approval(
        db, KEY, actor_id="admin:test", review=review()
    )
    assert signed.approval_signature
    result = verify_trust_chain(db, KEY)
    assert result["valid"] is True
    assert result["checked_events"] == 1


def test_non_approved_review_cannot_be_signed(tmp_path):
    pending = replace(review(), status=RightsStatus.PERMISSION_PENDING)
    with pytest.raises(AdminTrustError):
        issue_dataset_approval(tmp_path / "trust.sqlite3", KEY, actor_id="admin:test", review=pending)



def test_approval_requires_complete_rights_evidence(tmp_path):
    incomplete = replace(review(), third_party_rights_checked=False)
    with pytest.raises(AdminTrustError, match="Third-party"):
        issue_dataset_approval(
            tmp_path / "trust.sqlite3", KEY, actor_id="user-123", review=incomplete
        )


def test_approval_requires_permission_for_non_allowlisted_licence(tmp_path):
    restricted = replace(
        review(), licence_id="CC-BY-NC-4.0", legal_review_completed=True,
        permission_reference="",
    )
    with pytest.raises(AdminTrustError, match="Written commercial permission"):
        issue_dataset_approval(
            tmp_path / "trust.sqlite3", KEY, actor_id="user-123", review=restricted
        )


def test_cc_by_approval_requires_attribution(tmp_path):
    cc_by = replace(review(), licence_id="CC-BY-4.0", attribution_text="")
    with pytest.raises(AdminTrustError, match="attribution"):
        issue_dataset_approval(
            tmp_path / "trust.sqlite3", KEY, actor_id="user-123", review=cc_by
        )


def test_revocation_is_a_new_audit_event(tmp_path):
    db = tmp_path / "trust.sqlite3"
    signed = issue_dataset_approval(db, KEY, actor_id="admin:test", review=review())
    revoke_dataset_approval(
        db, KEY, actor_id="admin:test",
        approval_signature=signed.approval_signature, reason="Rights evidence withdrawn",
    )
    assert verify_trust_chain(db, KEY)["checked_events"] == 2


def test_audit_chain_detects_tampering(tmp_path):
    db = tmp_path / "trust.sqlite3"
    append_trust_event(db, KEY, event_type="TEST", actor_id="admin:test", payload={"x": 1})
    import sqlite3
    connection = sqlite3.connect(db)
    connection.execute("DROP TRIGGER trust_events_no_update")
    connection.execute("UPDATE trust_events SET payload_json='{}' WHERE sequence=1")
    connection.commit()
    connection.close()
    result = verify_trust_chain(db, KEY)
    assert result["valid"] is False
