"""Fail-closed commercial rights checks for external AXIS datasets.

Approval signatures must be created by a trusted administrative process. Keep
the HMAC key in a secret manager; never commit it or expose it to clients.
This is an operational control, not a legal opinion or guarantee.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from dataclasses import asdict, dataclass, replace
from enum import Enum
from pathlib import Path


class RightsStatus(str, Enum):
    COMMERCIAL_APPROVED = "COMMERCIAL_APPROVED"
    RESEARCH_ONLY = "RESEARCH_ONLY"
    PERMISSION_PENDING = "PERMISSION_PENDING"
    REJECTED = "REJECTED"


COMMERCIAL_LICENCES = {"CC-BY-4.0", "CC0-1.0"}
MIN_SIGNING_KEY_BYTES = 32


@dataclass(frozen=True)
class DatasetRightsReview:
    status: RightsStatus
    dataset_title: str
    source_url: str
    dataset_version: str
    file_names: tuple[str, ...]
    licence_id: str
    licence_url: str
    attribution_text: str
    source_sha256: str
    third_party_rights_checked: bool
    privacy_and_database_rights_checked: bool
    commercial_purpose: str
    reviewer: str
    reviewed_at: str
    permission_reference: str = ""
    legal_review_completed: bool = False
    approval_signature: str = ""


class CommercialUseDenied(PermissionError):
    """Raised when a dataset lacks a complete commercial-use approval record."""


def sha256_file(path: str | Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _canonical_review(review: DatasetRightsReview) -> bytes:
    payload = asdict(review)
    payload.pop("approval_signature", None)
    payload["status"] = review.status.value if isinstance(review.status, RightsStatus) else review.status
    payload["file_names"] = sorted(review.file_names)
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def sign_rights_review(review: DatasetRightsReview, signing_key: bytes) -> DatasetRightsReview:
    """Sign an approved review in a trusted backend/admin workflow."""
    if len(signing_key) < MIN_SIGNING_KEY_BYTES:
        raise ValueError("Rights signing key must contain at least 32 bytes")
    signature = hmac.new(signing_key, _canonical_review(review), hashlib.sha256).hexdigest()
    return replace(review, approval_signature=signature)


def assert_commercial_use_allowed(
    source: str | Path,
    review: DatasetRightsReview | None,
    signing_key: bytes | None,
) -> None:
    """Raise unless the exact source file has a complete, signed approval record."""
    if review is None:
        raise CommercialUseDenied("No dataset rights review supplied; commercial use denied")
    if signing_key is None or len(signing_key) < MIN_SIGNING_KEY_BYTES:
        raise CommercialUseDenied("Trusted rights-signing key is unavailable")
    if not isinstance(review.status, RightsStatus):
        raise CommercialUseDenied("Rights status must use a recognized RightsStatus value")
    if review.status is not RightsStatus.COMMERCIAL_APPROVED:
        raise CommercialUseDenied(
            f"Dataset status {review.status.value} is not approved for commercial use"
        )

    required = {
        "dataset_title": review.dataset_title,
        "source_url": review.source_url,
        "dataset_version": review.dataset_version,
        "file_names": review.file_names,
        "licence_id": review.licence_id,
        "licence_url": review.licence_url,
        "commercial_purpose": review.commercial_purpose,
        "reviewer": review.reviewer,
        "reviewed_at": review.reviewed_at,
    }
    missing = [name for name, value in required.items() if not value]
    if missing:
        raise CommercialUseDenied("Incomplete rights review; missing: " + ", ".join(missing))

    if (
        review.licence_id not in COMMERCIAL_LICENCES
        and not (review.permission_reference and review.legal_review_completed)
    ):
        raise CommercialUseDenied(
            "Licence is not on the commercial allow-list; reviewed written "
            "commercial permission is required"
        )
    if review.licence_id == "CC-BY-4.0" and not review.attribution_text.strip():
        raise CommercialUseDenied("CC-BY-4.0 use requires recorded attribution text")
    if not review.third_party_rights_checked:
        raise CommercialUseDenied("Third-party rights review is not confirmed")
    if not review.privacy_and_database_rights_checked:
        raise CommercialUseDenied("Privacy/database rights review is not confirmed")
    if not re.fullmatch(r"[0-9a-fA-F]{64}", review.source_sha256):
        raise CommercialUseDenied("Rights review must contain a valid SHA-256 digest")
    if not re.fullmatch(r"[0-9a-fA-F]{64}", review.approval_signature):
        raise CommercialUseDenied("Rights approval signature is missing or malformed")

    expected = hmac.new(signing_key, _canonical_review(review), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, review.approval_signature):
        raise CommercialUseDenied("Rights approval signature is invalid or has been altered")

    path = Path(source)
    if path.name not in review.file_names:
        raise CommercialUseDenied("Source filename is not covered by the rights review")
    if sha256_file(path).lower() != review.source_sha256.lower():
        raise CommercialUseDenied("Source SHA-256 does not match the approved review")
