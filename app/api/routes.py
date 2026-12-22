"""Versioned API routes for the AXIS technical pilot."""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated
from urllib.parse import quote, urlsplit

from fastapi import (
    APIRouter,
    Depends,
    File,
    Form,
    Header,
    HTTPException,
    Request,
    UploadFile,
    status,
)
from pydantic import BaseModel, Field

from app.config import settings
from app.services.admin_trust import (
    AdminTrustError,
    issue_dataset_approval,
    revoke_dataset_approval,
    verify_trust_chain,
)
from app.services.dataset_licensing import DatasetRightsReview, RightsStatus
from app.services.identity import (
    IdentityError,
    accept_invitation,
    has_platform_role,
    invite_member,
    list_audit_events,
    list_members,
    register_company,
    revoke_member,
)
from app.services.identity import authenticate as authenticate_user
from app.services.identity import login as login_user
from app.services.rate_limiting import (
    enforce_account_action_rate_limit,
    enforce_login_rate_limit,
    enforce_mfa_rate_limit,
)
from app.services.vehicle_validation import (
    analyse_telemetry,
    load_telemetry_csv,
    report_to_json,
)

router = APIRouter(prefix="/api/v1", tags=["AXIS API"])
logger = logging.getLogger(__name__)
MAX_UPLOAD_BYTES = 10 * 1024 * 1024
MAX_UPLOAD_SAMPLES = 100_000


async def require_api_key(x_axis_api_key: str | None = Header(default=None)) -> None:
    """Require a configured server-side API key; never allow an open default."""
    configured_key = settings.API_KEY
    if not configured_key:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="API authentication is not configured",
        )
    if not x_axis_api_key or not hmac.compare_digest(x_axis_api_key, configured_key):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing API key",
            headers={"WWW-Authenticate": "ApiKey"},
        )


async def require_admin(authorization: str | None = Header(default=None)) -> str:
    """Require a centrally provisioned dataset-rights reviewer identity."""
    principal = _identity_principal(authorization)
    if not has_platform_role(
        settings.AXIS_IDENTITY_DB_PATH, principal.user_id, "dataset_rights_reviewer"
    ) and not has_platform_role(
        settings.AXIS_IDENTITY_DB_PATH, principal.user_id, "platform_security_admin"
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="A centrally assigned dataset-rights reviewer privilege is required",
        )
    if not settings.AXIS_RIGHTS_SIGNING_KEY:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Rights signing key is not configured",
        )
    return principal.user_id


def _rights_key() -> bytes:
    key = settings.AXIS_RIGHTS_SIGNING_KEY
    if not key or len(key.encode()) < 32:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Rights signing key must contain at least 32 bytes",
        )
    return key.encode()


class DatasetRightsReviewRequest(BaseModel):
    status: RightsStatus
    dataset_title: str = Field(min_length=1, max_length=300)
    source_url: str = Field(min_length=1, max_length=2048)
    dataset_version: str = Field(min_length=1, max_length=100)
    file_names: list[str] = Field(min_length=1, max_length=100)
    licence_id: str = Field(min_length=1, max_length=100)
    licence_url: str = Field(min_length=1, max_length=2048)
    attribution_text: str = Field(default="", max_length=5000)
    source_sha256: str = Field(pattern=r"^[0-9a-fA-F]{64}$")
    third_party_rights_checked: bool
    privacy_and_database_rights_checked: bool
    commercial_purpose: str = Field(min_length=1, max_length=1000)
    permission_reference: str = Field(default="", max_length=2048)
    legal_review_completed: bool = False


class DatasetRightsRevocationRequest(BaseModel):
    approval_signature: str = Field(pattern=r"^[0-9a-fA-F]{64}$")
    reason: str = Field(min_length=5, max_length=2000)


@router.get("/")
async def api_root():
    return {
        "name": "AXIS UNIVERSAL BATTERY INTELLIGENCE X",
        "version": "0.1.0",
        "status": "engineering_pilot",
    }


@router.get("/batteries")
async def list_batteries():
    return {
        "total": 0,
        "batteries": [],
        "message": "Battery registry is not implemented",
    }


@router.get("/engines")
async def list_ai_engines():
    return {
        "total_proposed": 30,
        "engines": [],
        "status": "planned",
    }


@router.get("/agents")
async def list_ai_agents():
    return {
        "total_proposed": 16,
        "agents": [],
        "status": "planned",
    }


@router.post("/telemetry/analyse", dependencies=[Depends(require_api_key)])
async def analyse_uploaded_telemetry(
    file: Annotated[UploadFile, File()],
    rated_capacity_ah: Annotated[float | None, Form()] = None,
):
    """Analyse a bounded user-supplied CSV export; no file is retained."""
    filename = Path(file.filename or "").name
    if not filename.lower().endswith(".csv"):
        await file.close()
        raise HTTPException(
            status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
            detail="Only CSV telemetry uploads are supported",
        )

    try:
        content = await file.read(MAX_UPLOAD_BYTES + 1)
        if len(content) > MAX_UPLOAD_BYTES:
            raise HTTPException(
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                detail="Upload exceeds the 10 MiB pilot API limit",
            )
        with tempfile.NamedTemporaryFile(suffix=".csv") as temporary:
            temporary.write(content)
            temporary.flush()
            samples = load_telemetry_csv(
                temporary.name,
                max_file_bytes=MAX_UPLOAD_BYTES,
                max_samples=MAX_UPLOAD_SAMPLES,
            )
        report = analyse_telemetry(samples, rated_capacity_ah=rated_capacity_ah)
        return {
            "report": json.loads(report_to_json(report)),
            "notice": (
                "Informational analysis of the supplied export only. "
                "Not an OEM diagnosis, certified SOH result, safety assessment, "
                "or replacement for BMS/manufacturer protections."
            ),
            "retention": "Uploaded file is processed temporarily and not retained by this endpoint.",
        }
    except HTTPException:
        raise
    except (ValueError, OSError) as exc:
        raise HTTPException(
            status_code=422,
            detail=str(exc),
        ) from exc
    finally:
        await file.close()


@router.post("/admin/dataset-reviews")
async def create_dataset_rights_review(
    payload: DatasetRightsReviewRequest,
    actor_id: Annotated[str, Depends(require_admin)],
):
    """Record an authenticated admin attestation and return its signed review."""
    if len(payload.file_names) != len(set(payload.file_names)):
        raise HTTPException(status_code=422, detail="Duplicate filenames are not allowed")
    review = DatasetRightsReview(
        status=payload.status,
        dataset_title=payload.dataset_title,
        source_url=payload.source_url,
        dataset_version=payload.dataset_version,
        file_names=tuple(payload.file_names),
        licence_id=payload.licence_id,
        licence_url=payload.licence_url,
        attribution_text=payload.attribution_text,
        source_sha256=payload.source_sha256.lower(),
        third_party_rights_checked=payload.third_party_rights_checked,
        privacy_and_database_rights_checked=payload.privacy_and_database_rights_checked,
        commercial_purpose=payload.commercial_purpose,
        reviewer=actor_id,
        reviewed_at=datetime.now(UTC).isoformat(),
        permission_reference=payload.permission_reference,
        legal_review_completed=payload.legal_review_completed,
    )
    try:
        signed = issue_dataset_approval(
            settings.AXIS_ADMIN_DB_PATH, _rights_key(), actor_id=actor_id, review=review
        )
    except AdminTrustError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return {
        "review": {
            **signed.__dict__,
            "status": signed.status.value,
            "file_names": list(signed.file_names),
        },
        "notice": (
            "Administrative attestation recorded. This endpoint does not decide "
            "whether the source licence or other rights legally permit commercial use."
        ),
    }


@router.post("/admin/dataset-reviews/revoke")
async def revoke_dataset_rights_review(
    payload: DatasetRightsRevocationRequest,
    actor_id: Annotated[str, Depends(require_admin)],
):
    try:
        event = revoke_dataset_approval(
            settings.AXIS_ADMIN_DB_PATH,
            _rights_key(),
            actor_id=actor_id,
            approval_signature=payload.approval_signature,
            reason=payload.reason,
        )
    except AdminTrustError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return {"revocation_event": event, "notice": "Revocation event recorded; historical audit entries remain intact."}


@router.get("/admin/audit/verify")
async def verify_admin_audit_chain(actor_id: Annotated[str, Depends(require_admin)]):
    del actor_id  # Authentication is required; verification is read-only.
    try:
        result = verify_trust_chain(settings.AXIS_ADMIN_DB_PATH, _rights_key())
    except AdminTrustError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    return result


# Multi-tenant identity and company membership endpoints.
class CompanyRegistrationRequest(BaseModel):
    company_name: str = Field(min_length=1, max_length=200)
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=12, max_length=256)


class LoginRequest(BaseModel):
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=1, max_length=256)
    tenant_id: str | None = None
    mfa_code: str | None = Field(default=None, min_length=6, max_length=32)


class InvitationAcceptRequest(BaseModel):
    invitation_token: str = Field(min_length=20, max_length=200)
    password: str = Field(min_length=12, max_length=256)


class InvitationCreateRequest(BaseModel):
    email: str = Field(min_length=3, max_length=254)
    role: str


class AccountEmailRequest(BaseModel):
    email: str = Field(min_length=3, max_length=254)


class AccountTokenRequest(BaseModel):
    token: str = Field(min_length=20, max_length=256)


class PasswordResetRequest(AccountTokenRequest):
    new_password: str = Field(min_length=12, max_length=256)


def _account_email_base_url() -> str:
    value = settings.AXIS_PUBLIC_APP_URL
    if not value or "\r" in value or "\n" in value:
        raise HTTPException(status_code=503, detail="Account email workflows are not configured")
    parsed = urlsplit(value)
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username
        or parsed.password
        or parsed.path not in {"", "/"}
        or parsed.query
        or parsed.fragment
    ):
        raise HTTPException(status_code=503, detail="Account email workflows are not configured")
    if not settings.AXIS_EMAIL_SMTP_HOST or not settings.AXIS_EMAIL_FROM:
        raise HTTPException(status_code=503, detail="Account email workflows are not configured")
    if settings.AXIS_EMAIL_USE_SSL == settings.AXIS_EMAIL_USE_STARTTLS:
        raise HTTPException(status_code=503, detail="Account email workflows are not configured")
    if bool(settings.AXIS_EMAIL_SMTP_USERNAME) != bool(settings.AXIS_EMAIL_SMTP_PASSWORD):
        raise HTTPException(status_code=503, detail="Account email workflows are not configured")
    return value.rstrip("/")


def _send_account_action_email(email: str, token: str, *, purpose: str) -> None:
    from app.services.email_delivery import EmailDeliveryError, send_email

    base_url = _account_email_base_url()
    if purpose == "email_verification":
        link = f"{base_url}/verify-email?token={quote(token, safe='')}"
        subject = "Verify your AXIS account email"
        action = "verify your email address"
    else:
        link = f"{base_url}/reset-password?token={quote(token, safe='')}"
        subject = "Reset your AXIS account password"
        action = "reset your AXIS account password"
    text_body = (
        f"Use this secure link to {action}:\n{link}\n\n"
        "This link expires in 30 minutes and can be used once. "
        "If you did not request this message, you can ignore it."
    )
    html_body = (
        f'<p>Use this secure link to {action}:</p>'
        f'<p><a href="{link}">Continue to AXIS</a></p>'
        "<p>This link expires in 30 minutes and can be used once. "
        "If you did not request this message, you can ignore it.</p>"
    )
    try:
        send_email(
            settings,
            recipient=email,
            subject=subject,
            text_body=text_body,
            html_body=html_body,
        )
    except EmailDeliveryError:
        # Provider/configuration failures must not reveal account existence.
        # Never log the address, token, or message body.
        logger.warning("AXIS account action email submission failed")


@router.post("/identity/email-verification/request", status_code=202)
async def identity_request_email_verification(payload: AccountEmailRequest, request: Request):
    await enforce_account_action_rate_limit(request, payload.email, "verification_request")
    _account_email_base_url()
    from app.services.account_tokens import issue_action_token

    try:
        token = issue_action_token(
            settings.AXIS_IDENTITY_DB_PATH, payload.email, "email_verification"
        )
    except IdentityError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    if token:
        _send_account_action_email(payload.email.strip().lower(), token, purpose="email_verification")
    return {"message": "If the account is eligible, an email with next steps will be sent."}


@router.post("/identity/email-verification/confirm")
async def identity_confirm_email_verification(payload: AccountTokenRequest, request: Request):
    await enforce_account_action_rate_limit(
        request, hashlib.sha256(payload.token.encode()).hexdigest(), "verification_consume"
    )
    from app.services.account_tokens import verify_email

    if not verify_email(settings.AXIS_IDENTITY_DB_PATH, payload.token):
        raise HTTPException(status_code=400, detail="The account action link is invalid or expired")
    return {"email_verified": True, "message": "Email address verified."}


@router.post("/identity/password-reset/request", status_code=202)
async def identity_request_password_reset(payload: AccountEmailRequest, request: Request):
    await enforce_account_action_rate_limit(request, payload.email, "recovery_request")
    _account_email_base_url()
    from app.services.account_tokens import issue_action_token

    try:
        token = issue_action_token(
            settings.AXIS_IDENTITY_DB_PATH, payload.email, "password_reset"
        )
    except IdentityError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    if token:
        _send_account_action_email(payload.email.strip().lower(), token, purpose="password_reset")
    return {"message": "If the account is eligible, an email with next steps will be sent."}


@router.post("/identity/password-reset/confirm")
async def identity_confirm_password_reset(payload: PasswordResetRequest, request: Request):
    await enforce_account_action_rate_limit(
        request, hashlib.sha256(payload.token.encode()).hexdigest(), "recovery_consume"
    )
    from app.services.account_tokens import reset_password

    try:
        changed = reset_password(
            settings.AXIS_IDENTITY_DB_PATH, payload.token, payload.new_password
        )
    except IdentityError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    if not changed:
        raise HTTPException(status_code=400, detail="The account action link is invalid or expired")
    return {"password_reset": True, "sessions_revoked": True}


def _identity_principal(authorization: str | None):
    scheme, _, token = (authorization or "").partition(" ")
    if scheme.lower() != "bearer" or not token:
        raise HTTPException(status_code=401, detail="Bearer session required")
    try:
        return authenticate_user(
            settings.AXIS_IDENTITY_DB_PATH, token,
            require_verified_email=settings.AXIS_REQUIRE_VERIFIED_EMAIL,
        )
    except IdentityError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc


@router.post("/identity/register-company", status_code=201)
async def identity_register_company(payload: CompanyRegistrationRequest):
    try:
        if settings.AXIS_REQUIRE_VERIFIED_EMAIL:
            _account_email_base_url()
        result = register_company(
            settings.AXIS_IDENTITY_DB_PATH,
            payload.company_name,
            payload.email,
            payload.password,
        )
        if settings.AXIS_REQUIRE_VERIFIED_EMAIL:
            from app.services.account_tokens import issue_action_token

            token = issue_action_token(
                settings.AXIS_IDENTITY_DB_PATH, payload.email, "email_verification"
            )
            if token:
                _send_account_action_email(
                    payload.email.strip().lower(), token, purpose="email_verification"
                )
            return {
                key: value for key, value in result.items() if key != "access_token"
            } | {"email_verification_required": True}
        return result
    except IdentityError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.post("/identity/login")
async def identity_login(payload: LoginRequest, request: Request):
    await enforce_login_rate_limit(request, payload.email)
    try:
        return login_user(
            settings.AXIS_IDENTITY_DB_PATH, payload.email, payload.password,
            payload.tenant_id, payload.mfa_code,
            require_verified_email=settings.AXIS_REQUIRE_VERIFIED_EMAIL,
        )
    except IdentityError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc


@router.post("/identity/invitations/accept")
async def identity_accept_invitation(payload: InvitationAcceptRequest):
    try:
        return accept_invitation(
            settings.AXIS_IDENTITY_DB_PATH, payload.invitation_token, payload.password
        )
    except IdentityError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.get("/identity/me")
async def identity_me(authorization: str | None = Header(default=None)):
    principal = _identity_principal(authorization)
    return {
        "user_id": principal.user_id,
        "email": principal.email,
        "tenant_id": principal.tenant_id,
        "company_name": principal.company_name,
        "role": principal.role,
    }


@router.post("/identity/invitations", status_code=201)
async def identity_create_invitation(
    payload: InvitationCreateRequest,
    authorization: str | None = Header(default=None),
):
    principal = _identity_principal(authorization)
    try:
        invitation = invite_member(
            settings.AXIS_IDENTITY_DB_PATH, principal, payload.email, payload.role
        )
        return {
            "invitation_token": invitation,
            "expires_in": 48 * 3600,
            "delivery": "manual_pilot_only",
            "notice": "Send this token through a verified private channel; email delivery is not configured.",
        }
    except IdentityError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc


@router.get("/identity/members")
async def identity_list_members(authorization: str | None = Header(default=None)):
    principal = _identity_principal(authorization)
    try:
        return {"members": list_members(settings.AXIS_IDENTITY_DB_PATH, principal)}
    except IdentityError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc


@router.delete("/identity/members/{user_id}", status_code=204)
async def identity_revoke_member(
    user_id: str,
    authorization: str | None = Header(default=None),
):
    principal = _identity_principal(authorization)
    try:
        revoke_member(settings.AXIS_IDENTITY_DB_PATH, principal, user_id)
    except IdentityError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc



@router.get("/identity/audit")
async def identity_audit(
    limit: int = 100,
    authorization: str | None = Header(default=None),
):
    principal = _identity_principal(authorization)
    try:
        return {
            "events": list_audit_events(
                settings.AXIS_IDENTITY_DB_PATH, principal, limit
            )
        }
    except IdentityError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc


# Session lifecycle controls — v2.6
@router.get("/identity/sessions")
async def identity_list_sessions(authorization: str | None = Header(default=None)):
    principal = _identity_principal(authorization)
    token = (authorization or "").partition(" ")[2]
    from app.services.session_management import list_sessions

    return {
        "sessions": list_sessions(
            settings.AXIS_IDENTITY_DB_PATH,
            user_id=principal.user_id,
            tenant_id=principal.tenant_id,
            current_token=token,
        )
    }


@router.post("/identity/sessions/revoke-all")
async def identity_revoke_all_sessions(authorization: str | None = Header(default=None)):
    principal = _identity_principal(authorization)
    from app.services.session_management import revoke_all_sessions

    revoked = revoke_all_sessions(
        settings.AXIS_IDENTITY_DB_PATH,
        user_id=principal.user_id,
        tenant_id=principal.tenant_id,
    )
    return {
        "revoked_sessions": revoked,
        "reauthentication_required": True,
        "notice": "All sessions for this user in the authenticated company have been revoked.",
    }


# TOTP MFA enrollment and verification — v2.6
class MfaConfirmRequest(BaseModel):
    code: str = Field(min_length=6, max_length=6, pattern=r"^[0-9]{6}$")


@router.post("/identity/mfa/enrol")
async def identity_mfa_enrol(request: Request, authorization: str | None = Header(default=None)):
    principal = _identity_principal(authorization)
    await enforce_mfa_rate_limit(request, principal.user_id, "enrol")
    if not settings.AXIS_MFA_ENCRYPTION_KEY or len(settings.AXIS_MFA_ENCRYPTION_KEY) < 32:
        raise HTTPException(status_code=503, detail="MFA encryption key is not configured")
    from app.services.mfa import begin_mfa

    try:
        return begin_mfa(settings.AXIS_IDENTITY_DB_PATH, principal.user_id, settings.AXIS_MFA_ENCRYPTION_KEY)
    except ValueError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@router.post("/identity/mfa/confirm")
async def identity_mfa_confirm(
    payload: MfaConfirmRequest,
    request: Request,
    authorization: str | None = Header(default=None),
):
    principal = _identity_principal(authorization)
    await enforce_mfa_rate_limit(request, principal.user_id, "confirm")
    from app.services.mfa import confirm_mfa

    try:
        codes = confirm_mfa(settings.AXIS_IDENTITY_DB_PATH, principal.user_id, payload.code, settings.AXIS_MFA_ENCRYPTION_KEY)
        return {"enabled": True, "recovery_codes": codes, "notice": "Save these recovery codes now. Each code can be used once; they will not be shown again."}
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
