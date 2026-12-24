"""Opt-in PostgreSQL identity API pilot.

This router is deliberately separate from the legacy SQLite identity API.
Enable only after migrations 0001-0009 and the restricted identity role have
been provisioned. It does not silently fall back to SQLite.
"""
from __future__ import annotations

import hashlib
import logging
from typing import Annotated
from urllib.parse import quote

from fastapi import APIRouter, Header, HTTPException, Request
from pydantic import BaseModel, Field

from app.config import settings
from app.services.identity import IdentityError
from app.services.postgres_account_tokens import (
    issue_postgres_email_verification,
    issue_postgres_password_reset,
    reset_postgres_password,
    verify_postgres_email,
)
from app.services.postgres_identity import IdentityDatabaseConfigurationError
from app.services.postgres_identity_auth import (
    authenticate_postgres,
    list_postgres_sessions,
    revoke_all_postgres_sessions,
    revoke_postgres_session,
)
from app.services.postgres_identity_runtime import login_postgres, register_company_postgres
from app.services.postgres_memberships import (
    accept_postgres_invitation,
    create_postgres_invitation,
    list_postgres_members,
    revoke_postgres_member,
    update_postgres_member_role,
)
from app.services.postgres_mfa import (
    begin_postgres_mfa,
    confirm_postgres_mfa,
    disable_postgres_mfa,
    regenerate_postgres_mfa_recovery_codes,
)
from app.services.postgres_step_up import (
    issue_postgres_step_up_challenge,
    record_postgres_mfa_failure,
)
from app.services.rate_limiting import (
    enforce_account_action_rate_limit,
    enforce_login_rate_limit,
    enforce_mfa_rate_limit,
)

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/v1/postgres-identity", tags=["PostgreSQL Identity Pilot"])


def _database_url() -> str:
    if not settings.AXIS_POSTGRES_IDENTITY_API_ENABLED:
        raise HTTPException(status_code=404, detail="PostgreSQL identity pilot API is disabled")
    if not settings.AXIS_IDENTITY_DATABASE_URL:
        raise HTTPException(status_code=503, detail="PostgreSQL identity database is not configured")
    return settings.AXIS_IDENTITY_DATABASE_URL


def _environment() -> str:
    return settings.ENVIRONMENT


def _record_mfa_failure(principal, action: str, stage: str) -> None:
    """Best-effort failure audit; never log credential or challenge material."""
    try:
        record_postgres_mfa_failure(
            _database_url(), principal=principal, action=action,
            stage=stage, environment=_environment(),
        )
    except Exception:  # noqa: BLE001 - audit failure must not mask the auth failure.
        logger.warning(
            "MFA failure audit could not be persisted",
            extra={
                "user_id": principal.user_id,
                "tenant_id": principal.tenant_id,
                "mfa_action": action,
                "stage": stage,
            },
        )



def _send_postgres_account_action_email(email: str, token: str, *, purpose: str, tenant_id: str) -> None:
    from app.api.routes import _account_email_base_url
    from app.services.email_delivery import EmailDeliveryError, send_email

    base_url = _account_email_base_url()
    if purpose == "email_verification":
        path = "/verify-email"
        subject = "Verify your AXIS account email"
        action = "verify your email address"
    else:
        path = "/reset-password"
        subject = "Reset your AXIS account password"
        action = "reset your AXIS account password"
    link = (
        f"{base_url}{path}?token={quote(token, safe='')}"
        f"&tenant_id={quote(tenant_id, safe='')}"
    )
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
            settings, recipient=email, subject=subject,
            text_body=text_body, html_body=html_body,
        )
    except EmailDeliveryError:
        logger.warning("AXIS PostgreSQL account action email submission failed")


def _mfa_key() -> str:
    key = settings.AXIS_MFA_ENCRYPTION_KEY
    if not key or len(key) < 32:
        raise HTTPException(status_code=503, detail="MFA encryption key is not configured securely")
    return key


def _identity_failure(exc: Exception) -> HTTPException:
    # Preserve deliberate HTTP responses raised by configuration and validation
    # guards; do not turn a disabled pilot (404) into a generic 503.
    if isinstance(exc, HTTPException):
        return exc
    if isinstance(exc, IdentityError):
        message = str(exc)
        status_code = 403 if ("permission" in message.lower() or "insufficient" in message.lower()) else 401
        return HTTPException(status_code=status_code, detail=message)
    if isinstance(exc, IdentityDatabaseConfigurationError):
        logger.error("PostgreSQL identity configuration check failed")
        return HTTPException(status_code=503, detail="PostgreSQL identity service is unavailable")
    logger.exception("PostgreSQL identity operation failed")
    return HTTPException(status_code=503, detail="PostgreSQL identity service is unavailable")


def _bearer_token(authorization: str | None) -> str:
    scheme, _, token = (authorization or "").partition(" ")
    if scheme.lower() != "bearer" or not token:
        raise HTTPException(status_code=401, detail="Bearer session required")
    return token


def _principal(authorization: str | None):
    token = _bearer_token(authorization)
    try:
        return authenticate_postgres(
            _database_url(), token, environment=_environment(),
            require_verified_email=settings.AXIS_REQUIRE_VERIFIED_EMAIL,
        )
    except Exception as exc:
        raise _identity_failure(exc) from exc


class RegisterRequest(BaseModel):
    company_name: str = Field(min_length=1, max_length=200)
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=12, max_length=256)


class LoginRequest(BaseModel):
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=1, max_length=256)
    tenant_id: str
    mfa_code: str | None = Field(default=None, min_length=6, max_length=128)


class InvitationRequest(BaseModel):
    email: str = Field(min_length=3, max_length=254)
    role: str


class InvitationAcceptRequest(BaseModel):
    invitation_token: str = Field(min_length=20, max_length=256)
    tenant_id: str
    password: str = Field(min_length=12, max_length=256)
    mfa_code: str | None = Field(default=None, min_length=6, max_length=128)


class MemberRoleRequest(BaseModel):
    role: str


class TenantEmailRequest(BaseModel):
    email: str = Field(min_length=3, max_length=254)
    tenant_id: str


class EmailVerificationConfirmRequest(BaseModel):
    token: str = Field(min_length=20, max_length=256)
    tenant_id: str


class PasswordResetRequest(BaseModel):
    email: str = Field(min_length=3, max_length=254)
    tenant_id: str


class PasswordResetConfirmRequest(BaseModel):
    token: str = Field(min_length=20, max_length=256)
    tenant_id: str
    new_password: str = Field(min_length=12, max_length=256)


class MfaStepUpRequest(BaseModel):
    action: str = Field(pattern=r"^(mfa\.enrol|mfa\.confirm|mfa\.disable|mfa\.recovery\.regenerate)$")
    password: str = Field(min_length=1, max_length=256)
    mfa_code: str | None = Field(default=None, min_length=6, max_length=128)


class MfaEnrolRequest(BaseModel):
    challenge: str = Field(min_length=32, max_length=256)


class MfaConfirmRequest(BaseModel):
    code: str = Field(min_length=6, max_length=6, pattern=r"^[0-9]{6}$")
    challenge: str = Field(min_length=32, max_length=256)

class MfaChallengeRequest(BaseModel):
    challenge: str = Field(min_length=32, max_length=256)



@router.post("/register-company", status_code=201)
async def register_company(payload: RegisterRequest):
    database_url = _database_url()
    try:
        if settings.AXIS_REQUIRE_VERIFIED_EMAIL:
            # Validate outbound delivery configuration before creating the account.
            from app.api.routes import _account_email_base_url
            _account_email_base_url()
        result = register_company_postgres(
            database_url, payload.company_name, payload.email, payload.password,
            environment=_environment(),
        )
        if settings.AXIS_REQUIRE_VERIFIED_EMAIL:
            token = issue_postgres_email_verification(
                database_url, payload.email, result["tenant_id"], environment=_environment()
            )
            if token:
                _send_postgres_account_action_email(
                    payload.email.strip().lower(), token,
                    purpose="email_verification", tenant_id=result["tenant_id"],
                )
            return {
                key: value for key, value in result.items() if key != "access_token"
            } | {"email_verification_required": True}
        return result
    except Exception as exc:
        raise _identity_failure(exc) from exc


@router.post("/login")
async def login(payload: LoginRequest, request: Request):
    await enforce_login_rate_limit(request, payload.email)
    try:
        return login_postgres(
            _database_url(), payload.email, payload.password, payload.tenant_id,
            mfa_code=payload.mfa_code,
            require_verified_email=settings.AXIS_REQUIRE_VERIFIED_EMAIL,
            mfa_encryption_key=settings.AXIS_MFA_ENCRYPTION_KEY,
            environment=_environment(),
        )
    except Exception as exc:
        raise _identity_failure(exc) from exc


@router.get("/me")
async def me(authorization: Annotated[str | None, Header()] = None):
    principal = _principal(authorization)
    return {
        "user_id": principal.user_id, "email": principal.email,
        "tenant_id": principal.tenant_id, "company_name": principal.company_name,
        "role": principal.role,
    }


@router.post("/invitations", status_code=201)
async def create_invitation(
    payload: InvitationRequest,
    authorization: Annotated[str | None, Header()] = None,
):
    principal = _principal(authorization)
    try:
        return create_postgres_invitation(
            _database_url(), principal, payload.email, payload.role,
            environment=_environment(),
        )
    except Exception as exc:
        raise _identity_failure(exc) from exc


@router.post("/invitations/accept")
async def accept_invitation(payload: InvitationAcceptRequest):
    try:
        return accept_postgres_invitation(
            _database_url(), payload.invitation_token, payload.tenant_id,
            payload.password, mfa_code=payload.mfa_code,
            mfa_encryption_key=_mfa_key(),
            environment=_environment(),
        )
    except Exception as exc:
        raise _identity_failure(exc) from exc


@router.get("/members")
async def members(authorization: Annotated[str | None, Header()] = None):
    principal = _principal(authorization)
    try:
        return {"members": list_postgres_members(
            _database_url(), principal=principal, environment=_environment()
        )}
    except Exception as exc:
        raise _identity_failure(exc) from exc


@router.patch("/members/{user_id}/role")
async def update_member_role(
    user_id: str, payload: MemberRoleRequest,
    authorization: Annotated[str | None, Header()] = None,
):
    principal = _principal(authorization)
    try:
        update_postgres_member_role(
            _database_url(), principal, user_id, payload.role,
            environment=_environment(),
        )
        return {"updated": True}
    except Exception as exc:
        raise _identity_failure(exc) from exc


@router.delete("/members/{user_id}", status_code=204)
async def revoke_member(
    user_id: str, authorization: Annotated[str | None, Header()] = None,
):
    principal = _principal(authorization)
    try:
        revoke_postgres_member(
            _database_url(), principal, user_id, environment=_environment()
        )
    except Exception as exc:
        raise _identity_failure(exc) from exc


@router.post("/email-verification/request", status_code=202)
async def request_email_verification(payload: TenantEmailRequest, request: Request):
    await enforce_account_action_rate_limit(request, payload.email, "postgres_verification_request")
    database_url = _database_url()
    try:
        from app.api.routes import _account_email_base_url
        _account_email_base_url()
        token = issue_postgres_email_verification(
            database_url, payload.email, payload.tenant_id, environment=_environment()
        )
        if token:
            _send_postgres_account_action_email(
                payload.email.strip().lower(), token,
                purpose="email_verification", tenant_id=payload.tenant_id,
            )
    except Exception as exc:
        raise _identity_failure(exc) from exc
    return {"message": "If the account is eligible, an email with next steps will be sent."}


@router.post("/email-verification/confirm")
async def confirm_email_verification(payload: EmailVerificationConfirmRequest, request: Request):
    await enforce_account_action_rate_limit(
        request, hashlib.sha256(payload.token.encode()).hexdigest(), "postgres_verification_consume"
    )
    try:
        verified = verify_postgres_email(
            _database_url(), payload.token, payload.tenant_id, environment=_environment()
        )
    except Exception as exc:
        raise _identity_failure(exc) from exc
    if not verified:
        raise HTTPException(status_code=400, detail="The verification link is invalid or expired")
    return {"email_verified": True}


@router.post("/password-reset/request", status_code=202)
async def request_password_reset(payload: PasswordResetRequest, request: Request):
    await enforce_account_action_rate_limit(request, payload.email, "postgres_password_reset_request")
    try:
        from app.api.routes import _account_email_base_url
        _account_email_base_url()
        token = issue_postgres_password_reset(
            _database_url(), payload.email, environment=_environment()
        )
        if token:
            _send_postgres_account_action_email(
                payload.email.strip().lower(), token,
                purpose="password_reset", tenant_id=payload.tenant_id,
            )
    except Exception as exc:
        raise _identity_failure(exc) from exc
    return {"message": "If the account is eligible, an email with next steps will be sent."}


@router.post("/password-reset/confirm")
async def confirm_password_reset(payload: PasswordResetConfirmRequest, request: Request):
    await enforce_account_action_rate_limit(
        request, hashlib.sha256(payload.token.encode()).hexdigest(), "postgres_password_reset_consume"
    )
    try:
        changed = reset_postgres_password(
            _database_url(), payload.token, payload.new_password, payload.tenant_id,
            environment=_environment(),
        )
    except Exception as exc:
        raise _identity_failure(exc) from exc
    if not changed:
        raise HTTPException(status_code=400, detail="The reset link is invalid or expired for this company")
    return {"password_reset": True, "sessions_invalidated_globally": True}


@router.post("/mfa/step-up")
async def mfa_step_up(
    payload: MfaStepUpRequest, request: Request,
    authorization: Annotated[str | None, Header()] = None,
):
    principal = _principal(authorization)
    token = _bearer_token(authorization)
    await enforce_mfa_rate_limit(request, principal.user_id, "step_up")
    try:
        return issue_postgres_step_up_challenge(
            _database_url(), principal=principal, session_token=token,
            password=payload.password, action=payload.action,
            mfa_code=payload.mfa_code, encryption_key=_mfa_key(),
            environment=_environment(),
        )
    except Exception as exc:
        _record_mfa_failure(principal, payload.action, "step_up")
        raise _identity_failure(exc) from exc


@router.post("/mfa/enrol")
async def enrol_mfa(
    payload: MfaEnrolRequest, request: Request,
    authorization: Annotated[str | None, Header()] = None,
):
    principal = _principal(authorization)
    token = _bearer_token(authorization)
    await enforce_mfa_rate_limit(request, principal.user_id, "postgres_enrol")
    try:
        return begin_postgres_mfa(
            _database_url(), principal, _mfa_key(),
            session_token=token, challenge=payload.challenge,
            environment=_environment(),
        )
    except Exception as exc:
        _record_mfa_failure(principal, "mfa.enrol", "operation")
        raise _identity_failure(exc) from exc


@router.post("/mfa/confirm")
async def confirm_mfa(
    payload: MfaConfirmRequest, request: Request,
    authorization: Annotated[str | None, Header()] = None,
):
    principal = _principal(authorization)
    token = _bearer_token(authorization)
    await enforce_mfa_rate_limit(request, principal.user_id, "postgres_confirm")
    try:
        result = confirm_postgres_mfa(
            _database_url(), principal, payload.code, _mfa_key(),
            session_token=token, challenge=payload.challenge,
            environment=_environment(),
        )
        return {"enabled": True, **result}
    except Exception as exc:
        _record_mfa_failure(principal, "mfa.confirm", "operation")
        raise _identity_failure(exc) from exc


@router.post("/mfa/disable")
async def disable_mfa(
    payload: MfaChallengeRequest, request: Request,
    authorization: Annotated[str | None, Header()] = None,
):
    principal = _principal(authorization)
    token = _bearer_token(authorization)
    await enforce_mfa_rate_limit(request, principal.user_id, "disable")
    try:
        return disable_postgres_mfa(
            _database_url(), principal, session_token=token,
            challenge=payload.challenge, environment=_environment(),
        )
    except Exception as exc:
        _record_mfa_failure(principal, "mfa.disable", "operation")
        raise _identity_failure(exc) from exc


@router.post("/mfa/recovery-codes/regenerate")
async def regenerate_mfa_recovery_codes(
    payload: MfaChallengeRequest, request: Request,
    authorization: Annotated[str | None, Header()] = None,
):
    principal = _principal(authorization)
    token = _bearer_token(authorization)
    await enforce_mfa_rate_limit(request, principal.user_id, "recovery_regenerate")
    try:
        return regenerate_postgres_mfa_recovery_codes(
            _database_url(), principal, session_token=token,
            challenge=payload.challenge, environment=_environment(),
        )
    except Exception as exc:
        _record_mfa_failure(principal, "mfa.recovery.regenerate", "operation")
        raise _identity_failure(exc) from exc


@router.get("/sessions")
async def list_sessions(authorization: Annotated[str | None, Header()] = None):
    token = _bearer_token(authorization)
    principal = _principal(authorization)
    try:
        sessions = list_postgres_sessions(
            _database_url(), principal=principal, current_token=token,
            environment=_environment(),
        )
        return {"sessions": sessions}
    except Exception as exc:
        raise _identity_failure(exc) from exc


@router.post("/sessions/revoke-current")
async def revoke_current_session(authorization: Annotated[str | None, Header()] = None):
    token = _bearer_token(authorization)
    principal = _principal(authorization)
    try:
        revoked = revoke_postgres_session(
            _database_url(), token, tenant_id=principal.tenant_id,
            environment=_environment(),
        )
    except Exception as exc:
        raise _identity_failure(exc) from exc
    if not revoked:
        raise HTTPException(status_code=401, detail="Session is already revoked")
    return {"revoked": True, "reauthentication_required": True}


@router.post("/sessions/revoke-all")
async def revoke_all_sessions(authorization: Annotated[str | None, Header()] = None):
    principal = _principal(authorization)
    try:
        revoked = revoke_all_postgres_sessions(
            _database_url(), principal=principal, environment=_environment()
        )
    except Exception as exc:
        raise _identity_failure(exc) from exc
    return {"revoked_sessions": revoked, "reauthentication_required": True}
