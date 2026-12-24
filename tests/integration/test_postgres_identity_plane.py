"""Live PostgreSQL identity-plane tests using separate restricted runtime roles."""
from __future__ import annotations

import hashlib
import os
import time
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from uuid import uuid4

import psycopg
import pytest

from app.services.identity import IdentityError
from app.services.mfa import _totp
from app.services.postgres_account_tokens import (
    issue_postgres_password_reset,
    reset_postgres_password,
)
from app.services.postgres_identity import identity_transaction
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
)
from app.services.postgres_mfa import begin_postgres_mfa, confirm_postgres_mfa
from app.services.postgres_step_up import issue_postgres_step_up_challenge

IDENTITY_URL = os.getenv("AXIS_TEST_POSTGRES_IDENTITY_URL")
TENANT_APP_URL = os.getenv("AXIS_TEST_POSTGRES_URL")
MFA_KEY = "axis-ci-only-mfa-encryption-key-32"


def _psycopg_url(url: str) -> str:
    """Convert SQLAlchemy's psycopg dialect URL to a libpq connection URI."""
    return url.replace("postgresql+psycopg://", "postgresql://", 1)


pytestmark = pytest.mark.skipif(
    not IDENTITY_URL or not TENANT_APP_URL,
    reason="dedicated PostgreSQL identity and tenant-app test URLs are required",
)


def _register(label: str) -> dict:
    unique = uuid4().hex
    email = f"axis-{label}-{unique}@example.invalid"
    account = register_company_postgres(
        IDENTITY_URL,
        f"AXIS CI {label} {unique[:8]}",
        email,
        "CI-Only-Strong-Password-2026!",
    )
    return {**account, "email": email}


def test_identity_runtime_registers_logs_in_and_resolves_digest_only_session():
    account = _register("auth")
    login = login_postgres(
        IDENTITY_URL,
        account["email"],
        "CI-Only-Strong-Password-2026!",
        account["tenant_id"],
    )
    principal = authenticate_postgres(IDENTITY_URL, login["access_token"])

    assert principal.user_id == account["user_id"]
    assert principal.tenant_id == account["tenant_id"]
    assert principal.role == "owner"

    expected_digest = hashlib.sha256(login["access_token"].encode()).hexdigest()
    with identity_transaction(
        IDENTITY_URL, tenant_id=account["tenant_id"]
    ) as connection:
        row = connection.execute(
            """SELECT token_hash FROM axis.identity_sessions
               WHERE tenant_id=%s AND user_id=%s AND token_hash=%s""",
            (account["tenant_id"], account["user_id"], expected_digest),
        ).fetchone()
        assert row is not None
        assert login["access_token"] not in row["token_hash"]


def test_wrong_tenant_membership_is_hidden_and_cross_tenant_insert_is_blocked():
    tenant_a = _register("tenant-a")
    tenant_b = _register("tenant-b")

    with pytest.raises(IdentityError, match="not a member"):
        login_postgres(
            IDENTITY_URL,
            tenant_a["email"],
            "CI-Only-Strong-Password-2026!",
            tenant_b["tenant_id"],
        )

    with identity_transaction(
        IDENTITY_URL, tenant_id=tenant_b["tenant_id"]
    ) as connection:
        visible = connection.execute(
            "SELECT count(*) AS count FROM axis.identity_memberships WHERE tenant_id=%s",
            (tenant_a["tenant_id"],),
        ).fetchone()["count"]
        assert visible == 0

    with pytest.raises(psycopg.errors.InsufficientPrivilege), identity_transaction(
        IDENTITY_URL, tenant_id=tenant_b["tenant_id"]
    ) as connection:
        connection.execute(
            """INSERT INTO axis.identity_memberships
               (tenant_id, user_id, role) VALUES (%s, %s, 'viewer')""",
            (tenant_a["tenant_id"], tenant_a["user_id"]),
        )


def test_identity_runtime_role_is_non_superuser_and_nobypassrls():
    with psycopg.connect(_psycopg_url(IDENTITY_URL)) as connection:
        role = connection.execute(
            """SELECT rolsuper, rolbypassrls
               FROM pg_roles WHERE rolname=current_user"""
        ).fetchone()
    assert role == (False, False)


def test_tenant_application_role_cannot_read_global_identity_tables():
    # autocommit keeps the connection usable after each expected permission error;
    # PostgreSQL otherwise aborts the surrounding transaction on the first error.
    with psycopg.connect(_psycopg_url(TENANT_APP_URL), autocommit=True) as connection:
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            connection.execute("SELECT id FROM axis.identity_users LIMIT 1").fetchone()
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            connection.execute("SELECT user_id FROM axis.identity_platform_roles LIMIT 1").fetchone()


def test_live_mfa_totp_replay_and_recovery_code_are_rejected_without_new_sessions():
    account = _register("mfa")
    principal = authenticate_postgres(IDENTITY_URL, account["access_token"])
    step_up_enrol = issue_postgres_step_up_challenge(
        IDENTITY_URL, principal=principal, session_token=account["access_token"],
        password="CI-Only-Strong-Password-2026!", action="mfa.enrol",
        mfa_code=None, encryption_key=MFA_KEY,
    )
    enrollment = begin_postgres_mfa(
        IDENTITY_URL, principal, MFA_KEY,
        session_token=account["access_token"], challenge=step_up_enrol["challenge"],
    )
    # Pin the enrollment code to a known TOTP time-step so the replay
    # assertion remains deterministic even if the test crosses a 30-second edge.
    enrollment_counter = int(time.time() // 30)
    enrollment_code = _totp(enrollment["secret"], enrollment_counter * 30)
    step_up_confirm = issue_postgres_step_up_challenge(
        IDENTITY_URL, principal=principal, session_token=account["access_token"],
        password="CI-Only-Strong-Password-2026!", action="mfa.confirm",
        mfa_code=None, encryption_key=MFA_KEY,
    )
    confirmation = confirm_postgres_mfa(
        IDENTITY_URL, principal, enrollment_code, MFA_KEY,
        session_token=account["access_token"], challenge=step_up_confirm["challenge"],
    )
    recovery_codes = confirmation["recovery_codes"]
    assert len(recovery_codes) == 10

    def session_count() -> int:
        with identity_transaction(
            IDENTITY_URL, tenant_id=account["tenant_id"]
        ) as connection:
            return connection.execute(
                """SELECT count(*) AS count FROM axis.identity_sessions
                   WHERE tenant_id=%s AND user_id=%s""",
                (account["tenant_id"], account["user_id"]),
            ).fetchone()["count"]

    initial_sessions = session_count()

    # The enrollment-confirmation code is already consumed by activation and
    # must not create a login session when replayed.
    with pytest.raises(IdentityError, match="valid MFA"):
        login_postgres(
            IDENTITY_URL, account["email"], "CI-Only-Strong-Password-2026!",
            account["tenant_id"], mfa_code=enrollment_code,
            mfa_encryption_key=MFA_KEY,
        )
    assert session_count() == initial_sessions

    # Wait for a genuinely fresh counter before proving normal TOTP login works.
    while int(time.time() // 30) <= enrollment_counter:
        time.sleep(0.05)
    totp_code = _totp(enrollment["secret"])
    login_postgres(
        IDENTITY_URL, account["email"], "CI-Only-Strong-Password-2026!",
        account["tenant_id"], mfa_code=totp_code, mfa_encryption_key=MFA_KEY,
    )
    after_totp_login = session_count()
    assert after_totp_login == initial_sessions + 1

    with pytest.raises(IdentityError, match="valid MFA"):
        login_postgres(
            IDENTITY_URL, account["email"], "CI-Only-Strong-Password-2026!",
            account["tenant_id"], mfa_code=totp_code, mfa_encryption_key=MFA_KEY,
        )
    assert session_count() == after_totp_login

    # A recovery code is one-use and is consumed in the same transaction as login.
    recovery_code = recovery_codes[0]
    login_postgres(
        IDENTITY_URL, account["email"], "CI-Only-Strong-Password-2026!",
        account["tenant_id"], mfa_code=recovery_code, mfa_encryption_key=MFA_KEY,
    )
    after_recovery_login = session_count()
    assert after_recovery_login == after_totp_login + 1

    with pytest.raises(IdentityError, match="valid MFA"):
        login_postgres(
            IDENTITY_URL, account["email"], "CI-Only-Strong-Password-2026!",
            account["tenant_id"], mfa_code=recovery_code, mfa_encryption_key=MFA_KEY,
        )
    assert session_count() == after_recovery_login



def test_live_password_recovery_invalidates_old_sessions_across_all_tenants():
    account = _register("password-reset-target")
    other_tenant = _register("password-reset-other-tenant")
    unrelated_tenant = _register("password-reset-unrelated")

    # One global identity is deliberately given a membership in a second tenant.
    with identity_transaction(IDENTITY_URL, tenant_id=other_tenant["tenant_id"]) as connection:
        connection.execute(
            """INSERT INTO axis.identity_memberships (tenant_id, user_id, role)
               VALUES (%s, %s, 'viewer')""",
            (other_tenant["tenant_id"], account["user_id"]),
        )
    other_login = login_postgres(
        IDENTITY_URL, account["email"], "CI-Only-Strong-Password-2026!",
        other_tenant["tenant_id"],
    )
    assert authenticate_postgres(IDENTITY_URL, account["access_token"]).user_id == account["user_id"]
    assert authenticate_postgres(IDENTITY_URL, other_login["access_token"]).user_id == account["user_id"]

    raw_token = issue_postgres_password_reset(IDENTITY_URL, account["email"])
    assert raw_token
    token_digest = hashlib.sha256(raw_token.encode()).hexdigest()
    with identity_transaction(IDENTITY_URL) as connection:
        stored = connection.execute(
            """SELECT token_hash FROM axis.identity_recovery_tokens
               WHERE user_id=%s AND token_hash=%s""",
            (account["user_id"], token_digest),
        ).fetchone()
    assert stored is not None
    assert raw_token not in stored["token_hash"]

    # A tenant without this user's membership cannot consume the global token.
    assert not reset_postgres_password(
        IDENTITY_URL, raw_token, "CI-Only-New-Strong-Password-2026!",
        unrelated_tenant["tenant_id"],
    )

    def sessions(tenant_id: str) -> int:
        with identity_transaction(IDENTITY_URL, tenant_id=tenant_id) as connection:
            return connection.execute(
                """SELECT count(*) AS count
                   FROM axis.identity_sessions AS s
                   JOIN axis.identity_users AS u ON u.id=s.user_id
                   WHERE s.tenant_id=%s AND s.user_id=%s
                     AND s.expires_at>now() AND s.auth_version=u.auth_version""",
                (tenant_id, account["user_id"]),
            ).fetchone()["count"]

    assert sessions(account["tenant_id"]) == 1
    assert sessions(other_tenant["tenant_id"]) == 1

    # The same global recovery token may be confirmed through another tenant
    # where this global identity has a valid membership. The credential change
    # remains account-wide and invalidates sessions across both tenants.
    assert reset_postgres_password(
        IDENTITY_URL, raw_token, "CI-Only-New-Strong-Password-2026!",
        other_tenant["tenant_id"],
    )
    # The global auth_version makes all sessions unusable, even where an
    # old row remains physically present outside the tenant used for reset.
    assert sessions(account["tenant_id"]) == 0
    assert sessions(other_tenant["tenant_id"]) == 0
    with pytest.raises(IdentityError, match="invalid or expired"):
        authenticate_postgres(IDENTITY_URL, account["access_token"])
    with pytest.raises(IdentityError, match="invalid or expired"):
        authenticate_postgres(IDENTITY_URL, other_login["access_token"])

    assert not reset_postgres_password(
        IDENTITY_URL, raw_token, "CI-Only-Another-Password-2026!",
        account["tenant_id"],
    )
    with pytest.raises(IdentityError, match="Invalid email or password"):
        login_postgres(
            IDENTITY_URL, account["email"], "CI-Only-Strong-Password-2026!",
            account["tenant_id"],
        )
    new_login = login_postgres(
        IDENTITY_URL, account["email"], "CI-Only-New-Strong-Password-2026!",
        account["tenant_id"],
    )
    assert new_login["tenant_id"] == account["tenant_id"]
    second_tenant_login = login_postgres(
        IDENTITY_URL, account["email"], "CI-Only-New-Strong-Password-2026!",
        other_tenant["tenant_id"],
    )
    assert second_tenant_login["tenant_id"] == other_tenant["tenant_id"]



def test_live_invitation_acceptance_is_single_winner_under_concurrent_requests():
    owner_account = _register("invitation-owner")
    owner = authenticate_postgres(IDENTITY_URL, owner_account["access_token"])
    invite_email = f"axis-invite-{uuid4().hex}@example.invalid"
    invitation = create_postgres_invitation(
        IDENTITY_URL, owner, invite_email, "technician"
    )
    barrier = Barrier(2)

    def accept_once():
        barrier.wait(timeout=10)
        try:
            return accept_postgres_invitation(
                IDENTITY_URL, invitation["invitation_token"],
                owner_account["tenant_id"], "CI-Only-Invite-Password-2026!",
            )
        except IdentityError:
            return None

    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(executor.map(lambda _: accept_once(), range(2)))

    accepted = [result for result in results if result is not None]
    rejected = [result for result in results if result is None]
    assert len(accepted) == 1
    assert len(rejected) == 1

    with identity_transaction(
        IDENTITY_URL, tenant_id=owner_account["tenant_id"]
    ) as connection:
        member_rows = connection.execute(
            """SELECT m.user_id, m.role
               FROM axis.identity_memberships m
               JOIN axis.identity_users u ON u.id=m.user_id
               WHERE m.tenant_id=%s AND u.email=%s""",
            (owner_account["tenant_id"], invite_email),
        ).fetchall()
        assert len(member_rows) == 1
        assert member_rows[0]["role"] == "technician"
        session_count = connection.execute(
            """SELECT count(*) AS count FROM axis.identity_sessions
               WHERE tenant_id=%s AND user_id=%s""",
            (owner_account["tenant_id"], member_rows[0]["user_id"]),
        ).fetchone()["count"]
        consumed = connection.execute(
            """SELECT consumed_at FROM axis.identity_invitations
               WHERE tenant_id=%s AND token_hash=%s""",
            (
                owner_account["tenant_id"],
                hashlib.sha256(invitation["invitation_token"].encode()).hexdigest(),
            ),
        ).fetchone()
    assert session_count == 1
    assert consumed is not None and consumed["consumed_at"] is not None


def test_live_session_listing_single_revoke_and_revoke_all_are_tenant_scoped():
    account = _register("sessions")
    second_login = login_postgres(
        IDENTITY_URL, account["email"], "CI-Only-Strong-Password-2026!",
        account["tenant_id"],
    )
    principal = authenticate_postgres(IDENTITY_URL, second_login["access_token"])

    sessions = list_postgres_sessions(
        IDENTITY_URL, principal=principal, current_token=second_login["access_token"]
    )
    assert len(sessions) == 2
    assert sum(1 for item in sessions if item["is_current"]) == 1
    assert all("token_hash" not in item for item in sessions)

    assert revoke_postgres_session(
        IDENTITY_URL, account["access_token"], tenant_id=account["tenant_id"]
    )
    assert not revoke_postgres_session(
        IDENTITY_URL, account["access_token"], tenant_id=account["tenant_id"]
    )
    with pytest.raises(IdentityError, match="invalid or expired"):
        authenticate_postgres(IDENTITY_URL, account["access_token"])

    revoked_count = revoke_all_postgres_sessions(
        IDENTITY_URL, principal=principal
    )
    assert revoked_count == 1
    with identity_transaction(
        IDENTITY_URL, tenant_id=account["tenant_id"]
    ) as connection:
        remaining = connection.execute(
            """SELECT count(*) AS count FROM axis.identity_sessions
               WHERE tenant_id=%s AND user_id=%s""",
            (account["tenant_id"], account["user_id"]),
        ).fetchone()["count"]
    assert remaining == 0
    with pytest.raises(IdentityError, match="invalid or expired"):
        authenticate_postgres(IDENTITY_URL, second_login["access_token"])
