# ruff: noqa: I001
import pytest

from app.services.identity import (
    IdentityError,
    accept_invitation,
    authenticate,
    invite_member,
    list_audit_events,
    list_members,
    login,
    register_company,
    revoke_member,
)


PASSWORD = "Correct-Horse-Battery-42!"


def register(db, company, email):
    return register_company(db, company, email, PASSWORD)


def test_company_registration_creates_owner_and_session(tmp_path):
    db = tmp_path / "identity.sqlite3"
    created = register(db, "Battery Fleet Ltd", "owner@example.com")
    principal = authenticate(db, created["access_token"])
    assert principal.role == "owner"
    assert principal.company_name == "Battery Fleet Ltd"


def test_login_issues_new_session(tmp_path):
    db = tmp_path / "identity.sqlite3"
    register(db, "Battery Fleet Ltd", "owner@example.com")
    result = login(db, "OWNER@example.com", PASSWORD)
    assert authenticate(db, result["access_token"]).email == "owner@example.com"


def test_invalid_password_is_rejected(tmp_path):
    db = tmp_path / "identity.sqlite3"
    register(db, "Battery Fleet Ltd", "owner@example.com")
    with pytest.raises(IdentityError, match="Invalid email or password"):
        login(db, "owner@example.com", "wrong-password")


def test_invitation_and_role_scoped_membership(tmp_path):
    db = tmp_path / "identity.sqlite3"
    owner = register(db, "Battery Fleet Ltd", "owner@example.com")
    owner_principal = authenticate(db, owner["access_token"])
    invite = invite_member(db, owner_principal, "analyst@example.com", "analyst")
    joined = accept_invitation(db, invite, "Analyst-Password-2026!")
    analyst = authenticate(db, joined["access_token"])
    assert analyst.role == "analyst"
    assert len(list_members(db, analyst)) == 2
    with pytest.raises(IdentityError, match="Insufficient permissions"):
        invite_member(db, analyst, "other@example.com", "viewer")


def test_invitation_cannot_grant_owner(tmp_path):
    db = tmp_path / "identity.sqlite3"
    owner = register(db, "Battery Fleet Ltd", "owner@example.com")
    principal = authenticate(db, owner["access_token"])
    with pytest.raises(IdentityError, match="Invitation role must"):
        invite_member(db, principal, "new@example.com", "owner")


def test_existing_user_must_prove_password_to_join_company(tmp_path):
    db = tmp_path / "identity.sqlite3"
    register(db, "First Fleet Ltd", "person@example.com")
    second_company = register(db, "Second Fleet Ltd", "second-owner@example.com")
    owner = authenticate(db, second_company["access_token"])
    invite = invite_member(db, owner, "person@example.com", "viewer")
    with pytest.raises(IdentityError, match="Existing account password"):
        accept_invitation(db, invite, "Attacker-Password-123!")
    accepted = accept_invitation(db, invite, PASSWORD)
    assert authenticate(db, accepted["access_token"]).email == "person@example.com"


def test_revoked_membership_loses_access_and_owner_is_protected(tmp_path):
    db = tmp_path / "identity.sqlite3"
    owner = register(db, "Battery Fleet Ltd", "owner@example.com")
    owner_principal = authenticate(db, owner["access_token"])
    invite = invite_member(db, owner_principal, "viewer@example.com", "viewer")
    viewer = accept_invitation(db, invite, "Viewer-Password-2026!")
    viewer_principal = authenticate(db, viewer["access_token"])
    revoke_member(db, owner_principal, viewer_principal.user_id)
    with pytest.raises(IdentityError, match="invalid or expired"):
        authenticate(db, viewer["access_token"])
    with pytest.raises(IdentityError, match="own membership"):
        revoke_member(db, owner_principal, owner_principal.user_id)


def test_duplicate_email_and_short_password_rejected(tmp_path):
    db = tmp_path / "identity.sqlite3"
    register(db, "First Fleet Ltd", "owner@example.com")
    with pytest.raises(IdentityError, match="already exists"):
        register(db, "Second Fleet Ltd", "OWNER@example.com")
    with pytest.raises(IdentityError, match="12 and 256"):
        register_company(db, "Third Fleet Ltd", "third@example.com", "short")


def test_multi_company_user_must_select_tenant_and_sessions_are_scoped(tmp_path):
    db = tmp_path / "identity.sqlite3"
    first = register(db, "Alpha Fleet Ltd", "shared@example.com")
    first_principal = authenticate(db, first["access_token"])
    second_owner = register(db, "Beta Fleet Ltd", "beta@example.com")
    second_principal = authenticate(db, second_owner["access_token"])
    invite = invite_member(db, second_principal, "shared@example.com", "analyst")
    joined = accept_invitation(db, invite, PASSWORD)
    second_session_principal = authenticate(db, joined["access_token"])
    assert second_session_principal.tenant_id == second_principal.tenant_id
    assert first_principal.tenant_id != second_session_principal.tenant_id
    with pytest.raises(IdentityError, match="tenant_id is required"):
        login(db, "shared@example.com", PASSWORD)
    selected = login(db, "shared@example.com", PASSWORD, second_principal.tenant_id)
    assert authenticate(db, selected["access_token"]).tenant_id == second_principal.tenant_id
    with pytest.raises(IdentityError, match="not a member"):
        login(db, "shared@example.com", PASSWORD, "not-a-member-tenant")



def test_identity_audit_is_tenant_scoped_and_append_only(tmp_path):
    db = tmp_path / "identity.sqlite3"
    owner = register(db, "Audit Fleet Ltd", "owner@example.com")
    owner_principal = authenticate(db, owner["access_token"])
    invite = invite_member(db, owner_principal, "analyst@example.com", "analyst")
    joined = accept_invitation(db, invite, "Analyst-Password-2026!")
    analyst = authenticate(db, joined["access_token"])
    events = list_audit_events(db, owner_principal)
    assert {event["action"] for event in events} >= {
        "company.registered", "member.invited", "member.joined"
    }
    with pytest.raises(IdentityError, match="Insufficient permissions"):
        list_audit_events(db, analyst)
    conn = __import__("sqlite3").connect(db)
    try:
        with pytest.raises(__import__("sqlite3").IntegrityError, match="append-only"):
            conn.execute("DELETE FROM identity_audit")
    finally:
        conn.close()


def test_identity_audit_does_not_leak_between_tenants(tmp_path):
    db = tmp_path / "identity.sqlite3"
    first = register(db, "First Audit Ltd", "first@example.com")
    second = register(db, "Second Audit Ltd", "second@example.com")
    first_principal = authenticate(db, first["access_token"])
    second_principal = authenticate(db, second["access_token"])
    first_events = list_audit_events(db, first_principal)
    second_events = list_audit_events(db, second_principal)
    assert len(first_events) == 1
    assert len(second_events) == 1
    assert first_events[0]["event_id"] != second_events[0]["event_id"]
