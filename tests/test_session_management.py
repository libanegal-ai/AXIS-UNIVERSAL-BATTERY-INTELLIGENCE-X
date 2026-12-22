from app.services.identity import authenticate, register_company
from app.services.identity import IdentityError
from app.services.session_management import revoke_session


def test_logout_revokes_only_the_selected_bearer_session(tmp_path):
    database = tmp_path / "identity.sqlite3"
    created = register_company(
        database, "Session Test Ltd", "owner@example.com", "Correct-Horse-Battery-42!"
    )
    second = register_company(
        tmp_path / "other.sqlite3",
        "Other Company Ltd",
        "other@example.com",
        "Correct-Horse-Battery-42!",
    )

    assert revoke_session(database, created["access_token"]) is True
    assert revoke_session(database, created["access_token"]) is False
    try:
        authenticate(database, created["access_token"])
    except IdentityError:
        pass
    else:
        raise AssertionError("Revoked bearer token must not authenticate")

    assert authenticate(
        tmp_path / "other.sqlite3", second["access_token"]
    ).tenant_id == second["tenant_id"]
