from __future__ import annotations

from fastapi.testclient import TestClient

from tests.helpers import DEFAULT_PASSWORD, login_user, register_user, register_verified_user


def test_registration_requires_email_verification(client: TestClient):
    registration = register_user(client)
    assert registration["user"]["email_verified"] is False
    assert registration["development_verification_token"]

    blocked = client.post(
        "/auth/login",
        json={"email": "engineer@example.com", "password": DEFAULT_PASSWORD},
    )
    assert blocked.status_code == 403
    assert blocked.json()["detail"] == "Email verification required"

    verified = client.post(
        "/auth/verify-email",
        json={"token": registration["development_verification_token"]},
    )
    assert verified.status_code == 200

    replay = client.post(
        "/auth/verify-email",
        json={"token": registration["development_verification_token"]},
    )
    assert replay.status_code == 400


def test_login_access_refresh_and_logout(client: TestClient):
    register_verified_user(client)
    login = login_user(client)
    assert login["token_type"] == "bearer"
    assert login["expires_in"] == 900
    assert login["csrf_token"]
    assert client.cookies.get("sal_refresh")

    profile = client.get(
        "/auth/me",
        headers={"Authorization": f"Bearer {login['access_token']}"},
    )
    assert profile.status_code == 200
    assert profile.json()["email"] == "engineer@example.com"

    refreshed = client.post(
        "/auth/refresh",
        headers={"X-CSRF-Token": login["csrf_token"]},
    )
    assert refreshed.status_code == 200
    refreshed_body = refreshed.json()
    assert refreshed_body["access_token"] != login["access_token"]
    assert refreshed_body["csrf_token"] != login["csrf_token"]

    bad_logout = client.post("/auth/logout", headers={"X-CSRF-Token": "wrong"})
    assert bad_logout.status_code == 403

    logout = client.post(
        "/auth/logout",
        headers={"X-CSRF-Token": refreshed_body["csrf_token"]},
    )
    assert logout.status_code == 200
    assert client.cookies.get("sal_refresh") is None


def test_refresh_reuse_revokes_the_token_family(client: TestClient, app):
    register_verified_user(client)
    login = login_user(client)
    old_refresh = client.cookies.get("sal_refresh")
    old_csrf = login["csrf_token"]

    first_refresh = client.post("/auth/refresh", headers={"X-CSRF-Token": old_csrf})
    assert first_refresh.status_code == 200
    new_csrf = first_refresh.json()["csrf_token"]

    with TestClient(app) as replay_client:
        replay_client.cookies.set("sal_refresh", old_refresh, path="/auth")
        replay = replay_client.post(
            "/auth/refresh",
            headers={"X-CSRF-Token": old_csrf},
        )
    assert replay.status_code == 401
    assert replay.json()["detail"] == "Refresh-token reuse detected"

    family_revoked = client.post("/auth/refresh", headers={"X-CSRF-Token": new_csrf})
    assert family_revoked.status_code == 401


def test_duplicate_registration_is_rejected(client: TestClient):
    register_user(client)
    duplicate = client.post(
        "/auth/register",
        json={"email": "ENGINEER@example.com", "password": DEFAULT_PASSWORD},
    )
    assert duplicate.status_code == 409


def test_login_rate_limit(client: TestClient):
    register_verified_user(client)
    for _ in range(3):
        denied = client.post(
            "/auth/login",
            json={"email": "engineer@example.com", "password": "wrong-password"},
        )
        assert denied.status_code == 401

    blocked = client.post(
        "/auth/login",
        json={"email": "engineer@example.com", "password": DEFAULT_PASSWORD},
    )
    assert blocked.status_code == 429
    assert "Retry-After" in blocked.headers
