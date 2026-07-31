from __future__ import annotations

from fastapi.testclient import TestClient

from tests.helpers import DEFAULT_PASSWORD, login_user, register_verified_user


def test_password_reset_is_single_use_and_revokes_sessions(client: TestClient):
    register_verified_user(client)
    login = login_user(client)

    requested = client.post(
        "/auth/password-reset/request",
        json={"email": "engineer@example.com"},
    )
    assert requested.status_code == 202
    reset_token = requested.json()["development_reset_token"]

    reset = client.post(
        "/auth/password-reset/confirm",
        json={"token": reset_token, "new_password": "an entirely new secure password"},
    )
    assert reset.status_code == 200

    replay = client.post(
        "/auth/password-reset/confirm",
        json={"token": reset_token, "new_password": "another secure password value"},
    )
    assert replay.status_code == 400

    old_login = client.post(
        "/auth/login",
        json={"email": "engineer@example.com", "password": DEFAULT_PASSWORD},
    )
    assert old_login.status_code == 401

    stale_refresh = client.post(
        "/auth/refresh",
        headers={"X-CSRF-Token": login["csrf_token"]},
    )
    assert stale_refresh.status_code == 401

    new_login = client.post(
        "/auth/login",
        json={
            "email": "engineer@example.com",
            "password": "an entirely new secure password",
        },
    )
    assert new_login.status_code == 200


def test_reset_request_does_not_enumerate_accounts(client: TestClient):
    missing = client.post(
        "/auth/password-reset/request",
        json={"email": "missing@example.com"},
    )
    assert missing.status_code == 202
    assert missing.json()["development_reset_token"] is None
    assert "If the account exists" in missing.json()["message"]
