from __future__ import annotations

from fastapi.testclient import TestClient

DEFAULT_PASSWORD = "correct horse battery staple"


def register_user(
    client: TestClient,
    *,
    email: str = "engineer@example.com",
    password: str = DEFAULT_PASSWORD,
):
    response = client.post("/auth/register", json={"email": email, "password": password})
    assert response.status_code == 201, response.text
    return response.json()


def register_verified_user(
    client: TestClient,
    *,
    email: str = "engineer@example.com",
    password: str = DEFAULT_PASSWORD,
):
    registration = register_user(client, email=email, password=password)
    token = registration["development_verification_token"]
    response = client.post("/auth/verify-email", json={"token": token})
    assert response.status_code == 200, response.text
    return registration


def login_user(
    client: TestClient,
    *,
    email: str = "engineer@example.com",
    password: str = DEFAULT_PASSWORD,
):
    response = client.post("/auth/login", json={"email": email, "password": password})
    assert response.status_code == 200, response.text
    return response.json()
