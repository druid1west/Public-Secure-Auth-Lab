from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from app.core.config import Settings


def test_security_headers_are_present(client: TestClient):
    response = client.get("/healthz")
    assert response.status_code == 200
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["X-Frame-Options"] == "DENY"
    assert response.headers["Referrer-Policy"] == "no-referrer"
    assert "default-src 'none'" in response.headers["Content-Security-Policy"]


def test_production_rejects_insecure_configuration():
    with pytest.raises(ValidationError):
        Settings(
            app_env="production",
            jwt_secret="development-only-secret-change-before-deploy",
            cookie_secure=False,
            expose_dev_tokens=True,
            auto_create_schema=True,
        )


def test_short_jwt_secret_is_rejected():
    with pytest.raises(ValidationError):
        Settings(jwt_secret="too-short")
