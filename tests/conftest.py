from __future__ import annotations

import os
import tempfile
from collections.abc import Generator
from pathlib import Path
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

TEST_DATABASE = Path(tempfile.gettempdir()) / f"secure-auth-lab-{uuid4()}.db"
os.environ.update(
    {
        "APP_ENV": "test",
        "DATABASE_URL": f"sqlite+pysqlite:///{TEST_DATABASE}",
        "JWT_SECRET": "test-only-secret-that-is-long-enough-for-validation",
        "COOKIE_SECURE": "false",
        "EXPOSE_DEV_TOKENS": "true",
        "AUTO_CREATE_SCHEMA": "true",
        "ALLOWED_HOSTS": '["testserver","localhost"]',
        "LOGIN_MAX_FAILURES": "3",
    }
)

from app.db.database import Base, engine  # noqa: E402
from app.main import create_app  # noqa: E402
from app.services.rate_limit import login_rate_limiter  # noqa: E402


@pytest.fixture(autouse=True)
def clean_database() -> Generator[None, None, None]:
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    login_rate_limiter.clear_all()
    yield


@pytest.fixture
def app():
    return create_app()


@pytest.fixture
def client(app) -> Generator[TestClient, None, None]:
    with TestClient(app) as test_client:
        yield test_client


def pytest_sessionfinish(session, exitstatus):  # noqa: ARG001
    engine.dispose()
    TEST_DATABASE.unlink(missing_ok=True)
