from __future__ import annotations

from functools import lru_cache
from typing import Literal

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    app_name: str = "Secure Auth Lab"
    app_env: Literal["development", "test", "production"] = "development"
    database_url: str = "sqlite+pysqlite:///./secure_auth_lab.db"

    # Deliberately recognizable local default; production validation rejects it.
    jwt_secret: str = "development-only-secret-change-before-deploy"  # noqa: S105
    jwt_algorithm: Literal["HS256", "HS384", "HS512"] = "HS256"
    jwt_issuer: str = "secure-auth-lab"
    jwt_audience: str = "secure-auth-lab-clients"
    access_token_ttl_seconds: int = Field(default=900, ge=60, le=3600)

    refresh_token_ttl_seconds: int = Field(default=30 * 24 * 60 * 60, ge=300)
    email_verification_ttl_seconds: int = Field(default=24 * 60 * 60, ge=300)
    password_reset_ttl_seconds: int = Field(default=30 * 60, ge=300)

    refresh_cookie_name: str = "sal_refresh"
    cookie_secure: bool = False
    cookie_samesite: Literal["lax", "strict", "none"] = "lax"
    cookie_domain: str | None = None

    allowed_origins: list[str] = ["http://localhost:3000", "http://localhost:5173"]
    allowed_hosts: list[str] = ["localhost", "127.0.0.1", "testserver"]

    expose_dev_tokens: bool = False
    auto_create_schema: bool = True

    login_window_seconds: int = Field(default=600, ge=60)
    login_max_failures: int = Field(default=5, ge=2, le=20)

    @model_validator(mode="after")
    def validate_security_posture(self) -> Settings:
        if len(self.jwt_secret) < 32:
            raise ValueError("JWT_SECRET must contain at least 32 characters")
        if self.app_env == "production":
            if self.jwt_secret.startswith("development-only"):
                raise ValueError("Production requires an explicitly configured JWT_SECRET")
            if not self.cookie_secure:
                raise ValueError("Production requires COOKIE_SECURE=true")
            if self.expose_dev_tokens:
                raise ValueError("Production cannot expose development tokens")
            if self.auto_create_schema:
                raise ValueError("Production must use Alembic instead of AUTO_CREATE_SCHEMA")
        if self.cookie_samesite == "none" and not self.cookie_secure:
            raise ValueError("SameSite=None cookies must also be Secure")
        return self


@lru_cache
def get_settings() -> Settings:
    return Settings()
