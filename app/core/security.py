from __future__ import annotations

import hashlib
import hmac
import secrets
from datetime import UTC, datetime, timedelta
from functools import lru_cache
from uuid import uuid4

import jwt
from jwt import InvalidTokenError
from pwdlib import PasswordHash

from app.core.config import Settings

_password_hash = PasswordHash.recommended()


def hash_password(password: str) -> str:
    return _password_hash.hash(password)


def verify_password(password: str, encoded_hash: str) -> bool:
    try:
        return _password_hash.verify(password, encoded_hash)
    except Exception:
        return False


def verify_and_update_password(password: str, encoded_hash: str) -> tuple[bool, str | None]:
    try:
        return _password_hash.verify_and_update(password, encoded_hash)
    except Exception:
        return False, None


@lru_cache(maxsize=1)
def dummy_password_hash() -> str:
    return hash_password("not-a-real-user-password")


def new_opaque_token() -> str:
    return secrets.token_urlsafe(48)


def hash_opaque_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def token_hash_matches(raw_token: str, expected_hash: str) -> bool:
    return hmac.compare_digest(hash_opaque_token(raw_token), expected_hash)


def create_access_token(*, user_id: str, role: str, settings: Settings) -> str:
    now = datetime.now(UTC)
    payload = {
        "sub": user_id,
        "role": role,
        "type": "access",
        "jti": str(uuid4()),
        "iat": now,
        "nbf": now,
        "exp": now + timedelta(seconds=settings.access_token_ttl_seconds),
        "iss": settings.jwt_issuer,
        "aud": settings.jwt_audience,
    }
    return jwt.encode(payload, settings.jwt_secret, algorithm=settings.jwt_algorithm)


def decode_access_token(token: str, settings: Settings) -> dict:
    payload = jwt.decode(
        token,
        settings.jwt_secret,
        algorithms=[settings.jwt_algorithm],
        issuer=settings.jwt_issuer,
        audience=settings.jwt_audience,
        options={"require": ["sub", "type", "jti", "iat", "nbf", "exp", "iss", "aud"]},
    )
    if payload.get("type") != "access":
        raise InvalidTokenError("Unexpected token type")
    return payload
