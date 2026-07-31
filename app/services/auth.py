from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from uuid import uuid4

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.security import (
    create_access_token,
    hash_opaque_token,
    new_opaque_token,
    token_hash_matches,
)
from app.models import OneTimeToken, RefreshSession, User

EMAIL_VERIFICATION = "email_verification"
PASSWORD_RESET = "password_reset"  # noqa: S105 - token purpose label, not a secret


@dataclass(frozen=True)
class SessionTokens:
    access_token: str
    refresh_token: str
    csrf_token: str


class RefreshRejected(Exception):
    pass


class RefreshReuseDetected(RefreshRejected):
    pass


def _as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def user_agent_fingerprint(value: str | None) -> str | None:
    if not value:
        return None
    return hashlib.sha256(value[:512].encode("utf-8")).hexdigest()


def create_one_time_token(
    db: Session,
    *,
    user: User,
    purpose: str,
    ttl_seconds: int,
) -> str:
    now = datetime.now(UTC)
    db.execute(
        update(OneTimeToken)
        .where(
            OneTimeToken.user_id == user.id,
            OneTimeToken.purpose == purpose,
            OneTimeToken.used_at.is_(None),
        )
        .values(used_at=now)
    )
    raw = new_opaque_token()
    db.add(
        OneTimeToken(
            user_id=user.id,
            purpose=purpose,
            token_hash=hash_opaque_token(raw),
            expires_at=now + timedelta(seconds=ttl_seconds),
        )
    )
    return raw


def consume_one_time_token(db: Session, *, raw_token: str, purpose: str) -> User | None:
    now = datetime.now(UTC)
    token_hash = hash_opaque_token(raw_token)
    result = db.execute(
        update(OneTimeToken)
        .where(
            OneTimeToken.token_hash == token_hash,
            OneTimeToken.purpose == purpose,
            OneTimeToken.used_at.is_(None),
            OneTimeToken.expires_at > now,
        )
        .values(used_at=now)
        .returning(OneTimeToken.user_id)
    ).first()
    if not result:
        return None
    return db.get(User, result[0])


def issue_session_tokens(
    db: Session,
    *,
    user: User,
    settings: Settings,
    user_agent: str | None,
    family_id: str | None = None,
) -> SessionTokens:
    raw_refresh = new_opaque_token()
    raw_csrf = new_opaque_token()
    family = family_id or str(uuid4())
    now = datetime.now(UTC)
    db.add(
        RefreshSession(
            user_id=user.id,
            family_id=family,
            token_hash=hash_opaque_token(raw_refresh),
            csrf_hash=hash_opaque_token(raw_csrf),
            expires_at=now + timedelta(seconds=settings.refresh_token_ttl_seconds),
            user_agent_hash=user_agent_fingerprint(user_agent),
        )
    )
    access = create_access_token(user_id=user.id, role=user.role, settings=settings)
    return SessionTokens(access, raw_refresh, raw_csrf)


def rotate_refresh_token(
    db: Session,
    *,
    raw_refresh: str,
    raw_csrf: str,
    settings: Settings,
    user_agent: str | None,
) -> SessionTokens:
    now = datetime.now(UTC)
    token_hash = hash_opaque_token(raw_refresh)
    current = db.scalar(select(RefreshSession).where(RefreshSession.token_hash == token_hash))
    if not current:
        raise RefreshRejected("Invalid refresh session")

    if current.revoked_at is not None:
        db.execute(
            update(RefreshSession)
            .where(
                RefreshSession.family_id == current.family_id,
                RefreshSession.revoked_at.is_(None),
            )
            .values(revoked_at=now)
        )
        db.commit()
        raise RefreshReuseDetected("Refresh-token reuse detected")

    if _as_utc(current.expires_at) <= now:
        current.revoked_at = now
        db.commit()
        raise RefreshRejected("Expired refresh session")

    if not token_hash_matches(raw_csrf, current.csrf_hash):
        raise RefreshRejected("Invalid CSRF token")

    claimed = db.execute(
        update(RefreshSession)
        .where(RefreshSession.id == current.id, RefreshSession.revoked_at.is_(None))
        .values(revoked_at=now, last_used_at=now)
    )
    if claimed.rowcount != 1:
        db.execute(
            update(RefreshSession)
            .where(
                RefreshSession.family_id == current.family_id,
                RefreshSession.revoked_at.is_(None),
            )
            .values(revoked_at=now)
        )
        db.commit()
        raise RefreshReuseDetected("Concurrent refresh-token reuse detected")

    user = db.get(User, current.user_id)
    if not user or not user.is_active or not user.email_verified:
        db.execute(
            update(RefreshSession)
            .where(
                RefreshSession.family_id == current.family_id,
                RefreshSession.revoked_at.is_(None),
            )
            .values(revoked_at=now)
        )
        db.commit()
        raise RefreshRejected("Inactive account")

    tokens = issue_session_tokens(
        db,
        user=user,
        settings=settings,
        user_agent=user_agent,
        family_id=current.family_id,
    )
    db.flush()
    replacement = db.scalar(
        select(RefreshSession).where(
            RefreshSession.token_hash == hash_opaque_token(tokens.refresh_token)
        )
    )
    current.replaced_by_id = replacement.id if replacement else None
    return tokens


def revoke_refresh_family(db: Session, *, raw_refresh: str) -> None:
    token_hash = hash_opaque_token(raw_refresh)
    current = db.scalar(select(RefreshSession).where(RefreshSession.token_hash == token_hash))
    if not current:
        return
    db.execute(
        update(RefreshSession)
        .where(
            RefreshSession.family_id == current.family_id,
            RefreshSession.revoked_at.is_(None),
        )
        .values(revoked_at=datetime.now(UTC))
    )


def refresh_csrf_is_valid(db: Session, *, raw_refresh: str, raw_csrf: str) -> bool:
    token_hash = hash_opaque_token(raw_refresh)
    current = db.scalar(select(RefreshSession).where(RefreshSession.token_hash == token_hash))
    if not current or current.revoked_at is not None:
        return False
    return token_hash_matches(raw_csrf, current.csrf_hash)


def revoke_all_user_sessions(db: Session, *, user_id: str) -> None:
    db.execute(
        update(RefreshSession)
        .where(RefreshSession.user_id == user_id, RefreshSession.revoked_at.is_(None))
        .values(revoked_at=datetime.now(UTC))
    )
