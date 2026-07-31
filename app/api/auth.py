from __future__ import annotations

import hashlib
from datetime import UTC, datetime

from fastapi import APIRouter, Header, HTTPException, Request, Response, status
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from app.api.dependencies import AppSettings, CurrentUser, DatabaseSession
from app.core.security import (
    dummy_password_hash,
    hash_password,
    verify_and_update_password,
    verify_password,
)
from app.models import User
from app.schemas.auth import (
    LoginRequest,
    MessageResponse,
    PasswordResetConfirmRequest,
    PasswordResetRequest,
    PasswordResetRequestedResponse,
    RegisterRequest,
    RegistrationResponse,
    TokenResponse,
    UserResponse,
    VerifyEmailRequest,
)
from app.services.auth import (
    EMAIL_VERIFICATION,
    PASSWORD_RESET,
    RefreshRejected,
    RefreshReuseDetected,
    consume_one_time_token,
    create_one_time_token,
    issue_session_tokens,
    refresh_csrf_is_valid,
    revoke_all_user_sessions,
    revoke_refresh_family,
    rotate_refresh_token,
)
from app.services.rate_limit import login_rate_limiter

router = APIRouter(prefix="/auth", tags=["authentication"])


def _set_refresh_cookie(response: Response, raw_token: str, settings: AppSettings) -> None:
    response.set_cookie(
        key=settings.refresh_cookie_name,
        value=raw_token,
        max_age=settings.refresh_token_ttl_seconds,
        httponly=True,
        secure=settings.cookie_secure,
        samesite=settings.cookie_samesite,
        domain=settings.cookie_domain,
        path="/auth",
    )


def _clear_refresh_cookie(response: Response, settings: AppSettings) -> None:
    response.delete_cookie(
        key=settings.refresh_cookie_name,
        domain=settings.cookie_domain,
        path="/auth",
        secure=settings.cookie_secure,
        httponly=True,
        samesite=settings.cookie_samesite,
    )


def _login_key(email: str, request: Request) -> str:
    client_ip = request.client.host if request.client else "unknown"
    return hashlib.sha256(f"{email}|{client_ip}".encode()).hexdigest()


@router.post(
    "/register",
    response_model=RegistrationResponse,
    status_code=status.HTTP_201_CREATED,
)
def register(payload: RegisterRequest, db: DatabaseSession, settings: AppSettings):
    user = User(
        email=str(payload.email),
        password_hash=hash_password(payload.password),
    )
    db.add(user)
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail="An account already exists") from exc

    raw_token = create_one_time_token(
        db,
        user=user,
        purpose=EMAIL_VERIFICATION,
        ttl_seconds=settings.email_verification_ttl_seconds,
    )
    db.commit()
    db.refresh(user)
    return RegistrationResponse(
        user=UserResponse.model_validate(user),
        message="Registration accepted. Verify the email address before signing in.",
        development_verification_token=raw_token if settings.expose_dev_tokens else None,
    )


@router.post("/verify-email", response_model=MessageResponse)
def verify_email(payload: VerifyEmailRequest, db: DatabaseSession):
    user = consume_one_time_token(db, raw_token=payload.token, purpose=EMAIL_VERIFICATION)
    if not user:
        db.rollback()
        raise HTTPException(status_code=400, detail="Invalid or expired verification token")
    user.email_verified = True
    db.commit()
    return MessageResponse(message="Email address verified")


@router.post("/login", response_model=TokenResponse)
def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    db: DatabaseSession,
    settings: AppSettings,
):
    key = _login_key(str(payload.email), request)
    if login_rate_limiter.is_blocked(
        key,
        maximum=settings.login_max_failures,
        window_seconds=settings.login_window_seconds,
    ):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many failed attempts. Try again later.",
            headers={"Retry-After": str(settings.login_window_seconds)},
        )

    user = db.scalar(select(User).where(User.email == str(payload.email)))
    encoded_hash = user.password_hash if user else dummy_password_hash()
    valid_password, replacement_hash = verify_and_update_password(payload.password, encoded_hash)
    if not user or not valid_password:
        login_rate_limiter.record_failure(key, window_seconds=settings.login_window_seconds)
        raise HTTPException(status_code=401, detail="Invalid email or password")

    if not user.is_active:
        raise HTTPException(status_code=403, detail="Account is disabled")
    if not user.email_verified:
        raise HTTPException(status_code=403, detail="Email verification required")

    login_rate_limiter.clear(key)
    if replacement_hash:
        user.password_hash = replacement_hash

    tokens = issue_session_tokens(
        db,
        user=user,
        settings=settings,
        user_agent=request.headers.get("user-agent"),
    )
    db.commit()
    _set_refresh_cookie(response, tokens.refresh_token, settings)
    response.headers["Cache-Control"] = "no-store"
    return TokenResponse(
        access_token=tokens.access_token,
        expires_in=settings.access_token_ttl_seconds,
        csrf_token=tokens.csrf_token,
    )


@router.post("/refresh", response_model=TokenResponse)
def refresh(
    request: Request,
    response: Response,
    db: DatabaseSession,
    settings: AppSettings,
    x_csrf_token: str | None = Header(default=None, alias="X-CSRF-Token"),
):
    raw_refresh = request.cookies.get(settings.refresh_cookie_name)
    if not raw_refresh or not x_csrf_token:
        _clear_refresh_cookie(response, settings)
        raise HTTPException(status_code=401, detail="Refresh session required")

    try:
        tokens = rotate_refresh_token(
            db,
            raw_refresh=raw_refresh,
            raw_csrf=x_csrf_token,
            settings=settings,
            user_agent=request.headers.get("user-agent"),
        )
        db.commit()
    except RefreshReuseDetected as exc:
        _clear_refresh_cookie(response, settings)
        raise HTTPException(status_code=401, detail="Refresh-token reuse detected") from exc
    except RefreshRejected as exc:
        db.rollback()
        _clear_refresh_cookie(response, settings)
        raise HTTPException(status_code=401, detail="Invalid refresh session") from exc

    _set_refresh_cookie(response, tokens.refresh_token, settings)
    response.headers["Cache-Control"] = "no-store"
    return TokenResponse(
        access_token=tokens.access_token,
        expires_in=settings.access_token_ttl_seconds,
        csrf_token=tokens.csrf_token,
    )


@router.post("/logout", response_model=MessageResponse)
def logout(
    request: Request,
    response: Response,
    db: DatabaseSession,
    settings: AppSettings,
    x_csrf_token: str | None = Header(default=None, alias="X-CSRF-Token"),
):
    raw_refresh = request.cookies.get(settings.refresh_cookie_name)
    if raw_refresh:
        if not x_csrf_token or not refresh_csrf_is_valid(
            db, raw_refresh=raw_refresh, raw_csrf=x_csrf_token
        ):
            raise HTTPException(status_code=403, detail="CSRF token required")
        revoke_refresh_family(db, raw_refresh=raw_refresh)
        db.commit()
    _clear_refresh_cookie(response, settings)
    return MessageResponse(message="Signed out")


@router.get("/me", response_model=UserResponse)
def me(current_user: CurrentUser):
    return current_user


@router.post(
    "/password-reset/request",
    response_model=PasswordResetRequestedResponse,
    status_code=status.HTTP_202_ACCEPTED,
)
def request_password_reset(
    payload: PasswordResetRequest,
    db: DatabaseSession,
    settings: AppSettings,
):
    user = db.scalar(select(User).where(User.email == str(payload.email)))
    raw_token: str | None = None
    if user and user.is_active:
        raw_token = create_one_time_token(
            db,
            user=user,
            purpose=PASSWORD_RESET,
            ttl_seconds=settings.password_reset_ttl_seconds,
        )
        db.commit()
    return PasswordResetRequestedResponse(
        message="If the account exists, password-reset instructions have been created.",
        development_reset_token=(raw_token if settings.expose_dev_tokens and raw_token else None),
    )


@router.post("/password-reset/confirm", response_model=MessageResponse)
def confirm_password_reset(payload: PasswordResetConfirmRequest, db: DatabaseSession):
    user = consume_one_time_token(db, raw_token=payload.token, purpose=PASSWORD_RESET)
    if not user:
        db.rollback()
        raise HTTPException(status_code=400, detail="Invalid or expired reset token")
    if verify_password(payload.new_password, user.password_hash):
        db.rollback()
        raise HTTPException(status_code=400, detail="Choose a different password")
    user.password_hash = hash_password(payload.new_password)
    user.updated_at = datetime.now(UTC)
    revoke_all_user_sessions(db, user_id=user.id)
    db.commit()
    return MessageResponse(message="Password changed; existing sessions were revoked")
