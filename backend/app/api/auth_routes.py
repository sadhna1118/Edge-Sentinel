"""Authentication, logout, profile, and WebSocket ticket endpoints."""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.db.database import get_db
from app.db.models import User
from app.schemas import LoginRequest, LoginResponse, UserPublic
from app.security.auth import (
    clear_auth_cookie,
    create_access_token,
    create_ws_token,
    dummy_verify_password,
    get_current_user,
    revoke_token,
    set_auth_cookie,
    verify_password,
)
from app.security.csrf import clear_csrf_cookie, issue_csrf_cookie, verify_csrf
from app.storage.audit import append_audit_log

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])


def _user_public(user: User) -> UserPublic:
    return UserPublic(
        id=user.id,
        username=user.username,
        email=user.email,
        full_name=user.full_name,
        role=user.role,
    )


@router.post("/login", response_model=LoginResponse)
def login(payload: LoginRequest, response: Response, db: Session = Depends(get_db)):
    user = db.execute(
        select(User).where((User.username == payload.username.lower()) | (User.email == payload.username.lower()))
    ).scalar_one_or_none()

    if not user or not user.is_active:
        dummy_verify_password(payload.password)
        append_audit_log(
            db,
            actor=payload.username,
            role="anonymous",
            action="AUTH_LOGIN_FAILED",
            target="session",
            outcome="denied",
            details={"reason": "invalid_credentials"},
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password",
        )

    if not verify_password(user.password_hash, payload.password):
        append_audit_log(
            db,
            actor=payload.username,
            role="anonymous",
            action="AUTH_LOGIN_FAILED",
            target="session",
            outcome="denied",
            details={"reason": "invalid_credentials"},
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password",
        )

    token, _ = create_access_token(user)
    csrf_token = issue_csrf_cookie(response)
    set_auth_cookie(response, token)

    user.last_login_at = datetime.now(timezone.utc)
    append_audit_log(
        db,
        actor=user.username,
        role=user.role,
        action="AUTH_LOGIN_SUCCESS",
        target=f"user:{user.username}",
        outcome="success",
        details={"role": user.role},
    )
    settings = get_settings()
    return LoginResponse(
        user=_user_public(user),
        csrf_token=csrf_token,
        expires_in_minutes=settings.jwt_expire_minutes,
    )


@router.post("/logout")
def logout(
    request: Request,
    response: Response,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if getattr(request.state, "user_via_cookie", False):
        verify_csrf(request)
    payload = getattr(request.state, "auth_payload", {})
    exp_val = payload.get("exp")
    revoke_token(str(payload.get("jti") or ""), exp_ts=int(exp_val) if exp_val else None)
    clear_auth_cookie(response)
    clear_csrf_cookie(response)
    append_audit_log(
        db,
        actor=user.username,
        role=user.role,
        action="AUTH_LOGOUT",
        target=f"user:{user.username}",
        outcome="success",
    )
    return {"status": "logged_out"}


@router.get("/me", response_model=UserPublic)
def me(response: Response, user: User = Depends(get_current_user)):
    # Refresh CSRF token if absent on active cookie sessions
    return _user_public(user)


@router.get("/csrf")
def get_csrf_token(response: Response, user: User = Depends(get_current_user)):
    csrf_token = issue_csrf_cookie(response)
    return {"csrf_token": csrf_token}


@router.get("/ws-token")
def get_ws_token(user: User = Depends(get_current_user)):
    return {"ws_token": create_ws_token(user)}
