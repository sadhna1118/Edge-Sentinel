"""Argon2id authentication, HttpOnly SameSite=Strict JWT cookies, and RBAC."""

from __future__ import annotations

import secrets
import threading
from datetime import datetime, timedelta, timezone
from typing import Callable, Iterable, Optional, Set

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError
from fastapi import Depends, HTTPException, Request, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.db.database import get_db
from app.db.models import User

ACCESS_COOKIE_NAME = "es_access_token"
ROLE_HIERARCHY = {"ADMIN", "RESPONDER", "ANALYST", "AUDITOR"}

_password_hasher = PasswordHasher(time_cost=2, memory_cost=65536, parallelism=2)
# Precomputed dummy Argon2id hash prevents username-enumeration timing side-channels.
_DUMMY_HASH = _password_hasher.hash(secrets.token_urlsafe(32))
_revoked_jtis: dict[str, int] = {}
_revoked_lock = threading.Lock()
_MAX_REVOKED_ENTRIES = 10_000


def hash_password(password: str) -> str:
    return _password_hasher.hash(password)


def verify_password(password_hash: str, candidate: str) -> bool:
    try:
        return _password_hasher.verify(password_hash, candidate)
    except (VerifyMismatchError, InvalidHashError):
        return False


def dummy_verify_password(candidate: str) -> None:
    """Spend equivalent Argon2id CPU time when a username is not found."""
    verify_password(_DUMMY_HASH, candidate)


def create_access_token(user: User, expires_minutes: Optional[int] = None) -> tuple[str, str]:
    settings = get_settings()
    settings.ensure_secrets_configured()
    now = datetime.now(timezone.utc)
    ttl = expires_minutes if expires_minutes is not None else settings.jwt_expire_minutes
    jti = secrets.token_urlsafe(18)
    payload = {
        "sub": str(user.id),
        "username": user.username,
        "role": user.role,
        "jti": jti,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=ttl)).timestamp()),
        "iss": "edgesentinel",
        "typ": "access",
    }
    token = jwt.encode(payload, settings.jwt_secret, algorithm="HS256")
    return token, jti


def create_ws_token(user: User) -> str:
    """Short-lived token specifically scoped for WebSocket handshake."""
    settings = get_settings()
    settings.ensure_secrets_configured()
    now = datetime.now(timezone.utc)
    payload = {
        "sub": str(user.id),
        "username": user.username,
        "role": user.role,
        "jti": secrets.token_urlsafe(12),
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=5)).timestamp()),
        "iss": "edgesentinel",
        "typ": "ws",
    }
    return jwt.encode(payload, settings.jwt_secret, algorithm="HS256")


def decode_token(token: str, expected_typ: str = "access") -> dict:
    settings = get_settings()
    settings.ensure_secrets_configured()
    try:
        payload = jwt.decode(
            token,
            settings.jwt_secret,
            algorithms=["HS256"],
            issuer="edgesentinel",
            options={"require": ["sub", "role", "exp", "iat", "jti", "iss", "typ"]},
        )
    except jwt.PyJWTError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired authentication token",
        ) from exc

    if payload.get("typ") != expected_typ:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token type mismatch",
        )

    jti = payload.get("jti")
    now_ts = int(datetime.now(timezone.utc).timestamp())
    with _revoked_lock:
        if jti in _revoked_jtis and _revoked_jtis[jti] >= now_ts:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Token has been revoked",
            )
    return payload


def revoke_token(jti: str, exp_ts: Optional[int] = None) -> None:
    if not jti:
        return
    now_ts = int(datetime.now(timezone.utc).timestamp())
    ttl_exp = exp_ts if exp_ts and exp_ts > now_ts else now_ts + 86_400
    with _revoked_lock:
        # Prune expired JTIs so revocation store memory remains bounded
        expired = [k for k, v in _revoked_jtis.items() if v < now_ts]
        for k in expired:
            _revoked_jtis.pop(k, None)
        if len(_revoked_jtis) >= _MAX_REVOKED_ENTRIES:
            oldest_key = min(_revoked_jtis, key=lambda k: _revoked_jtis[k])
            _revoked_jtis.pop(oldest_key, None)
        _revoked_jtis[jti] = ttl_exp


def clear_revoked_tokens() -> None:
    with _revoked_lock:
        _revoked_jtis.clear()


def set_auth_cookie(response: Response, token: str) -> None:
    settings = get_settings()
    response.set_cookie(
        key=ACCESS_COOKIE_NAME,
        value=token,
        httponly=True,
        samesite="strict",
        secure=settings.cookie_secure,
        max_age=settings.jwt_expire_minutes * 60,
        path="/",
    )


def clear_auth_cookie(response: Response) -> None:
    settings = get_settings()
    response.delete_cookie(
        key=ACCESS_COOKIE_NAME,
        path="/",
        samesite="strict",
        secure=settings.cookie_secure,
    )


def get_current_user(request: Request, db: Session = Depends(get_db)) -> User:
    token = request.cookies.get(ACCESS_COOKIE_NAME)
    if not token:
        auth_header = request.headers.get("Authorization", "")
        if auth_header.startswith("Bearer "):
            token = auth_header[7:].strip()
    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required",
        )
    payload = decode_token(token, expected_typ="access")
    try:
        user_id = int(payload["sub"])
    except (ValueError, TypeError) as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Malformed subject") from exc

    user = db.execute(select(User).where(User.id == user_id)).scalar_one_or_none()
    if not user or not user.is_active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User inactive or not found")

    request.state.auth_payload = payload
    request.state.user_via_cookie = bool(request.cookies.get(ACCESS_COOKIE_NAME))
    return user


def require_roles(allowed_roles: Iterable[str]) -> Callable[..., User]:
    allowed = {r.upper() for r in allowed_roles}

    def _dependency(user: User = Depends(get_current_user)) -> User:
        if user.role.upper() not in allowed:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Role '{user.role}' is not authorized for this action",
            )
        return user

    return _dependency
