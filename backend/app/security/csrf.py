"""CSRF double-submit cookie token signing and timing-safe validation."""

from __future__ import annotations

import hashlib
import hmac
import secrets

from fastapi import HTTPException, Request, Response, status

from app.config import get_settings

CSRF_COOKIE_NAME = "es_csrf_token"
CSRF_HEADER_NAME = "X-CSRF-Token"


def _sign_nonce(nonce: str) -> str:
    settings = get_settings()
    settings.ensure_secrets_configured()
    digest = hmac.new(
        settings.csrf_secret.encode("utf-8"),
        nonce.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return f"{nonce}.{digest}"


def _verify_token_format(token: str) -> bool:
    if not token or "." not in token:
        return False
    nonce, sig = token.split(".", 1)
    if len(nonce) < 16 or len(sig) != 64:
        return False
    expected = _sign_nonce(nonce)
    return hmac.compare_digest(token, expected)


def issue_csrf_cookie(response: Response) -> str:
    settings = get_settings()
    nonce = secrets.token_urlsafe(24)
    token = _sign_nonce(nonce)
    response.set_cookie(
        key=CSRF_COOKIE_NAME,
        value=token,
        httponly=False,  # Readable by same-origin JS for double-submit header
        samesite="strict",
        secure=settings.cookie_secure,
        max_age=settings.jwt_expire_minutes * 60,
        path="/",
    )
    return token


def clear_csrf_cookie(response: Response) -> None:
    settings = get_settings()
    response.delete_cookie(
        key=CSRF_COOKIE_NAME,
        path="/",
        samesite="strict",
        secure=settings.cookie_secure,
    )


def verify_csrf(request: Request) -> None:
    """Validate Origin/Referer allow-list + double-submit CSRF cookie/header on mutating requests."""
    if request.method in {"GET", "HEAD", "OPTIONS"}:
        return
    settings = get_settings()
    origin = request.headers.get("origin", "").strip()
    if origin:
        allowed_origins = set(settings.cors_origin_list)
        if origin not in allowed_origins:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Cross-origin mutating request rejected",
            )
    cookie_token = request.cookies.get(CSRF_COOKIE_NAME, "")
    header_token = request.headers.get(CSRF_HEADER_NAME, "")
    if not cookie_token or not header_token:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Missing CSRF token cookie or X-CSRF-Token header",
        )
    if not hmac.compare_digest(cookie_token, header_token) or not _verify_token_format(cookie_token):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid CSRF token",
        )
