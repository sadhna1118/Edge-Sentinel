"""HMAC-SHA256 collector ingestion signature verification with replay window."""

from __future__ import annotations

import hashlib
import hmac
import time

from fastapi import HTTPException, status

from app.config import get_settings

SIGNATURE_HEADER = "X-Collector-Signature"
TIMESTAMP_HEADER = "X-Collector-Timestamp"


def compute_collector_signature(timestamp_str: str, raw_body: bytes, secret: str) -> str:
    msg = timestamp_str.encode("utf-8") + b"." + raw_body
    return hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()


def verify_collector_hmac(timestamp_str: str, signature_hex: str, raw_body: bytes) -> None:
    settings = get_settings()
    settings.ensure_secrets_configured()

    if not timestamp_str or not signature_hex:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing collector HMAC signature or timestamp headers",
        )

    try:
        ts_val = int(timestamp_str)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid collector timestamp header",
        ) from exc

    now = int(time.time())
    if abs(now - ts_val) > settings.hmac_max_skew_seconds:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Collector timestamp outside allowed replay window",
        )

    provided = signature_hex.strip().lower()
    if provided.startswith("sha256="):
        provided = provided[7:]

    expected = compute_collector_signature(timestamp_str, raw_body, settings.collector_hmac_secret)
    if not hmac.compare_digest(provided, expected):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid collector HMAC-SHA256 signature",
        )
