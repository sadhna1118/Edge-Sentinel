"""HMAC-SHA256 collector ingestion signature verification with replay window."""

from __future__ import annotations

import hashlib
import hmac
import threading
import time

from fastapi import HTTPException, status

from app.config import get_settings

SIGNATURE_HEADER = "X-Collector-Signature"
TIMESTAMP_HEADER = "X-Collector-Timestamp"

_seen_nonces: dict[str, int] = {}
_nonce_lock = threading.Lock()
_MAX_SEEN_NONCES = 10_000


def reset_hmac_replay_cache() -> None:
    with _nonce_lock:
        _seen_nonces.clear()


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

    # Anti-replay cache: block exact duplicate signed requests inside the skew window.
    replay_key = f"{ts_val}:{provided}"
    expiry = now + settings.hmac_max_skew_seconds + 5
    with _nonce_lock:
        expired = [k for k, v in _seen_nonces.items() if v < now]
        for k in expired:
            _seen_nonces.pop(k, None)
        if replay_key in _seen_nonces:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Replayed collector request rejected",
            )
        if len(_seen_nonces) >= _MAX_SEEN_NONCES:
            oldest = min(_seen_nonces, key=lambda k: _seen_nonces[k])
            _seen_nonces.pop(oldest, None)
        _seen_nonces[replay_key] = expiry
