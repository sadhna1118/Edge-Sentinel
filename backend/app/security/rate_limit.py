"""Thread-safe sliding-window rate limiter returning HTTP 429 on abuse."""

from __future__ import annotations

import threading
import time
from collections import deque
from typing import Deque, Dict, Tuple

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from app.config import get_settings


class SlidingWindowRateLimiter:
    def __init__(self, window_seconds: int = 60, max_buckets: int = 10_000) -> None:
        self.window_seconds = window_seconds
        self.max_buckets = max_buckets
        self._buckets: Dict[Tuple[str, str], Deque[float]] = {}
        self._lock = threading.Lock()

    def allow(self, client_key: str, bucket: str, limit: int) -> Tuple[bool, int]:
        now = time.monotonic()
        cutoff = now - self.window_seconds
        key = (client_key, bucket)
        with self._lock:
            if len(self._buckets) >= self.max_buckets and key not in self._buckets:
                # Evict stale empty buckets to prevent memory-exhaustion DoS
                stale = [k for k, dq in self._buckets.items() if not dq or dq[-1] <= cutoff]
                for k in stale:
                    self._buckets.pop(k, None)
                if len(self._buckets) >= self.max_buckets:
                    self._buckets.pop(next(iter(self._buckets)), None)
            q = self._buckets.setdefault(key, deque())
            while q and q[0] <= cutoff:
                q.popleft()
            if len(q) >= limit:
                retry_after = max(1, int(self.window_seconds - (now - q[0])) + 1)
                return False, retry_after
            q.append(now)
            return True, 0

    def reset(self) -> None:
        with self._lock:
            self._buckets.clear()


rate_limiter = SlidingWindowRateLimiter(window_seconds=60)


class RateLimitMiddleware(BaseHTTPMiddleware):
    """Applies per-IP sliding-window rate limits with stricter bucket on login."""

    async def dispatch(self, request: Request, call_next) -> Response:
        path = request.url.path
        if path in {"/api/v1/health", "/docs", "/openapi.json"} or path.startswith("/ws/"):
            return await call_next(request)

        settings = get_settings()
        client_ip = request.client.host if request.client else "unknown"
        if path == "/api/v1/auth/login" and request.method == "POST":
            bucket = "auth_login"
            limit = int(request.app.state.login_rate_limit) if hasattr(request.app.state, "login_rate_limit") else 20
        else:
            bucket = "api_default"
            limit = int(getattr(request.app.state, "api_rate_limit", settings.rate_limit_per_minute))

        allowed, retry_after = rate_limiter.allow(client_ip, bucket, limit)
        if not allowed:
            return JSONResponse(
                status_code=429,
                content={"detail": "Rate limit exceeded. Retry later."},
                headers={"Retry-After": str(retry_after)},
            )
        return await call_next(request)
