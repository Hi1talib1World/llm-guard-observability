"""
Security middleware: API key authentication and sliding-window rate limiting.

Provides two independent ASGI middleware classes that can be stacked on the
FastAPI app.
"""

import hashlib
import logging
import os
import time
from collections import defaultdict
from collections.abc import Callable

from fastapi import Request, Response
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse

logger = logging.getLogger("LLMGuard.Security")


# ---------------------------------------------------------------------------
# API Key Authentication
# ---------------------------------------------------------------------------


class APIKeyAuthMiddleware(BaseHTTPMiddleware):
    """
    Bearer-token API key authentication middleware.

    Keys are read from the ``LLM_GUARD_API_KEYS`` environment variable
    (comma-separated).  Requests to health / metrics endpoints are exempt.
    When no keys are configured the middleware is a pass-through (open mode).
    """

    EXEMPT_PATHS = {"/health", "/healthz", "/metrics", "/docs", "/openapi.json", "/redoc"}

    def __init__(self, app: Callable):
        super().__init__(app)
        raw = os.environ.get("LLM_GUARD_API_KEYS", "")
        self._key_hashes: set[str] = set()
        if raw.strip():
            for key in raw.split(","):
                key = key.strip()
                if key:
                    self._key_hashes.add(hashlib.sha256(key.encode()).hexdigest())
        self._enabled = len(self._key_hashes) > 0
        if self._enabled:
            logger.info(f"[AUTH] API key authentication enabled ({len(self._key_hashes)} key(s) loaded)")
        else:
            logger.info("[AUTH] No API keys configured — running in open mode")

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        if not self._enabled:
            return await call_next(request)

        if request.url.path in self.EXEMPT_PATHS:
            return await call_next(request)

        auth_header = request.headers.get("Authorization", "")
        if not auth_header.startswith("Bearer "):
            return JSONResponse(
                status_code=401,
                content={
                    "error": "Unauthorized",
                    "details": "Missing or invalid Authorization header. Use: Bearer <api-key>",
                },
            )

        token = auth_header[7:].strip()
        token_hash = hashlib.sha256(token.encode()).hexdigest()
        if token_hash not in self._key_hashes:
            return JSONResponse(
                status_code=403,
                content={"error": "Forbidden", "details": "Invalid API key"},
            )

        return await call_next(request)


# ---------------------------------------------------------------------------
# Sliding Window Rate Limiter
# ---------------------------------------------------------------------------


class RateLimitMiddleware(BaseHTTPMiddleware):
    """
    Per-client sliding-window rate limiter.

    Identifies clients by ``X-Tenant-ID`` header or remote IP.  Configurable
    via environment variables:
      - ``LLM_GUARD_RATE_LIMIT``: max requests per window (default 100)
      - ``LLM_GUARD_RATE_WINDOW``: window duration in seconds (default 60)
    """

    EXEMPT_PATHS = {"/health", "/healthz", "/metrics", "/docs", "/openapi.json", "/redoc"}

    def __init__(self, app: Callable):
        super().__init__(app)
        self._max_requests = int(os.environ.get("LLM_GUARD_RATE_LIMIT", "100"))
        self._window_seconds = int(os.environ.get("LLM_GUARD_RATE_WINDOW", "60"))
        # client_id -> list of timestamps
        self._windows: dict[str, list[float]] = defaultdict(list)
        logger.info(f"[RATE LIMIT] {self._max_requests} requests per {self._window_seconds}s window")

    def _get_client_id(self, request: Request) -> str:
        tenant = request.headers.get("X-Tenant-ID")
        if tenant:
            return f"tenant:{tenant}"
        client_host = request.client.host if request.client else "unknown"
        return f"ip:{client_host}"

    def _prune_window(self, client_id: str, now: float) -> None:
        cutoff = now - self._window_seconds
        timestamps = self._windows[client_id]
        # Remove expired entries
        while timestamps and timestamps[0] < cutoff:
            timestamps.pop(0)

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        if request.url.path in self.EXEMPT_PATHS:
            return await call_next(request)

        now = time.time()
        client_id = self._get_client_id(request)
        self._prune_window(client_id, now)

        if len(self._windows[client_id]) >= self._max_requests:
            retry_after = int(self._window_seconds - (now - self._windows[client_id][0]))
            return JSONResponse(
                status_code=429,
                content={
                    "error": "Rate Limit Exceeded",
                    "details": f"Max {self._max_requests} requests per {self._window_seconds}s. Retry after {max(1, retry_after)}s.",
                },
                headers={"Retry-After": str(max(1, retry_after))},
            )

        self._windows[client_id].append(now)
        return await call_next(request)
