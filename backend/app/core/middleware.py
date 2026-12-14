from __future__ import annotations

import logging
import re
import time
import uuid
from collections.abc import Awaitable, Callable

from fastapi import Request, Response
from starlette.middleware.base import BaseHTTPMiddleware

from app.core.logging import actor_id_ctx, request_id_ctx

logger = logging.getLogger("kavach.http")

REQUEST_ID_HEADER = "X-Request-ID"
API_VERSION_HEADER = "X-API-Version"
_SAFE_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


def sanitize_request_id(candidate: str | None) -> str:
    """Validate client-supplied request IDs to prevent log injection; generate UUID4 otherwise."""
    if candidate and _SAFE_REQUEST_ID_RE.fullmatch(candidate.strip()):
        return candidate.strip()
    return str(uuid.uuid4())


class ApiVersionMiddleware(BaseHTTPMiddleware):
    """Attaches the canonical X-API-Version header to every HTTP response (including 304/errors)."""

    def __init__(self, app: Callable[..., Awaitable[None]], *, api_version: str) -> None:
        super().__init__(app)
        self._api_version = api_version

    async def dispatch(
        self,
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        response = await call_next(request)
        response.headers[API_VERSION_HEADER] = self._api_version
        return response


class RequestContextLoggingMiddleware(BaseHTTPMiddleware):
    """Attaches a sanitized request ID to contextvars, response headers, and structured logs."""

    async def dispatch(
        self,
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        req_id = sanitize_request_id(request.headers.get(REQUEST_ID_HEADER))
        req_token = request_id_ctx.set(req_id)
        actor_token = actor_id_ctx.set(None)
        request.state.request_id = req_id

        start = time.perf_counter()
        status_code = 500
        try:
            response = await call_next(request)
            status_code = response.status_code
            response.headers[REQUEST_ID_HEADER] = req_id
            return response
        finally:
            duration_ms = round((time.perf_counter() - start) * 1000, 2)
            logger.info(
                "HTTP request completed",
                extra={
                    "request_id": req_id,
                    "method": request.method,
                    "path": request.url.path,
                    "status_code": status_code,
                    "duration_ms": duration_ms,
                    "client_ip": request.client.host if request.client else None,
                },
            )
            request_id_ctx.reset(req_token)
            actor_id_ctx.reset(actor_token)


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Applies baseline defensive HTTP response headers (HSTS, nosniff, Referrer-Policy) to API responses."""

    def __init__(
        self,
        app: Callable[..., Awaitable[None]],
        *,
        hsts_max_age: int = 63_072_000,
    ) -> None:
        super().__init__(app)
        self._hsts_value = f"max-age={hsts_max_age}; includeSubDomains; preload"

    async def dispatch(
        self,
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        response = await call_next(request)
        response.headers.setdefault("Strict-Transport-Security", self._hsts_value)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault(
            "Permissions-Policy",
            "camera=(), microphone=(), geolocation=()",
        )
        if request.url.path.startswith("/api/"):
            response.headers.setdefault("Cache-Control", "no-store")
        return response
