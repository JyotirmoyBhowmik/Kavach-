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
_SAFE_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


def sanitize_request_id(candidate: str | None) -> str:
    """Validate client-supplied request IDs to prevent log injection; generate UUID4 otherwise."""
    if candidate and _SAFE_REQUEST_ID_RE.fullmatch(candidate.strip()):
        return candidate.strip()
    return str(uuid.uuid4())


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
    """Applies baseline defensive HTTP response headers to API responses."""

    async def dispatch(
        self,
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault(
            "Permissions-Policy",
            "camera=(), microphone=(), geolocation=()",
        )
        if request.url.path.startswith("/api/"):
            response.headers.setdefault("Cache-Control", "no-store")
        return response
