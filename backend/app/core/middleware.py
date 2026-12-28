from __future__ import annotations

import logging
import re
import time
import uuid
from collections.abc import Awaitable, Callable
from typing import Any

from fastapi import Request, Response
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

from app.core.errors import ErrorCode, build_problem_response
from app.core.logging import (
    acting_context_ctx,
    actor_id_ctx,
    request_id_ctx,
    span_id_ctx,
    tenant_id_ctx,
    trace_id_ctx,
)
from app.core.metrics import metrics_registry
from app.core.observability import bind_observability_context
from app.core.tracing import TRACEPARENT_HEADER, parse_or_generate_traceparent

logger = logging.getLogger("kavach.http")

REQUEST_ID_HEADER = "X-Request-ID"
API_VERSION_HEADER = "X-API-Version"
DEPRECATION_HEADER = "Deprecation"
SUNSET_HEADER = "Sunset"
DEPRECATION_DOCS_URL = "https://kavach.jyotirmoyb.com/docs/api/versioning-and-deprecation"
_SAFE_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


def sanitize_request_id(candidate: str | None) -> str:
    """Validate client-supplied request IDs to prevent log injection; generate UUID4 otherwise."""
    if candidate and _SAFE_REQUEST_ID_RE.fullmatch(candidate.strip()):
        return candidate.strip()
    return str(uuid.uuid4())


class ApiVersionMiddleware(BaseHTTPMiddleware):
    """Attaches X-API-Version and RFC 8594 Deprecation/Sunset headers when routes are deprecated."""

    def __init__(
        self,
        app: Callable[..., Awaitable[None]],
        *,
        api_version: str,
        sunset_http_date: str | None = None,
    ) -> None:
        super().__init__(app)
        self._api_version = api_version
        self._sunset_http_date = sunset_http_date

    async def dispatch(
        self,
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        response = await call_next(request)
        response.headers[API_VERSION_HEADER] = self._api_version
        route = request.scope.get("route")
        if getattr(route, "deprecated", False):
            response.headers.setdefault(DEPRECATION_HEADER, "true")
            response.headers.setdefault("Link", f'<{DEPRECATION_DOCS_URL}>; rel="deprecation"')
            if self._sunset_http_date:
                response.headers.setdefault(SUNSET_HEADER, self._sunset_http_date)
        return response


class RequestContextLoggingMiddleware(BaseHTTPMiddleware):
    """Attaches a sanitized request ID to contextvars, Sentry scope, response headers, and JSON logs."""

    async def dispatch(
        self,
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        req_id = sanitize_request_id(request.headers.get(REQUEST_ID_HEADER))
        trace_id, _parent_span_id, active_span_id, resp_traceparent = parse_or_generate_traceparent(
            request.headers.get(TRACEPARENT_HEADER)
        )
        req_token = request_id_ctx.set(req_id)
        actor_token = actor_id_ctx.set(None)
        tenant_token = tenant_id_ctx.set(None)
        trace_token = trace_id_ctx.set(trace_id)
        span_token = span_id_ctx.set(active_span_id)
        acting_token = acting_context_ctx.set(None)
        request.state.request_id = req_id
        request.state.trace_id = trace_id
        bind_observability_context(request_id=req_id, trace_id=trace_id)

        start = time.perf_counter()
        status_code = 500
        try:
            response = await call_next(request)
            status_code = response.status_code
            response.headers[REQUEST_ID_HEADER] = req_id
            response.headers[TRACEPARENT_HEADER] = resp_traceparent
            return response
        finally:
            duration_s = max(0.0, time.perf_counter() - start)
            duration_ms = round(duration_s * 1000, 2)
            route_obj = request.scope.get("route")
            route_template = getattr(route_obj, "path", None) or request.url.path
            if request.url.path != "/metrics":
                metrics_registry.record_http_request(
                    method=request.method,
                    route=str(route_template),
                    status_code=status_code,
                    duration_seconds=duration_s,
                )
            logger.info(
                "HTTP request completed",
                extra={
                    "request_id": req_id,
                    "trace_id": trace_id,
                    "span_id": active_span_id,
                    "method": request.method,
                    "path": request.url.path,
                    "status_code": status_code,
                    "duration_ms": duration_ms,
                    "client_ip": request.client.host if request.client else None,
                },
            )
            request_id_ctx.reset(req_token)
            actor_id_ctx.reset(actor_token)
            tenant_id_ctx.reset(tenant_token)
            trace_id_ctx.reset(trace_token)
            span_id_ctx.reset(span_token)
            acting_context_ctx.reset(acting_token)


class RequestBodyLimitMiddleware:
    """Pure ASGI middleware enforcing strict request body byte ceilings BEFORE buffering into memory.

    Checks both the declared Content-Length header and the actual streamed byte count so
    chunked Transfer-Encoding payloads cannot exhaust serverless memory.
    """

    def __init__(
        self,
        app: Any,
        *,
        default_max_bytes: int = 1 * 1024 * 1024,
        upload_max_bytes: int = 4_500_000,
    ) -> None:
        self._app = app
        self._default_max_bytes = default_max_bytes
        self._upload_max_bytes = upload_max_bytes

    def _limit_for_path(self, path: str) -> int:
        if path.startswith("/internal/jobs/"):
            return 16 * 1024
        if path in ("/agent/v1/enroll", "/agent/v1/rotate"):
            return 32 * 1024
        if path == "/agent/v1/heartbeat":
            return 64 * 1024
        if path == "/agent/v1/inventory/delta":
            return 512 * 1024
        if path == "/agent/v1/inventory":
            return 2 * 1024 * 1024
        if path.endswith("/collectors/heartbeat") or path.endswith("/collectors/rotate"):
            return 64 * 1024
        if (
            path.endswith("/scans/upload")
            or path.endswith("/assets/import")
            or path.endswith("/attachments")
            or "/collectors/ingest/" in path
            or "/webhooks/" in path
        ):
            return self._upload_max_bytes
        return self._default_max_bytes

    @staticmethod
    def _too_large_response(max_bytes: int, path: str | None = None) -> JSONResponse:
        return build_problem_response(
            status_code=413,
            code=ErrorCode.REQUEST_BODY_TOO_LARGE.value,
            detail=f"Request body exceeds the maximum allowed limit of {max_bytes} bytes.",
            instance=path,
        )

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self._app(scope, receive, send)
            return

        method = str(scope.get("method", "GET")).upper()
        if method in ("GET", "HEAD", "OPTIONS"):
            await self._app(scope, receive, send)
            return

        path = str(scope.get("path", ""))
        max_bytes = self._limit_for_path(path)

        headers = {k.lower(): v for k, v in scope.get("headers", ())}
        content_length_raw = headers.get(b"content-length")
        if content_length_raw is not None:
            try:
                declared_length = int(content_length_raw.decode("ascii").strip())
            except (ValueError, UnicodeDecodeError):
                declared_length = -1
            if declared_length < 0:
                bad_resp = build_problem_response(
                    status_code=400,
                    code=ErrorCode.INVALID_CONTENT_LENGTH.value,
                    detail="Invalid Content-Length header.",
                    instance=path,
                )
                await bad_resp(scope, receive, send)
                return
            if declared_length > max_bytes:
                resp = self._too_large_response(max_bytes, path)
                await resp(scope, receive, send)
                return

        received_bytes = 0
        limit_exceeded = False

        async def _limited_receive() -> dict[str, Any]:
            nonlocal received_bytes, limit_exceeded
            message = await receive()
            if message.get("type") == "http.request":
                chunk = message.get("body", b"")
                received_bytes += len(chunk)
                if received_bytes > max_bytes:
                    limit_exceeded = True
                    raise _BodySizeExceededError(max_bytes)
            return message

        try:
            await self._app(scope, _limited_receive, send)
        except _BodySizeExceededError as exc:
            resp = self._too_large_response(exc.max_bytes, path)
            await resp(scope, receive, send)
        except Exception:
            if limit_exceeded:
                resp = self._too_large_response(max_bytes, path)
                await resp(scope, receive, send)
                return
            raise


class _BodySizeExceededError(Exception):
    def __init__(self, max_bytes: int) -> None:
        super().__init__(f"Body exceeded {max_bytes} bytes")
        self.max_bytes = max_bytes


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Applies OWASP ASVS V14.4 defensive HTTP response headers to every API response."""

    _API_CSP = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
    _DOCS_CSP = (
        "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
        "script-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'"
    )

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
        path = request.url.path
        is_docs_route = path.endswith("/docs") or path.endswith("/redoc")

        response.headers.setdefault("Strict-Transport-Security", self._hsts_value)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault(
            "Permissions-Policy",
            "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
        )
        response.headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
        response.headers.setdefault("Cross-Origin-Resource-Policy", "same-site")
        response.headers.setdefault("X-Permitted-Cross-Domain-Policies", "none")
        response.headers.setdefault("X-DNS-Prefetch-Control", "off")
        response.headers.setdefault(
            "Content-Security-Policy",
            self._DOCS_CSP if is_docs_route else self._API_CSP,
        )
        if path.startswith("/api/") or path.startswith("/internal/") or path.startswith("/agent/"):
            response.headers.setdefault("Cache-Control", "no-store")
            response.headers.setdefault("Pragma", "no-cache")
        return response


class UnhandledExceptionMiddleware:
    """Inner ASGI safeguard converting unexpected exceptions into 500 JSON responses *inside* CORS & logging.

    Starlette's built-in ServerErrorMiddleware runs outside user middleware (stripping CORS headers
    and resetting request_id contextvars before formatting 500s). Catching unhandled exceptions here
    guarantees every 500 carries Access-Control-Allow-Origin, security headers, and X-Request-ID.
    """

    def __init__(self, app: Any) -> None:
        self._app = app

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self._app(scope, receive, send)
            return

        response_started = False

        async def _send_wrapper(message: dict[str, Any]) -> None:
            nonlocal response_started
            if message.get("type") == "http.response.start":
                response_started = True
            await send(message)

        try:
            await self._app(scope, receive, _send_wrapper)
        except Exception:
            logger.exception(
                "Unhandled server exception",
                extra={
                    "method": scope.get("method"),
                    "path": scope.get("path"),
                },
            )
            if response_started:
                raise
            resp = build_problem_response(
                status_code=500,
                code=ErrorCode.INTERNAL_SERVER_ERROR.value,
                detail="An unexpected error occurred.",
                instance=str(scope.get("path") or ""),
            )
            await resp(scope, receive, send)
