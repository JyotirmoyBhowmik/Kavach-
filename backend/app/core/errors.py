from __future__ import annotations

import logging
from enum import StrEnum
from typing import Any

from fastapi import FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.core.logging import request_id_ctx

logger = logging.getLogger("kavach.errors")


class ErrorCode(StrEnum):
    """Canonical machine-readable error codes exported in the OpenAPI contract for SDKs."""

    AUTHENTICATION_REQUIRED = "AUTHENTICATION_REQUIRED"
    TOKEN_EXPIRED = "TOKEN_EXPIRED"
    TOKEN_REUSE_DETECTED = "TOKEN_REUSE_DETECTED"
    SESSION_REVOKED = "SESSION_REVOKED"
    OIDC_NOT_CONFIGURED = "OIDC_NOT_CONFIGURED"
    OIDC_PKCE_INVALID = "OIDC_PKCE_INVALID"
    OIDC_REDIRECT_URI_INVALID = "OIDC_REDIRECT_URI_INVALID"
    OIDC_EXCHANGE_FAILED = "OIDC_EXCHANGE_FAILED"
    FORBIDDEN = "FORBIDDEN"
    ACCOUNT_LOCKED = "ACCOUNT_LOCKED"
    RATE_LIMIT_EXCEEDED = "RATE_LIMIT_EXCEEDED"
    NOT_FOUND = "NOT_FOUND"
    CONFLICT = "CONFLICT"
    VALIDATION_ERROR = "VALIDATION_ERROR"
    INVALID_CURSOR = "INVALID_CURSOR"
    INVALID_CSV = "INVALID_CSV"
    INVALID_CSV_ENCODING = "INVALID_CSV_ENCODING"
    MISSING_CSV_HEADERS = "MISSING_CSV_HEADERS"
    CSV_TOO_LARGE = "CSV_TOO_LARGE"
    CSV_ROW_LIMIT_EXCEEDED = "CSV_ROW_LIMIT_EXCEEDED"
    SCAN_FILE_TOO_LARGE = "SCAN_FILE_TOO_LARGE"
    SCAN_PAYLOAD_UNAVAILABLE = "SCAN_PAYLOAD_UNAVAILABLE"
    CONNECTOR_AUTH_FAILED = "CONNECTOR_AUTH_FAILED"
    CONNECTOR_HOST_NOT_ALLOWED = "CONNECTOR_HOST_NOT_ALLOWED"
    CONNECTOR_SSRF_BLOCKED = "CONNECTOR_SSRF_BLOCKED"
    CONNECTOR_SYNC_FAILED = "CONNECTOR_SYNC_FAILED"
    UNSUPPORTED_CONNECTOR_TYPE = "UNSUPPORTED_CONNECTOR_TYPE"
    COLLECTOR_REVOKED = "COLLECTOR_REVOKED"
    COLLECTOR_ENROLLMENT_INVALID = "COLLECTOR_ENROLLMENT_INVALID"
    COLLECTOR_SIGNATURE_INVALID = "COLLECTOR_SIGNATURE_INVALID"
    COLLECTOR_MTLS_REQUIRED = "COLLECTOR_MTLS_REQUIRED"
    INTERNAL_JOB_NOT_CONFIGURED = "INTERNAL_JOB_NOT_CONFIGURED"
    INTERNAL_JOB_SIGNATURE_INVALID = "INTERNAL_JOB_SIGNATURE_INVALID"
    INTERNAL_JOB_REPLAY_DETECTED = "INTERNAL_JOB_REPLAY_DETECTED"
    ENCRYPTION_ERROR = "ENCRYPTION_ERROR"
    SERVICE_UNAVAILABLE = "SERVICE_UNAVAILABLE"
    INTERNAL_SERVER_ERROR = "INTERNAL_SERVER_ERROR"


class ErrorBody(BaseModel):
    code: ErrorCode | str
    message: str
    request_id: str | None = None
    details: list[dict[str, Any]] = Field(default_factory=list)


class ErrorEnvelope(BaseModel):
    error: ErrorBody


class KavachError(Exception):
    """Base application exception mapped to a consistent JSON error envelope."""

    def __init__(
        self,
        *,
        code: ErrorCode | str,
        message: str,
        status_code: int = status.HTTP_400_BAD_REQUEST,
        details: list[dict[str, Any]] | None = None,
        headers: dict[str, str] | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code.value if isinstance(code, ErrorCode) else code
        self.message = message
        self.status_code = status_code
        self.details = details or []
        self.headers = headers or {}


class AuthenticationError(KavachError):
    def __init__(
        self,
        message: str = "Authentication required.",
        *,
        code: ErrorCode = ErrorCode.AUTHENTICATION_REQUIRED,
    ) -> None:
        super().__init__(
            code=code,
            message=message,
            status_code=status.HTTP_401_UNAUTHORIZED,
        )


class TokenReuseDetectedError(KavachError):
    def __init__(
        self,
        message: str = "Refresh token reuse detected. Device session has been revoked.",
    ) -> None:
        super().__init__(
            code=ErrorCode.TOKEN_REUSE_DETECTED,
            message=message,
            status_code=status.HTTP_401_UNAUTHORIZED,
        )


class SessionRevokedError(KavachError):
    def __init__(self, message: str = "Device session has been revoked.") -> None:
        super().__init__(
            code=ErrorCode.SESSION_REVOKED,
            message=message,
            status_code=status.HTTP_401_UNAUTHORIZED,
        )


class InvalidCursorError(KavachError):
    def __init__(self, message: str = "Pagination cursor is malformed or invalid.") -> None:
        super().__init__(
            code=ErrorCode.INVALID_CURSOR,
            message=message,
            status_code=status.HTTP_400_BAD_REQUEST,
        )


class OidcNotConfiguredError(KavachError):
    def __init__(
        self, message: str = "OIDC Authorization Code with PKCE is not configured on this server."
    ) -> None:
        super().__init__(
            code=ErrorCode.OIDC_NOT_CONFIGURED,
            message=message,
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        )


class OidcPkceError(KavachError):
    def __init__(
        self,
        message: str = "OIDC PKCE validation failed.",
        *,
        code: ErrorCode = ErrorCode.OIDC_PKCE_INVALID,
        status_code: int = status.HTTP_400_BAD_REQUEST,
    ) -> None:
        super().__init__(
            code=code,
            message=message,
            status_code=status_code,
        )


class AuthorizationError(KavachError):
    def __init__(self, message: str = "Insufficient permissions for this resource.") -> None:
        super().__init__(
            code=ErrorCode.FORBIDDEN,
            message=message,
            status_code=status.HTTP_403_FORBIDDEN,
        )


class AccountLockedError(KavachError):
    def __init__(
        self,
        message: str = "Account is temporarily locked due to repeated failed login attempts.",
        retry_after_seconds: int | None = None,
    ) -> None:
        headers = {"Retry-After": str(retry_after_seconds)} if retry_after_seconds else {}
        super().__init__(
            code=ErrorCode.ACCOUNT_LOCKED,
            message=message,
            status_code=status.HTTP_423_LOCKED,
            headers=headers,
        )


class RateLimitError(KavachError):
    def __init__(
        self,
        message: str = "Too many authentication requests. Please retry later.",
        retry_after_seconds: int = 60,
    ) -> None:
        super().__init__(
            code=ErrorCode.RATE_LIMIT_EXCEEDED,
            message=message,
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            headers={"Retry-After": str(retry_after_seconds)},
        )


class NotFoundError(KavachError):
    def __init__(self, message: str = "Requested resource was not found.") -> None:
        super().__init__(
            code=ErrorCode.NOT_FOUND,
            message=message,
            status_code=status.HTTP_404_NOT_FOUND,
        )


class ConflictError(KavachError):
    def __init__(self, message: str = "Resource conflict detected.") -> None:
        super().__init__(
            code=ErrorCode.CONFLICT,
            message=message,
            status_code=status.HTTP_409_CONFLICT,
        )


class ServiceUnavailableError(KavachError):
    def __init__(
        self,
        message: str = "A required backing service is unavailable.",
        details: list[dict[str, Any]] | None = None,
    ) -> None:
        super().__init__(
            code=ErrorCode.SERVICE_UNAVAILABLE,
            message=message,
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            details=details,
        )


class EncryptionError(KavachError):
    def __init__(self, message: str = "Connector credential encryption operation failed.") -> None:
        super().__init__(
            code=ErrorCode.ENCRYPTION_ERROR,
            message=message,
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        )


class ConnectorHostNotAllowedError(KavachError):
    def __init__(self, message: str = "Outbound request target is not on the vendor allowlist.") -> None:
        super().__init__(
            code=ErrorCode.CONNECTOR_HOST_NOT_ALLOWED,
            message=message,
            status_code=status.HTTP_400_BAD_REQUEST,
        )


class ConnectorError(KavachError):
    def __init__(
        self,
        message: str = "Connector operation failed.",
        *,
        code: ErrorCode = ErrorCode.CONNECTOR_SYNC_FAILED,
        status_code: int = status.HTTP_502_BAD_GATEWAY,
        details: list[dict[str, Any]] | None = None,
    ) -> None:
        super().__init__(
            code=code,
            message=message,
            status_code=status_code,
            details=details,
        )


def _build_error_response(
    *,
    status_code: int,
    code: str,
    message: str,
    details: list[dict[str, Any]] | None = None,
    headers: dict[str, str] | None = None,
) -> JSONResponse:
    envelope = ErrorEnvelope(
        error=ErrorBody(
            code=code,
            message=message,
            request_id=request_id_ctx.get(),
            details=details or [],
        )
    )
    return JSONResponse(
        status_code=status_code,
        content=envelope.model_dump(),
        headers=headers or None,
    )


def register_exception_handlers(app: FastAPI) -> None:
    """Attach consistent structured error handlers to the FastAPI application."""

    @app.exception_handler(KavachError)
    async def handle_kavach_error(request: Request, exc: KavachError) -> JSONResponse:
        resp = _build_error_response(
            status_code=exc.status_code,
            code=exc.code,
            message=exc.message,
            details=exc.details,
            headers=exc.headers,
        )
        clear_cookies = getattr(request.state, "clear_cookies", None)
        if isinstance(clear_cookies, list):
            for cookie_kwargs in clear_cookies:
                resp.delete_cookie(**cookie_kwargs)
        return resp

    @app.exception_handler(RequestValidationError)
    async def handle_validation_error(
        _request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        sanitized_details: list[dict[str, Any]] = [
            {
                "loc": [str(part) for part in err.get("loc", ())],
                "message": str(err.get("msg", "Invalid value")),
                "type": str(err.get("type", "value_error")),
            }
            for err in exc.errors()
        ]
        return _build_error_response(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            code="VALIDATION_ERROR",
            message="Request validation failed.",
            details=sanitized_details,
        )

    @app.exception_handler(StarletteHTTPException)
    async def handle_http_exception(
        _request: Request, exc: StarletteHTTPException
    ) -> JSONResponse:
        return _build_error_response(
            status_code=exc.status_code,
            code=f"HTTP_{exc.status_code}",
            message=str(exc.detail) if exc.detail else "Request failed.",
        )

    @app.exception_handler(Exception)
    async def handle_unexpected_exception(request: Request, exc: Exception) -> JSONResponse:
        logger.exception(
            "Unhandled server exception",
            extra={"method": request.method, "path": request.url.path},
        )
        return _build_error_response(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            code="INTERNAL_SERVER_ERROR",
            message="An unexpected error occurred.",
        )
