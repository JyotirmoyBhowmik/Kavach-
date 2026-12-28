from __future__ import annotations

import json
import logging
import re
import sys
from contextvars import ContextVar
from datetime import UTC, datetime
from typing import Any

request_id_ctx: ContextVar[str | None] = ContextVar("request_id", default=None)
actor_id_ctx: ContextVar[str | None] = ContextVar("actor_id", default=None)
tenant_id_ctx: ContextVar[str | None] = ContextVar("tenant_id", default=None)
trace_id_ctx: ContextVar[str | None] = ContextVar("trace_id", default=None)
span_id_ctx: ContextVar[str | None] = ContextVar("span_id", default=None)
acting_context_ctx: ContextVar[dict[str, Any] | None] = ContextVar("acting_context", default=None)

_SENSITIVE_KEY_TOKENS: tuple[str, ...] = (
    "password",
    "passwd",
    "secret",
    "token",
    "authorization",
    "cookie",
    "api_key",
    "apikey",
    "private_key",
    "dsn",
    "database_url",
    "redis_url",
    "credential",
    "passphrase",
    "proxy_secret",
    "enrollment_token",
    "agent_token",
    "access_token",
    "refresh_token",
    "session_token",
    "totp",
    "mfa_code",
    "csrf",
    "hmac",
    "signature",
)

_CREDENTIAL_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}"), r"\1 [REDACTED]"),
    (re.compile(r"\bkvk_[A-Za-z0-9_-]{8,}"), "kvk_[REDACTED]"),
    (re.compile(r"(?i)(postgres(?:ql)?|rediss?)://[^@\s]+@"), r"\1://[REDACTED]@"),
)

_REDACTED = "[REDACTED]"


def scrub_sensitive_value(value: Any, *, key_hint: str | None = None, depth: int = 0) -> Any:
    """Recursively scrub secrets, credentials, and bearer tokens before emitting structured logs."""
    if depth > 6:
        return "[TRUNCATED]"
    if key_hint:
        lower_key = key_hint.lower()
        if any(token in lower_key for token in _SENSITIVE_KEY_TOKENS):
            return _REDACTED

    if isinstance(value, dict):
        return {
            str(k): scrub_sensitive_value(v, key_hint=str(k), depth=depth + 1)
            for k, v in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [scrub_sensitive_value(item, depth=depth + 1) for item in value[:50]]
    if isinstance(value, str):
        cleaned = value
        for pattern, replacement in _CREDENTIAL_PATTERNS:
            cleaned = pattern.sub(replacement, cleaned)
        return cleaned
    return value


class ContextFilter(logging.Filter):
    """Copies active request_id, actor_id, and tenant_id contextvars onto every LogRecord."""

    def filter(self, record: logging.LogRecord) -> bool:
        if not hasattr(record, "request_id") or record.request_id is None:
            record.request_id = request_id_ctx.get()
        if not hasattr(record, "actor_id") or record.actor_id is None:
            record.actor_id = actor_id_ctx.get()
        if not hasattr(record, "tenant_id") or record.tenant_id is None:
            record.tenant_id = tenant_id_ctx.get()
        if not hasattr(record, "trace_id") or record.trace_id is None:
            record.trace_id = trace_id_ctx.get()
        if not hasattr(record, "span_id") or record.span_id is None:
            record.span_id = span_id_ctx.get()
        return True


class JsonLogFormatter(logging.Formatter):
    """Formats log records as single-line structured JSON with request context & secret redaction."""

    _RESERVED_ATTRS = frozenset(
        {
            "args",
            "asctime",
            "created",
            "exc_info",
            "exc_text",
            "filename",
            "funcName",
            "levelname",
            "levelno",
            "lineno",
            "module",
            "msecs",
            "message",
            "msg",
            "name",
            "pathname",
            "process",
            "processName",
            "relativeCreated",
            "stack_info",
            "thread",
            "threadName",
            "taskName",
            "request_id",
            "actor_id",
            "tenant_id",
            "trace_id",
            "span_id",
        }
    )

    def __init__(self, *, service: str = "Kavach", environment: str = "development") -> None:
        super().__init__()
        self._service = service
        self._environment = environment

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.now(UTC).isoformat(),
            "level": record.levelname,
            "service": self._service,
            "environment": self._environment,
            "logger": record.name,
            "message": scrub_sensitive_value(record.getMessage()),
            "request_id": getattr(record, "request_id", request_id_ctx.get()),
            "tenant_id": getattr(record, "tenant_id", tenant_id_ctx.get()),
            "actor_id": getattr(record, "actor_id", actor_id_ctx.get()),
            "trace_id": getattr(record, "trace_id", trace_id_ctx.get()),
            "span_id": getattr(record, "span_id", span_id_ctx.get()),
        }

        for key, value in record.__dict__.items():
            if key not in self._RESERVED_ATTRS and not key.startswith("_"):
                payload[key] = scrub_sensitive_value(value, key_hint=key)

        if record.exc_info:
            payload["exception"] = scrub_sensitive_value(self.formatException(record.exc_info))

        return json.dumps(payload, default=str, ensure_ascii=True)


def configure_logging(
    level: str = "INFO",
    *,
    service: str = "Kavach",
    environment: str = "development",
) -> None:
    """Configure root and Uvicorn loggers to emit redacted structured JSON to stdout."""
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonLogFormatter(service=service, environment=environment))
    handler.addFilter(ContextFilter())

    root_logger = logging.getLogger()
    root_logger.handlers.clear()
    root_logger.addHandler(handler)
    root_logger.addFilter(ContextFilter())
    root_logger.setLevel(level)

    for logger_name in ("uvicorn", "uvicorn.error", "uvicorn.access"):
        lib_logger = logging.getLogger(logger_name)
        lib_logger.handlers.clear()
        lib_logger.propagate = True
