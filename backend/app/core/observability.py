from __future__ import annotations

import logging
import os
from typing import Any

from app.core.config import Settings
from app.core.logging import scrub_sensitive_value

logger = logging.getLogger("kavach.observability")

_SENSITIVE_HEADERS: frozenset[str] = frozenset(
    {
        "authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "x-csrf-token",
        "x-internal-job-signature",
        "x-hub-signature-256",
        "x-kavach-signature",
        "x-kavach-proxy-secret",
        "x-kavach-nonce",
        "x-metrics-token",
    }
)

_IGNORED_HTTP_STATUS_CODES: frozenset[int] = frozenset({400, 401, 403, 404, 405, 422, 429})

_sentry_initialized = False


def sanitize_sentry_event(
    event: dict[str, Any], hint: dict[str, Any] | None = None
) -> dict[str, Any] | None:
    """Scrub headers, secrets, and user emails from Sentry events; drop noisy 4xx client errors."""
    # Drop expected client/auth errors to preserve Sentry free-tier monthly quota (5,000 events/mo)
    if hint and "exc_info" in hint and hint["exc_info"]:
        exc_value = hint["exc_info"][1]
        status_code = getattr(exc_value, "status_code", None)
        if isinstance(status_code, int) and status_code in _IGNORED_HTTP_STATUS_CODES:
            return None

    request_data = event.get("request")
    if isinstance(request_data, dict):
        headers = request_data.get("headers")
        if isinstance(headers, dict):
            request_data["headers"] = {
                k: (
                    "[REDACTED]"
                    if str(k).lower() in _SENSITIVE_HEADERS
                    else scrub_sensitive_value(v, key_hint=str(k))
                )
                for k, v in headers.items()
            }
        if "cookies" in request_data:
            request_data["cookies"] = "[REDACTED]"
        if "data" in request_data:
            request_data["data"] = scrub_sensitive_value(request_data["data"])
        if "query_string" in request_data and isinstance(request_data["query_string"], str):
            request_data["query_string"] = scrub_sensitive_value(request_data["query_string"])

    # Never send raw user email/IP PII; retain opaque user ID only
    user_data = event.get("user")
    if isinstance(user_data, dict):
        user_data.pop("email", None)
        user_data.pop("ip_address", None)
        user_data.pop("username", None)

    if "extra" in event and isinstance(event["extra"], dict):
        event["extra"] = scrub_sensitive_value(event["extra"])

    return event


def resolve_release_version(settings: Settings) -> str:
    """Resolve deployment release tag from SENTRY_RELEASE, VERCEL_GIT_COMMIT_SHA, or APP_VERSION."""
    if settings.sentry_release:
        return settings.sentry_release
    git_sha = (
        os.environ.get("VERCEL_GIT_COMMIT_SHA") or os.environ.get("GITHUB_SHA") or ""
    ).strip()
    if git_sha:
        return f"{settings.app_name.lower()}@{settings.app_version}+{git_sha[:12]}"
    return f"{settings.app_name.lower()}@{settings.app_version}"


def init_sentry(settings: Settings) -> bool:
    """Initialize Sentry SDK for FastAPI with PII scrubbing and free-tier sample rates.

    Safe no-op when SENTRY_DSN is unset or sentry-sdk is not installed in minimal test environments.
    """
    global _sentry_initialized
    dsn = settings.sentry_dsn.get_secret_value().strip() if settings.sentry_dsn else ""
    if not dsn:
        return False

    try:
        import sentry_sdk  # type: ignore[import-not-found]
        from sentry_sdk.integrations.fastapi import (
            FastApiIntegration,  # type: ignore[import-not-found]
        )
        from sentry_sdk.integrations.logging import (
            LoggingIntegration,  # type: ignore[import-not-found]
        )
        from sentry_sdk.integrations.sqlalchemy import (
            SqlalchemyIntegration,  # type: ignore[import-not-found]
        )
    except ImportError:
        logger.warning(
            "SENTRY_DSN configured but sentry-sdk is not installed; skipping Sentry init."
        )
        return False

    sentry_sdk.init(
        dsn=dsn,
        environment=settings.sentry_environment or settings.app_env,
        release=resolve_release_version(settings),
        send_default_pii=False,
        traces_sample_rate=settings.sentry_traces_sample_rate,
        profiles_sample_rate=settings.sentry_profiles_sample_rate,
        before_send=sanitize_sentry_event,  # type: ignore[arg-type]
        integrations=[
            FastApiIntegration(transaction_style="endpoint"),
            SqlalchemyIntegration(),
            LoggingIntegration(level=logging.INFO, event_level=logging.ERROR),
        ],
    )
    _sentry_initialized = True
    logger.info(
        "Sentry observability initialized",
        extra={
            "sentry_environment": settings.sentry_environment or settings.app_env,
            "sentry_traces_sample_rate": settings.sentry_traces_sample_rate,
        },
    )
    return True


def bind_observability_context(
    *,
    request_id: str | None = None,
    tenant_id: str | None = None,
    actor_id: str | None = None,
    trace_id: str | None = None,
) -> None:
    """Attach correlation tags to active Sentry scope when Sentry is enabled."""
    if not _sentry_initialized:
        return
    try:
        import sentry_sdk  # type: ignore[import-not-found]
    except ImportError:
        return

    scope = sentry_sdk.get_isolation_scope()
    if request_id:
        scope.set_tag("request_id", request_id)
    if tenant_id:
        scope.set_tag("tenant_id", tenant_id)
    if trace_id:
        scope.set_tag("trace_id", trace_id)
    if actor_id:
        scope.set_user({"id": actor_id})
