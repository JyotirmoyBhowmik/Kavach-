from __future__ import annotations

import contextlib
import hmac

from fastapi import APIRouter, Depends, Header, Response

from app.core.config import Settings, get_settings
from app.core.database import get_engine
from app.core.errors import ErrorCode, KavachError
from app.core.metrics import PROMETHEUS_CONTENT_TYPE, metrics_registry

metrics_router = APIRouter(tags=["observability"])


def _verify_metrics_access(
    settings: Settings,
    authorization: str | None,
    x_metrics_token: str | None,
) -> None:
    if not settings.metrics_enabled:
        raise KavachError(
            code=ErrorCode.NOT_FOUND,
            message="Metrics endpoint is disabled.",
            status_code=404,
        )

    expected = (
        settings.metrics_auth_token.get_secret_value().strip()
        if settings.metrics_auth_token
        else ""
    )
    if not expected:
        if settings.app_env == "production":
            raise KavachError(
                code=ErrorCode.SERVICE_UNAVAILABLE,
                message="Metrics endpoint requires METRICS_AUTH_TOKEN in production.",
                status_code=503,
            )
        return

    presented = ""
    if x_metrics_token and x_metrics_token.strip():
        presented = x_metrics_token.strip()
    elif authorization and authorization.lower().startswith("bearer "):
        presented = authorization[7:].strip()

    if not presented or not hmac.compare_digest(
        presented.encode("utf-8"), expected.encode("utf-8")
    ):
        raise KavachError(
            code=ErrorCode.AUTHORIZATION_ERROR,
            message="Invalid or missing metrics scrape credentials.",
            status_code=403,
        )


@metrics_router.get(
    "/metrics",
    include_in_schema=False,
    summary="Prometheus metrics exposition endpoint (protected by METRICS_AUTH_TOKEN)",
)
async def prometheus_metrics(
    authorization: str | None = Header(default=None, alias="Authorization"),
    x_metrics_token: str | None = Header(default=None, alias="X-Metrics-Token"),
    settings: Settings = Depends(get_settings),
) -> Response:
    _verify_metrics_access(settings, authorization, x_metrics_token)
    with contextlib.suppress(Exception):
        metrics_registry.update_from_sqlalchemy_engine(get_engine())
    payload = metrics_registry.render_prometheus()
    return Response(
        content=payload,
        media_type=PROMETHEUS_CONTENT_TYPE,
        headers={"Cache-Control": "no-store"},
    )
