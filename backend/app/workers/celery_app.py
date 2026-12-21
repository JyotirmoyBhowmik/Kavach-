from __future__ import annotations

import logging
from datetime import UTC, datetime
from typing import Any

from app.core.config import ConfigurationError, get_settings
from app.core.logging import configure_logging

try:
    from celery import Celery  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover - optional worker extra
    Celery = None

logger = logging.getLogger("kavach.worker")


def create_celery_app(*, required: bool = True) -> Any:
    """Build the Celery app when optional worker deps and broker env vars are available."""
    settings = get_settings()
    configure_logging(settings.log_level)

    if Celery is None:
        if required:
            raise ImportError(
                "Celery is not installed. Install optional worker dependencies with "
                "'pip install -e .[worker]' to run background workers."
            )
        return None

    missing_vars = tuple(
        var
        for var, val in (
            ("CELERY_BROKER_URL", settings.celery_broker_url),
            ("CELERY_RESULT_BACKEND", settings.celery_result_backend),
        )
        if not val
    )
    if missing_vars:
        if required:
            raise ConfigurationError(
                "CELERY_BROKER_URL and CELERY_RESULT_BACKEND must be set when starting "
                "the Celery worker.",
                missing_vars=missing_vars,
            )
        return None

    app = Celery(
        "kavach",
        broker=settings.celery_broker_url,
        backend=settings.celery_result_backend,
        include=["app.workers.tasks"],
    )
    app.conf.update(
        task_serializer="json",
        result_serializer="json",
        accept_content=["json"],
        timezone="UTC",
        enable_utc=True,
        task_track_started=True,
        task_acks_late=True,
        worker_prefetch_multiplier=1,
        broker_connection_retry_on_startup=True,
    )
    return app


celery_app: Any = create_celery_app(required=False)


def ping_worker() -> dict[str, str]:
    """Minimal JSON-serialized heartbeat task for verifying Celery worker connectivity."""
    now = datetime.now(UTC).isoformat()
    logger.info("Worker heartbeat executed", extra={"executed_at": now})
    return {"status": "ok", "timestamp": now}


if celery_app is not None:
    ping_worker = celery_app.task(name="kavach.health.ping")(ping_worker)
