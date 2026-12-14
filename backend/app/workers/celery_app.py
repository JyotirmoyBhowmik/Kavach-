from __future__ import annotations

import logging
from datetime import UTC, datetime

from celery import Celery

from app.core.config import ConfigurationError, get_settings
from app.core.logging import configure_logging

settings = get_settings()
configure_logging(settings.log_level)
logger = logging.getLogger("kavach.worker")

if not settings.celery_broker_url or not settings.celery_result_backend:
    raise ConfigurationError(
        "CELERY_BROKER_URL and CELERY_RESULT_BACKEND must be set when starting the Celery worker.",
        missing_vars=tuple(
            var
            for var, val in (
                ("CELERY_BROKER_URL", settings.celery_broker_url),
                ("CELERY_RESULT_BACKEND", settings.celery_result_backend),
            )
            if not val
        ),
    )

celery_app = Celery(
    "kavach",
    broker=settings.celery_broker_url,
    backend=settings.celery_result_backend,
    include=["app.workers.tasks"],
)

celery_app.conf.update(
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


@celery_app.task(name="kavach.health.ping")
def ping_worker() -> dict[str, str]:
    """Minimal JSON-serialized heartbeat task for verifying Celery worker connectivity."""
    now = datetime.now(UTC).isoformat()
    logger.info("Worker heartbeat executed", extra={"executed_at": now})
    return {"status": "ok", "timestamp": now}
