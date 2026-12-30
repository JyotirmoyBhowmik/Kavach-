from __future__ import annotations

import asyncio
import logging
from typing import Any
from uuid import UUID

from app.core.config import get_settings
from app.core.database import get_session_factory
from app.repositories.asset_repository import AssetRepository
from app.repositories.audit_repository import AuditRepository
from app.repositories.iam_repository import IamRepository
from app.repositories.scan_repository import ScanRepository
from app.services.scan_service import ScanService
from app.workers.celery_app import celery_app

logger = logging.getLogger("kavach.worker.scans")


async def _run_scan_ingestion(
    scan_id: UUID,
    tenant_id: UUID,
    raw_bytes: bytes | None = None,
) -> dict[str, Any]:
    settings = get_settings()
    session_factory = get_session_factory()
    async with session_factory() as session:
        service = ScanService(
            scan_repo=ScanRepository(session),
            asset_repo=AssetRepository(session),
            iam_repo=IamRepository(session),
            audit_repo=AuditRepository(session),
            max_upload_bytes=settings.scan_max_upload_bytes,
        )
        result = await service.process_scan(scan_id, raw_bytes=raw_bytes, tenant_id=tenant_id)
        await session.commit()
        return {
            "scan_id": str(result.id),
            "status": result.status.value,
            "new_count": result.new_count,
            "updated_count": result.updated_count,
            "reopened_count": result.reopened_count,
            "possibly_fixed_count": result.possibly_fixed_count,
            "failed_count": result.failed_count,
            "assets_created_count": result.assets_created_count,
        }


def ingest_scan_task(self: Any, scan_id: str, tenant_id: str | None = None) -> dict[str, Any]:
    """Optional Celery worker task hook for future external-worker + object-storage deployments."""
    logger.info(
        "Starting scan ingestion job", extra={"scan_id": scan_id, "task_id": self.request.id}
    )
    if not tenant_id:
        raise ValueError("tenant_id is required for tenant-scoped scan ingestion.")
    try:
        summary = asyncio.run(_run_scan_ingestion(UUID(scan_id), UUID(tenant_id)))
        logger.info("Completed scan ingestion job", extra=summary)
        return summary
    except Exception as exc:
        logger.exception("Scan ingestion task encountered error", extra={"scan_id": scan_id})
        raise self.retry(exc=exc) from exc


if celery_app is not None:
    ingest_scan_task = celery_app.task(
        name="kavach.scans.ingest",
        bind=True,
        max_retries=2,
        default_retry_delay=15,
        acks_late=True,
    )(ingest_scan_task)
