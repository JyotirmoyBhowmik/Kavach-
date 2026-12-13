from __future__ import annotations

import asyncio
import logging
from typing import Any
from uuid import UUID

from app.core.config import get_settings
from app.core.database import AsyncSessionLocal
from app.repositories.asset_repository import AssetRepository
from app.repositories.audit_repository import AuditRepository
from app.repositories.iam_repository import IamRepository
from app.repositories.scan_repository import ScanRepository
from app.services.scan_service import ScanService
from app.services.scan_storage import ScanFileStorage
from app.workers.celery_app import celery_app

logger = logging.getLogger("kavach.worker.scans")


async def _run_scan_ingestion(scan_id: UUID) -> dict[str, Any]:
    settings = get_settings()
    async with AsyncSessionLocal() as session:
        service = ScanService(
            scan_repo=ScanRepository(session),
            asset_repo=AssetRepository(session),
            iam_repo=IamRepository(session),
            audit_repo=AuditRepository(session),
            storage=ScanFileStorage(settings.scan_storage_dir),
            max_upload_bytes=settings.scan_max_upload_bytes,
        )
        result = await service.process_scan(scan_id)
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


@celery_app.task(
    name="kavach.scans.ingest",
    bind=True,
    max_retries=2,
    default_retry_delay=15,
    acks_late=True,
)
def ingest_scan_task(self: Any, scan_id: str) -> dict[str, Any]:
    """Celery background task parsing an uploaded scan file and upserting assets/findings."""
    logger.info("Starting scan ingestion job", extra={"scan_id": scan_id, "task_id": self.request.id})
    try:
        summary = asyncio.run(_run_scan_ingestion(UUID(scan_id)))
        logger.info("Completed scan ingestion job", extra=summary)
        return summary
    except Exception as exc:
        logger.exception("Scan ingestion task encountered error", extra={"scan_id": scan_id})
        raise self.retry(exc=exc) from exc
