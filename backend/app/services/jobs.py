from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any, Literal, Protocol
from uuid import UUID

from app.schemas.scan import ScanResponse

ScanJobRunner = Callable[[UUID, bytes], Awaitable[ScanResponse]]


@dataclass(frozen=True, slots=True)
class JobDispatchResult:
    """Outcome of dispatching a scan ingestion job under either inline or queued worker mode."""

    job_id: str
    mode: Literal["inline", "celery"]
    result: ScanResponse | None = None


class ScanTaskDispatcher(Protocol):
    """Pluggable job interface decoupling API handlers from inline vs. future background workers."""

    async def dispatch_scan_ingestion(
        self,
        scan_id: UUID,
        *,
        raw_bytes: bytes,
        runner: ScanJobRunner,
    ) -> JobDispatchResult: ...


class InlineScanTaskDispatcher:
    """Runs scan ingestion jobs directly inside the serverless request (JOBS_MODE=inline)."""

    async def dispatch_scan_ingestion(
        self,
        scan_id: UUID,
        *,
        raw_bytes: bytes,
        runner: ScanJobRunner,
    ) -> JobDispatchResult:
        job_id = f"inline-{scan_id}"
        result = await runner(scan_id, raw_bytes)
        return JobDispatchResult(job_id=job_id, mode="inline", result=result)


class CeleryScanTaskDispatcher:
    """Future external-worker dispatcher hook enabled only when JOBS_MODE=celery."""

    async def dispatch_scan_ingestion(
        self,
        scan_id: UUID,
        *,
        raw_bytes: bytes,  # noqa: ARG002 - external workers fetch from object storage when added
        runner: ScanJobRunner,  # noqa: ARG002
    ) -> JobDispatchResult:
        from app.workers.tasks import ingest_scan_task

        task: Any = ingest_scan_task
        async_result = task.delay(str(scan_id))
        return JobDispatchResult(job_id=str(async_result.id), mode="celery", result=None)


def build_scan_task_dispatcher(jobs_mode: Literal["inline", "celery"]) -> ScanTaskDispatcher:
    """Select the job dispatcher configured by JOBS_MODE."""
    if jobs_mode == "celery":
        return CeleryScanTaskDispatcher()
    return InlineScanTaskDispatcher()
