from __future__ import annotations

import hashlib
import hmac
import logging
import re
import time
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Protocol
from uuid import UUID

from app.core.config import Settings
from app.core.database import get_session_factory, set_rls_context
from app.core.db_retry import InlineJobBudget
from app.core.encryption import CredentialEncryptionService, redact_sensitive_dict
from app.core.errors import (
    AuthenticationError,
    ErrorCode,
    KavachError,
    NotFoundError,
)
from app.core.logging import request_id_ctx
from app.core.security import Principal, Role, enforce_object_access_with_audit
from app.models.connector import (
    Connector,
    ConnectorAlert,
    ConnectorAlertStatus,
    ConnectorAlertType,
    ConnectorStatus,
    SyncRunStatus,
)
from app.models.scan import EnrichmentFeed
from app.repositories.audit_repository import AuditRepository
from app.repositories.connector_repository import ConnectorRepository
from app.repositories.enrichment_repository import EnrichmentRepository
from app.repositories.finding_repository import FindingRepository
from app.repositories.iam_repository import IamRepository
from app.repositories.integration_repository import IntegrationRepository
from app.repositories.kb_repository import KbRepository
from app.repositories.matching_repository import MatchingRepository
from app.repositories.scheduler_repository import SchedulerRepository
from app.schemas.connector import SyncRunTriggerRequest
from app.schemas.enrichment import EnrichmentSyncStepResult
from app.schemas.finding import RemediationSweepSummaryResponse
from app.schemas.integration import OutboundWebhookRetrySummaryResponse
from app.schemas.knowledge_base import KbSyncStepResult
from app.schemas.matching import MatchRunRequest, MatchRunSummaryResponse
from app.schemas.scheduler import (
    ConnectorAlertListResponse,
    ConnectorAlertResponse,
    InternalJobRunRequest,
    InternalJobRunResponse,
    ReapedRunResult,
    ScheduledConnectorStepResult,
)
from app.services.connector_service import ConnectorService
from app.services.enrichment_service import EnrichmentSyncService
from app.services.finding_service import FindingService
from app.services.kb_sync_service import KbFeedSyncService
from app.services.matching_service import MatchingService
from app.services.outbound_webhook_service import OutboundWebhookService
from app.services.remediation_notifications import NotificationDispatcher

logger = logging.getLogger("kavach.services.scheduler")

MIN_INTERNAL_JOB_SECRET_LENGTH: int = 32
NONCE_PATTERN = re.compile(r"^[A-Za-z0-9._:-]{16,128}$")

SCHEDULE_INTERVALS: dict[str, timedelta] = {
    "every_15m": timedelta(minutes=15),
    "hourly": timedelta(hours=1),
    "every_6h": timedelta(hours=6),
    "every_12h": timedelta(hours=12),
    "daily": timedelta(days=1),
    "weekly": timedelta(days=7),
}


def compute_internal_job_signature(
    *,
    secret: str,
    timestamp: str,
    nonce: str,
    raw_body: bytes,
) -> str:
    """Compute ``sha256=<hex>`` HMAC-SHA256 over ``f"{timestamp}.{nonce}." + raw_body``."""
    signed_payload = f"{timestamp}.{nonce}.".encode() + raw_body
    digest = hmac.new(secret.encode("utf-8"), signed_payload, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def schedule_interval(schedule: str) -> timedelta | None:
    """Return the cadence interval for a connector schedule, or ``None`` for manual."""
    return SCHEDULE_INTERVALS.get((schedule or "").strip().lower())


def compute_backoff_delay(
    consecutive_failures: int,
    *,
    base_minutes: int = 15,
    max_hours: int = 24,
) -> timedelta:
    """Compute exponential backoff delay: ``min(max_hours, base_minutes * 2^(failures - 1))``."""
    if consecutive_failures <= 0:
        return timedelta(0)
    exponent = min(consecutive_failures - 1, 16)
    delay_minutes = base_minutes * (2**exponent)
    max_minutes = max(base_minutes, max_hours * 60)
    return timedelta(minutes=min(delay_minutes, max_minutes))


def is_connector_due(
    connector: Connector,
    *,
    has_partial_run: bool,
    now: datetime,
) -> bool:
    """Determine whether a connector is eligible to execute a scheduled sync step right now."""
    if connector.status == ConnectorStatus.DISABLED.value:
        return False
    next_retry_at = getattr(connector, "next_retry_at", None)
    if next_retry_at is not None and next_retry_at > now:
        return False
    if has_partial_run:
        return True
    interval = schedule_interval(connector.schedule)
    if interval is None:
        return False
    if connector.last_success_at is None:
        return True
    return (now - connector.last_success_at) >= interval


def _alert_to_response(
    alert: ConnectorAlert,
    *,
    connector_name: str | None = None,
) -> ConnectorAlertResponse:
    return ConnectorAlertResponse(
        id=alert.id,
        tenant_id=alert.tenant_id,
        connector_id=alert.connector_id,
        connector_name=connector_name,
        alert_type=ConnectorAlertType(alert.alert_type),
        status=ConnectorAlertStatus(alert.status),
        consecutive_failures=alert.consecutive_failures,
        message=alert.message,
        notified_emails=list(alert.notified_admin_emails or []),
        first_triggered_at=alert.created_at,
        last_triggered_at=alert.updated_at,
        acknowledged_at=alert.acknowledged_at,
        acknowledged_by_user_id=alert.acknowledged_by_user_id,
        resolved_at=alert.resolved_at,
        created_at=alert.created_at,
        updated_at=alert.updated_at,
    )


@dataclass
class SchedulerSystemSession:
    """System-level session context used for nonce verification, cross-tenant due discovery, and enrichment sync."""

    scheduler_repo: Any
    commit: Callable[[], Any]
    rollback: Callable[[], Any]
    enrichment_repo: Any = None
    finding_repo: Any = None
    integration_repo: Any = None
    kb_repo: Any = None
    matching_repo: Any = None


@dataclass
class SchedulerTenantSession:
    """Tenant-RLS-bound per-connector session context holding the PostgreSQL advisory lock."""

    scheduler_repo: Any
    connector_repo: Any
    connector_service: ConnectorService
    audit_repo: Any
    commit: Callable[[], Any]
    rollback: Callable[[], Any]
    finding_service: FindingService | None = None
    outbound_webhook_service: OutboundWebhookService | None = None
    matching_service: MatchingService | None = None


class SchedulerSessionProvider(Protocol):
    """Abstract unit-of-work provider so the scheduler works identically in Postgres and unit tests."""

    def open_system_session(self) -> Any: ...

    def open_tenant_session(self, tenant_id: UUID) -> Any: ...


class PostgresSchedulerSessionProvider:
    """Default PostgreSQL/Neon unit-of-work provider with strict per-connector RLS & advisory locks."""

    def __init__(self, settings: Settings) -> None:
        self._settings = settings

    @asynccontextmanager
    async def open_system_session(self) -> AsyncIterator[SchedulerSystemSession]:
        session_factory = get_session_factory()
        async with session_factory() as session:
            await set_rls_context(session, bypass_rls=True, auth_lookup=False)
            yield SchedulerSystemSession(
                scheduler_repo=SchedulerRepository(session),
                enrichment_repo=EnrichmentRepository(session),
                finding_repo=FindingRepository(session),
                integration_repo=IntegrationRepository(session),
                kb_repo=KbRepository(session),
                matching_repo=MatchingRepository(session),
                commit=session.commit,
                rollback=session.rollback,
            )

    @asynccontextmanager
    async def open_tenant_session(self, tenant_id: UUID) -> AsyncIterator[SchedulerTenantSession]:
        session_factory = get_session_factory()
        async with session_factory() as session:
            await set_rls_context(session, tenant_id=tenant_id, bypass_rls=False, auth_lookup=False)
            connector_repo = ConnectorRepository(session)
            audit_repo = AuditRepository(session)
            finding_repo = FindingRepository(session)
            integration_repo = IntegrationRepository(session)
            encryption = CredentialEncryptionService.from_settings(self._settings)
            webhook_service = OutboundWebhookService(
                integration_repo=integration_repo,
                audit_repo=audit_repo,
                settings=self._settings,
                encryption_service=encryption,
            )
            connector_service = ConnectorService(
                connector_repo=connector_repo,
                iam_repo=IamRepository(session),
                audit_repo=audit_repo,
                encryption_service=encryption,
                time_budget_seconds=self._settings.connector_time_budget_seconds,
            )
            finding_service = FindingService(
                finding_repo=finding_repo,
                audit_repo=audit_repo,
                settings=self._settings,
                dispatcher=NotificationDispatcher(settings=self._settings),
                outbound_webhook_service=webhook_service,
            )
            matching_service = MatchingService(
                matching_repo=MatchingRepository(session),
                audit_repo=audit_repo,
                settings=self._settings,
            )
            yield SchedulerTenantSession(
                scheduler_repo=SchedulerRepository(session),
                connector_repo=connector_repo,
                connector_service=connector_service,
                audit_repo=audit_repo,
                commit=session.commit,
                rollback=session.rollback,
                finding_service=finding_service,
                outbound_webhook_service=webhook_service,
                matching_service=matching_service,
            )


class SchedulerService:
    """Serverless sync scheduler for Vercel without Celery.

    Responsibilities:
    - Fail-closed HMAC-SHA256 + timestamp + PostgreSQL nonce replay protection.
    - Stuck sync-run reaper that preserves cursors, increments backoff, and alerts admins.
    - Per-connector PostgreSQL transaction-scoped advisory locking (PgBouncer-safe).
    - Time-budgeted resumable execution across serverless invocations.
    - Exponential backoff and tenant-admin repeated-failure alerting with auto-resolution.
    """

    def __init__(
        self,
        *,
        settings: Settings,
        session_provider: SchedulerSessionProvider | None = None,
        nvd_client: Any = None,
        kev_client: Any = None,
        epss_client: Any = None,
        kb_http_client: Any = None,
    ) -> None:
        self._settings = settings
        self._sessions: SchedulerSessionProvider = (
            session_provider or PostgresSchedulerSessionProvider(settings)
        )
        self._nvd_client = nvd_client
        self._kev_client = kev_client
        self._epss_client = epss_client
        self._kb_http_client = kb_http_client

    async def verify_internal_request(
        self,
        *,
        raw_body: bytes,
        timestamp_header: str | None,
        nonce_header: str | None,
        signature_header: str | None,
        endpoint: str = "/internal/jobs/run",
        now: datetime | None = None,
    ) -> None:
        """Verify HMAC-SHA256 signature, timestamp skew window, and single-use replay nonce."""
        raw_secret = self._settings.internal_job_secret
        if raw_secret is None:
            secret = ""
        elif hasattr(raw_secret, "get_secret_value"):
            secret = raw_secret.get_secret_value().strip()
        else:
            secret = str(raw_secret).strip()
        if len(secret) < MIN_INTERNAL_JOB_SECRET_LENGTH:
            raise KavachError(
                code=ErrorCode.INTERNAL_JOB_NOT_CONFIGURED,
                message="Internal job scheduler secret is not configured.",
                status_code=503,
            )

        if not timestamp_header or not nonce_header or not signature_header:
            raise AuthenticationError(
                "Missing required internal job signature headers "
                "(X-Kavach-Timestamp, X-Kavach-Nonce, X-Kavach-Signature).",
                code=ErrorCode.INTERNAL_JOB_SIGNATURE_INVALID,
            )

        nonce = nonce_header.strip()
        if not NONCE_PATTERN.match(nonce):
            raise AuthenticationError(
                "Invalid X-Kavach-Nonce header format (must be 16-128 URL-safe characters).",
                code=ErrorCode.INTERNAL_JOB_SIGNATURE_INVALID,
            )

        try:
            ts_int = int(timestamp_header.strip())
        except ValueError as exc:
            raise AuthenticationError(
                "Invalid X-Kavach-Timestamp header.",
                code=ErrorCode.INTERNAL_JOB_SIGNATURE_INVALID,
            ) from exc

        current_time = now or datetime.now(UTC)
        now_epoch = int(current_time.timestamp())
        window = max(30, int(self._settings.scheduler_replay_window_seconds))
        if abs(now_epoch - ts_int) > window:
            raise AuthenticationError(
                "Internal job timestamp is outside the allowed replay window.",
                code=ErrorCode.INTERNAL_JOB_SIGNATURE_INVALID,
            )

        expected_sig = compute_internal_job_signature(
            secret=secret,
            timestamp=timestamp_header.strip(),
            nonce=nonce,
            raw_body=raw_body,
        )
        provided_sig = signature_header.strip()
        if not hmac.compare_digest(expected_sig, provided_sig):
            raise AuthenticationError(
                "Internal job HMAC signature verification failed.",
                code=ErrorCode.INTERNAL_JOB_SIGNATURE_INVALID,
            )

        # Atomic PostgreSQL nonce persistence to prevent replay within the timestamp window
        expires_at = current_time + timedelta(seconds=window * 2)
        async with self._sessions.open_system_session() as sys_ctx:
            accepted = await sys_ctx.scheduler_repo.record_nonce_if_unused(
                nonce=nonce,
                endpoint=endpoint,
                now=current_time,
                expires_at=expires_at,
            )
            await sys_ctx.commit()

        if not accepted:
            raise AuthenticationError(
                "Replayed internal job request detected.",
                code=ErrorCode.INTERNAL_JOB_REPLAY_DETECTED,
            )

    async def run_scheduled_tick(
        self,
        *,
        payload: InternalJobRunRequest,
        client_ip: str | None = None,
        now: datetime | None = None,
    ) -> InternalJobRunResponse:
        """Execute one time-budgeted serverless scheduling tick: reap stuck runs, then run due connectors."""
        started_mono = time.monotonic()
        invoked_at = now or datetime.now(UTC)
        total_budget = (
            float(payload.time_budget_seconds)
            if payload.time_budget_seconds is not None
            else float(self._settings.scheduler_invocation_budget_seconds)
        )
        budget = InlineJobBudget(
            total_budget_seconds=total_budget,
            reserve_seconds=0.15,
            clock_fn=time.monotonic,
        )
        total_budget = budget.clamped_total_seconds
        max_connectors = (
            int(payload.max_connectors)
            if payload.max_connectors is not None
            else int(self._settings.scheduler_max_connectors_per_call)
        )
        stuck_timeout = int(self._settings.scheduler_stuck_run_timeout_seconds)
        stuck_cutoff = invoked_at - timedelta(seconds=stuck_timeout)

        # Phase 1: Cross-tenant read-only discovery of stuck runs & due connector candidates
        async with self._sessions.open_system_session() as sys_ctx:
            stuck_candidates = await sys_ctx.scheduler_repo.find_stuck_running_sync_runs(
                cutoff=stuck_cutoff,
                limit=50,
            )
            due_candidates = await sys_ctx.scheduler_repo.find_due_connector_candidates(
                limit=max(50, max_connectors * 4),
            )

        reaped_results: list[ReapedRunResult] = []
        alerts_raised = 0
        skipped_locked = 0

        # Phase 2: Stuck-run reaper (each connector runs in its own RLS + advisory-locked transaction)
        for stale_run, stale_connector in stuck_candidates:
            if not budget.can_start_step(0.0):
                break
            reap_result, was_locked = await self._reap_stuck_run(
                tenant_id=stale_connector.tenant_id,
                connector_id=stale_connector.id,
                run_id=stale_run.id,
                stuck_cutoff=stuck_cutoff,
                stuck_timeout=stuck_timeout,
                now=invoked_at,
                client_ip=client_ip,
                dry_run=payload.dry_run,
            )
            if was_locked:
                skipped_locked += 1
            elif reap_result is not None:
                reaped_results.append(reap_result)
                if reap_result.alert_raised:
                    alerts_raised += 1

        # Filter due candidates using current timestamp (excluding connectors just reaped into backoff)
        reaped_connector_ids = {item.connector_id for item in reaped_results}
        eligible_due: list[tuple[Connector, bool]] = []
        for candidate, partial_run in due_candidates:
            if candidate.id in reaped_connector_ids:
                continue
            has_partial = partial_run is not None
            if is_connector_due(candidate, has_partial_run=has_partial, now=invoked_at):
                eligible_due.append((candidate, has_partial))

        processed: list[ScheduledConnectorStepResult] = []
        executed_count = 0
        candidates_considered = 0

        # Phase 3: Run one time-budgeted step per due connector under a PostgreSQL advisory lock
        for candidate, _had_partial in eligible_due:
            if executed_count >= max_connectors:
                break
            if not budget.can_start_step(0.05):
                break

            candidates_considered += 1
            remaining_slots = max(1, max_connectors - executed_count)
            step_budget = budget.slice_budget(
                remaining_slots=remaining_slots,
                min_step_seconds=0.25,
            )

            step_result, was_locked = await self._execute_connector_step(
                tenant_id=candidate.tenant_id,
                connector_id=candidate.id,
                step_budget_seconds=step_budget,
                max_batches=payload.max_batches_per_connector,
                now=invoked_at,
                client_ip=client_ip,
                dry_run=payload.dry_run,
            )
            if was_locked:
                skipped_locked += 1
                if step_result is not None:
                    processed.append(step_result)
                continue

            if step_result is not None:
                processed.append(step_result)
                executed_count += 1
                if step_result.alert_raised:
                    alerts_raised += 1

        # Phase 4: Scheduled threat-intel vulnerability enrichment (CISA KEV, EPSS, NVD)
        enrichment_results: list[EnrichmentSyncStepResult] = []
        if payload.include_enrichment and not payload.dry_run:
            target_feeds = list(
                payload.enrichment_feeds
                or (EnrichmentFeed.CISA_KEV, EnrichmentFeed.EPSS, EnrichmentFeed.NVD)
            )
            for feed in target_feeds:
                if not budget.can_start_step(0.1):
                    break
                async with self._sessions.open_system_session() as sys_ctx:
                    if sys_ctx.enrichment_repo is None:
                        break
                    enrich_svc = EnrichmentSyncService(
                        enrichment_repo=sys_ctx.enrichment_repo,
                        settings=self._settings,
                        nvd_client=self._nvd_client,
                        kev_client=self._kev_client,
                        epss_client=self._epss_client,
                    )
                    step = await enrich_svc.sync_feed(feed=feed, now=invoked_at)
                    await sys_ctx.commit()
                    enrichment_results.append(step)

        # Phase 4b: Scoped Vulnerability Knowledge Base sync (OSV, NVD, KEV, EPSS, Distros, MSRC)
        kb_sync_results: list[KbSyncStepResult] = []
        if payload.include_kb_sync and not payload.dry_run and budget.can_start_step(0.1):
            async with self._sessions.open_system_session() as sys_ctx:
                if sys_ctx.kb_repo is not None:
                    kb_svc = KbFeedSyncService(
                        kb_repo=sys_ctx.kb_repo,
                        settings=self._settings,
                        http_client=self._kb_http_client,
                        matching_repo=sys_ctx.matching_repo,
                    )
                    kb_sync_results = await kb_svc.sync_all_due(
                        sources=payload.kb_sources,
                        now=invoked_at,
                    )
                    alerts_raised += sum(1 for item in kb_sync_results if item.alert_raised)
                    await sys_ctx.commit()

        # Phase 4c: Incremental resumable vulnerability matching for tenants with KB/inventory/VEX updates
        matching_results: list[MatchRunSummaryResponse] = []
        if payload.include_matching and not payload.dry_run and budget.can_start_step(0.2):
            match_tenants: list[UUID] = []
            async with self._sessions.open_system_session() as sys_ctx:
                if sys_ctx.matching_repo is not None:
                    match_tenants = await sys_ctx.matching_repo.list_tenants_needing_matching(
                        limit=25
                    )
            for tid in match_tenants:
                if not budget.can_start_step(0.15):
                    break
                slice_budget = budget.slice_budget(
                    max_step_seconds=float(self._settings.matching_invocation_budget_seconds),
                    min_step_seconds=0.25,
                )
                async with self._sessions.open_tenant_session(tid) as ctx:
                    if ctx.matching_service is None:
                        await ctx.rollback()
                        continue
                    m_res = await ctx.matching_service.run_incremental_matching(
                        tenant_id=tid,
                        trigger_type="scheduler",
                        request=MatchRunRequest(time_budget_seconds=slice_budget),
                        now=invoked_at,
                    )
                    await ctx.commit()
                    matching_results.append(m_res)

        # Phase 5: Remediation SLA approaching/breached & expired-exception auto-reopen sweep
        remediation_sweep: RemediationSweepSummaryResponse | None = None
        if (
            payload.include_remediation_sweep
            and not payload.dry_run
            and budget.can_start_step(0.05)
        ):
            tenant_ids_to_sweep: list[UUID] = []
            async with self._sessions.open_system_session() as sys_ctx:
                if sys_ctx.finding_repo is not None:
                    tenant_ids_to_sweep = await sys_ctx.finding_repo.list_tenant_ids_needing_sweep(
                        now=invoked_at
                    )
            agg_tenants = 0
            agg_reopened = 0
            agg_approaching = 0
            agg_breached = 0
            for tid in tenant_ids_to_sweep:
                if not budget.can_start_step(0.0):
                    break
                async with self._sessions.open_tenant_session(tid) as ctx:
                    if ctx.finding_service is None:
                        await ctx.rollback()
                        continue
                    sweep_res = await ctx.finding_service.sweep_tenant_remediation(
                        tenant_id=tid,
                        now=invoked_at,
                    )
                    await ctx.commit()
                    agg_tenants += sweep_res.tenants_swept
                    agg_reopened += sweep_res.expired_exceptions_reopened
                    agg_approaching += sweep_res.sla_approaching_notified
                    agg_breached += sweep_res.sla_breached_notified
            remediation_sweep = RemediationSweepSummaryResponse(
                tenants_swept=agg_tenants,
                expired_exceptions_reopened=agg_reopened,
                sla_approaching_notified=agg_approaching,
                sla_breached_notified=agg_breached,
            )

        # Phase 6: Outbound webhook retry sweep
        webhook_retries: OutboundWebhookRetrySummaryResponse | None = None
        if payload.include_webhook_retries and not payload.dry_run and budget.can_start_step(0.05):
            webhook_tenant_ids: list[UUID] = []
            async with self._sessions.open_system_session() as sys_ctx:
                if sys_ctx.integration_repo is not None:
                    webhook_tenant_ids = (
                        await sys_ctx.integration_repo.list_tenants_with_due_webhook_deliveries(
                            now=invoked_at
                        )
                    )
            agg_wh = OutboundWebhookRetrySummaryResponse()
            for tid in webhook_tenant_ids:
                if not budget.can_start_step(0.0):
                    break
                async with self._sessions.open_tenant_session(tid) as ctx:
                    if ctx.outbound_webhook_service is None:
                        await ctx.rollback()
                        continue
                    wh_res = await ctx.outbound_webhook_service.sweep_due_deliveries(
                        tenant_id=tid,
                        now=invoked_at,
                    )
                    await ctx.commit()
                    agg_wh.attempted += wh_res.attempted
                    agg_wh.delivered += wh_res.delivered
                    agg_wh.retrying += wh_res.retrying
                    agg_wh.dead_lettered += wh_res.dead_lettered
            webhook_retries = agg_wh

        # Count connectors still needing work on the next serverless invocation
        unfinished_processed = sum(1 for item in processed if item.has_more_work)
        unvisited_due = max(0, len(eligible_due) - candidates_considered)
        remaining_due = unvisited_due + unfinished_processed + skipped_locked

        elapsed = round(max(0.0, time.monotonic() - started_mono), 4)
        return InternalJobRunResponse(
            invoked_at=invoked_at,
            elapsed_seconds=elapsed,
            reaped_runs=reaped_results,
            processed=processed,
            skipped_locked=skipped_locked,
            remaining_due=remaining_due,
            alerts_raised=alerts_raised,
            enrichment=enrichment_results,
            kb_sync=kb_sync_results,
            matching=matching_results,
            remediation_sweep=remediation_sweep,
            webhook_retries=webhook_retries,
        )

    async def _reap_stuck_run(
        self,
        *,
        tenant_id: UUID,
        connector_id: UUID,
        run_id: UUID,
        stuck_cutoff: datetime,
        stuck_timeout: int,
        now: datetime,
        client_ip: str | None,
        dry_run: bool,
    ) -> tuple[ReapedRunResult | None, bool]:
        async with self._sessions.open_tenant_session(tenant_id) as ctx:
            acquired = await ctx.scheduler_repo.try_acquire_connector_lock(connector_id)
            if not acquired:
                await ctx.rollback()
                return None, True

            connector, run = await ctx.scheduler_repo.get_connector_and_sync_run(
                tenant_id=tenant_id,
                connector_id=connector_id,
                run_id=run_id,
            )
            if (
                connector is None
                or run is None
                or run.status != SyncRunStatus.RUNNING.value
                or run.started_at > stuck_cutoff
            ):
                await ctx.rollback()
                return None, False

            next_failures = int(getattr(connector, "consecutive_failures", 0) or 0) + 1
            backoff_delay = compute_backoff_delay(
                next_failures,
                base_minutes=self._settings.scheduler_backoff_base_minutes,
                max_hours=self._settings.scheduler_backoff_max_hours,
            )
            next_retry_at = now + backoff_delay
            reason = (
                f"Reaped stuck sync run after exceeding {stuck_timeout}s timeout; "
                "saved cursor preserved for resume."
            )

            if dry_run:
                await ctx.rollback()
                return (
                    ReapedRunResult(
                        sync_run_id=run.id,
                        connector_id=connector.id,
                        tenant_id=connector.tenant_id,
                        connector_name=connector.name,
                        started_at=run.started_at,
                        consecutive_failures=next_failures,
                        next_retry_at=next_retry_at,
                        alert_raised=False,
                        preserved_cursor=run.cursor is not None,
                    ),
                    False,
                )

            run.status = SyncRunStatus.FAILED.value
            run.finished_at = now
            run.error_summary = reason
            await ctx.connector_repo.save_sync_run(run)

            connector.status = ConnectorStatus.ERROR.value
            connector.last_error = reason
            connector.consecutive_failures = next_failures
            connector.next_retry_at = next_retry_at
            connector.failure_alerted_at = now
            await ctx.connector_repo.save_connector(connector)

            admin_emails = await ctx.scheduler_repo.list_tenant_admin_emails(tenant_id=tenant_id)
            alert, is_new = await ctx.scheduler_repo.upsert_open_alert(
                tenant_id=tenant_id,
                connector_id=connector.id,
                owner_group_id=connector.owner_group_id,
                alert_type=ConnectorAlertType.STUCK_RUN,
                consecutive_failures=next_failures,
                message=(
                    f"Connector '{connector.name}' had a stuck sync run ({run.id}) running since "
                    f"{run.started_at.isoformat()} and was reaped after {stuck_timeout}s. "
                    f"Next retry scheduled at {next_retry_at.isoformat()}."
                ),
                notified_emails=admin_emails,
                now=now,
            )

            await ctx.audit_repo.create_event(
                tenant_id=tenant_id,
                actor_user_id=None,
                actor_email="scheduler@system.kavach",
                action="connector.sync_reaped",
                target_type="connector",
                target_id=str(connector.id),
                outcome="failure",
                request_id=request_id_ctx.get(),
                ip_address=client_ip,
                details=redact_sensitive_dict(
                    {
                        "sync_run_id": str(run.id),
                        "started_at": run.started_at.isoformat(),
                        "timeout_seconds": stuck_timeout,
                        "consecutive_failures": next_failures,
                        "next_retry_at": next_retry_at.isoformat(),
                        "preserved_cursor": run.cursor is not None,
                    }
                ),
            )
            await ctx.audit_repo.create_event(
                tenant_id=tenant_id,
                actor_user_id=None,
                actor_email="scheduler@system.kavach",
                action="connector.failure_alert_sent",
                target_type="connector",
                target_id=str(connector.id),
                outcome="success",
                request_id=request_id_ctx.get(),
                ip_address=client_ip,
                details=redact_sensitive_dict(
                    {
                        "alert_id": str(alert.id),
                        "alert_type": ConnectorAlertType.STUCK_RUN.value,
                        "consecutive_failures": next_failures,
                        "notified_emails": admin_emails,
                        "is_new_alert": is_new,
                    }
                ),
            )
            await ctx.commit()

            return (
                ReapedRunResult(
                    sync_run_id=run.id,
                    connector_id=connector.id,
                    tenant_id=connector.tenant_id,
                    connector_name=connector.name,
                    started_at=run.started_at,
                    consecutive_failures=next_failures,
                    next_retry_at=next_retry_at,
                    alert_raised=True,
                    preserved_cursor=run.cursor is not None,
                ),
                False,
            )

    async def _execute_connector_step(
        self,
        *,
        tenant_id: UUID,
        connector_id: UUID,
        step_budget_seconds: float,
        max_batches: int | None,
        now: datetime,
        client_ip: str | None,
        dry_run: bool,
    ) -> tuple[ScheduledConnectorStepResult | None, bool]:
        async with self._sessions.open_tenant_session(tenant_id) as ctx:
            acquired = await ctx.scheduler_repo.try_acquire_connector_lock(connector_id)
            if not acquired:
                await ctx.rollback()
                return (
                    ScheduledConnectorStepResult(
                        connector_id=connector_id,
                        tenant_id=tenant_id,
                        connector_name="",
                        connector_type="",
                        status="skipped_locked",
                        has_more_work=True,
                    ),
                    True,
                )

            connector, active_running, latest_partial = (
                await ctx.scheduler_repo.get_connector_for_scheduled_step(
                    tenant_id=tenant_id,
                    connector_id=connector_id,
                )
            )
            if connector is None or connector.status == ConnectorStatus.DISABLED.value:
                await ctx.rollback()
                return None, False

            if active_running is not None:
                await ctx.rollback()
                return (
                    ScheduledConnectorStepResult(
                        connector_id=connector.id,
                        tenant_id=connector.tenant_id,
                        connector_name=connector.name,
                        connector_type=connector.type,
                        sync_run_id=active_running.id,
                        status="skipped_locked",
                        has_more_work=True,
                    ),
                    True,
                )

            has_partial = latest_partial is not None
            if not is_connector_due(connector, has_partial_run=has_partial, now=now):
                await ctx.rollback()
                return None, False

            if dry_run:
                await ctx.rollback()
                return (
                    ScheduledConnectorStepResult(
                        connector_id=connector.id,
                        tenant_id=connector.tenant_id,
                        connector_name=connector.name,
                        connector_type=connector.type,
                        sync_run_id=latest_partial.id if latest_partial else None,
                        resumed=has_partial,
                        status="dry_run",
                        has_more_work=True,
                        consecutive_failures=int(
                            getattr(connector, "consecutive_failures", 0) or 0
                        ),
                        next_retry_at=getattr(connector, "next_retry_at", None),
                    ),
                    False,
                )

            system_principal = Principal(
                user_id=connector.created_by_user_id or connector.id,
                tenant_id=connector.tenant_id,
                email="scheduler@system.kavach",
                role=Role.TENANT_ADMIN,
            )
            trigger_req = SyncRunTriggerRequest(
                resume_run_id=latest_partial.id if latest_partial else None,
                max_batches=max_batches,
            )

            sync_resp = await ctx.connector_service.run_or_resume_sync(
                connector_id=connector.id,
                request=trigger_req,
                principal=system_principal,
                ip_address=client_ip,
                budget_override_seconds=step_budget_seconds,
                system_triggered=True,
            )

            alert_raised = False
            step_now = now
            if sync_resp.status == SyncRunStatus.COMPLETED and sync_resp.failed_count == 0:
                connector.consecutive_failures = 0
                connector.next_retry_at = None
                connector.failure_alerted_at = None
                await ctx.connector_repo.save_connector(connector)
                await ctx.scheduler_repo.resolve_open_alerts_for_connector(
                    tenant_id=tenant_id,
                    connector_id=connector.id,
                    now=step_now,
                )
            elif sync_resp.status == SyncRunStatus.PARTIAL:
                # Unfinished work: keep next_retry_at cleared so the next invocation resumes immediately
                connector.next_retry_at = None
                await ctx.connector_repo.save_connector(connector)
            else:
                next_failures = int(getattr(connector, "consecutive_failures", 0) or 0) + 1
                backoff_delay = compute_backoff_delay(
                    next_failures,
                    base_minutes=self._settings.scheduler_backoff_base_minutes,
                    max_hours=self._settings.scheduler_backoff_max_hours,
                )
                connector.consecutive_failures = next_failures
                connector.next_retry_at = step_now + backoff_delay
                connector.status = ConnectorStatus.ERROR.value
                connector.last_error = sync_resp.error_summary or connector.last_error

                threshold = max(1, int(self._settings.scheduler_failure_alert_threshold))
                if next_failures >= threshold:
                    admin_emails = await ctx.scheduler_repo.list_tenant_admin_emails(
                        tenant_id=tenant_id
                    )
                    alert, is_new = await ctx.scheduler_repo.upsert_open_alert(
                        tenant_id=tenant_id,
                        connector_id=connector.id,
                        owner_group_id=connector.owner_group_id,
                        alert_type=ConnectorAlertType.REPEATED_FAILURE,
                        consecutive_failures=next_failures,
                        message=(
                            f"Connector '{connector.name}' ({connector.type}) has failed "
                            f"{next_failures} consecutive scheduled syncs. "
                            f"Latest error: {connector.last_error or 'Unknown error'}. "
                            f"Next retry scheduled at {connector.next_retry_at.isoformat()}."
                        ),
                        notified_emails=admin_emails,
                        now=step_now,
                    )
                    connector.failure_alerted_at = step_now
                    alert_raised = True
                    await ctx.audit_repo.create_event(
                        tenant_id=tenant_id,
                        actor_user_id=None,
                        actor_email="scheduler@system.kavach",
                        action="connector.failure_alert_sent",
                        target_type="connector",
                        target_id=str(connector.id),
                        outcome="success",
                        request_id=request_id_ctx.get(),
                        ip_address=client_ip,
                        details=redact_sensitive_dict(
                            {
                                "alert_id": str(alert.id),
                                "alert_type": ConnectorAlertType.REPEATED_FAILURE.value,
                                "consecutive_failures": next_failures,
                                "notified_emails": admin_emails,
                                "next_retry_at": connector.next_retry_at.isoformat(),
                                "is_new_alert": is_new,
                            }
                        ),
                    )
                await ctx.connector_repo.save_connector(connector)

            await ctx.commit()

            return (
                ScheduledConnectorStepResult(
                    connector_id=connector.id,
                    tenant_id=connector.tenant_id,
                    connector_name=connector.name,
                    connector_type=connector.type,
                    sync_run_id=sync_resp.id,
                    resumed=has_partial,
                    status=sync_resp.status.value,
                    new_count=sync_resp.new_count,
                    updated_count=sync_resp.updated_count,
                    closed_count=sync_resp.closed_count,
                    failed_count=sync_resp.failed_count,
                    has_more_work=sync_resp.status == SyncRunStatus.PARTIAL,
                    consecutive_failures=int(getattr(connector, "consecutive_failures", 0) or 0),
                    next_retry_at=getattr(connector, "next_retry_at", None),
                    alert_raised=alert_raised,
                    error_summary=sync_resp.error_summary,
                ),
                False,
            )


class ConnectorAlertService:
    """Tenant-scoped API service for listing and acknowledging scheduler failure alerts."""

    def __init__(
        self,
        *,
        scheduler_repo: SchedulerRepository,
        audit_repo: AuditRepository,
    ) -> None:
        self._repo = scheduler_repo
        self._audit_repo = audit_repo

    async def list_alerts(
        self,
        *,
        principal: Principal,
        status_filter: ConnectorAlertStatus | None = None,
        connector_id: UUID | None = None,
        limit: int = 50,
    ) -> ConnectorAlertListResponse:
        allowed_groups = None if principal.has_tenant_wide_read else set(principal.group_ids)
        rows, total, open_count = await self._repo.list_alerts(
            tenant_id=principal.tenant_id,
            allowed_group_ids=allowed_groups,
            status_filter=status_filter,
            connector_id=connector_id,
            limit=limit,
        )
        return ConnectorAlertListResponse(
            items=[
                _alert_to_response(alert, connector_name=connector_name)
                for alert, connector_name in rows
            ],
            total=total,
            open_count=open_count,
        )

    async def acknowledge_alert(
        self,
        *,
        alert_id: UUID,
        principal: Principal,
        ip_address: str | None = None,
    ) -> ConnectorAlertResponse:
        alert, connector = await self._repo.get_alert_by_id(
            tenant_id=principal.tenant_id,
            alert_id=alert_id,
        )
        if alert is None or connector is None:
            raise NotFoundError("Connector alert was not found in the active tenant.")

        await enforce_object_access_with_audit(
            principal=principal,
            resource=connector,
            target_type="connector_alert",
            target_id=str(alert.id),
            record_denial=self._audit_repo.create_event,
            ip_address=ip_address,
        )

        now = datetime.now(UTC)
        if alert.status == ConnectorAlertStatus.OPEN.value:
            alert.status = ConnectorAlertStatus.ACKNOWLEDGED.value
            alert.acknowledged_at = now
            alert.acknowledged_by_user_id = principal.user_id
            await self._repo.save_alert(alert)

        await self._audit_repo.create_event(
            tenant_id=principal.tenant_id,
            actor_user_id=principal.user_id,
            actor_email=principal.email,
            action="connector.alert_acknowledged",
            target_type="connector_alert",
            target_id=str(alert.id),
            outcome="success",
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            details={
                "connector_id": str(connector.id),
                "alert_type": alert.alert_type,
                "consecutive_failures": alert.consecutive_failures,
            },
        )
        return _alert_to_response(alert, connector_name=connector.name)
