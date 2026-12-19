from __future__ import annotations

from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from app.models.connector import ConnectorAlertStatus, ConnectorAlertType
from app.models.knowledge_base import KbSource
from app.models.scan import EnrichmentFeed
from app.schemas.enrichment import EnrichmentSyncStepResult
from app.schemas.finding import RemediationSweepSummaryResponse
from app.schemas.integration import OutboundWebhookRetrySummaryResponse
from app.schemas.knowledge_base import KbSyncStepResult
from app.schemas.matching import MatchRunSummaryResponse


class InternalJobRunRequest(BaseModel):
    """Optional tuning overrides accepted by POST /internal/jobs/run."""

    model_config = ConfigDict(extra="forbid")

    max_connectors: int | None = Field(default=None, ge=1, le=50)
    max_batches_per_connector: int | None = Field(default=None, ge=1, le=20)
    time_budget_seconds: float | None = Field(default=None, ge=0.1, le=55.0)
    dry_run: bool = False
    include_enrichment: bool = True
    enrichment_feeds: list[EnrichmentFeed] | None = None
    include_kb_sync: bool = True
    kb_sources: list[KbSource] | None = None
    include_matching: bool = True
    include_remediation_sweep: bool = True
    include_webhook_retries: bool = True


class ReapedRunResult(BaseModel):
    """Summary of a single stuck sync_run reaped by the serverless scheduler."""

    sync_run_id: UUID
    connector_id: UUID
    tenant_id: UUID
    connector_name: str
    started_at: datetime
    consecutive_failures: int
    next_retry_at: datetime | None = None
    alert_raised: bool = False
    preserved_cursor: bool = False


class ScheduledConnectorStepResult(BaseModel):
    """Outcome of a single time-budgeted scheduled sync step for one connector."""

    connector_id: UUID
    tenant_id: UUID
    connector_name: str
    connector_type: str
    sync_run_id: UUID | None = None
    resumed: bool = False
    status: str
    new_count: int = 0
    updated_count: int = 0
    closed_count: int = 0
    failed_count: int = 0
    has_more_work: bool = False
    consecutive_failures: int = 0
    next_retry_at: datetime | None = None
    alert_raised: bool = False
    error_summary: str | None = None


class InternalJobRunResponse(BaseModel):
    """Summary returned by POST /internal/jobs/run after a single serverless tick."""

    invoked_at: datetime
    elapsed_seconds: float
    reaped_runs: list[ReapedRunResult] = Field(default_factory=list)
    processed: list[ScheduledConnectorStepResult] = Field(default_factory=list)
    skipped_locked: int = 0
    remaining_due: int = 0
    alerts_raised: int = 0
    enrichment: list[EnrichmentSyncStepResult] = Field(default_factory=list)
    kb_sync: list[KbSyncStepResult] = Field(default_factory=list)
    matching: list[MatchRunSummaryResponse] = Field(default_factory=list)
    remediation_sweep: RemediationSweepSummaryResponse | None = None
    webhook_retries: OutboundWebhookRetrySummaryResponse | None = None


class ConnectorAlertResponse(BaseModel):
    """Tenant-scoped connector failure or stuck-run alert for tenant admins."""

    id: UUID
    tenant_id: UUID
    connector_id: UUID
    connector_name: str | None = None
    alert_type: ConnectorAlertType
    status: ConnectorAlertStatus
    consecutive_failures: int
    message: str
    notified_emails: list[str] = Field(default_factory=list)
    first_triggered_at: datetime
    last_triggered_at: datetime
    acknowledged_at: datetime | None = None
    acknowledged_by_user_id: UUID | None = None
    resolved_at: datetime | None = None
    created_at: datetime
    updated_at: datetime


class ConnectorAlertListResponse(BaseModel):
    """List of tenant-scoped connector scheduler alerts."""

    items: list[ConnectorAlertResponse]
    total: int
    open_count: int
