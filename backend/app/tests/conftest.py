from __future__ import annotations

import ipaddress
import os
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from uuid import UUID, uuid4

import pytest
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from httpx import Response as HttpxResponse

os.environ.setdefault("APP_ENV", "test")
os.environ.setdefault("SECRET_KEY", "test-only-secret-key-with-at-least-32-chars!!")
os.environ.setdefault("ENCRYPTION_KEY", "k1:test-only-connector-encryption-key-32-chars!!")
os.environ.setdefault(
    "INTERNAL_JOB_SECRET",
    "test-only-internal-job-hmac-secret-at-least-32-chars!!",
)
os.environ.setdefault(
    "DATABASE_URL",
    "postgresql+asyncpg://kavach_app:test@localhost:5432/kavach_test",
)
os.environ.setdefault("REDIS_URL", "redis://localhost:6379/0")
os.environ.setdefault("JOBS_MODE", "inline")
os.environ.setdefault("CORS_ORIGINS", "http://localhost:5173")
os.environ.setdefault("FRONTEND_URL", "https://kavach.jyotirmoyb.com")
os.environ.setdefault("REFRESH_COOKIE_SECURE", "false")
os.environ.setdefault("MAX_FAILED_LOGIN_ATTEMPTS", "5")
os.environ.setdefault("AUTH_RATE_LIMIT_REQUESTS", "100")
os.environ.setdefault("TENANT_API_RATE_LIMIT_REQUESTS", "500")

from app.api.assessments import get_assessment_service
from app.api.assets import get_asset_service
from app.api.auth import (
    get_auth_service,
    get_invite_acceptance_service,
    get_oidc_pkce_service,
    get_tenant_auth_service,
)
from app.api.collectors import get_collector_machine_service, get_collector_service
from app.api.connectors import get_connector_alert_service, get_connector_service
from app.api.findings import get_finding_service
from app.api.health import get_health_service
from app.api.iam import get_iam_service
from app.api.identity import get_identity_service
from app.api.integrations import (
    get_api_key_service,
    get_outbound_webhook_service,
    get_ticketing_service,
)
from app.api.internal_jobs import get_scheduler_service
from app.api.notifications import get_notification_service
from app.api.reporting import get_reporting_service
from app.api.scans import get_scan_service
from app.api.sessions import get_session_service
from app.api.tenants import get_platform_tenant_service, get_tenant_service
from app.api.vulnerabilities import get_vulnerability_risk_service
from app.api.webhooks import (
    get_webhook_connector_service,
    get_webhook_db_session,
    get_webhook_ticketing_dependencies,
)
from app.connectors.base import NormalizedAsset, NormalizedAssetIdentifier, NormalizedFinding
from app.core.config import Settings, get_settings
from app.core.crypto import create_access_token, hash_opaque_token, hash_password
from app.core.database import (
    get_auth_db_session,
    get_db_session,
    get_platform_db_session,
    get_self_db_session,
    get_tenant_db_session,
)
from app.core.encryption import CredentialEncryptionService
from app.core.errors import AuthenticationError
from app.core.pagination import decode_cursor, encode_cursor
from app.core.rate_limit import AuthRateLimiter, get_auth_rate_limiter
from app.core.security import (
    Principal,
    Role,
    get_api_key_authenticator,
    get_current_principal,
    get_denial_audit_recorder,
)
from app.main import create_app
from app.models.assessment import AssessmentReportExport, VulnerabilityAssessment
from app.models.collector import CollectorBatchType, CollectorStatus
from app.models.connector import (
    AssetIdentifierKind,
    AssetMatchCandidateStatus,
    ConnectorAlertStatus,
    ConnectorAlertType,
    ConnectorStatus,
    FindingSourceState,
    SyncRunStatus,
)
from app.models.integration import (
    FindingTicket,
    OutboundWebhook,
    OutboundWebhookDelivery,
    TenantApiKey,
    TenantIntegration,
    WebhookDeliveryStatus,
)
from app.models.mobile import ClientType, DigestFrequency
from app.models.remediation import (
    ExceptionStatus,
    FindingActivity,
    FindingAttachment,
    FindingComment,
    FindingException,
    FindingSavedFilter,
    FindingVerification,
    InAppNotification,
    NotificationDeliveryLog,
    TenantNotificationChannel,
    TenantSlaPolicy,
)
from app.models.reporting import ReportExport
from app.models.scan import EnrichmentFeed, EnrichmentSyncStatus, FindingStatus
from app.repositories.enrichment_repository import (
    enrichment_advisory_lock_key,
    weights_and_sla_from_config,
)
from app.repositories.health_repository import ProbeResult
from app.repositories.scheduler_repository import connector_advisory_lock_key
from app.schemas.asset import AssetSortField, SortDirection
from app.services.api_key_service import ApiKeyService
from app.services.assessment_service import AssessmentService
from app.services.assessments.engine import (
    AssessmentAssetInput,
    AssessmentConfigResultInput,
    AssessmentFindingInput,
    AssessmentInventoryInput,
    AssessmentKbFeedInput,
)
from app.services.asset_service import AssetService
from app.services.auth_service import AuthService
from app.services.collector_service import CollectorService
from app.services.connector_service import ConnectorService
from app.services.dashboard_metrics import (
    DashboardMetricSnapshotInput,
    MetricAgentRecord,
    MetricAssetRecord,
    MetricCollectorRecord,
    MetricConnectorRecord,
    MetricFindingRecord,
    MetricGroupRecord,
    MetricSourceLinkRecord,
)
from app.services.enrichment_clients import sanitize_reference_urls
from app.services.enrichment_service import VulnerabilityRiskService
from app.services.finding_service import FindingService
from app.services.finding_workflow import SeveritySlaPolicy, compute_severity_sla_due
from app.services.health_service import HealthService
from app.services.iam_service import IamService
from app.services.identity_engine import (
    DEFAULT_SOURCE_PRIORITY,
    ExistingAssetProfile,
    IncomingAssetProfile,
    SourceObservation,
    canonical_vulnerability_external_id,
    evaluate_asset_match,
    extract_canonical_cve,
    reconcile_finding_sources,
)
from app.services.identity_service import IdentityService
from app.services.jobs import JobDispatchResult, ScanJobRunner
from app.services.notification_service import NotificationService
from app.services.oidc_pkce_service import OidcPkceService
from app.services.outbound_webhook_service import OutboundWebhookService
from app.services.remediation_loop import (
    AgentCandidate,
    ScanScopeCandidate,
    VerificationMethod,
    VerificationStatus,
    evaluate_verification_outcome,
)
from app.services.remediation_notifications import NotificationDispatcher
from app.services.reporting_service import ReportingService
from app.services.risk_scoring import (
    CLOSED_SLA_STATUSES,
    RiskScoreInputs,
    compute_finding_risk_score,
    compute_sla_due,
    extract_vendor_scores,
)
from app.services.scan_service import ScanService
from app.services.scheduler_service import (
    ConnectorAlertService,
    SchedulerService,
    SchedulerSystemSession,
    SchedulerTenantSession,
)
from app.services.session_service import SessionService
from app.services.tenant_service import TenantService
from app.services.ticketing_service import TicketingIntegrationService


class FakeHealthRepository:
    def __init__(self, *, pg_ok: bool = True, redis_ok: bool = True) -> None:
        self.pg_ok = pg_ok
        self.redis_ok = redis_ok

    async def check_postgres(self) -> ProbeResult:
        if self.pg_ok:
            return ProbeResult(ok=True, latency_ms=1.4)
        return ProbeResult(ok=False, latency_ms=25.0, detail="Database connectivity check failed.")

    async def check_redis(self) -> ProbeResult:
        if self.redis_ok:
            return ProbeResult(ok=True, latency_ms=0.8)
        return ProbeResult(
            ok=False,
            latency_ms=18.2,
            detail="Cache broker connectivity check failed.",
        )


@dataclass
class FakeRoleRecord:
    id: UUID
    name: str
    description: str
    is_read_only: bool


@dataclass
class FakeTenant:
    id: UUID
    name: str
    slug: str
    is_active: bool = True
    settings: dict[str, Any] = field(default_factory=dict)
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = field(default_factory=lambda: datetime.now(UTC))


@dataclass
class FakeDomainMembership:
    tenant_id: UUID
    domain_id: UUID
    user_id: UUID
    role: str = "remediator"
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = field(default_factory=lambda: datetime.now(UTC))


@dataclass
class FakeGroupMembership:
    tenant_id: UUID
    group_id: UUID
    user_id: UUID
    role: str = "remediator"
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = field(default_factory=lambda: datetime.now(UTC))

    @property
    def organization_id(self) -> UUID:
        return self.tenant_id

    @property
    def team_id(self) -> UUID:
        return self.group_id


FakeTeamMembership = FakeGroupMembership


@dataclass
class FakeDomain:
    id: UUID
    tenant_id: UUID
    name: str
    slug: str
    description: str | None = None
    memberships: list[FakeDomainMembership] = field(default_factory=list)
    groups: list[FakeGroup] = field(default_factory=list)
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = field(default_factory=lambda: datetime.now(UTC))


@dataclass
class FakeGroup:
    id: UUID
    tenant_id: UUID
    domain_id: UUID
    name: str
    slug: str
    description: str | None = None
    memberships: list[FakeGroupMembership] = field(default_factory=list)
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = field(default_factory=lambda: datetime.now(UTC))

    @property
    def organization_id(self) -> UUID:
        return self.tenant_id

    @property
    def owner_group_id(self) -> UUID:
        return self.id

    @property
    def owner_team_id(self) -> UUID:
        return self.id


FakeTeam = FakeGroup


@dataclass
class FakeTenantInvite:
    id: UUID
    tenant_id: UUID
    email: str
    full_name: str
    role: str
    token_hash: str
    invited_by_user_id: UUID | None
    expires_at: datetime
    accepted_at: datetime | None = None
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = field(default_factory=lambda: datetime.now(UTC))


@dataclass
class FakeUser:
    id: UUID
    tenant_id: UUID
    role_record: FakeRoleRecord
    email: str
    full_name: str
    password_hash: str | None
    auth_provider: str = "local"
    external_subject: str | None = None
    mfa_enabled: bool = False
    mfa_enrollment_required: bool = False
    mfa_secret_encrypted: str | None = None
    must_change_password: bool = False
    is_active: bool = True
    failed_login_attempts: int = 0
    locked_until: datetime | None = None
    last_login_at: datetime | None = None
    domain_memberships: list[FakeDomainMembership] = field(default_factory=list)
    group_memberships: list[FakeGroupMembership] = field(default_factory=list)
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = field(default_factory=lambda: datetime.now(UTC))

    @property
    def organization_id(self) -> UUID:
        return self.tenant_id

    @property
    def role_id(self) -> UUID:
        return self.role_record.id

    @role_id.setter
    def role_id(self, _value: UUID) -> None:
        return None

    @property
    def role_name(self) -> str:
        return self.role_record.name

    @property
    def domain_ids(self) -> tuple[UUID, ...]:
        return tuple(m.domain_id for m in self.domain_memberships)

    @property
    def group_ids(self) -> tuple[UUID, ...]:
        return tuple(m.group_id for m in self.group_memberships)

    @property
    def team_ids(self) -> tuple[UUID, ...]:
        return self.group_ids

    @property
    def team_memberships(self) -> list[FakeGroupMembership]:
        return self.group_memberships

    @property
    def domain_roles(self) -> dict[UUID, str]:
        return {m.domain_id: m.role for m in self.domain_memberships}

    @property
    def group_roles(self) -> dict[UUID, str]:
        return {m.group_id: m.role for m in self.group_memberships}

    @property
    def owner_group_id(self) -> UUID | None:
        return self.group_memberships[0].group_id if self.group_memberships else None

    @property
    def owner_team_id(self) -> UUID | None:
        return self.owner_group_id


@dataclass
class FakeRecoveryCode:
    id: UUID
    tenant_id: UUID
    user_id: UUID
    code_hash: str
    used_at: datetime | None = None


@dataclass
class FakeRefreshToken:
    id: UUID
    tenant_id: UUID
    user_id: UUID
    family_id: UUID
    token_hash: str
    expires_at: datetime
    device_session_id: UUID | None = None
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    revoked_at: datetime | None = None
    replaced_by_token_id: UUID | None = None

    @property
    def organization_id(self) -> UUID:
        return self.tenant_id


@dataclass
class FakeDeviceSession:
    id: UUID
    tenant_id: UUID
    user_id: UUID
    family_id: UUID
    client_type: str = ClientType.WEB.value
    device_name: str | None = None
    device_os: str | None = None
    app_version: str | None = None
    user_agent: str | None = None
    ip_address: str | None = None
    last_seen_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    revoked_at: datetime | None = None
    revoked_reason: str | None = None
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = field(default_factory=lambda: datetime.now(UTC))


@dataclass
class FakePushToken:
    id: UUID
    tenant_id: UUID
    user_id: UUID
    platform: str
    provider: str
    token: str
    device_session_id: UUID | None = None
    device_name: str | None = None
    app_version: str | None = None
    is_active: bool = True
    last_seen_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = field(default_factory=lambda: datetime.now(UTC))


@dataclass
class FakeNotificationPreference:
    id: UUID
    tenant_id: UUID
    user_id: UUID
    push_enabled: bool = True
    email_enabled: bool = True
    slack_enabled: bool = False
    slack_handle: str | None = None
    slack_dm_enabled: bool = False
    critical_findings_enabled: bool = True
    high_findings_enabled: bool = True
    scan_completed_enabled: bool = True
    remediation_assigned_enabled: bool = True
    digest_frequency: str = DigestFrequency.REALTIME.value
    quiet_hours_start: str | None = None
    quiet_hours_end: str | None = None
    timezone: str = "UTC"
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = field(default_factory=lambda: datetime.now(UTC))


@dataclass
class FakeAuditLog:
    id: UUID
    tenant_id: UUID
    actor_user_id: UUID | None
    actor_email: str | None
    action: str
    target_type: str
    target_id: str | None
    request_id: str | None
    ip_address: str | None
    outcome: str
    details: dict[str, Any]
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))

    @property
    def organization_id(self) -> UUID:
        return self.tenant_id


@dataclass
class FakeAsset:
    id: UUID
    tenant_id: UUID
    owner_group_id: UUID
    name: str
    type: str
    hostname: str | None
    ip: str | None
    environment: str
    criticality: int
    internet_exposed: bool
    tags: dict[str, str] = field(default_factory=dict)
    merged_into_asset_id: UUID | None = None
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    deleted_at: datetime | None = None

    @property
    def organization_id(self) -> UUID:
        return self.tenant_id

    @property
    def owner_team_id(self) -> UUID:
        return self.owner_group_id


@dataclass
class FakeVulnerability:
    id: UUID
    tenant_id: UUID
    external_id: str
    title: str
    severity: str
    cve_id: str | None = None
    description: str | None = None
    cvss_score: float | None = None
    cvss_vector: str | None = None
    cwe_id: str | None = None
    cwe: str | None = None
    epss_score: float | None = None
    epss_percentile: float | None = None
    is_kev: bool = False
    kev_due_date: date | None = None
    kev_date_added: date | None = None
    kev_ransomware_use: str | None = None
    nvd_published_at: datetime | None = None
    nvd_last_modified_at: datetime | None = None
    enriched_at: datetime | None = None
    remediation: str | None = None
    references: list[str] = field(default_factory=list)
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = field(default_factory=lambda: datetime.now(UTC))

    @property
    def organization_id(self) -> UUID:
        return self.tenant_id


@dataclass
class FakeScan:
    id: UUID
    tenant_id: UUID
    owner_group_id: UUID
    uploaded_by_user_id: UUID | None
    scanner: str
    scan_type: str
    default_environment: str
    status: str
    original_filename: str
    stored_path: str | None
    file_sha256: str
    file_size_bytes: int
    total_records: int = 0
    new_count: int = 0
    updated_count: int = 0
    reopened_count: int = 0
    possibly_fixed_count: int = 0
    failed_count: int = 0
    assets_created_count: int = 0
    error_log: list[dict[str, Any]] = field(default_factory=list)
    celery_task_id: str | None = None
    started_at: datetime | None = None
    completed_at: datetime | None = None
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = field(default_factory=lambda: datetime.now(UTC))

    @property
    def organization_id(self) -> UUID:
        return self.tenant_id

    @property
    def owner_team_id(self) -> UUID:
        return self.owner_group_id


@dataclass
class FakeFinding:
    id: UUID
    tenant_id: UUID
    asset_id: UUID
    vulnerability_id: UUID
    scanner: str
    status: str
    severity: str
    port: int | None
    protocol: str | None
    location: str | None
    evidence: str | None
    first_seen_at: datetime
    last_seen_at: datetime
    last_scan_id: UUID | None = None
    reopened_count: int = 0
    winning_source: str | None = None
    seen_sources: list[str] = field(default_factory=list)
    has_source_conflict: bool = False
    conflict_summary: str | None = None
    risk_score: float = 0.0
    risk_breakdown: dict[str, Any] | None = None
    sla_due: datetime | None = None
    risk_scored_at: datetime | None = None
    assigned_to_user_id: UUID | None = None
    assigned_to_group_id: UUID | None = None
    assigned_at: datetime | None = None
    assigned_by_user_id: UUID | None = None
    fixed_at: datetime | None = None
    verified_at: datetime | None = None
    verified_by_user_id: UUID | None = None
    sla_approaching_notified_at: datetime | None = None
    sla_breached_notified_at: datetime | None = None
    match_confidence: str | None = None
    match_explanation: str | None = None
    match_evidence: dict[str, Any] | None = None
    verification_status: str = "none"
    verification_method: str | None = None
    verification_scheduled_at: datetime | None = None
    verification_completed_at: datetime | None = None
    verification_scan_job_id: UUID | None = None
    verification_evidence: dict[str, Any] = field(default_factory=dict)
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = field(default_factory=lambda: datetime.now(UTC))

    @property
    def organization_id(self) -> UUID:
        return self.tenant_id


class InMemoryStore:
    """In-memory multi-tenant test store shared across all fake repositories."""

    def __init__(self) -> None:
        self.roles: dict[str, FakeRoleRecord] = {}
        for r in Role:
            if r.value not in self.roles:
                self.roles[r.value] = FakeRoleRecord(
                    id=uuid4(),
                    name=r.value,
                    description=f"{r.value} role",
                    is_read_only=r in (Role.AUDITOR, Role.EXECUTIVE),
                )
        self.tenants: dict[UUID, FakeTenant] = {}
        self.domains: dict[UUID, FakeDomain] = {}
        self.groups: dict[UUID, FakeGroup] = {}
        self.teams = self.groups  # Backward-compatible alias
        self.users: dict[UUID, FakeUser] = {}
        self.assets: dict[UUID, FakeAsset] = {}
        self.vulnerabilities: dict[UUID, FakeVulnerability] = {}
        self.scans: dict[UUID, FakeScan] = {}
        self.findings: dict[UUID, FakeFinding] = {}
        self.connectors: dict[UUID, FakeConnectorRecord] = {}
        self.sync_runs: dict[UUID, FakeSyncRunRecord] = {}
        self.asset_identifiers: dict[UUID, FakeAssetIdentifierRecord] = {}
        self.finding_sources: dict[UUID, FakeFindingSourceRecord] = {}
        self.match_candidates: dict[UUID, FakeAssetMatchCandidateRecord] = {}
        self.merge_events: dict[UUID, FakeAssetMergeEventRecord] = {}
        self.tenant_source_priorities: dict[UUID, FakeTenantSourcePriorityRecord] = {}
        self.mapping_templates: dict[UUID, FakeMappingTemplateRecord] = {}
        self.collectors: dict[UUID, FakeCollectorRecord] = {}
        self.collector_batches: dict[UUID, FakeCollectorBatchRecord] = {}
        self.connector_alerts: dict[UUID, FakeConnectorAlertRecord] = {}
        self.enrichment_sync_states: dict[str, FakeEnrichmentSyncStateRecord] = {}
        self.tenant_risk_scoring_configs: dict[UUID, FakeTenantRiskScoringConfigRecord] = {}
        self.finding_comments: dict[UUID, FindingComment] = {}
        self.finding_attachments: dict[UUID, FindingAttachment] = {}
        self.finding_activities: dict[UUID, FindingActivity] = {}
        self.finding_exceptions: dict[UUID, FindingException] = {}
        self.finding_verifications: dict[UUID, FindingVerification] = {}
        self.tenant_sla_policies: dict[UUID, TenantSlaPolicy] = {}
        self.finding_saved_filters: dict[UUID, FindingSavedFilter] = {}
        self.scan_scopes: dict[UUID, Any] = {}
        self.scan_jobs: dict[UUID, Any] = {}
        self.platform_scan_control: Any = None
        self.tenant_scan_controls: dict[UUID, Any] = {}
        self.in_app_notifications: dict[UUID, InAppNotification] = {}
        self.tenant_notification_channels: dict[UUID, TenantNotificationChannel] = {}
        self.notification_delivery_logs: dict[UUID, NotificationDeliveryLog] = {}
        self.sent_emails: list[dict[str, str]] = []
        self.sent_slack_webhooks: list[dict[str, Any]] = []
        self.internal_job_nonces: dict[str, datetime] = {}
        self.held_advisory_locks: set[int] = set()
        self.refresh_tokens: dict[str, FakeRefreshToken] = {}
        self.device_sessions: dict[UUID, FakeDeviceSession] = {}
        self.push_tokens: dict[UUID, FakePushToken] = {}
        self.notification_preferences: dict[tuple[UUID, UUID], FakeNotificationPreference] = {}
        self.tenant_integrations: dict[UUID, TenantIntegration] = {}
        self.finding_tickets: dict[UUID, FindingTicket] = {}
        self.tenant_api_keys: dict[UUID, TenantApiKey] = {}
        self.outbound_webhooks: dict[UUID, OutboundWebhook] = {}
        self.outbound_webhook_deliveries: dict[UUID, OutboundWebhookDelivery] = {}
        self.outbound_webhook_requests: list[dict[str, Any]] = []
        self.ticketing_http_requests: list[dict[str, Any]] = []
        self.mock_webhook_status_code: int = 200
        self.mock_jira_status_code: int = 201
        self.mock_servicenow_status_code: int = 201
        self.recovery_codes: list[FakeRecoveryCode] = []
        self.audit_logs: list[FakeAuditLog] = []
        self.tenant_invites: dict[UUID, FakeTenantInvite] = {}
        self.report_exports: dict[UUID, ReportExport] = {}
        self.assessments: dict[UUID, VulnerabilityAssessment] = {}
        self.assessment_reports: dict[UUID, AssessmentReportExport] = {}
        self.agents: dict[UUID, Any] = {}
        self.inventory_snapshots: list[Any] = []
        self.asset_config_results: list[Any] = []
        self.kb_sync_states: dict[str, Any] = {}
        self.dashboard_cache_store: dict[str, str] = {}
        self.dashboard_cache_hits: int = 0
        self.dashboard_cache_misses: int = 0
        self.dashboard_snapshot_loads: int = 0

    def ensure_tenant(
        self, tenant_id: UUID, *, name: str | None = None, slug: str | None = None
    ) -> FakeTenant:
        existing = self.tenants.get(tenant_id)
        if existing is not None:
            return existing
        short = str(tenant_id)[:8]
        tenant = FakeTenant(
            id=tenant_id,
            name=name or f"Tenant {short}",
            slug=slug or f"tenant-{short}",
        )
        self.tenants[tenant_id] = tenant
        return tenant

    def ensure_default_domain(self, tenant_id: UUID) -> FakeDomain:
        self.ensure_tenant(tenant_id)
        for domain in self.domains.values():
            if domain.tenant_id == tenant_id and domain.slug == "default":
                return domain
        domain = FakeDomain(
            id=uuid4(),
            tenant_id=tenant_id,
            name="Default Domain",
            slug="default",
            description="Default business unit domain",
        )
        self.domains[domain.id] = domain
        return domain


@dataclass
class FakeConnectorRecord:
    id: UUID
    tenant_id: UUID
    owner_group_id: UUID
    type: str
    name: str
    config: dict[str, Any]
    credentials_encrypted: str
    credentials_key_id: str = "primary"
    status: str = ConnectorStatus.ACTIVE.value
    schedule: str = "manual"
    last_success_at: datetime | None = None
    last_error: str | None = None
    consecutive_failures: int = 0
    next_retry_at: datetime | None = None
    failure_alerted_at: datetime | None = None
    created_by_user_id: UUID | None = None
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = field(default_factory=lambda: datetime.now(UTC))

    @property
    def organization_id(self) -> UUID:
        return self.tenant_id

    @property
    def owner_team_id(self) -> UUID:
        return self.owner_group_id


@dataclass
class FakeConnectorAlertRecord:
    id: UUID
    tenant_id: UUID
    connector_id: UUID
    owner_group_id: UUID | None = None
    alert_type: str = ConnectorAlertType.REPEATED_FAILURE.value
    severity: str = "critical"
    status: str = ConnectorAlertStatus.OPEN.value
    consecutive_failures: int = 1
    message: str = ""
    last_error: str | None = None
    notified_admin_emails: list[str] = field(default_factory=list)
    acknowledged_at: datetime | None = None
    acknowledged_by_user_id: UUID | None = None
    resolved_at: datetime | None = None
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = field(default_factory=lambda: datetime.now(UTC))


@dataclass
class FakeCollectorRecord:
    id: UUID
    tenant_id: UUID
    owner_group_id: UUID
    name: str
    status: str = CollectorStatus.PENDING_ENROLLMENT.value
    version: str | None = None
    last_heartbeat: datetime | None = None
    host_info: dict[str, Any] = field(default_factory=dict)
    queue_depth: int = 0
    config: dict[str, Any] = field(default_factory=dict)
    config_version: int = 1
    enrollment_token_hash: str | None = None
    enrollment_token_expires_at: datetime | None = None
    credential_id: str | None = None
    credential_hash: str | None = None
    signing_secret_encrypted: str | None = None
    signing_secret_key_id: str | None = None
    credential_expires_at: datetime | None = None
    previous_credential_hash: str | None = None
    previous_signing_secret_encrypted: str | None = None
    previous_credential_grace_until: datetime | None = None
    mtls_cert_sha256: str | None = None
    rate_limit_per_minute: int = 60
    offline_alerted_at: datetime | None = None
    revoked_at: datetime | None = None
    revoked_by_user_id: UUID | None = None
    created_by_user_id: UUID | None = None
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = field(default_factory=lambda: datetime.now(UTC))

    @property
    def organization_id(self) -> UUID:
        return self.tenant_id

    @property
    def owner_team_id(self) -> UUID:
        return self.owner_group_id


@dataclass
class FakeCollectorBatchRecord:
    id: UUID
    tenant_id: UUID
    collector_id: UUID
    idempotency_key: str
    batch_type: str = CollectorBatchType.FINDINGS.value
    payload_sha256: str = ""
    source: str = "collector"
    new_count: int = 0
    updated_count: int = 0
    closed_count: int = 0
    failed_count: int = 0
    scan_id: UUID | None = None
    received_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = field(default_factory=lambda: datetime.now(UTC))


class FakeCollectorRepository:
    def __init__(self, store: InMemoryStore) -> None:
        self._store = store

    async def bind_tenant_rls(self, tenant_id: UUID) -> None:
        return None

    async def list_collectors(
        self,
        *,
        tenant_id: UUID,
        allowed_group_ids: Any = None,
        status_filter: CollectorStatus | None = None,
        limit: int = 25,
        cursor: str | None = None,
    ) -> tuple[list[FakeCollectorRecord], int, bool]:
        rows = [c for c in self._store.collectors.values() if c.tenant_id == tenant_id]
        if allowed_group_ids is not None:
            gset = set(allowed_group_ids)
            rows = [c for c in rows if c.owner_group_id in gset]
        if status_filter is not None:
            rows = [c for c in rows if c.status == status_filter.value]
        rows.sort(key=lambda c: (c.created_at, c.id), reverse=True)
        total = len(rows)
        if cursor:
            decoded = decode_cursor(cursor, expected_sort_by="created_at", expected_sort_dir="desc")
            rows = [c for c in rows if (c.created_at, c.id) < (decoded.sort_value, decoded.item_id)]
        has_more = len(rows) > limit
        return rows[:limit], total, has_more

    async def list_all_for_alerts(
        self,
        *,
        tenant_id: UUID,
        allowed_group_ids: Any = None,
    ) -> list[FakeCollectorRecord]:
        rows = [
            c
            for c in self._store.collectors.values()
            if c.tenant_id == tenant_id
            and c.status in (CollectorStatus.ACTIVE.value, CollectorStatus.OFFLINE.value)
        ]
        if allowed_group_ids is not None:
            gset = set(allowed_group_ids)
            rows = [c for c in rows if c.owner_group_id in gset]
        return rows

    async def get_by_id(self, *, tenant_id: UUID, collector_id: UUID) -> FakeCollectorRecord | None:
        row = self._store.collectors.get(collector_id)
        if row is None or row.tenant_id != tenant_id:
            return None
        return row

    async def get_by_name(self, *, tenant_id: UUID, name: str) -> FakeCollectorRecord | None:
        for row in self._store.collectors.values():
            if row.tenant_id == tenant_id and row.name.lower() == name.lower():
                return row
        return None

    async def get_by_enrollment_token_hash(self, token_hash: str) -> FakeCollectorRecord | None:
        for row in self._store.collectors.values():
            if row.enrollment_token_hash == token_hash:
                return row
        return None

    async def get_by_id_for_auth(self, collector_id: UUID) -> FakeCollectorRecord | None:
        return self._store.collectors.get(collector_id)

    async def create_collector(
        self,
        *,
        tenant_id: UUID,
        owner_group_id: UUID,
        name: str,
        config: dict[str, Any],
        enrollment_token_hash: str,
        enrollment_token_expires_at: datetime,
        rate_limit_per_minute: int,
        mtls_cert_sha256: str | None,
        created_by_user_id: UUID | None,
    ) -> FakeCollectorRecord:
        row = FakeCollectorRecord(
            id=uuid4(),
            tenant_id=tenant_id,
            owner_group_id=owner_group_id,
            name=name,
            config=dict(config),
            enrollment_token_hash=enrollment_token_hash,
            enrollment_token_expires_at=enrollment_token_expires_at,
            rate_limit_per_minute=rate_limit_per_minute,
            mtls_cert_sha256=mtls_cert_sha256,
            created_by_user_id=created_by_user_id,
        )
        self._store.collectors[row.id] = row
        return row

    async def save_collector(self, collector: FakeCollectorRecord) -> FakeCollectorRecord:
        collector.updated_at = datetime.now(UTC)
        self._store.collectors[collector.id] = collector
        return collector

    async def get_batch_by_idempotency_key(
        self,
        *,
        tenant_id: UUID,
        collector_id: UUID,
        idempotency_key: str,
    ) -> FakeCollectorBatchRecord | None:
        for batch in self._store.collector_batches.values():
            if (
                batch.tenant_id == tenant_id
                and batch.collector_id == collector_id
                and batch.idempotency_key == idempotency_key
            ):
                return batch
        return None

    async def create_batch(
        self,
        *,
        tenant_id: UUID,
        collector_id: UUID,
        idempotency_key: str,
        batch_type: str,
        payload_sha256: str,
        source: str,
        new_count: int,
        updated_count: int,
        closed_count: int,
        failed_count: int,
        scan_id: UUID | None = None,
        received_at: datetime | None = None,
    ) -> FakeCollectorBatchRecord:
        batch = FakeCollectorBatchRecord(
            id=uuid4(),
            tenant_id=tenant_id,
            collector_id=collector_id,
            idempotency_key=idempotency_key,
            batch_type=batch_type,
            payload_sha256=payload_sha256,
            source=source,
            new_count=new_count,
            updated_count=updated_count,
            closed_count=closed_count,
            failed_count=failed_count,
            scan_id=scan_id,
            received_at=received_at or datetime.now(UTC),
        )
        self._store.collector_batches[batch.id] = batch
        return batch


@dataclass
class FakeSyncRunRecord:
    id: UUID
    tenant_id: UUID
    connector_id: UUID
    triggered_by_user_id: UUID | None = None
    status: str = SyncRunStatus.RUNNING.value
    started_at: datetime | None = field(default_factory=lambda: datetime.now(UTC))
    finished_at: datetime | None = None
    cursor: dict[str, Any] | None = None
    new_count: int = 0
    updated_count: int = 0
    closed_count: int = 0
    failed_count: int = 0
    error_summary: str | None = None
    last_payload_sha256: str | None = None
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = field(default_factory=lambda: datetime.now(UTC))


@dataclass
class FakeAssetIdentifierRecord:
    id: UUID
    tenant_id: UUID
    asset_id: UUID
    kind: str
    value: str
    source: str
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = field(default_factory=lambda: datetime.now(UTC))


@dataclass
class FakeFindingSourceRecord:
    id: UUID
    tenant_id: UUID
    finding_id: UUID
    connector_id: UUID | None
    source: str
    source_finding_id: str
    source_severity: str
    source_score: float | None
    first_seen: datetime
    last_seen: datetime
    state: str
    payload_sha256: str
    verified_fix_at: datetime | None = None
    source_asset_id: UUID | None = None
    scanner_status: str | None = None
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = field(default_factory=lambda: datetime.now(UTC))

    @property
    def severity(self) -> str:
        return self.source_severity

    @property
    def first_seen_at(self) -> datetime:
        return self.first_seen

    @property
    def last_seen_at(self) -> datetime:
        return self.last_seen


@dataclass
class FakeAssetMatchCandidateRecord:
    id: UUID
    tenant_id: UUID
    source_asset_id: UUID
    target_asset_id: UUID
    match_kind: str
    match_value: str
    confidence_tier: str
    confidence_score: int
    reason: str
    detected_source: str
    status: str = AssetMatchCandidateStatus.PENDING.value
    resolved_by_user_id: UUID | None = None
    resolved_at: datetime | None = None
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = field(default_factory=lambda: datetime.now(UTC))


@dataclass
class FakeAssetMergeEventRecord:
    id: UUID
    tenant_id: UUID
    action: str
    primary_asset_id: UUID
    secondary_asset_id: UUID
    moved_identifiers: list[dict[str, Any]] = field(default_factory=list)
    moved_finding_sources: list[dict[str, Any]] = field(default_factory=list)
    actor_user_id: UUID | None = None
    reason: str | None = None
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))


@dataclass
class FakeTenantSourcePriorityRecord:
    tenant_id: UUID
    source_order: list[str]
    updated_by_user_id: UUID | None = None
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = field(default_factory=lambda: datetime.now(UTC))


@dataclass
class FakeMappingTemplateRecord:
    id: UUID
    tenant_id: UUID
    name: str
    description: str | None
    mode: str
    vendor_hint: str | None
    schema_version: str
    definition: dict[str, Any]
    created_by_user_id: UUID | None = None
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = field(default_factory=lambda: datetime.now(UTC))


class FakeConnectorRepository:
    def __init__(self, store: InMemoryStore) -> None:
        self._store = store

    async def create_connector(
        self,
        *,
        tenant_id: UUID,
        owner_group_id: UUID,
        connector_type: str,
        name: str,
        config: dict[str, Any],
        credentials_encrypted: str,
        credentials_key_id: str,
        schedule: str,
        created_by_user_id: UUID | None,
    ) -> FakeConnectorRecord:
        record = FakeConnectorRecord(
            id=uuid4(),
            tenant_id=tenant_id,
            owner_group_id=owner_group_id,
            type=connector_type,
            name=name,
            config=dict(config),
            credentials_encrypted=credentials_encrypted,
            credentials_key_id=credentials_key_id,
            schedule=schedule,
            created_by_user_id=created_by_user_id,
        )
        self._store.connectors[record.id] = record
        return record

    async def get_connector_by_id(
        self,
        *,
        tenant_id: UUID,
        connector_id: UUID,
    ) -> FakeConnectorRecord | None:
        item = self._store.connectors.get(connector_id)
        if item is None or item.tenant_id != tenant_id:
            return None
        return item

    async def get_connector_by_name(
        self,
        *,
        tenant_id: UUID,
        name: str,
    ) -> FakeConnectorRecord | None:
        target = name.strip().lower()
        return next(
            (
                item
                for item in self._store.connectors.values()
                if item.tenant_id == tenant_id and item.name.strip().lower() == target
            ),
            None,
        )

    async def list_connectors(
        self,
        *,
        tenant_id: UUID,
        allowed_group_ids: set[UUID] | None = None,
        connector_type: str | None = None,
        status_filter: ConnectorStatus | None = None,
        limit: int = 25,
        cursor: str | None = None,
    ) -> tuple[list[FakeConnectorRecord], int, bool]:
        items = [c for c in self._store.connectors.values() if c.tenant_id == tenant_id]
        if allowed_group_ids is not None:
            items = [c for c in items if c.owner_group_id in allowed_group_ids]
        if connector_type is not None:
            items = [c for c in items if c.type == connector_type.strip().lower()]
        if status_filter is not None:
            items = [c for c in items if c.status == status_filter.value]

        items.sort(key=lambda c: (c.created_at, c.id), reverse=True)
        total = len(items)
        if cursor:
            decoded = decode_cursor(
                cursor,
                expected_sort_by="created_at",
                expected_sort_dir="desc",
                value_type=datetime,
            )
            items = [
                c for c in items if (c.created_at, c.id) < (decoded.sort_value, decoded.item_id)
            ]
        has_more = len(items) > limit
        return items[:limit], total, has_more

    async def list_all_connectors_for_tenant(self, *, tenant_id: UUID) -> list[FakeConnectorRecord]:
        return [c for c in self._store.connectors.values() if c.tenant_id == tenant_id]

    async def save_connector(self, connector: FakeConnectorRecord) -> FakeConnectorRecord:
        connector.updated_at = datetime.now(UTC)
        self._store.connectors[connector.id] = connector
        return connector

    async def create_sync_run(
        self,
        *,
        tenant_id: UUID,
        connector_id: UUID,
        triggered_by_user_id: UUID | None,
        initial_cursor: dict[str, Any] | None = None,
    ) -> FakeSyncRunRecord:
        run = FakeSyncRunRecord(
            id=uuid4(),
            tenant_id=tenant_id,
            connector_id=connector_id,
            triggered_by_user_id=triggered_by_user_id,
            cursor=dict(initial_cursor) if initial_cursor else None,
        )
        self._store.sync_runs[run.id] = run
        return run

    async def get_sync_run_by_id(
        self,
        *,
        tenant_id: UUID,
        connector_id: UUID,
        run_id: UUID,
    ) -> FakeSyncRunRecord | None:
        run = self._store.sync_runs.get(run_id)
        if run is None or run.tenant_id != tenant_id or run.connector_id != connector_id:
            return None
        return run

    async def get_latest_partial_sync_run(
        self,
        *,
        tenant_id: UUID,
        connector_id: UUID,
    ) -> FakeSyncRunRecord | None:
        matches = [
            r
            for r in self._store.sync_runs.values()
            if r.tenant_id == tenant_id
            and r.connector_id == connector_id
            and r.status == SyncRunStatus.PARTIAL.value
            and r.cursor is not None
        ]
        matches.sort(key=lambda r: (r.created_at, r.id), reverse=True)
        return matches[0] if matches else None

    async def get_active_running_sync_run(
        self,
        *,
        tenant_id: UUID,
        connector_id: UUID,
    ) -> FakeSyncRunRecord | None:
        matches = [
            r
            for r in self._store.sync_runs.values()
            if r.tenant_id == tenant_id
            and r.connector_id == connector_id
            and r.status == SyncRunStatus.RUNNING.value
        ]
        matches.sort(key=lambda r: (r.created_at, r.id), reverse=True)
        return matches[0] if matches else None

    async def list_sync_runs(
        self,
        *,
        tenant_id: UUID,
        connector_id: UUID,
        status_filter: SyncRunStatus | None = None,
        limit: int = 25,
        cursor: str | None = None,
    ) -> tuple[list[FakeSyncRunRecord], int, bool]:
        items = [
            r
            for r in self._store.sync_runs.values()
            if r.tenant_id == tenant_id and r.connector_id == connector_id
        ]
        if status_filter is not None:
            items = [r for r in items if r.status == status_filter.value]
        items.sort(key=lambda r: (r.created_at, r.id), reverse=True)
        total = len(items)
        if cursor:
            decoded = decode_cursor(
                cursor,
                expected_sort_by="created_at",
                expected_sort_dir="desc",
                value_type=datetime,
            )
            items = [
                r for r in items if (r.created_at, r.id) < (decoded.sort_value, decoded.item_id)
            ]
        has_more = len(items) > limit
        return items[:limit], total, has_more

    async def save_sync_run(self, run: FakeSyncRunRecord) -> FakeSyncRunRecord:
        run.updated_at = datetime.now(UTC)
        self._store.sync_runs[run.id] = run
        return run

    async def resolve_or_create_asset(
        self,
        *,
        tenant_id: UUID,
        owner_group_id: UUID,
        source: str,
        normalized_asset: NormalizedAsset,
    ) -> FakeAsset:
        identity_repo = FakeIdentityRepository(self._store)

        enriched: list[NormalizedAssetIdentifier] = list(normalized_asset.identifiers)
        seen_pairs = {
            (i.kind.value, i.value.strip().lower()) for i in enriched if i.value and i.value.strip()
        }
        if normalized_asset.hostname and normalized_asset.hostname.strip():
            hval = normalized_asset.hostname.strip()
            if ("hostname", hval.lower()) not in seen_pairs:
                enriched.append(
                    NormalizedAssetIdentifier(kind=AssetIdentifierKind.HOSTNAME, value=hval)
                )
                seen_pairs.add(("hostname", hval.lower()))
            if "." in hval and ("fqdn", hval.lower()) not in seen_pairs:
                enriched.append(
                    NormalizedAssetIdentifier(kind=AssetIdentifierKind.FQDN, value=hval)
                )
                seen_pairs.add(("fqdn", hval.lower()))
        if normalized_asset.ip_address and normalized_asset.ip_address.strip():
            ipval = normalized_asset.ip_address.strip()
            if ("ip", ipval.lower()) not in seen_pairs:
                enriched.append(NormalizedAssetIdentifier(kind=AssetIdentifierKind.IP, value=ipval))
                seen_pairs.add(("ip", ipval.lower()))

        profiles = await identity_repo.list_active_asset_profiles(tenant_id=tenant_id)
        decision = evaluate_asset_match(
            IncomingAssetProfile(
                name=normalized_asset.name.strip()[:160],
                source=source,
                hostname=normalized_asset.hostname.strip() if normalized_asset.hostname else None,
                ip=normalized_asset.ip_address.strip() if normalized_asset.ip_address else None,
                identifiers=tuple(
                    (i.kind.value, i.value.strip()) for i in enriched if i.value and i.value.strip()
                ),
            ),
            profiles,
        )

        matched: FakeAsset | None = None
        if decision.auto_merge and decision.matched_asset_id is not None:
            candidate = self._store.assets.get(decision.matched_asset_id)
            if (
                candidate is not None
                and candidate.tenant_id == tenant_id
                and candidate.deleted_at is None
            ):
                matched = candidate

        resolved_criticality = (
            max(1, min(5, int(normalized_asset.criticality)))
            if normalized_asset.criticality is not None
            else 3
        )
        incoming_tags: dict[str, str] = {"source": f"connector:{source}"}
        for tag_key, tag_val in normalized_asset.tags:
            cleaned_key = str(tag_key).strip()[:64]
            cleaned_val = str(tag_val).strip()[:160]
            if cleaned_key and cleaned_val:
                incoming_tags[cleaned_key] = cleaned_val

        if matched is None:
            candidate_name = normalized_asset.name.strip()[:160] or "unnamed-asset"
            if any(
                a.tenant_id == tenant_id
                and a.deleted_at is None
                and a.name.lower() == candidate_name.lower()
                for a in self._store.assets.values()
            ):
                disambiguator = None
                for ident in enriched:
                    if (
                        ident.kind
                        in (
                            AssetIdentifierKind.CLOUD_INSTANCE_ID,
                            AssetIdentifierKind.AZURE_RESOURCE_ID,
                            AssetIdentifierKind.TENABLE_ASSET_UUID,
                            AssetIdentifierKind.CROWDSTRIKE_AID,
                            AssetIdentifierKind.MDE_DEVICE_ID,
                        )
                        and ident.value.strip()
                    ):
                        disambiguator = ident.value.strip().rsplit("/", 1)[-1][:24]
                        break
                if not disambiguator:
                    disambiguator = f"{source}-{uuid4().hex[:6]}"
                suffix = f" ({disambiguator})"
                candidate_name = f"{candidate_name[: 160 - len(suffix)]}{suffix}"

            matched = FakeAsset(
                id=uuid4(),
                tenant_id=tenant_id,
                owner_group_id=owner_group_id,
                name=candidate_name,
                type=normalized_asset.asset_type.value,
                environment=normalized_asset.environment.value,
                ip=normalized_asset.ip_address.strip() if normalized_asset.ip_address else None,
                hostname=normalized_asset.hostname.strip() if normalized_asset.hostname else None,
                criticality=resolved_criticality,
                internet_exposed=False,
                tags=incoming_tags,
            )
            self._store.assets[matched.id] = matched

            if (
                decision.flagged_candidate_asset_id is not None
                and decision.confidence_tier is not None
            ):
                await identity_repo.create_or_update_match_candidate(
                    tenant_id=tenant_id,
                    source_asset_id=matched.id,
                    target_asset_id=decision.flagged_candidate_asset_id,
                    match_kind=decision.match_kind or "ip",
                    match_value=decision.match_value or "",
                    confidence_tier=decision.confidence_tier,
                    confidence_score=decision.confidence_score,
                    reason=decision.flagged_reason
                    or f"Low-confidence {decision.confidence_tier.value} match requires manual review.",
                    detected_source=source,
                )
        else:
            if normalized_asset.hostname and not matched.hostname:
                matched.hostname = normalized_asset.hostname.strip()
            if normalized_asset.ip_address and not matched.ip:
                matched.ip = normalized_asset.ip_address.strip()
            if normalized_asset.criticality is not None:
                matched.criticality = resolved_criticality
            merged_tags = dict(matched.tags or {})
            merged_tags.update(incoming_tags)
            matched.tags = merged_tags
            matched.updated_at = datetime.now(UTC)

        await self.upsert_asset_identifiers(
            tenant_id=tenant_id,
            asset_id=matched.id,
            source=source,
            identifiers=enriched,
        )
        return matched

    async def upsert_asset_identifiers(
        self,
        *,
        tenant_id: UUID,
        asset_id: UUID,
        source: str,
        identifiers: tuple[NormalizedAssetIdentifier, ...] | list[NormalizedAssetIdentifier],
    ) -> list[FakeAssetIdentifierRecord]:
        saved: list[FakeAssetIdentifierRecord] = []
        for ident in identifiers:
            val = ident.value.strip()
            if not val:
                continue
            existing = next(
                (
                    row
                    for row in self._store.asset_identifiers.values()
                    if row.tenant_id == tenant_id
                    and row.kind == ident.kind.value
                    and row.value == val
                    and row.source == source
                ),
                None,
            )
            if existing is not None:
                existing.asset_id = asset_id
                existing.updated_at = datetime.now(UTC)
                saved.append(existing)
            else:
                row = FakeAssetIdentifierRecord(
                    id=uuid4(),
                    tenant_id=tenant_id,
                    asset_id=asset_id,
                    kind=ident.kind.value,
                    value=val,
                    source=source,
                )
                self._store.asset_identifiers[row.id] = row
                saved.append(row)
        return saved

    async def upsert_normalized_finding(
        self,
        *,
        tenant_id: UUID,
        connector_id: UUID | None,
        source: str,
        asset: FakeAsset,
        normalized: NormalizedFinding,
    ) -> str:
        ext_vuln = canonical_vulnerability_external_id(
            source=source,
            source_finding_id=normalized.source_finding_id,
            cve_id=normalized.cve_id,
            cve_list=normalized.cve_list,
            plugin_id=normalized.plugin_id,
        )

        references: list[str] = []
        for raw_cve in (*normalized.cve_list, *((normalized.cve_id,) if normalized.cve_id else ())):
            cleaned_cve = raw_cve.strip().upper()
            if cleaned_cve and cleaned_cve not in references:
                references.append(cleaned_cve)
        if normalized.plugin_id and normalized.plugin_id.strip():
            plugin_ref = f"{source}:plugin:{normalized.plugin_id.strip()}"
            if plugin_ref not in references:
                references.append(plugin_ref)
        if normalized.vpr_score is not None:
            vpr_ref = f"vpr:{normalized.vpr_score:.1f}"
            if vpr_ref not in references:
                references.append(vpr_ref)
        for extra_ref in normalized.extra_references:
            cleaned_extra = str(extra_ref).strip()[:160]
            if cleaned_extra and cleaned_extra not in references:
                references.append(cleaned_extra)

        vuln = next(
            (
                v
                for v in self._store.vulnerabilities.values()
                if v.tenant_id == tenant_id and v.external_id == ext_vuln
            ),
            None,
        )
        canonical_cve = extract_canonical_cve(
            cve_id=normalized.cve_id,
            external_id_hint=ext_vuln,
        )
        if vuln is None:
            vuln = FakeVulnerability(
                id=uuid4(),
                tenant_id=tenant_id,
                external_id=ext_vuln,
                cve_id=canonical_cve,
                title=normalized.title,
                severity=normalized.severity.value,
                description=normalized.description,
                cvss_score=normalized.cvss_score,
                remediation=normalized.remediation,
                references=references,
            )
            self._store.vulnerabilities[vuln.id] = vuln
        else:
            if canonical_cve and not vuln.cve_id:
                vuln.cve_id = canonical_cve
            if not vuln.title:
                vuln.title = normalized.title
            if normalized.description and not vuln.description:
                vuln.description = normalized.description
            if normalized.cvss_score is not None and (
                vuln.cvss_score is None or normalized.cvss_score > vuln.cvss_score
            ):
                vuln.cvss_score = normalized.cvss_score
            if normalized.remediation and not vuln.remediation:
                vuln.remediation = normalized.remediation
            if references:
                vuln.references = list(dict.fromkeys([*(vuln.references or []), *references]))
            vuln.updated_at = datetime.now(UTC)

        # Strictly one Finding per (tenant_id, asset_id, vulnerability_id) across all sources
        finding = next(
            (
                f
                for f in self._store.findings.values()
                if f.tenant_id == tenant_id
                and f.asset_id == asset.id
                and f.vulnerability_id == vuln.id
            ),
            None,
        )
        finding_was_created = finding is None
        prev_status = finding.status if finding is not None else None
        prev_reopened = finding.reopened_count if finding is not None else 0

        if finding is None:
            finding = FakeFinding(
                id=uuid4(),
                tenant_id=tenant_id,
                asset_id=asset.id,
                vulnerability_id=vuln.id,
                scanner=source[:64],
                winning_source=source[:64],
                seen_sources=[source[:64]],
                status=FindingStatus.OPEN.value,
                severity=normalized.severity.value,
                port=normalized.port,
                protocol=normalized.protocol,
                location=normalized.location,
                evidence=normalized.evidence,
                first_seen_at=normalized.first_seen,
                last_seen_at=normalized.last_seen,
                last_scan_id=None,
                reopened_count=0,
            )
            self._store.findings[finding.id] = finding
        else:
            finding.port = normalized.port if normalized.port is not None else finding.port
            finding.protocol = normalized.protocol or finding.protocol
            finding.location = normalized.location or finding.location
            if normalized.evidence:
                finding.evidence = normalized.evidence
            finding.updated_at = datetime.now(UTC)

        verified_fix_at = (
            normalized.last_seen
            if normalized.state in (FindingSourceState.FIXED, FindingSourceState.CLOSED)
            else None
        )
        existing_source = next(
            (
                fs
                for fs in self._store.finding_sources.values()
                if fs.tenant_id == tenant_id
                and fs.source == source
                and fs.source_finding_id == normalized.source_finding_id
            ),
            None,
        )
        if existing_source is None:
            fs = FakeFindingSourceRecord(
                id=uuid4(),
                tenant_id=tenant_id,
                finding_id=finding.id,
                connector_id=connector_id,
                source_asset_id=asset.id,
                source=source,
                source_finding_id=normalized.source_finding_id,
                source_severity=normalized.source_severity,
                source_score=normalized.source_score,
                first_seen=normalized.first_seen,
                last_seen=normalized.last_seen,
                verified_fix_at=verified_fix_at,
                state=normalized.state.value,
                payload_sha256=normalized.payload_sha256,
            )
            self._store.finding_sources[fs.id] = fs
        else:
            existing_source.finding_id = finding.id
            existing_source.connector_id = connector_id
            existing_source.source_asset_id = asset.id
            existing_source.source_severity = normalized.source_severity
            existing_source.source_score = normalized.source_score
            existing_source.last_seen = max(existing_source.last_seen, normalized.last_seen)
            existing_source.verified_fix_at = verified_fix_at
            existing_source.state = normalized.state.value
            existing_source.payload_sha256 = normalized.payload_sha256
            existing_source.updated_at = datetime.now(UTC)

        identity_repo = FakeIdentityRepository(self._store)
        priority = await identity_repo.get_tenant_source_priority_order(tenant_id=tenant_id)
        all_sources = [
            fs
            for fs in self._store.finding_sources.values()
            if fs.tenant_id == tenant_id and fs.finding_id == finding.id
        ]
        reconciled = reconcile_finding_sources(
            [
                SourceObservation(
                    source=row.source,
                    source_finding_id=row.source_finding_id,
                    state=row.state,
                    severity=row.source_severity,
                    first_seen=row.first_seen,
                    last_seen=row.last_seen,
                    verified_fix_at=row.verified_fix_at,
                    source_score=row.source_score,
                )
                for row in all_sources
            ],
            source_priority=priority,
            previous_status=prev_status,
        )
        finding.status = reconciled.status
        finding.severity = reconciled.severity
        finding.winning_source = reconciled.winning_source
        finding.scanner = reconciled.winning_source
        finding.seen_sources = list(reconciled.seen_sources)
        finding.has_source_conflict = reconciled.has_source_conflict
        finding.conflict_summary = reconciled.conflict_summary
        finding.first_seen_at = reconciled.first_seen_at
        finding.last_seen_at = reconciled.last_seen_at
        finding.reopened_count = prev_reopened + reconciled.reopened_increment
        finding.updated_at = datetime.now(UTC)

        await FakeEnrichmentRepository(self._store).recompute_findings_risk(
            tenant_id=tenant_id,
            finding_ids=[finding.id],
        )

        if reconciled.status == FindingStatus.FIXED.value and (
            finding_was_created or prev_status != FindingStatus.FIXED.value
        ):
            return "closed"
        if finding_was_created:
            return "new"
        return "updated"

    async def close_finding_sources(
        self,
        *,
        tenant_id: UUID,
        source: str,
        source_finding_ids: Any,
    ) -> int:
        ids = {str(item).strip() for item in source_finding_ids if str(item).strip()}
        now = datetime.now(UTC)
        affected_finding_ids: set[UUID] = set()
        closed = 0
        for row in self._store.finding_sources.values():
            if (
                row.tenant_id == tenant_id
                and row.source == source
                and row.source_finding_id in ids
                and row.state != FindingSourceState.CLOSED.value
            ):
                row.state = FindingSourceState.CLOSED.value
                row.last_seen = now
                row.verified_fix_at = now
                row.updated_at = now
                affected_finding_ids.add(row.finding_id)
                closed += 1

        if affected_finding_ids:
            identity_repo = FakeIdentityRepository(self._store)
            priority = await identity_repo.get_tenant_source_priority_order(tenant_id=tenant_id)
            for finding_id in affected_finding_ids:
                finding = self._store.findings.get(finding_id)
                if finding is None or finding.tenant_id != tenant_id:
                    continue
                all_sources = [
                    fs
                    for fs in self._store.finding_sources.values()
                    if fs.tenant_id == tenant_id and fs.finding_id == finding.id
                ]
                reconciled = reconcile_finding_sources(
                    [
                        SourceObservation(
                            source=s.source,
                            source_finding_id=s.source_finding_id,
                            state=s.state,
                            severity=s.source_severity,
                            first_seen=s.first_seen,
                            last_seen=s.last_seen,
                            verified_fix_at=s.verified_fix_at,
                            source_score=s.source_score,
                        )
                        for s in all_sources
                    ],
                    source_priority=priority,
                    previous_status=finding.status,
                )
                finding.status = reconciled.status
                finding.severity = reconciled.severity
                finding.winning_source = reconciled.winning_source
                finding.scanner = reconciled.winning_source
                finding.seen_sources = list(reconciled.seen_sources)
                finding.has_source_conflict = reconciled.has_source_conflict
                finding.conflict_summary = reconciled.conflict_summary
                finding.first_seen_at = reconciled.first_seen_at
                finding.last_seen_at = reconciled.last_seen_at
                finding.reopened_count += reconciled.reopened_increment
                finding.updated_at = now
        return closed

    async def create_mapping_template(
        self,
        *,
        tenant_id: UUID,
        name: str,
        description: str | None,
        mode: str,
        vendor_hint: str | None,
        schema_version: str,
        definition: dict[str, Any],
        created_by_user_id: UUID | None,
    ) -> FakeMappingTemplateRecord:
        row = FakeMappingTemplateRecord(
            id=uuid4(),
            tenant_id=tenant_id,
            name=name.strip(),
            description=description.strip() if description else None,
            mode=mode.strip().lower(),
            vendor_hint=vendor_hint.strip() if vendor_hint else None,
            schema_version=schema_version.strip() or "1.0",
            definition=dict(definition),
            created_by_user_id=created_by_user_id,
        )
        self._store.mapping_templates[row.id] = row
        return row

    async def get_mapping_template_by_id(
        self,
        *,
        tenant_id: UUID,
        template_id: UUID,
    ) -> FakeMappingTemplateRecord | None:
        item = self._store.mapping_templates.get(template_id)
        if item is None or item.tenant_id != tenant_id:
            return None
        return item

    async def get_mapping_template_by_name(
        self,
        *,
        tenant_id: UUID,
        name: str,
    ) -> FakeMappingTemplateRecord | None:
        target = name.strip().lower()
        return next(
            (
                item
                for item in self._store.mapping_templates.values()
                if item.tenant_id == tenant_id and item.name.strip().lower() == target
            ),
            None,
        )

    async def list_mapping_templates(
        self,
        *,
        tenant_id: UUID,
        mode_filter: str | None = None,
        limit: int = 50,
        cursor: str | None = None,
    ) -> tuple[list[FakeMappingTemplateRecord], int, bool]:
        items = [t for t in self._store.mapping_templates.values() if t.tenant_id == tenant_id]
        if mode_filter:
            items = [t for t in items if t.mode == mode_filter.strip().lower()]
        items.sort(key=lambda t: (t.created_at, t.id), reverse=True)
        total = len(items)
        if cursor:
            decoded = decode_cursor(
                cursor,
                expected_sort_by="created_at",
                expected_sort_dir="desc",
                value_type=datetime,
            )
            items = [
                t for t in items if (t.created_at, t.id) < (decoded.sort_value, decoded.item_id)
            ]
        has_more = len(items) > limit
        return items[:limit], total, has_more

    async def delete_mapping_template(
        self,
        *,
        tenant_id: UUID,
        template_id: UUID,
    ) -> bool:
        item = self._store.mapping_templates.get(template_id)
        if item is None or item.tenant_id != tenant_id:
            return False
        del self._store.mapping_templates[template_id]
        return True


class FakeSchedulerRepository:
    """In-memory SchedulerRepository emulating PostgreSQL transaction-scoped advisory locks."""

    def __init__(
        self,
        store: InMemoryStore,
        *,
        acquired_locks_tracker: set[int] | None = None,
    ) -> None:
        self._store = store
        self._acquired_locks = (
            acquired_locks_tracker if acquired_locks_tracker is not None else set()
        )

    async def try_acquire_connector_lock(self, connector_id: UUID) -> bool:
        lock_key = connector_advisory_lock_key(connector_id)
        if lock_key in self._store.held_advisory_locks:
            return False
        self._store.held_advisory_locks.add(lock_key)
        self._acquired_locks.add(lock_key)
        return True

    async def record_nonce_if_unused(
        self,
        *,
        nonce: str,
        endpoint: str,
        now: datetime,
        expires_at: datetime,
    ) -> bool:
        expired = [k for k, exp in self._store.internal_job_nonces.items() if exp <= now]
        for key in expired:
            self._store.internal_job_nonces.pop(key, None)
        if nonce in self._store.internal_job_nonces:
            return False
        self._store.internal_job_nonces[nonce] = expires_at
        return True

    async def find_stuck_running_sync_runs(
        self,
        *,
        cutoff: datetime,
        limit: int = 50,
    ) -> list[tuple[FakeSyncRunRecord, FakeConnectorRecord]]:
        rows: list[tuple[FakeSyncRunRecord, FakeConnectorRecord]] = []
        for run in self._store.sync_runs.values():
            if run.status == SyncRunStatus.RUNNING.value and run.started_at <= cutoff:
                connector = self._store.connectors.get(run.connector_id)
                if connector is not None and connector.tenant_id == run.tenant_id:
                    rows.append((run, connector))
        rows.sort(key=lambda pair: pair[0].started_at)
        return rows[:limit]

    async def find_due_connector_candidates(
        self,
        *,
        limit: int = 100,
    ) -> list[tuple[FakeConnectorRecord, FakeSyncRunRecord | None]]:
        partial_by_connector: dict[UUID, FakeSyncRunRecord] = {}
        partial_runs = sorted(
            (r for r in self._store.sync_runs.values() if r.status == SyncRunStatus.PARTIAL.value),
            key=lambda r: r.started_at,
        )
        for run in partial_runs:
            if run.connector_id not in partial_by_connector:
                partial_by_connector[run.connector_id] = run

        prioritized_partials: list[tuple[FakeConnectorRecord, FakeSyncRunRecord | None]] = []
        scheduled_candidates: list[tuple[FakeConnectorRecord, FakeSyncRunRecord | None]] = []

        connectors = sorted(
            (
                c
                for c in self._store.connectors.values()
                if c.status != ConnectorStatus.DISABLED.value
            ),
            key=lambda c: (
                c.last_success_at is not None,
                c.last_success_at or datetime.min.replace(tzinfo=UTC),
                c.updated_at,
            ),
        )
        for connector in connectors:
            partial_run = partial_by_connector.get(connector.id)
            if partial_run is not None:
                prioritized_partials.append((connector, partial_run))
            elif connector.schedule != "manual":
                scheduled_candidates.append((connector, None))

        prioritized_partials.sort(
            key=lambda pair: (
                pair[1].started_at if pair[1] is not None else datetime.max.replace(tzinfo=UTC)
            )
        )
        return (prioritized_partials + scheduled_candidates)[:limit]

    async def get_connector_and_sync_run(
        self,
        *,
        tenant_id: UUID,
        connector_id: UUID,
        run_id: UUID,
    ) -> tuple[FakeConnectorRecord | None, FakeSyncRunRecord | None]:
        connector = self._store.connectors.get(connector_id)
        if connector is None or connector.tenant_id != tenant_id:
            connector = None
        run = self._store.sync_runs.get(run_id)
        if run is None or run.tenant_id != tenant_id or run.connector_id != connector_id:
            run = None
        return connector, run

    async def get_connector_for_scheduled_step(
        self,
        *,
        tenant_id: UUID,
        connector_id: UUID,
    ) -> tuple[FakeConnectorRecord | None, FakeSyncRunRecord | None, FakeSyncRunRecord | None]:
        connector = self._store.connectors.get(connector_id)
        if connector is None or connector.tenant_id != tenant_id:
            return None, None, None
        running = sorted(
            (
                r
                for r in self._store.sync_runs.values()
                if r.tenant_id == tenant_id
                and r.connector_id == connector_id
                and r.status == SyncRunStatus.RUNNING.value
            ),
            key=lambda r: r.started_at,
            reverse=True,
        )
        partials = sorted(
            (
                r
                for r in self._store.sync_runs.values()
                if r.tenant_id == tenant_id
                and r.connector_id == connector_id
                and r.status == SyncRunStatus.PARTIAL.value
            ),
            key=lambda r: r.started_at,
            reverse=True,
        )
        return connector, (running[0] if running else None), (partials[0] if partials else None)

    async def list_tenant_admin_emails(self, *, tenant_id: UUID) -> list[str]:
        emails = [
            user.email
            for user in self._store.users.values()
            if user.tenant_id == tenant_id
            and user.is_active
            and (
                getattr(user, "role", None)
                or (user.role_record.name if getattr(user, "role_record", None) else "")
            )
            in (Role.TENANT_ADMIN.value, Role.PLATFORM_ADMIN.value, "admin")
        ]
        return sorted(set(emails))

    async def upsert_open_alert(
        self,
        *,
        tenant_id: UUID,
        connector_id: UUID,
        owner_group_id: UUID,
        alert_type: ConnectorAlertType,
        consecutive_failures: int,
        message: str,
        notified_emails: list[str],
        now: datetime,
    ) -> tuple[FakeConnectorAlertRecord, bool]:
        for existing in self._store.connector_alerts.values():
            if (
                existing.tenant_id == tenant_id
                and existing.connector_id == connector_id
                and existing.alert_type == alert_type.value
                and existing.status == ConnectorAlertStatus.OPEN.value
            ):
                existing.consecutive_failures = consecutive_failures
                existing.message = message[:1000]
                existing.notified_admin_emails = list(notified_emails)
                existing.updated_at = now
                return existing, False

        alert = FakeConnectorAlertRecord(
            id=uuid4(),
            tenant_id=tenant_id,
            connector_id=connector_id,
            owner_group_id=owner_group_id,
            alert_type=alert_type.value,
            status=ConnectorAlertStatus.OPEN.value,
            consecutive_failures=consecutive_failures,
            message=message[:1000],
            notified_admin_emails=list(notified_emails),
            created_at=now,
            updated_at=now,
        )
        self._store.connector_alerts[alert.id] = alert
        return alert, True

    async def resolve_open_alerts_for_connector(
        self,
        *,
        tenant_id: UUID,
        connector_id: UUID,
        now: datetime,
    ) -> int:
        count = 0
        for alert in self._store.connector_alerts.values():
            if (
                alert.tenant_id == tenant_id
                and alert.connector_id == connector_id
                and alert.status
                in (ConnectorAlertStatus.OPEN.value, ConnectorAlertStatus.ACKNOWLEDGED.value)
            ):
                alert.status = ConnectorAlertStatus.RESOLVED.value
                alert.resolved_at = now
                alert.updated_at = now
                count += 1
        return count

    async def list_alerts(
        self,
        *,
        tenant_id: UUID,
        allowed_group_ids: set[UUID] | None,
        status_filter: ConnectorAlertStatus | None = None,
        connector_id: UUID | None = None,
        limit: int = 50,
    ) -> tuple[list[tuple[FakeConnectorAlertRecord, str | None]], int, int]:
        matched: list[tuple[FakeConnectorAlertRecord, str | None]] = []
        for alert in self._store.connector_alerts.values():
            if alert.tenant_id != tenant_id:
                continue
            connector = self._store.connectors.get(alert.connector_id)
            if connector is None or connector.tenant_id != tenant_id:
                continue
            if allowed_group_ids is not None and (
                connector.owner_group_id is not None
                and connector.owner_group_id not in allowed_group_ids
            ):
                continue
            if connector_id is not None and alert.connector_id != connector_id:
                continue
            matched.append((alert, connector.name))

        open_count = sum(
            1 for alert, _ in matched if alert.status == ConnectorAlertStatus.OPEN.value
        )
        if status_filter is not None:
            matched = [(a, name) for a, name in matched if a.status == status_filter.value]
        matched.sort(key=lambda pair: pair[0].updated_at, reverse=True)
        return matched[:limit], len(matched), open_count

    async def get_alert_by_id(
        self,
        *,
        tenant_id: UUID,
        alert_id: UUID,
    ) -> tuple[FakeConnectorAlertRecord | None, FakeConnectorRecord | None]:
        alert = self._store.connector_alerts.get(alert_id)
        if alert is None or alert.tenant_id != tenant_id:
            return None, None
        connector = self._store.connectors.get(alert.connector_id)
        if connector is None or connector.tenant_id != tenant_id:
            return None, None
        return alert, connector

    async def save_alert(self, alert: FakeConnectorAlertRecord) -> FakeConnectorAlertRecord:
        alert.updated_at = datetime.now(UTC)
        self._store.connector_alerts[alert.id] = alert
        return alert


class FakeSchedulerSessionProvider:
    """In-memory unit-of-work provider mirroring PostgresSchedulerSessionProvider transaction lock lifecycle."""

    def __init__(
        self,
        *,
        store: InMemoryStore,
        iam_repo: FakeIamRepository,
        audit_repo: FakeAuditRepository,
        settings: Settings,
    ) -> None:
        self._store = store
        self._iam_repo = iam_repo
        self._audit_repo = audit_repo
        self._settings = settings

    @asynccontextmanager
    async def open_system_session(self) -> AsyncIterator[SchedulerSystemSession]:
        acquired_in_tx: set[int] = set()

        async def _release_tx_locks() -> None:
            for key in list(acquired_in_tx):
                self._store.held_advisory_locks.discard(key)
                acquired_in_tx.discard(key)

        integration_repo = FakeIntegrationRepository(self._store)
        try:
            yield SchedulerSystemSession(
                scheduler_repo=FakeSchedulerRepository(self._store),
                commit=_release_tx_locks,
                rollback=_release_tx_locks,
                enrichment_repo=FakeEnrichmentRepository(
                    self._store, acquired_locks_tracker=acquired_in_tx
                ),
                finding_repo=FakeFindingRepository(self._store),  # type: ignore[arg-type]
                integration_repo=integration_repo,  # type: ignore[arg-type]
            )
        finally:
            await _release_tx_locks()

    @asynccontextmanager
    async def open_tenant_session(self, tenant_id: UUID) -> AsyncIterator[SchedulerTenantSession]:
        acquired_in_tx: set[int] = set()

        async def _release_tx_locks() -> None:
            for key in list(acquired_in_tx):
                self._store.held_advisory_locks.discard(key)
                acquired_in_tx.discard(key)

        connector_repo = FakeConnectorRepository(self._store)
        finding_repo = FakeFindingRepository(self._store)
        integration_repo = FakeIntegrationRepository(self._store)
        encryption = CredentialEncryptionService.from_settings(self._settings)
        http_client = _RecordingIntegrationHttpClient(self._store)
        webhook_service = OutboundWebhookService(
            integration_repo=integration_repo,
            audit_repo=self._audit_repo,
            settings=self._settings,
            encryption_service=encryption,
            http_client=http_client,
            dns_resolver=_fake_public_dns_resolver,
        )
        ticketing_service = TicketingIntegrationService(
            integration_repo=integration_repo,
            finding_repo=finding_repo,
            audit_repo=self._audit_repo,
            settings=self._settings,
            encryption_service=encryption,
            http_client=http_client,
            outbound_webhook_service=webhook_service,
            dns_resolver=_fake_public_dns_resolver,
        )
        connector_service = ConnectorService(
            connector_repo=connector_repo,  # type: ignore[arg-type]
            iam_repo=self._iam_repo,  # type: ignore[arg-type]
            audit_repo=self._audit_repo,  # type: ignore[arg-type]
            encryption_service=encryption,
            time_budget_seconds=self._settings.connector_time_budget_seconds,
        )
        finding_service = FindingService(
            finding_repo=finding_repo,  # type: ignore[arg-type]
            audit_repo=self._audit_repo,  # type: ignore[arg-type]
            settings=self._settings,
            dispatcher=make_recording_dispatcher(self._store, self._settings),
            ticketing_service=ticketing_service,
            outbound_webhook_service=webhook_service,
        )
        try:
            yield SchedulerTenantSession(
                scheduler_repo=FakeSchedulerRepository(
                    self._store,
                    acquired_locks_tracker=acquired_in_tx,
                ),
                connector_repo=connector_repo,
                connector_service=connector_service,
                audit_repo=self._audit_repo,
                commit=_release_tx_locks,
                rollback=_release_tx_locks,
                finding_service=finding_service,
                outbound_webhook_service=webhook_service,
            )
        finally:
            await _release_tx_locks()


class FakeAuditRepository:
    def __init__(self, store: InMemoryStore) -> None:
        self._store = store

    async def create_event(self, **kwargs: Any) -> FakeAuditLog:
        tid = kwargs.get("tenant_id") or kwargs.get("organization_id")
        if tid is None:
            raise ValueError("tenant_id is required for audit logs.")
        entry = FakeAuditLog(
            id=uuid4(),
            tenant_id=tid,
            actor_user_id=kwargs.get("actor_user_id"),
            actor_email=kwargs.get("actor_email"),
            action=kwargs["action"],
            target_type=kwargs["target_type"],
            target_id=kwargs.get("target_id"),
            request_id=kwargs.get("request_id"),
            ip_address=kwargs.get("ip_address"),
            outcome=kwargs.get("outcome", "success"),
            details=kwargs.get("details") or {},
        )
        self._store.audit_logs.append(entry)
        return entry

    async def list_for_tenant(
        self,
        *,
        tenant_id: UUID,
        action: str | None = None,
        limit: int = 50,
        offset: int = 0,
        cursor: str | None = None,
    ) -> tuple[list[FakeAuditLog], int]:
        rows = [
            row
            for row in self._store.audit_logs
            if row.tenant_id == tenant_id and (action is None or row.action == action)
        ]
        rows.sort(key=lambda r: (r.created_at, r.id), reverse=True)
        total = len(rows)
        if cursor is not None:
            decoded = decode_cursor(
                cursor,
                expected_sort_by="created_at",
                expected_sort_dir="desc",
                value_type=datetime,
            )
            rows = [
                r
                for r in rows
                if r.created_at < decoded.sort_value
                or (r.created_at == decoded.sort_value and r.id < decoded.item_id)
            ]
            return rows[: limit + 1], total
        return rows[offset : offset + limit + 1], total

    async def list_for_organization(
        self,
        *,
        organization_id: UUID,
        action: str | None = None,
        limit: int = 50,
        offset: int = 0,
        cursor: str | None = None,
    ) -> tuple[list[FakeAuditLog], int]:
        return await self.list_for_tenant(
            tenant_id=organization_id,
            action=action,
            limit=limit,
            offset=offset,
            cursor=cursor,
        )


class FakeTenantRepository:
    def __init__(self, store: InMemoryStore) -> None:
        self._store = store

    async def list_tenants(self) -> list[FakeTenant]:
        return sorted(self._store.tenants.values(), key=lambda t: t.created_at, reverse=True)

    async def get_tenant_by_id(self, tenant_id: UUID) -> FakeTenant | None:
        return self._store.tenants.get(tenant_id)

    async def get_tenant_by_slug(self, slug: str) -> FakeTenant | None:
        target = slug.strip().lower()
        return next((t for t in self._store.tenants.values() if t.slug == target), None)

    async def create_tenant(
        self,
        *,
        name: str,
        slug: str,
        settings: dict[str, Any] | None = None,
    ) -> FakeTenant:
        tenant = FakeTenant(
            id=uuid4(),
            name=name.strip(),
            slug=slug.strip().lower(),
            settings=dict(settings or {}),
        )
        self._store.tenants[tenant.id] = tenant
        return tenant

    async def update_tenant_settings(
        self, tenant: FakeTenant, *, settings: dict[str, Any]
    ) -> FakeTenant:
        tenant.settings = dict(settings)
        tenant.updated_at = datetime.now(UTC)
        return tenant

    async def list_domains(
        self,
        *,
        tenant_id: UUID,
        domain_ids: tuple[UUID, ...] | None = None,
    ) -> list[FakeDomain]:
        rows = [d for d in self._store.domains.values() if d.tenant_id == tenant_id]
        if domain_ids is not None:
            allowed = set(domain_ids)
            rows = [d for d in rows if d.id in allowed]
        rows.sort(key=lambda d: d.name)
        return rows

    async def get_domain_by_id(self, *, tenant_id: UUID, domain_id: UUID) -> FakeDomain | None:
        domain = self._store.domains.get(domain_id)
        if domain is None or domain.tenant_id != tenant_id:
            return None
        return domain

    async def get_domain_by_slug(self, *, tenant_id: UUID, slug: str) -> FakeDomain | None:
        target = slug.strip().lower()
        return next(
            (
                d
                for d in self._store.domains.values()
                if d.tenant_id == tenant_id and d.slug == target
            ),
            None,
        )

    async def create_domain(
        self,
        *,
        tenant_id: UUID,
        name: str,
        slug: str,
        description: str | None = None,
    ) -> FakeDomain:
        domain = FakeDomain(
            id=uuid4(),
            tenant_id=tenant_id,
            name=name.strip(),
            slug=slug.strip().lower(),
            description=description.strip() if description else None,
        )
        self._store.domains[domain.id] = domain
        return domain

    async def get_or_create_default_domain(self, *, tenant_id: UUID) -> FakeDomain:
        existing = await self.get_domain_by_slug(tenant_id=tenant_id, slug="default")
        if existing is not None:
            return existing
        return await self.create_domain(
            tenant_id=tenant_id,
            name="Default Domain",
            slug="default",
            description="Default business unit domain",
        )

    async def upsert_domain_member(
        self,
        *,
        tenant_id: UUID,
        domain_id: UUID,
        user_id: UUID,
        role: str,
    ) -> FakeDomainMembership:
        domain = self._store.domains[domain_id]
        user = self._store.users[user_id]
        for existing in domain.memberships:
            if existing.user_id == user_id:
                existing.role = role
                existing.updated_at = datetime.now(UTC)
                return existing
        membership = FakeDomainMembership(
            tenant_id=tenant_id,
            domain_id=domain_id,
            user_id=user_id,
            role=role,
        )
        domain.memberships.append(membership)
        if not hasattr(user, "_sa_instance_state"):
            user.domain_memberships.append(membership)
        return membership

    async def list_groups(
        self,
        *,
        tenant_id: UUID,
        domain_id: UUID | None = None,
        group_ids: tuple[UUID, ...] | None = None,
    ) -> list[FakeGroup]:
        rows = [g for g in self._store.groups.values() if g.tenant_id == tenant_id]
        if domain_id is not None:
            rows = [g for g in rows if g.domain_id == domain_id]
        if group_ids is not None:
            allowed = set(group_ids)
            rows = [g for g in rows if g.id in allowed]
        rows.sort(key=lambda g: g.name)
        return rows

    async def get_group_by_id(self, *, tenant_id: UUID, group_id: UUID) -> FakeGroup | None:
        group = self._store.groups.get(group_id)
        if group is None or group.tenant_id != tenant_id:
            return None
        return group

    async def get_group_by_slug(self, *, tenant_id: UUID, slug: str) -> FakeGroup | None:
        target = slug.strip().lower()
        return next(
            (
                g
                for g in self._store.groups.values()
                if g.tenant_id == tenant_id and g.slug == target
            ),
            None,
        )

    async def create_group(
        self,
        *,
        tenant_id: UUID,
        domain_id: UUID,
        name: str,
        slug: str,
        description: str | None = None,
    ) -> FakeGroup:
        group = FakeGroup(
            id=uuid4(),
            tenant_id=tenant_id,
            domain_id=domain_id,
            name=name.strip(),
            slug=slug.strip().lower(),
            description=description.strip() if description else None,
        )
        self._store.groups[group.id] = group
        if domain_id in self._store.domains:
            self._store.domains[domain_id].groups.append(group)
        return group

    async def upsert_group_member(
        self,
        *,
        tenant_id: UUID,
        group_id: UUID,
        user_id: UUID,
        role: str,
    ) -> FakeGroupMembership:
        group = self._store.groups[group_id]
        user = self._store.users[user_id]
        for existing in group.memberships:
            if existing.user_id == user_id:
                existing.role = role
                existing.updated_at = datetime.now(UTC)
                return existing
        membership = FakeGroupMembership(
            tenant_id=tenant_id,
            group_id=group_id,
            user_id=user_id,
            role=role,
        )
        group.memberships.append(membership)
        if not hasattr(user, "_sa_instance_state"):
            user.group_memberships.append(membership)
        return membership

    async def resolve_effective_group_ids(
        self,
        *,
        tenant_id: UUID,
        direct_group_ids: tuple[UUID, ...],
        domain_ids: tuple[UUID, ...],
    ) -> tuple[UUID, ...]:
        resolved = set(direct_group_ids)
        if domain_ids:
            dset = set(domain_ids)
            for group in self._store.groups.values():
                if group.tenant_id == tenant_id and group.domain_id in dset:
                    resolved.add(group.id)
        return tuple(resolved)

    async def create_invite(
        self,
        *,
        tenant_id: UUID,
        email: str,
        full_name: str,
        role: str,
        token_hash: str,
        invited_by_user_id: UUID | None,
        expires_at: datetime,
    ) -> FakeTenantInvite:
        invite = FakeTenantInvite(
            id=uuid4(),
            tenant_id=tenant_id,
            email=email.strip().lower(),
            full_name=full_name.strip(),
            role=role,
            token_hash=token_hash,
            invited_by_user_id=invited_by_user_id,
            expires_at=expires_at,
        )
        self._store.tenant_invites[invite.id] = invite
        return invite

    async def get_invite_by_token_hash(self, token_hash: str) -> FakeTenantInvite | None:
        return next(
            (inv for inv in self._store.tenant_invites.values() if inv.token_hash == token_hash),
            None,
        )

    async def mark_invite_accepted(self, invite: FakeTenantInvite) -> FakeTenantInvite:
        invite.accepted_at = datetime.now(UTC)
        invite.updated_at = datetime.now(UTC)
        return invite

    async def list_invites(self, *, tenant_id: UUID) -> list[FakeTenantInvite]:
        return sorted(
            (inv for inv in self._store.tenant_invites.values() if inv.tenant_id == tenant_id),
            key=lambda i: i.created_at,
            reverse=True,
        )


class FakeAuthRepository:
    def __init__(self, store: InMemoryStore) -> None:
        self._store = store

    async def get_tenant_by_id(self, tenant_id: UUID) -> FakeTenant | None:
        return self._store.tenants.get(tenant_id)

    async def get_tenant_by_slug(self, slug: str) -> FakeTenant | None:
        target = slug.strip().lower()
        return next((t for t in self._store.tenants.values() if t.slug == target), None)

    async def get_user_by_email(
        self,
        email: str,
        *,
        tenant_id: UUID | None = None,
    ) -> FakeUser | None:
        target = email.strip().lower()
        return next(
            (
                u
                for u in self._store.users.values()
                if u.email == target and (tenant_id is None or u.tenant_id == tenant_id)
            ),
            None,
        )

    async def get_user_by_id(self, *, tenant_id: UUID, user_id: UUID) -> FakeUser | None:
        user = self._store.users.get(user_id)
        if user is None or user.tenant_id != tenant_id:
            return None
        return user

    async def get_user_by_external_subject(
        self,
        *,
        tenant_id: UUID,
        auth_provider: str,
        external_subject: str,
    ) -> FakeUser | None:
        return next(
            (
                u
                for u in self._store.users.values()
                if u.tenant_id == tenant_id
                and u.auth_provider == auth_provider
                and u.external_subject == external_subject
            ),
            None,
        )

    async def resolve_effective_group_ids(
        self,
        *,
        tenant_id: UUID,
        direct_group_ids: tuple[UUID, ...],
        domain_ids: tuple[UUID, ...],
    ) -> tuple[UUID, ...]:
        resolved = set(direct_group_ids)
        if domain_ids:
            dset = set(domain_ids)
            for group in self._store.groups.values():
                if group.tenant_id == tenant_id and group.domain_id in dset:
                    resolved.add(group.id)
        return tuple(resolved)

    async def save_user(self, user: Any) -> FakeUser:
        if hasattr(user, "_sa_instance_state"):
            role_rec = next(
                (r for r in self._store.roles.values() if r.id == user.role_id),
                self._store.roles[Role.TENANT_ADMIN.value],
            )
            uid = user.id or uuid4()
            fake_user = FakeUser(
                id=uid,
                tenant_id=user.tenant_id,
                role_record=role_rec,
                email=user.email,
                full_name=user.full_name,
                password_hash=user.password_hash,
                auth_provider=getattr(user, "auth_provider", "local") or "local",
                is_active=bool(getattr(user, "is_active", True)),
                mfa_enrollment_required=bool(getattr(user, "mfa_enrollment_required", False)),
                must_change_password=bool(getattr(user, "must_change_password", False)),
            )
            self._store.users[uid] = fake_user
            return fake_user
        self._store.users[user.id] = user
        return user

    async def replace_user_groups(
        self,
        *,
        tenant_id: UUID,
        user_id: UUID,
        group_ids: list[UUID],
        role: str,
    ) -> list[FakeGroupMembership]:
        user = self._store.users[user_id]
        # Remove old memberships from both group and user
        for g in self._store.groups.values():
            if g.tenant_id == tenant_id:
                g.memberships = [m for m in g.memberships if m.user_id != user_id]
        created: list[FakeGroupMembership] = []
        for gid in dict.fromkeys(group_ids):
            row = FakeGroupMembership(
                tenant_id=tenant_id,
                group_id=gid,
                user_id=user_id,
                role=role,
            )
            created.append(row)
            if gid in self._store.groups:
                self._store.groups[gid].memberships.append(row)
        user.group_memberships = list(created)
        return created

    async def create_refresh_token(
        self,
        *,
        tenant_id: UUID | None = None,
        organization_id: UUID | None = None,
        user_id: UUID,
        family_id: UUID,
        token_hash: str,
        expires_at: datetime,
        device_session_id: UUID | None = None,
    ) -> FakeRefreshToken:
        tid = tenant_id or organization_id
        assert tid is not None
        record = FakeRefreshToken(
            id=uuid4(),
            tenant_id=tid,
            user_id=user_id,
            family_id=family_id,
            token_hash=token_hash,
            expires_at=expires_at,
            device_session_id=device_session_id,
        )
        self._store.refresh_tokens[token_hash] = record
        return record

    async def get_refresh_token_by_hash(self, token_hash: str) -> FakeRefreshToken | None:
        return self._store.refresh_tokens.get(token_hash)

    async def revoke_refresh_token(
        self,
        token: FakeRefreshToken,
        *,
        replaced_by_token_id: UUID | None = None,
    ) -> None:
        token.revoked_at = datetime.now(UTC)
        token.replaced_by_token_id = replaced_by_token_id

    async def revoke_token_family(self, *, tenant_id: UUID, family_id: UUID) -> None:
        now = datetime.now(UTC)
        for token in self._store.refresh_tokens.values():
            if (
                token.tenant_id == tenant_id
                and token.family_id == family_id
                and token.revoked_at is None
            ):
                token.revoked_at = now

    async def revoke_all_user_tokens(self, *, tenant_id: UUID, user_id: UUID) -> None:
        now = datetime.now(UTC)
        for token in self._store.refresh_tokens.values():
            if (
                token.tenant_id == tenant_id
                and token.user_id == user_id
                and token.revoked_at is None
            ):
                token.revoked_at = now

    async def replace_recovery_codes(
        self,
        *,
        tenant_id: UUID,
        user_id: UUID,
        code_hashes: list[str],
    ) -> None:
        self._store.recovery_codes = [
            c
            for c in self._store.recovery_codes
            if not (c.tenant_id == tenant_id and c.user_id == user_id)
        ]
        for digest in code_hashes:
            self._store.recovery_codes.append(
                FakeRecoveryCode(
                    id=uuid4(),
                    tenant_id=tenant_id,
                    user_id=user_id,
                    code_hash=digest,
                )
            )

    async def list_unused_recovery_codes(
        self,
        *,
        tenant_id: UUID,
        user_id: UUID,
    ) -> list[FakeRecoveryCode]:
        return [
            c
            for c in self._store.recovery_codes
            if c.tenant_id == tenant_id and c.user_id == user_id and c.used_at is None
        ]

    async def mark_recovery_code_used(self, code: FakeRecoveryCode) -> None:
        code.used_at = datetime.now(UTC)


class FakeIamRepository:
    def __init__(self, store: InMemoryStore) -> None:
        self._store = store

    async def get_role_by_name(self, name: str) -> FakeRoleRecord | None:
        return self._store.roles.get(name)

    async def list_users_for_tenant(
        self,
        *,
        tenant_id: UUID,
        group_ids: tuple[UUID, ...] | None = None,
    ) -> list[FakeUser]:
        users = [u for u in self._store.users.values() if u.tenant_id == tenant_id]
        if group_ids is not None:
            gset = set(group_ids)
            users = [u for u in users if any(gid in gset for gid in u.group_ids)]
        return users

    async def list_users_for_organization(
        self,
        *,
        organization_id: UUID,
        team_ids: tuple[UUID, ...] | None = None,
    ) -> list[FakeUser]:
        return await self.list_users_for_tenant(tenant_id=organization_id, group_ids=team_ids)

    async def get_user_by_id(self, *, tenant_id: UUID, user_id: UUID) -> FakeUser | None:
        user = self._store.users.get(user_id)
        if user is None or user.tenant_id != tenant_id:
            return None
        return user

    async def get_user_by_email_in_tenant(self, *, tenant_id: UUID, email: str) -> FakeUser | None:
        normalized = email.strip().lower()
        return next(
            (
                u
                for u in self._store.users.values()
                if u.tenant_id == tenant_id and u.email == normalized
            ),
            None,
        )

    async def get_user_by_email_in_org(
        self, *, organization_id: UUID, email: str
    ) -> FakeUser | None:
        return await self.get_user_by_email_in_tenant(tenant_id=organization_id, email=email)

    async def create_user(
        self,
        *,
        tenant_id: UUID | None = None,
        organization_id: UUID | None = None,
        role: FakeRoleRecord,
        email: str,
        full_name: str,
        password_hash: str,
        group_ids: list[UUID] | None = None,
        team_ids: list[UUID] | None = None,
        domain_ids: list[UUID] | None = None,
        membership_role: str | None = None,
    ) -> FakeUser:
        tid = tenant_id or organization_id
        assert tid is not None
        user_id = uuid4()
        member_role = membership_role or role.name
        resolved_groups = list(dict.fromkeys((group_ids or []) + (team_ids or [])))
        resolved_domains = list(dict.fromkeys(domain_ids or []))

        domain_memberships = [
            FakeDomainMembership(tenant_id=tid, domain_id=did, user_id=user_id, role=member_role)
            for did in resolved_domains
        ]
        group_memberships = [
            FakeGroupMembership(tenant_id=tid, group_id=gid, user_id=user_id, role=member_role)
            for gid in resolved_groups
        ]
        user = FakeUser(
            id=user_id,
            tenant_id=tid,
            role_record=role,
            email=email.strip().lower(),
            full_name=full_name.strip(),
            password_hash=password_hash,
            domain_memberships=domain_memberships,
            group_memberships=group_memberships,
        )
        self._store.users[user_id] = user
        for dm in domain_memberships:
            if dm.domain_id in self._store.domains:
                self._store.domains[dm.domain_id].memberships.append(dm)
        for gm in group_memberships:
            if gm.group_id in self._store.groups:
                self._store.groups[gm.group_id].memberships.append(gm)
        return user

    async def update_user_role(self, user: FakeUser, role: FakeRoleRecord) -> FakeUser:
        user.role_record = role
        return user

    async def update_user_status(self, user: FakeUser, *, is_active: bool) -> FakeUser:
        user.is_active = is_active
        return user

    async def save_user(self, user: Any) -> FakeUser:
        if hasattr(user, "_sa_instance_state"):
            role_rec = next(
                (r for r in self._store.roles.values() if r.id == user.role_id),
                self._store.roles[Role.TENANT_ADMIN.value],
            )
            uid = user.id or uuid4()
            fake_user = FakeUser(
                id=uid,
                tenant_id=user.tenant_id,
                role_record=role_rec,
                email=user.email,
                full_name=user.full_name,
                password_hash=user.password_hash,
                auth_provider=getattr(user, "auth_provider", "local") or "local",
                is_active=bool(getattr(user, "is_active", True)),
                mfa_enrollment_required=bool(getattr(user, "mfa_enrollment_required", False)),
                must_change_password=bool(getattr(user, "must_change_password", False)),
            )
            self._store.users[uid] = fake_user
            return fake_user
        self._store.users[user.id] = user
        return user

    async def replace_user_groups(
        self,
        *,
        tenant_id: UUID,
        user_id: UUID,
        group_ids: list[UUID],
        role: str,
    ) -> list[FakeGroupMembership]:
        user = self._store.users[user_id]
        # Remove old memberships from both group and user
        for g in self._store.groups.values():
            if g.tenant_id == tenant_id:
                g.memberships = [m for m in g.memberships if m.user_id != user_id]
        created: list[FakeGroupMembership] = []
        for gid in dict.fromkeys(group_ids):
            row = FakeGroupMembership(
                tenant_id=tenant_id,
                group_id=gid,
                user_id=user_id,
                role=role,
            )
            created.append(row)
            if gid in self._store.groups:
                self._store.groups[gid].memberships.append(row)
        user.group_memberships = list(created)
        return created

    async def get_default_domain_for_tenant(self, *, tenant_id: UUID) -> FakeDomain:
        return self._store.ensure_default_domain(tenant_id)

    async def list_groups_for_tenant(
        self,
        *,
        tenant_id: UUID,
        group_ids: tuple[UUID, ...] | None = None,
        domain_id: UUID | None = None,
    ) -> list[FakeGroup]:
        groups = [g for g in self._store.groups.values() if g.tenant_id == tenant_id]
        if domain_id is not None:
            groups = [g for g in groups if g.domain_id == domain_id]
        if group_ids is not None:
            gset = set(group_ids)
            groups = [g for g in groups if g.id in gset]
        return groups

    async def list_teams_for_organization(
        self,
        *,
        organization_id: UUID,
        team_ids: tuple[UUID, ...] | None = None,
    ) -> list[FakeGroup]:
        return await self.list_groups_for_tenant(tenant_id=organization_id, group_ids=team_ids)

    async def get_group_by_id(self, *, tenant_id: UUID, group_id: UUID) -> FakeGroup | None:
        group = self._store.groups.get(group_id)
        if group is None or group.tenant_id != tenant_id:
            return None
        return group

    async def get_team_by_id(self, *, tenant_id: UUID, team_id: UUID) -> FakeGroup | None:
        return await self.get_group_by_id(tenant_id=tenant_id, group_id=team_id)

    async def get_group_by_slug_in_tenant(self, *, tenant_id: UUID, slug: str) -> FakeGroup | None:
        cleaned = slug.strip().lower()
        return next(
            (
                g
                for g in self._store.groups.values()
                if g.tenant_id == tenant_id and g.slug == cleaned
            ),
            None,
        )

    async def get_team_by_slug_in_org(
        self, *, organization_id: UUID, slug: str
    ) -> FakeGroup | None:
        return await self.get_group_by_slug_in_tenant(tenant_id=organization_id, slug=slug)

    async def create_group(
        self,
        *,
        tenant_id: UUID,
        domain_id: UUID | None = None,
        name: str,
        slug: str,
        description: str | None = None,
    ) -> FakeGroup:
        resolved_domain_id = domain_id
        if resolved_domain_id is None:
            resolved_domain_id = (await self.get_default_domain_for_tenant(tenant_id=tenant_id)).id
        group = FakeGroup(
            id=uuid4(),
            tenant_id=tenant_id,
            domain_id=resolved_domain_id,
            name=name.strip(),
            slug=slug.strip().lower(),
            description=description,
        )
        self._store.groups[group.id] = group
        if resolved_domain_id in self._store.domains:
            self._store.domains[resolved_domain_id].groups.append(group)
        return group

    async def create_team(
        self,
        *,
        organization_id: UUID,
        name: str,
        slug: str,
        description: str | None,
        domain_id: UUID | None = None,
    ) -> FakeGroup:
        return await self.create_group(
            tenant_id=organization_id,
            domain_id=domain_id,
            name=name,
            slug=slug,
            description=description,
        )

    async def add_group_member(
        self,
        *,
        tenant_id: UUID,
        group_id: UUID,
        user_id: UUID,
        role: str = "remediator",
    ) -> FakeGroupMembership:
        group = self._store.groups[group_id]
        user = self._store.users[user_id]
        for existing in group.memberships:
            if existing.user_id == user_id:
                existing.role = role
                existing.updated_at = datetime.now(UTC)
                return existing
        membership = FakeGroupMembership(
            tenant_id=tenant_id,
            group_id=group_id,
            user_id=user_id,
            role=role,
        )
        group.memberships.append(membership)
        if not hasattr(user, "_sa_instance_state"):
            user.group_memberships.append(membership)
        return membership

    async def add_team_member(
        self,
        *,
        organization_id: UUID,
        team_id: UUID,
        user_id: UUID,
        role: str = "remediator",
    ) -> FakeGroupMembership:
        return await self.add_group_member(
            tenant_id=organization_id,
            group_id=team_id,
            user_id=user_id,
            role=role,
        )


class FakeAssetRepository:
    def __init__(self, store: InMemoryStore) -> None:
        self._store = store

    async def list_assets(
        self,
        *,
        tenant_id: UUID | None = None,
        organization_id: UUID | None = None,
        group_scope: tuple[UUID, ...] | None = None,
        team_scope: tuple[UUID, ...] | None = None,
        asset_type: str | None = None,
        environment: str | None = None,
        criticality: int | None = None,
        internet_exposed: bool | None = None,
        owner_group_id: UUID | None = None,
        owner_team_id: UUID | None = None,
        tag_key: str | None = None,
        tag_value: str | None = None,
        search: str | None = None,
        sort_by: AssetSortField = AssetSortField.UPDATED_AT,
        sort_dir: SortDirection = SortDirection.DESC,
        page: int = 1,
        page_size: int = 20,
        cursor: str | None = None,
    ) -> tuple[list[FakeAsset], int]:
        tid = tenant_id or organization_id
        assert tid is not None
        effective_scope = group_scope if group_scope is not None else team_scope
        if effective_scope is not None and len(effective_scope) == 0:
            return [], 0
        resolved_owner = owner_group_id or owner_team_id

        rows = [
            a for a in self._store.assets.values() if a.tenant_id == tid and a.deleted_at is None
        ]
        if effective_scope is not None:
            allowed_groups = set(effective_scope)
            rows = [a for a in rows if a.owner_group_id in allowed_groups]
        if asset_type is not None:
            rows = [a for a in rows if a.type == asset_type]
        if environment is not None:
            rows = [a for a in rows if a.environment == environment]
        if criticality is not None:
            rows = [a for a in rows if a.criticality == criticality]
        if internet_exposed is not None:
            rows = [a for a in rows if a.internet_exposed is internet_exposed]
        if resolved_owner is not None:
            rows = [a for a in rows if a.owner_group_id == resolved_owner]
        if tag_key is not None and tag_value is not None:
            rows = [a for a in rows if a.tags.get(tag_key) == tag_value]
        elif tag_key is not None:
            rows = [a for a in rows if tag_key in a.tags]
        if search and search.strip():
            q = search.strip().lower()
            rows = [
                a
                for a in rows
                if q in a.name.lower()
                or (a.hostname and q in a.hostname.lower())
                or (a.ip and q in a.ip.lower())
            ]

        value_types: dict[AssetSortField, type] = {
            AssetSortField.NAME: str,
            AssetSortField.TYPE: str,
            AssetSortField.ENVIRONMENT: str,
            AssetSortField.CRITICALITY: int,
            AssetSortField.INTERNET_EXPOSED: bool,
            AssetSortField.CREATED_AT: datetime,
            AssetSortField.UPDATED_AT: datetime,
        }
        is_asc = sort_dir == SortDirection.ASC
        # Match SQL order_by(order_expr, asc(Asset.id)) using stable two-pass sort
        rows.sort(key=lambda a: a.id)
        rows.sort(key=lambda a: getattr(a, sort_by.value), reverse=not is_asc)
        total = len(rows)
        if cursor is not None:
            decoded = decode_cursor(
                cursor,
                expected_sort_by=sort_by.value,
                expected_sort_dir=sort_dir.value,
                value_type=value_types[sort_by],
            )
            if is_asc:
                rows = [
                    a
                    for a in rows
                    if getattr(a, sort_by.value) > decoded.sort_value
                    or (getattr(a, sort_by.value) == decoded.sort_value and a.id > decoded.item_id)
                ]
            else:
                rows = [
                    a
                    for a in rows
                    if getattr(a, sort_by.value) < decoded.sort_value
                    or (getattr(a, sort_by.value) == decoded.sort_value and a.id > decoded.item_id)
                ]
            return rows[: page_size + 1], total
        start = (page - 1) * page_size
        return rows[start : start + page_size + 1], total

    async def get_by_id(self, *, tenant_id: UUID, asset_id: UUID) -> FakeAsset | None:
        asset = self._store.assets.get(asset_id)
        if asset is None or asset.tenant_id != tenant_id or asset.deleted_at is not None:
            return None
        return asset

    async def get_active_by_name_in_tenant(self, *, tenant_id: UUID, name: str) -> FakeAsset | None:
        cleaned = name.strip()
        return next(
            (
                a
                for a in self._store.assets.values()
                if a.tenant_id == tenant_id and a.deleted_at is None and a.name == cleaned
            ),
            None,
        )

    async def get_active_by_name_in_org(
        self, *, organization_id: UUID, name: str
    ) -> FakeAsset | None:
        return await self.get_active_by_name_in_tenant(tenant_id=organization_id, name=name)

    async def create_asset(
        self,
        *,
        tenant_id: UUID | None = None,
        organization_id: UUID | None = None,
        owner_group_id: UUID | None = None,
        owner_team_id: UUID | None = None,
        name: str,
        asset_type: str,
        hostname: str | None,
        ip: str | None,
        environment: str,
        criticality: int,
        internet_exposed: bool,
        tags: dict[str, str],
    ) -> FakeAsset:
        tid = tenant_id or organization_id
        gid = owner_group_id or owner_team_id
        assert tid is not None and gid is not None
        asset = FakeAsset(
            id=uuid4(),
            tenant_id=tid,
            owner_group_id=gid,
            name=name,
            type=asset_type,
            hostname=hostname,
            ip=ip,
            environment=environment,
            criticality=criticality,
            internet_exposed=internet_exposed,
            tags=dict(tags),
        )
        self._store.assets[asset.id] = asset
        return asset

    async def update_asset(self, asset: FakeAsset, changes: dict[str, Any]) -> FakeAsset:
        for field_name, value in changes.items():
            if field_name == "owner_team_id":
                field_name = "owner_group_id"
            if field_name in ("tenant_id", "organization_id"):
                continue
            setattr(asset, field_name, value)
        asset.updated_at = datetime.now(UTC)
        return asset

    async def soft_delete_asset(self, asset: FakeAsset) -> FakeAsset:
        now = datetime.now(UTC)
        asset.deleted_at = now
        asset.updated_at = now
        return asset

    async def bulk_soft_delete(
        self,
        *,
        tenant_id: UUID,
        asset_ids: list[UUID],
        group_scope: tuple[UUID, ...] | None = None,
    ) -> list[UUID]:
        if not asset_ids or (group_scope is not None and len(group_scope) == 0):
            return []
        allowed_groups = set(group_scope) if group_scope is not None else None
        now = datetime.now(UTC)
        deleted: list[UUID] = []
        for aid in asset_ids:
            asset = self._store.assets.get(aid)
            if asset is None or asset.tenant_id != tenant_id or asset.deleted_at is not None:
                continue
            if allowed_groups is not None and asset.owner_group_id not in allowed_groups:
                continue
            asset.deleted_at = now
            asset.updated_at = now
            deleted.append(asset.id)
        return deleted


class FakeScanRepository:
    def __init__(self, store: InMemoryStore) -> None:
        self._store = store

    async def create_scan(
        self,
        *,
        scan_id: UUID,
        tenant_id: UUID | None = None,
        organization_id: UUID | None = None,
        owner_group_id: UUID | None = None,
        owner_team_id: UUID | None = None,
        uploaded_by_user_id: UUID | None,
        scanner: str,
        scan_type: str,
        default_environment: str,
        original_filename: str,
        stored_path: str | None = None,
        file_sha256: str,
        file_size_bytes: int,
    ) -> FakeScan:
        tid = tenant_id or organization_id
        gid = owner_group_id or owner_team_id
        assert tid is not None and gid is not None
        scan = FakeScan(
            id=scan_id,
            tenant_id=tid,
            owner_group_id=gid,
            uploaded_by_user_id=uploaded_by_user_id,
            scanner=scanner,
            scan_type=scan_type,
            default_environment=default_environment,
            status="queued",
            original_filename=original_filename,
            stored_path=stored_path,
            file_sha256=file_sha256,
            file_size_bytes=file_size_bytes,
        )
        self._store.scans[scan.id] = scan
        return scan

    async def get_scan_by_id(self, *, tenant_id: UUID, scan_id: UUID) -> FakeScan | None:
        scan = self._store.scans.get(scan_id)
        if scan is None or scan.tenant_id != tenant_id:
            return None
        return scan

    async def list_scans(
        self,
        *,
        tenant_id: UUID | None = None,
        organization_id: UUID | None = None,
        group_scope: tuple[UUID, ...] | None = None,
        team_scope: tuple[UUID, ...] | None = None,
        scanner: str | None = None,
        status: str | None = None,
        owner_group_id: UUID | None = None,
        owner_team_id: UUID | None = None,
        page: int = 1,
        page_size: int = 20,
        cursor: str | None = None,
    ) -> tuple[list[FakeScan], int]:
        tid = tenant_id or organization_id
        assert tid is not None
        effective_scope = group_scope if group_scope is not None else team_scope
        if effective_scope is not None and len(effective_scope) == 0:
            return [], 0
        resolved_owner = owner_group_id or owner_team_id
        rows = [s for s in self._store.scans.values() if s.tenant_id == tid]
        if effective_scope is not None:
            allowed = set(effective_scope)
            rows = [s for s in rows if s.owner_group_id in allowed]
        if scanner is not None:
            rows = [s for s in rows if s.scanner == scanner]
        if status is not None:
            rows = [s for s in rows if s.status == status]
        if resolved_owner is not None:
            rows = [s for s in rows if s.owner_group_id == resolved_owner]
        rows.sort(key=lambda s: (s.created_at, s.id), reverse=True)
        total = len(rows)
        if cursor is not None:
            decoded = decode_cursor(
                cursor,
                expected_sort_by="created_at",
                expected_sort_dir="desc",
                value_type=datetime,
            )
            rows = [
                s
                for s in rows
                if s.created_at < decoded.sort_value
                or (s.created_at == decoded.sort_value and s.id < decoded.item_id)
            ]
            return rows[: page_size + 1], total
        start = (page - 1) * page_size
        return rows[start : start + page_size + 1], total

    async def save_scan(self, scan: FakeScan) -> FakeScan:
        scan.updated_at = datetime.now(UTC)
        self._store.scans[scan.id] = scan
        return scan

    async def find_matching_asset(
        self,
        *,
        tenant_id: UUID | None = None,
        organization_id: UUID | None = None,
        name: str,
        hostname: str | None,
        ip: str | None,
    ) -> FakeAsset | None:
        tid = tenant_id or organization_id
        assert tid is not None
        lowered_name = name.strip().lower()
        lowered_host = hostname.strip().lower() if hostname else None
        cleaned_ip = ip.strip() if ip else None
        for asset in self._store.assets.values():
            if asset.tenant_id != tid or asset.deleted_at is not None:
                continue
            if asset.name.lower() == lowered_name:
                return asset
            if lowered_host and asset.hostname and asset.hostname.lower() == lowered_host:
                return asset
            if cleaned_ip and asset.ip and asset.ip == cleaned_ip:
                return asset
        return None

    async def upsert_vulnerability(
        self,
        *,
        tenant_id: UUID | None = None,
        organization_id: UUID | None = None,
        external_id: str,
        title: str,
        severity: str,
        description: str | None,
        cvss_score: float | None,
        cwe_id: str | None,
        remediation: str | None,
        references: list[str],
    ) -> FakeVulnerability:
        tid = tenant_id or organization_id
        assert tid is not None
        canonical_cve = extract_canonical_cve(external_id_hint=external_id)
        for vuln in self._store.vulnerabilities.values():
            if vuln.tenant_id == tid and vuln.external_id == external_id:
                if canonical_cve and not vuln.cve_id:
                    vuln.cve_id = canonical_cve
                if not vuln.description and description:
                    vuln.description = description
                if vuln.cvss_score is None and cvss_score is not None:
                    vuln.cvss_score = cvss_score
                if not vuln.cwe_id and cwe_id:
                    vuln.cwe_id = cwe_id
                if cwe_id and not vuln.cwe:
                    vuln.cwe = cwe_id
                if not vuln.remediation and remediation:
                    vuln.remediation = remediation
                if references and not vuln.references:
                    vuln.references = list(references)
                vuln.updated_at = datetime.now(UTC)
                return vuln
        created = FakeVulnerability(
            id=uuid4(),
            tenant_id=tid,
            external_id=external_id,
            cve_id=canonical_cve,
            title=title,
            severity=severity,
            description=description,
            cvss_score=cvss_score,
            cwe_id=cwe_id,
            cwe=cwe_id,
            remediation=remediation,
            references=list(references),
        )
        self._store.vulnerabilities[created.id] = created
        return created

    async def get_finding_by_dedup_key(
        self,
        *,
        tenant_id: UUID,
        asset_id: UUID,
        vulnerability_id: UUID,
        scanner: str | None = None,
    ) -> FakeFinding | None:
        _ = scanner
        return next(
            (
                f
                for f in self._store.findings.values()
                if f.tenant_id == tenant_id
                and f.asset_id == asset_id
                and f.vulnerability_id == vulnerability_id
            ),
            None,
        )

    async def resolve_or_create_upload_asset(
        self,
        *,
        tenant_id: UUID,
        owner_group_id: UUID,
        source: str,
        name: str,
        asset_type: str,
        hostname: str | None,
        ip: str | None,
        environment: str,
        tags: dict[str, Any],
    ) -> tuple[FakeAsset, bool]:
        identity_repo = FakeIdentityRepository(self._store)
        ident_pairs: list[tuple[str, str]] = []
        if hostname and hostname.strip():
            hval = hostname.strip()
            ident_pairs.append((AssetIdentifierKind.HOSTNAME.value, hval))
            if "." in hval:
                ident_pairs.append((AssetIdentifierKind.FQDN.value, hval))
        if ip and ip.strip():
            ident_pairs.append((AssetIdentifierKind.IP.value, ip.strip()))

        profiles = await identity_repo.list_active_asset_profiles(tenant_id=tenant_id)
        decision = evaluate_asset_match(
            IncomingAssetProfile(
                name=name.strip()[:160],
                source=source,
                hostname=hostname.strip() if hostname else None,
                ip=ip.strip() if ip else None,
                identifiers=tuple(ident_pairs),
            ),
            profiles,
        )
        created = False
        asset: FakeAsset | None = None
        if decision.auto_merge and decision.matched_asset_id is not None:
            cand = self._store.assets.get(decision.matched_asset_id)
            if cand is not None and cand.tenant_id == tenant_id and cand.deleted_at is None:
                asset = cand

        if asset is None:
            candidate_name = name.strip()[:160] or "unnamed-asset"
            if any(
                a.tenant_id == tenant_id
                and a.deleted_at is None
                and a.name.lower() == candidate_name.lower()
                for a in self._store.assets.values()
            ):
                suffix = f" ({source}-{uuid4().hex[:6]})"
                candidate_name = f"{candidate_name[: 160 - len(suffix)]}{suffix}"

            asset = FakeAsset(
                id=uuid4(),
                tenant_id=tenant_id,
                owner_group_id=owner_group_id,
                name=candidate_name,
                type=asset_type,
                hostname=hostname.strip() if hostname else None,
                ip=ip.strip() if ip else None,
                environment=environment,
                criticality=3,
                internet_exposed=False,
                tags={str(k): str(v) for k, v in tags.items()},
            )
            self._store.assets[asset.id] = asset
            created = True

            if (
                decision.flagged_candidate_asset_id is not None
                and decision.confidence_tier is not None
            ):
                await identity_repo.create_or_update_match_candidate(
                    tenant_id=tenant_id,
                    source_asset_id=asset.id,
                    target_asset_id=decision.flagged_candidate_asset_id,
                    match_kind=decision.match_kind or "ip",
                    match_value=decision.match_value or "",
                    confidence_tier=decision.confidence_tier,
                    confidence_score=decision.confidence_score,
                    reason=decision.flagged_reason
                    or f"Low-confidence {decision.confidence_tier.value} match requires manual review.",
                    detected_source=source,
                )

        for kind, val in ident_pairs:
            cleaned = val.strip()
            if not cleaned:
                continue
            existing = next(
                (
                    row
                    for row in self._store.asset_identifiers.values()
                    if row.tenant_id == tenant_id
                    and row.kind == kind
                    and row.value == cleaned
                    and row.source == source
                ),
                None,
            )
            if existing is None:
                row = FakeAssetIdentifierRecord(
                    id=uuid4(),
                    tenant_id=tenant_id,
                    asset_id=asset.id,
                    kind=kind,
                    value=cleaned,
                    source=source,
                )
                self._store.asset_identifiers[row.id] = row
            else:
                existing.asset_id = asset.id
                existing.updated_at = datetime.now(UTC)

        return asset, created

    async def create_finding(
        self,
        *,
        tenant_id: UUID | None = None,
        organization_id: UUID | None = None,
        asset_id: UUID,
        vulnerability_id: UUID,
        scanner: str,
        severity: str,
        port: int | None,
        protocol: str | None,
        location: str | None,
        evidence: str | None,
        seen_at: datetime,
        scan_id: UUID,
    ) -> FakeFinding:
        tid = tenant_id or organization_id
        assert tid is not None
        finding = FakeFinding(
            id=uuid4(),
            tenant_id=tid,
            asset_id=asset_id,
            vulnerability_id=vulnerability_id,
            scanner=scanner,
            winning_source=scanner,
            seen_sources=[scanner],
            status=FindingStatus.OPEN.value,
            severity=severity,
            port=port,
            protocol=protocol,
            location=location,
            evidence=evidence,
            first_seen_at=seen_at,
            last_seen_at=seen_at,
            last_scan_id=scan_id,
            reopened_count=0,
        )
        self._store.findings[finding.id] = finding
        return finding

    async def upsert_upload_finding_source_and_reconcile(
        self,
        *,
        tenant_id: UUID,
        finding: FakeFinding,
        source: str,
        source_finding_id: str,
        severity: str,
        seen_at: datetime,
        state: str = FindingSourceState.OPEN.value,
    ) -> FakeFinding:
        existing_source = next(
            (
                fs
                for fs in self._store.finding_sources.values()
                if fs.tenant_id == tenant_id
                and fs.source == source
                and fs.source_finding_id == source_finding_id
            ),
            None,
        )
        if existing_source is None:
            row = FakeFindingSourceRecord(
                id=uuid4(),
                tenant_id=tenant_id,
                finding_id=finding.id,
                connector_id=None,
                source_asset_id=finding.asset_id,
                source=source,
                source_finding_id=source_finding_id,
                source_severity=severity,
                source_score=None,
                first_seen=seen_at,
                last_seen=seen_at,
                verified_fix_at=(
                    seen_at
                    if state in (FindingSourceState.FIXED.value, FindingSourceState.CLOSED.value)
                    else None
                ),
                state=state,
                payload_sha256="0" * 64,
            )
            self._store.finding_sources[row.id] = row
        else:
            existing_source.finding_id = finding.id
            existing_source.source_asset_id = finding.asset_id
            existing_source.source_severity = severity
            existing_source.last_seen = max(existing_source.last_seen, seen_at)
            existing_source.state = state
            existing_source.updated_at = datetime.now(UTC)

        identity_repo = FakeIdentityRepository(self._store)
        priority = await identity_repo.get_tenant_source_priority_order(tenant_id=tenant_id)
        all_sources = [
            fs
            for fs in self._store.finding_sources.values()
            if fs.tenant_id == tenant_id and fs.finding_id == finding.id
        ]
        prev_status = finding.status
        reconciled = reconcile_finding_sources(
            [
                SourceObservation(
                    source=s.source,
                    source_finding_id=s.source_finding_id,
                    state=s.state,
                    severity=s.source_severity,
                    first_seen=s.first_seen,
                    last_seen=s.last_seen,
                    verified_fix_at=s.verified_fix_at,
                    source_score=s.source_score,
                )
                for s in all_sources
            ],
            source_priority=priority,
            previous_status=prev_status,
        )
        finding.status = reconciled.status
        finding.severity = reconciled.severity
        finding.winning_source = reconciled.winning_source
        finding.scanner = reconciled.winning_source
        finding.seen_sources = list(reconciled.seen_sources)
        finding.has_source_conflict = reconciled.has_source_conflict
        finding.conflict_summary = reconciled.conflict_summary
        finding.first_seen_at = reconciled.first_seen_at
        finding.last_seen_at = reconciled.last_seen_at
        finding.reopened_count += reconciled.reopened_increment
        finding.updated_at = datetime.now(UTC)

        if (
            prev_status in (FindingStatus.FIXED.value, FindingStatus.VERIFIED.value)
            and finding.status == FindingStatus.REOPENED.value
        ):
            vuln = self._store.vulnerabilities.get(finding.vulnerability_id)
            asset = self._store.assets.get(finding.asset_id)
            sla_row = self._store.tenant_sla_policies.get(tenant_id)
            sla_policy = (
                SeveritySlaPolicy(
                    critical_days=int(sla_row.critical_days),
                    high_days=int(sla_row.high_days),
                    medium_days=int(sla_row.medium_days),
                    low_days=int(sla_row.low_days),
                    info_days=int(sla_row.info_days),
                    approaching_threshold_hours=int(sla_row.approaching_threshold_hours),
                    kev_sla_override=bool(sla_row.kev_sla_override),
                )
                if sla_row is not None
                else SeveritySlaPolicy()
            )
            eval_res = evaluate_verification_outcome(
                current_finding_status=prev_status,
                detected_in_observation=True,
                method=(
                    VerificationMethod.AGENTLESS_RESCAN.value
                    if source in ("nmap", "nuclei", "trivy")
                    else VerificationMethod.NEXT_SCAN.value
                ),
                cve_or_id=(
                    (vuln.cve_id or vuln.external_id) if vuln else str(finding.vulnerability_id)
                ),
                asset_name=asset.name if asset else str(finding.asset_id),
                evidence_details={"scanner": source, "source_finding_id": source_finding_id},
                observed_at=seen_at,
            )
            finding.verified_at = None
            finding.verified_by_user_id = None
            finding.sla_approaching_notified_at = None
            finding.sla_breached_notified_at = None
            finding.verification_status = VerificationStatus.REGRESSED.value
            finding.verification_completed_at = seen_at
            finding.verification_evidence = dict(eval_res.evidence)
            finding.sla_due = compute_severity_sla_due(
                severity=finding.severity,
                first_seen_at=seen_at,
                status=finding.status,
                is_kev=bool(vuln.is_kev) if vuln else False,
                kev_due_date=vuln.kev_due_date if vuln else None,
                policy=sla_policy,
            )
            for v in self._store.finding_verifications.values():
                if (
                    v.tenant_id == tenant_id
                    and v.finding_id == finding.id
                    and v.status in ("scheduled", "verifying")
                ):
                    v.status = VerificationStatus.REGRESSED.value
                    v.completed_at = seen_at
                    v.evidence = dict(eval_res.evidence)
                    v.updated_at = seen_at
            act_id = uuid4()
            self._store.finding_activities[act_id] = FindingActivity(
                id=act_id,
                tenant_id=tenant_id,
                finding_id=finding.id,
                actor_email=f"scanner+{source}@system.kavach",
                event_type="regression_reopened",
                from_status=prev_status,
                to_status=FindingStatus.REOPENED.value,
                summary=eval_res.summary,
                details=eval_res.evidence,
                created_at=seen_at,
            )

        await FakeEnrichmentRepository(self._store).recompute_findings_risk(
            tenant_id=tenant_id,
            finding_ids=[finding.id],
        )
        return finding

    async def save_finding(self, finding: FakeFinding) -> FakeFinding:
        finding.updated_at = datetime.now(UTC)
        self._store.findings[finding.id] = finding
        return finding

    async def mark_unseen_findings_possibly_fixed(
        self,
        *,
        tenant_id: UUID | None = None,
        organization_id: UUID | None = None,
        asset_ids: set[UUID],
        scanner: str,
        seen_finding_ids: set[UUID],
        scan_id: UUID,
    ) -> int:
        tid = tenant_id or organization_id
        assert tid is not None
        active = {
            FindingStatus.OPEN.value,
            FindingStatus.REOPENED.value,
            FindingStatus.IN_PROGRESS.value,
        }
        updated = 0
        now = datetime.now(UTC)
        for finding in self._store.findings.values():
            has_scanner = finding.scanner == scanner or any(
                fs.tenant_id == tid and fs.finding_id == finding.id and fs.source == scanner
                for fs in self._store.finding_sources.values()
            )
            if (
                finding.tenant_id == tid
                and finding.asset_id in asset_ids
                and has_scanner
                and finding.status in active
                and finding.id not in seen_finding_ids
            ):
                other_open = any(
                    fs.tenant_id == tid
                    and fs.finding_id == finding.id
                    and fs.source != scanner
                    and fs.state
                    in (FindingSourceState.OPEN.value, FindingSourceState.REOPENED.value)
                    for fs in self._store.finding_sources.values()
                )
                if other_open:
                    continue
                finding.status = FindingStatus.POSSIBLY_FIXED.value
                finding.last_scan_id = scan_id
                finding.updated_at = now
                updated += 1
        return updated

    async def resolve_targeted_asset_ids(
        self,
        *,
        tenant_id: UUID,
        cidrs: list[str] | tuple[str, ...] = (),
        hostnames: list[str] | tuple[str, ...] = (),
    ) -> set[UUID]:
        networks = []
        for raw in cidrs:
            text = (raw or "").strip()
            if not text:
                continue
            try:
                networks.append(ipaddress.ip_network(text, strict=False))
            except ValueError:
                continue
        norm_hosts = {h.strip().lower().rstrip(".") for h in hostnames if h and h.strip()}
        matched: set[UUID] = set()
        for asset in self._store.assets.values():
            if (
                asset.tenant_id != tenant_id
                or asset.deleted_at is not None
                or asset.merged_into_asset_id is not None
            ):
                continue
            if asset.ip and networks:
                try:
                    ip_obj = ipaddress.ip_address(asset.ip.strip())
                    if any(ip_obj in net for net in networks):
                        matched.add(asset.id)
                        continue
                except ValueError:
                    pass
            if (
                norm_hosts
                and {
                    (asset.hostname or "").strip().lower().rstrip("."),
                    (asset.name or "").strip().lower().rstrip("."),
                }
                & norm_hosts
            ):
                matched.add(asset.id)
        return matched

    async def reconcile_fixed_findings_after_scan(
        self,
        *,
        tenant_id: UUID,
        asset_ids: set[UUID],
        scanner: str,
        seen_finding_ids: set[UUID],
        scan_id: UUID,
        verification_job_id: UUID | None = None,
        now: datetime | None = None,
    ) -> int:
        if not asset_ids:
            return 0
        ts = now or datetime.now(UTC)
        verified = 0
        for finding in self._store.findings.values():
            if (
                finding.tenant_id != tenant_id
                or finding.asset_id not in asset_ids
                or finding.status != FindingStatus.FIXED.value
                or finding.id in seen_finding_ids
            ):
                continue
            sources = [
                fs
                for fs in self._store.finding_sources.values()
                if fs.tenant_id == tenant_id and fs.finding_id == finding.id
            ]
            if not (
                finding.scanner == scanner
                or any(fs.source == scanner for fs in sources)
                or (
                    verification_job_id is not None
                    and finding.verification_scan_job_id == verification_job_id
                )
            ):
                continue
            for fs in sources:
                if fs.source == scanner and fs.state in (
                    FindingSourceState.OPEN.value,
                    FindingSourceState.REOPENED.value,
                ):
                    fs.state = FindingSourceState.FIXED.value
                    fs.verified_fix_at = ts
                    fs.last_seen = ts
                    fs.updated_at = ts
            other_active = [
                fs.source
                for fs in sources
                if fs.source != scanner
                and fs.state in (FindingSourceState.OPEN.value, FindingSourceState.REOPENED.value)
            ]
            vuln = self._store.vulnerabilities.get(finding.vulnerability_id)
            asset = self._store.assets.get(finding.asset_id)
            method_used = (
                VerificationMethod.AGENTLESS_RESCAN.value
                if verification_job_id is not None
                else (finding.verification_method or VerificationMethod.NEXT_SCAN.value)
            )
            eval_res = evaluate_verification_outcome(
                current_finding_status=finding.status,
                detected_in_observation=False,
                other_active_sources=other_active,
                method=method_used,
                cve_or_id=(
                    (vuln.cve_id or vuln.external_id) if vuln else str(finding.vulnerability_id)
                ),
                asset_name=asset.name if asset else str(finding.asset_id),
                evidence_details={
                    "scanner": scanner,
                    "scan_id": str(scan_id),
                    "scan_job_id": str(verification_job_id) if verification_job_id else None,
                    "asset_id": str(finding.asset_id),
                },
                observed_at=ts,
            )
            if eval_res.outcome != "verified":
                continue
            prev_status = finding.status
            finding.status = FindingStatus.VERIFIED.value
            finding.verified_at = ts
            finding.sla_due = None
            finding.last_scan_id = scan_id
            finding.verification_status = VerificationStatus.VERIFIED.value
            finding.verification_method = method_used
            finding.verification_completed_at = ts
            finding.verification_evidence = dict(eval_res.evidence)
            finding.updated_at = ts
            for v in self._store.finding_verifications.values():
                if (
                    v.tenant_id == tenant_id
                    and v.finding_id == finding.id
                    and v.status in ("scheduled", "verifying")
                ):
                    v.status = VerificationStatus.VERIFIED.value
                    v.completed_at = ts
                    v.evidence = dict(eval_res.evidence)
                    v.updated_at = ts
            act_id = uuid4()
            self._store.finding_activities[act_id] = FindingActivity(
                id=act_id,
                tenant_id=tenant_id,
                finding_id=finding.id,
                actor_email=f"scanner+{scanner}@system.kavach",
                event_type="verification_passed",
                from_status=prev_status,
                to_status=FindingStatus.VERIFIED.value,
                summary=eval_res.summary,
                details=eval_res.evidence,
                created_at=ts,
            )
            verified += 1
        return verified

    async def list_findings_for_scan(
        self,
        *,
        tenant_id: UUID | None = None,
        organization_id: UUID | None = None,
        scan_id: UUID,
    ) -> list[tuple[FakeFinding, FakeAsset, FakeVulnerability]]:
        tid = tenant_id or organization_id
        assert tid is not None
        rows = [
            (f, self._store.assets[f.asset_id], self._store.vulnerabilities[f.vulnerability_id])
            for f in self._store.findings.values()
            if f.tenant_id == tid and f.last_scan_id == scan_id
        ]
        rows.sort(key=lambda row: (row[0].last_seen_at, str(row[0].id)), reverse=True)
        return rows


class FakeSessionRepository:
    def __init__(self, store: InMemoryStore) -> None:
        self._store = store

    async def create_session(
        self,
        *,
        tenant_id: UUID,
        user_id: UUID,
        family_id: UUID,
        client_type: str = ClientType.WEB.value,
        device_name: str | None = None,
        device_os: str | None = None,
        app_version: str | None = None,
        user_agent: str | None = None,
        ip_address: str | None = None,
    ) -> FakeDeviceSession:
        now = datetime.now(UTC)
        record = FakeDeviceSession(
            id=uuid4(),
            tenant_id=tenant_id,
            user_id=user_id,
            family_id=family_id,
            client_type=client_type,
            device_name=device_name,
            device_os=device_os,
            app_version=app_version,
            user_agent=user_agent,
            ip_address=ip_address,
            last_seen_at=now,
            created_at=now,
            updated_at=now,
        )
        self._store.device_sessions[record.id] = record
        return record

    async def get_by_id(self, *, tenant_id: UUID, session_id: UUID) -> FakeDeviceSession | None:
        rec = self._store.device_sessions.get(session_id)
        if rec is None or rec.tenant_id != tenant_id:
            return None
        return rec

    async def get_by_family_id(
        self, *, tenant_id: UUID, family_id: UUID
    ) -> FakeDeviceSession | None:
        return next(
            (
                s
                for s in self._store.device_sessions.values()
                if s.tenant_id == tenant_id and s.family_id == family_id
            ),
            None,
        )

    async def list_sessions(
        self,
        *,
        tenant_id: UUID,
        user_id: UUID | None = None,
        active_only: bool = True,
        cursor: str | None = None,
        limit: int = 20,
    ) -> tuple[list[FakeDeviceSession], int, str | None, bool]:
        rows = [s for s in self._store.device_sessions.values() if s.tenant_id == tenant_id]
        if user_id is not None:
            rows = [s for s in rows if s.user_id == user_id]
        if active_only:
            rows = [s for s in rows if s.revoked_at is None]
        rows.sort(key=lambda s: (s.last_seen_at, s.id), reverse=True)
        total = len(rows)
        if cursor is not None:
            decoded = decode_cursor(
                cursor,
                expected_sort_by="last_seen_at",
                expected_sort_dir="desc",
                value_type=datetime,
            )
            rows = [
                s
                for s in rows
                if s.last_seen_at < decoded.sort_value
                or (s.last_seen_at == decoded.sort_value and s.id < decoded.item_id)
            ]
        has_more = len(rows) > limit
        items = rows[:limit]
        next_cursor = (
            encode_cursor(
                sort_by="last_seen_at",
                sort_dir="desc",
                sort_value=items[-1].last_seen_at,
                item_id=items[-1].id,
            )
            if has_more and items
            else None
        )
        return items, total, next_cursor, has_more

    async def touch_session(
        self,
        session_record: FakeDeviceSession,
        *,
        ip_address: str | None = None,
        user_agent: str | None = None,
        app_version: str | None = None,
    ) -> FakeDeviceSession:
        now = datetime.now(UTC)
        session_record.last_seen_at = now
        session_record.updated_at = now
        if ip_address:
            session_record.ip_address = ip_address
        if user_agent:
            session_record.user_agent = user_agent
        if app_version:
            session_record.app_version = app_version
        return session_record

    async def revoke_session(
        self,
        session_record: FakeDeviceSession,
        *,
        reason: str = "user_revoked",
    ) -> FakeDeviceSession:
        now = datetime.now(UTC)
        if session_record.revoked_at is None:
            session_record.revoked_at = now
            session_record.revoked_reason = reason
            session_record.updated_at = now
        return session_record

    async def revoke_by_family_id(
        self,
        *,
        tenant_id: UUID,
        family_id: UUID,
        reason: str = "user_revoked",
    ) -> FakeDeviceSession | None:
        rec = await self.get_by_family_id(tenant_id=tenant_id, family_id=family_id)
        if rec is None:
            return None
        return await self.revoke_session(rec, reason=reason)

    async def revoke_other_sessions(
        self,
        *,
        tenant_id: UUID,
        user_id: UUID,
        keep_session_id: UUID | None = None,
        reason: str = "revoked_other_sessions",
    ) -> list[FakeDeviceSession]:
        targets = [
            s
            for s in self._store.device_sessions.values()
            if s.tenant_id == tenant_id
            and s.user_id == user_id
            and s.revoked_at is None
            and (keep_session_id is None or s.id != keep_session_id)
        ]
        now = datetime.now(UTC)
        for target in targets:
            target.revoked_at = now
            target.revoked_reason = reason
            target.updated_at = now
        return targets

    async def revoke_all_user_sessions(
        self,
        *,
        tenant_id: UUID,
        user_id: UUID,
        reason: str = "security_reset",
    ) -> int:
        targets = await self.revoke_other_sessions(
            tenant_id=tenant_id,
            user_id=user_id,
            keep_session_id=None,
            reason=reason,
        )
        return len(targets)


class FakeNotificationRepository:
    def __init__(self, store: InMemoryStore) -> None:
        self._store = store

    async def upsert_push_token(
        self,
        *,
        tenant_id: UUID,
        user_id: UUID,
        platform: str,
        provider: str,
        token: str,
        device_session_id: UUID | None = None,
        device_name: str | None = None,
        app_version: str | None = None,
    ) -> FakePushToken:
        cleaned = token.strip()
        now = datetime.now(UTC)
        for existing in self._store.push_tokens.values():
            if existing.tenant_id == tenant_id and existing.token == cleaned:
                existing.user_id = user_id
                existing.device_session_id = device_session_id
                existing.platform = platform
                existing.provider = provider
                existing.device_name = device_name or existing.device_name
                existing.app_version = app_version or existing.app_version
                existing.is_active = True
                existing.last_seen_at = now
                existing.updated_at = now
                return existing
        record = FakePushToken(
            id=uuid4(),
            tenant_id=tenant_id,
            user_id=user_id,
            device_session_id=device_session_id,
            platform=platform,
            provider=provider,
            token=cleaned,
            device_name=device_name,
            app_version=app_version,
            is_active=True,
            last_seen_at=now,
            created_at=now,
            updated_at=now,
        )
        self._store.push_tokens[record.id] = record
        return record

    async def list_push_tokens(
        self,
        *,
        tenant_id: UUID,
        user_id: UUID,
        active_only: bool = True,
    ) -> list[FakePushToken]:
        rows = [
            t
            for t in self._store.push_tokens.values()
            if t.tenant_id == tenant_id
            and t.user_id == user_id
            and (not active_only or t.is_active)
        ]
        rows.sort(key=lambda t: (t.last_seen_at, t.id), reverse=True)
        return rows

    async def get_push_token_by_id(
        self, *, tenant_id: UUID, token_id: UUID
    ) -> FakePushToken | None:
        rec = self._store.push_tokens.get(token_id)
        if rec is None or rec.tenant_id != tenant_id:
            return None
        return rec

    async def delete_push_token(self, push_token: FakePushToken) -> None:
        self._store.push_tokens.pop(push_token.id, None)

    async def deactivate_tokens_for_session(
        self,
        *,
        tenant_id: UUID,
        device_session_id: UUID,
    ) -> int:
        count = 0
        now = datetime.now(UTC)
        for rec in self._store.push_tokens.values():
            if (
                rec.tenant_id == tenant_id
                and rec.device_session_id == device_session_id
                and rec.is_active
            ):
                rec.is_active = False
                rec.updated_at = now
                count += 1
        return count

    async def get_preferences(
        self, *, tenant_id: UUID, user_id: UUID
    ) -> FakeNotificationPreference | None:
        return self._store.notification_preferences.get((tenant_id, user_id))

    async def get_or_create_preferences(
        self, *, tenant_id: UUID, user_id: UUID
    ) -> FakeNotificationPreference:
        existing = await self.get_preferences(tenant_id=tenant_id, user_id=user_id)
        if existing is not None:
            return existing
        rec = FakeNotificationPreference(
            id=uuid4(),
            tenant_id=tenant_id,
            user_id=user_id,
        )
        self._store.notification_preferences[(tenant_id, user_id)] = rec
        return rec

    async def update_preferences(
        self,
        record: FakeNotificationPreference,
        updates: dict[str, Any],
    ) -> FakeNotificationPreference:
        for field_name, value in updates.items():
            if field_name in ("id", "tenant_id", "user_id", "created_at"):
                continue
            setattr(record, field_name, value)
        record.updated_at = datetime.now(UTC)
        return record


class FakeOidcTokenExchanger:
    """In-memory stub for upstream OIDC token endpoint exchange."""

    def __init__(self, id_token: str = "fake-oidc-id-token") -> None:
        self.id_token = id_token
        self.calls: list[dict[str, str]] = []

    async def exchange_code(
        self,
        *,
        token_url: str,
        client_id: str,
        code: str,
        redirect_uri: str,
        code_verifier: str,
    ) -> dict[str, Any]:
        self.calls.append(
            {
                "token_url": token_url,
                "client_id": client_id,
                "code": code,
                "redirect_uri": redirect_uri,
                "code_verifier": code_verifier,
            }
        )
        return {"id_token": self.id_token, "access_token": "idp-access-token"}


class FakeOidcIdTokenVerifier:
    """In-memory stub for OIDC ID token verification."""

    def __init__(self, claims: dict[str, Any] | None = None) -> None:
        self.claims = claims or {}

    def verify_id_token(self, id_token: str, *, expected_nonce: str) -> dict[str, Any]:
        return {
            "sub": self.claims.get("sub", "oidc-subject-1"),
            "email": self.claims.get("email", ""),
            "email_verified": self.claims.get("email_verified", True),
            "nonce": expected_nonce,
            "amr": self.claims.get("amr", ["pwd", "mfa"]),
        }


class RecordingScanTaskDispatcher:
    """Inline test dispatcher executing scan ingestion in-request while recording dispatched IDs."""

    def __init__(self) -> None:
        self.dispatched_scan_ids: list[UUID] = []

    async def dispatch_scan_ingestion(
        self,
        scan_id: UUID,
        *,
        raw_bytes: bytes,
        runner: ScanJobRunner,
    ) -> JobDispatchResult:
        self.dispatched_scan_ids.append(scan_id)
        result = await runner(scan_id, raw_bytes)
        return JobDispatchResult(job_id=f"inline-{scan_id}", mode="inline", result=result)


class FakeIdentityRepository:
    """In-memory test double for IdentityRepository exercising the real identity_engine."""

    def __init__(self, store: InMemoryStore) -> None:
        self._store = store

    async def get_tenant_source_priority(
        self, *, tenant_id: UUID
    ) -> tuple[list[str], bool, datetime | None]:
        rec = self._store.tenant_source_priorities.get(tenant_id)
        if rec is None or not rec.source_order:
            return list(DEFAULT_SOURCE_PRIORITY), False, None
        return list(rec.source_order), True, rec.updated_at

    async def get_tenant_source_priority_order(self, *, tenant_id: UUID) -> tuple[str, ...]:
        order, _, _ = await self.get_tenant_source_priority(tenant_id=tenant_id)
        return tuple(order) if order else DEFAULT_SOURCE_PRIORITY

    async def upsert_tenant_source_priority(
        self,
        *,
        tenant_id: UUID,
        source_order: list[str],
        updated_by_user_id: UUID | None,
    ) -> FakeTenantSourcePriorityRecord:
        now = datetime.now(UTC)
        rec = self._store.tenant_source_priorities.get(tenant_id)
        if rec is None:
            rec = FakeTenantSourcePriorityRecord(
                tenant_id=tenant_id,
                source_order=list(source_order),
                updated_by_user_id=updated_by_user_id,
                created_at=now,
                updated_at=now,
            )
            self._store.tenant_source_priorities[tenant_id] = rec
        else:
            rec.source_order = list(source_order)
            rec.updated_by_user_id = updated_by_user_id
            rec.updated_at = now
        return rec

    async def list_active_asset_profiles(
        self,
        *,
        tenant_id: UUID,
    ) -> list[ExistingAssetProfile]:
        active_assets = [
            a
            for a in self._store.assets.values()
            if a.tenant_id == tenant_id and a.deleted_at is None
        ]
        idents_by_asset: dict[UUID, list[tuple[str, str]]] = {}
        sources_by_asset: dict[UUID, set[str]] = {}
        for ident in self._store.asset_identifiers.values():
            if ident.tenant_id == tenant_id:
                idents_by_asset.setdefault(ident.asset_id, []).append((ident.kind, ident.value))
                sources_by_asset.setdefault(ident.asset_id, set()).add(ident.source)

        return [
            ExistingAssetProfile(
                asset_id=a.id,
                name=a.name,
                hostname=a.hostname,
                ip=a.ip,
                identifiers=tuple(idents_by_asset.get(a.id, [])),
                sources=frozenset(sources_by_asset.get(a.id, set())),
            )
            for a in active_assets
        ]

    async def get_active_asset_by_id(
        self,
        *,
        tenant_id: UUID,
        asset_id: UUID,
    ) -> FakeAsset | None:
        asset = self._store.assets.get(asset_id)
        if asset is None or asset.tenant_id != tenant_id or asset.deleted_at is not None:
            return None
        return asset

    async def list_asset_identifiers(
        self,
        *,
        tenant_id: UUID,
        asset_id: UUID,
    ) -> list[FakeAssetIdentifierRecord]:
        return [
            i
            for i in self._store.asset_identifiers.values()
            if i.tenant_id == tenant_id and i.asset_id == asset_id
        ]

    async def create_or_update_match_candidate(
        self,
        *,
        tenant_id: UUID,
        source_asset_id: UUID,
        target_asset_id: UUID,
        match_kind: str,
        match_value: str,
        confidence_tier: Any,
        confidence_score: int,
        reason: str,
        detected_source: str,
    ) -> FakeAssetMatchCandidateRecord:
        tier_str = (
            confidence_tier.value if hasattr(confidence_tier, "value") else str(confidence_tier)
        )
        for existing in self._store.match_candidates.values():
            if (
                existing.tenant_id != tenant_id
                or existing.status != AssetMatchCandidateStatus.PENDING.value
            ):
                continue
            pair = {existing.source_asset_id, existing.target_asset_id}
            if pair == {source_asset_id, target_asset_id}:
                existing.reason = reason
                existing.updated_at = datetime.now(UTC)
                return existing

        row = FakeAssetMatchCandidateRecord(
            id=uuid4(),
            tenant_id=tenant_id,
            source_asset_id=source_asset_id,
            target_asset_id=target_asset_id,
            match_kind=match_kind,
            match_value=match_value,
            confidence_tier=tier_str,
            confidence_score=confidence_score,
            reason=reason,
            detected_source=detected_source,
        )
        self._store.match_candidates[row.id] = row
        return row

    async def list_match_candidates(
        self,
        *,
        tenant_id: UUID,
        allowed_group_ids: set[UUID] | None,
        status_filter: AssetMatchCandidateStatus | None = None,
        limit: int = 50,
    ) -> tuple[
        list[
            tuple[
                FakeAssetMatchCandidateRecord,
                FakeAsset | None,
                list[FakeAssetIdentifierRecord],
                FakeAsset | None,
                list[FakeAssetIdentifierRecord],
            ]
        ],
        int,
        int,
    ]:
        all_cands = [c for c in self._store.match_candidates.values() if c.tenant_id == tenant_id]
        all_cands.sort(key=lambda c: c.created_at, reverse=True)
        scoped: list[
            tuple[
                FakeAssetMatchCandidateRecord,
                FakeAsset | None,
                list[FakeAssetIdentifierRecord],
                FakeAsset | None,
                list[FakeAssetIdentifierRecord],
            ]
        ] = []
        pending_count = 0
        for cand in all_cands:
            src = self._store.assets.get(cand.source_asset_id)
            tgt = self._store.assets.get(cand.target_asset_id)
            if allowed_group_ids is not None:
                if src is not None and src.owner_group_id not in allowed_group_ids:
                    continue
                if tgt is not None and tgt.owner_group_id not in allowed_group_ids:
                    continue
            if cand.status == AssetMatchCandidateStatus.PENDING.value:
                pending_count += 1
            if status_filter is not None and cand.status != status_filter.value:
                continue
            src_idents = await self.list_asset_identifiers(
                tenant_id=tenant_id, asset_id=cand.source_asset_id
            )
            tgt_idents = await self.list_asset_identifiers(
                tenant_id=tenant_id, asset_id=cand.target_asset_id
            )
            scoped.append((cand, src, src_idents, tgt, tgt_idents))
        return scoped[:limit], len(scoped), pending_count

    async def get_match_candidate_by_id(
        self,
        *,
        tenant_id: UUID,
        candidate_id: UUID,
    ) -> FakeAssetMatchCandidateRecord | None:
        cand = self._store.match_candidates.get(candidate_id)
        if cand is None or cand.tenant_id != tenant_id:
            return None
        return cand

    async def save_match_candidate(
        self, candidate: FakeAssetMatchCandidateRecord
    ) -> FakeAssetMatchCandidateRecord:
        candidate.updated_at = datetime.now(UTC)
        self._store.match_candidates[candidate.id] = candidate
        return candidate

    async def _reconcile_finding_in_place(
        self,
        *,
        tenant_id: UUID,
        finding: FakeFinding,
        source_priority: tuple[str, ...],
    ) -> None:
        sources = [
            fs
            for fs in self._store.finding_sources.values()
            if fs.tenant_id == tenant_id and fs.finding_id == finding.id
        ]
        if not sources:
            return
        reconciled = reconcile_finding_sources(
            [
                SourceObservation(
                    source=fs.source,
                    source_finding_id=fs.source_finding_id,
                    state=fs.state,
                    severity=fs.source_severity,
                    first_seen=fs.first_seen,
                    last_seen=fs.last_seen,
                    verified_fix_at=fs.verified_fix_at,
                    source_score=fs.source_score,
                )
                for fs in sources
            ],
            source_priority=source_priority,
            previous_status=finding.status,
        )
        finding.status = reconciled.status
        finding.severity = reconciled.severity
        finding.winning_source = reconciled.winning_source
        finding.scanner = reconciled.winning_source
        finding.seen_sources = list(reconciled.seen_sources)
        finding.has_source_conflict = reconciled.has_source_conflict
        finding.conflict_summary = reconciled.conflict_summary
        finding.first_seen_at = reconciled.first_seen_at
        finding.last_seen_at = reconciled.last_seen_at
        finding.reopened_count += reconciled.reopened_increment
        finding.updated_at = datetime.now(UTC)

    async def merge_assets(
        self,
        *,
        tenant_id: UUID,
        source_asset_ids: list[UUID],
        target_asset_id: UUID,
        actor_user_id: UUID | None,
        reason: str | None,
        source_priority: Any = None,
    ) -> dict[str, Any]:
        target = self._store.assets[target_asset_id]
        priority = (
            tuple(source_priority)
            if source_priority
            else await self.get_tenant_source_priority_order(tenant_id=tenant_id)
        )
        now = datetime.now(UTC)
        identifiers_moved = 0
        finding_sources_relinked = 0
        findings_consolidated = 0
        moved_idents_log: list[dict[str, Any]] = []
        moved_sources_log: list[dict[str, Any]] = []
        affected_findings: dict[UUID, FakeFinding] = {}
        merged_assets: list[FakeAsset] = []

        for src_id in source_asset_ids:
            if src_id == target_asset_id:
                continue
            src_asset = self._store.assets[src_id]
            merged_assets.append(src_asset)
            if src_asset.hostname and not target.hostname:
                target.hostname = src_asset.hostname
            if src_asset.ip and not target.ip:
                target.ip = src_asset.ip
            merged_tags = dict(src_asset.tags or {})
            merged_tags.update(target.tags or {})
            target.tags = merged_tags

            for ident in list(self._store.asset_identifiers.values()):
                if ident.tenant_id == tenant_id and ident.asset_id == src_id:
                    ident.asset_id = target_asset_id
                    ident.updated_at = now
                    identifiers_moved += 1
                    moved_idents_log.append(
                        {
                            "id": str(ident.id),
                            "kind": ident.kind,
                            "value": ident.value,
                            "source": ident.source,
                        }
                    )

            src_findings = [
                f
                for f in list(self._store.findings.values())
                if f.tenant_id == tenant_id and f.asset_id == src_id
            ]
            for src_finding in src_findings:
                tgt_finding = next(
                    (
                        f
                        for f in self._store.findings.values()
                        if f.tenant_id == tenant_id
                        and f.asset_id == target_asset_id
                        and f.vulnerability_id == src_finding.vulnerability_id
                    ),
                    None,
                )
                if tgt_finding is None:
                    src_finding.asset_id = target_asset_id
                    src_finding.updated_at = now
                    affected_findings[src_finding.id] = src_finding
                else:
                    findings_consolidated += 1
                    for fs in list(self._store.finding_sources.values()):
                        if fs.tenant_id == tenant_id and fs.finding_id == src_finding.id:
                            fs.finding_id = tgt_finding.id
                            fs.updated_at = now
                            finding_sources_relinked += 1
                            moved_sources_log.append(
                                {
                                    "id": str(fs.id),
                                    "source": fs.source,
                                    "source_finding_id": fs.source_finding_id,
                                }
                            )
                    del self._store.findings[src_finding.id]
                    affected_findings[tgt_finding.id] = tgt_finding

            src_asset.deleted_at = now
            src_asset.merged_into_asset_id = target_asset_id
            src_asset.updated_at = now

            for cand in self._store.match_candidates.values():
                if (
                    cand.tenant_id == tenant_id
                    and cand.status == AssetMatchCandidateStatus.PENDING.value
                ) and src_id in (cand.source_asset_id, cand.target_asset_id):
                    cand.status = AssetMatchCandidateStatus.MERGED.value
                    cand.resolved_by_user_id = actor_user_id
                    cand.resolved_at = now
                    cand.updated_at = now

        conflicts_detected = 0
        for f in affected_findings.values():
            await self._reconcile_finding_in_place(
                tenant_id=tenant_id, finding=f, source_priority=priority
            )
            if f.has_source_conflict:
                conflicts_detected += 1

        target.updated_at = now
        event = FakeAssetMergeEventRecord(
            id=uuid4(),
            tenant_id=tenant_id,
            action="merge",
            primary_asset_id=target_asset_id,
            secondary_asset_id=source_asset_ids[0],
            moved_identifiers=moved_idents_log,
            moved_finding_sources=moved_sources_log,
            actor_user_id=actor_user_id,
            reason=reason,
            created_at=now,
        )
        self._store.merge_events[event.id] = event
        return {
            "event": event,
            "target_asset": target,
            "merged_assets": merged_assets,
            "identifiers_moved": identifiers_moved,
            "finding_sources_relinked": finding_sources_relinked,
            "findings_consolidated": findings_consolidated,
            "conflicts_detected": conflicts_detected,
            "merged_at": now,
        }

    async def split_asset(
        self,
        *,
        tenant_id: UUID,
        original_asset_id: UUID,
        new_asset_name: str,
        identifier_ids: list[UUID],
        sources_to_move: list[str],
        hostname: str | None,
        ip: str | None,
        actor_user_id: UUID | None,
        reason: str | None,
        source_priority: Any = None,
    ) -> dict[str, Any]:
        orig = self._store.assets[original_asset_id]
        priority = (
            tuple(source_priority)
            if source_priority
            else await self.get_tenant_source_priority_order(tenant_id=tenant_id)
        )
        now = datetime.now(UTC)

        new_asset = FakeAsset(
            id=uuid4(),
            tenant_id=tenant_id,
            owner_group_id=orig.owner_group_id,
            name=new_asset_name.strip()[:160],
            type=orig.type,
            hostname=hostname,
            ip=ip,
            environment=orig.environment,
            criticality=orig.criticality,
            internet_exposed=orig.internet_exposed,
            tags=dict(orig.tags or {}),
            created_at=now,
            updated_at=now,
        )
        self._store.assets[new_asset.id] = new_asset

        id_set = set(identifier_ids)
        src_set = {s.strip().lower() for s in sources_to_move if s.strip()}
        moved_idents_log: list[dict[str, Any]] = []
        identifiers_moved = 0
        for ident in self._store.asset_identifiers.values():
            if ident.tenant_id == tenant_id and ident.asset_id == original_asset_id:
                if ident.id in id_set or ident.source.lower() in src_set:
                    ident.asset_id = new_asset.id
                    ident.updated_at = now
                    identifiers_moved += 1
                    moved_idents_log.append(
                        {
                            "id": str(ident.id),
                            "kind": ident.kind,
                            "value": ident.value,
                            "source": ident.source,
                        }
                    )
                    if ident.kind in ("fqdn", "hostname") and not new_asset.hostname:
                        new_asset.hostname = ident.value
                    if ident.kind == "ip" and not new_asset.ip:
                        new_asset.ip = ident.value

        moved_sources_log: list[dict[str, Any]] = []
        finding_sources_moved = 0
        findings_recalculated = 0
        orig_findings = [
            f
            for f in list(self._store.findings.values())
            if f.tenant_id == tenant_id and f.asset_id == original_asset_id
        ]
        for orig_finding in orig_findings:
            matching_fs = [
                fs
                for fs in self._store.finding_sources.values()
                if fs.tenant_id == tenant_id
                and fs.finding_id == orig_finding.id
                and fs.source.lower() in src_set
            ]
            if not matching_fs:
                continue

            new_finding = FakeFinding(
                id=uuid4(),
                tenant_id=tenant_id,
                asset_id=new_asset.id,
                vulnerability_id=orig_finding.vulnerability_id,
                scanner=matching_fs[0].source,
                winning_source=matching_fs[0].source,
                seen_sources=[fs.source for fs in matching_fs],
                status=FindingStatus.OPEN.value,
                severity=matching_fs[0].source_severity,
                port=orig_finding.port,
                protocol=orig_finding.protocol,
                location=orig_finding.location,
                evidence=orig_finding.evidence,
                first_seen_at=orig_finding.first_seen_at,
                last_seen_at=orig_finding.last_seen_at,
            )
            self._store.findings[new_finding.id] = new_finding
            for fs in matching_fs:
                fs.finding_id = new_finding.id
                fs.source_asset_id = new_asset.id
                fs.updated_at = now
                finding_sources_moved += 1
                moved_sources_log.append(
                    {
                        "id": str(fs.id),
                        "source": fs.source,
                        "source_finding_id": fs.source_finding_id,
                    }
                )
            await self._reconcile_finding_in_place(
                tenant_id=tenant_id, finding=new_finding, source_priority=priority
            )
            findings_recalculated += 1

            remaining = [
                fs
                for fs in self._store.finding_sources.values()
                if fs.tenant_id == tenant_id and fs.finding_id == orig_finding.id
            ]
            if not remaining:
                del self._store.findings[orig_finding.id]
            else:
                await self._reconcile_finding_in_place(
                    tenant_id=tenant_id, finding=orig_finding, source_priority=priority
                )
                findings_recalculated += 1

        event = FakeAssetMergeEventRecord(
            id=uuid4(),
            tenant_id=tenant_id,
            action="split",
            primary_asset_id=original_asset_id,
            secondary_asset_id=new_asset.id,
            moved_identifiers=moved_idents_log,
            moved_finding_sources=moved_sources_log,
            actor_user_id=actor_user_id,
            reason=reason,
            created_at=now,
        )
        self._store.merge_events[event.id] = event
        return {
            "event": event,
            "original_asset": orig,
            "new_asset": new_asset,
            "identifiers_moved": identifiers_moved,
            "finding_sources_moved": finding_sources_moved,
            "findings_recalculated": findings_recalculated,
            "split_at": now,
        }

    async def reconcile_all_tenant_findings(
        self,
        *,
        tenant_id: UUID,
        source_priority: tuple[str, ...],
    ) -> int:
        count = 0
        for finding in self._store.findings.values():
            if finding.tenant_id == tenant_id:
                await self._reconcile_finding_in_place(
                    tenant_id=tenant_id, finding=finding, source_priority=source_priority
                )
                count += 1
        return count

    async def list_deduplicated_findings(
        self,
        *,
        tenant_id: UUID,
        allowed_group_ids: set[UUID] | None,
        asset_id: UUID | None = None,
        source_filter: str | None = None,
        only_conflicts: bool = False,
        status_filter: FindingStatus | None = None,
        limit: int = 100,
    ) -> tuple[
        list[tuple[FakeFinding, FakeAsset, FakeVulnerability, list[FakeFindingSourceRecord]]],
        int,
        int,
        int,
    ]:
        rows: list[
            tuple[FakeFinding, FakeAsset, FakeVulnerability, list[FakeFindingSourceRecord]]
        ] = []
        conflict_count = 0
        multi_source_count = 0
        for finding in sorted(
            self._store.findings.values(), key=lambda f: f.last_seen_at, reverse=True
        ):
            if finding.tenant_id != tenant_id:
                continue
            asset = self._store.assets.get(finding.asset_id)
            vuln = self._store.vulnerabilities.get(finding.vulnerability_id)
            if asset is None or asset.deleted_at is not None or vuln is None:
                continue
            if allowed_group_ids is not None and asset.owner_group_id not in allowed_group_ids:
                continue
            if asset_id is not None and finding.asset_id != asset_id:
                continue
            if status_filter is not None and finding.status != status_filter.value:
                continue
            sources = [
                fs
                for fs in self._store.finding_sources.values()
                if fs.tenant_id == tenant_id and fs.finding_id == finding.id
            ]
            seen = list(finding.seen_sources or [fs.source for fs in sources] or [finding.scanner])
            if source_filter and source_filter.lower() not in [s.lower() for s in seen]:
                continue
            if finding.has_source_conflict:
                conflict_count += 1
            if len(set(seen)) > 1:
                multi_source_count += 1
            if only_conflicts and not finding.has_source_conflict:
                continue
            rows.append((finding, asset, vuln, sources))
        return rows[:limit], len(rows), conflict_count, multi_source_count

    async def get_deduplicated_finding(
        self,
        *,
        tenant_id: UUID,
        finding_id: UUID,
    ) -> tuple[FakeFinding, FakeAsset, FakeVulnerability, list[FakeFindingSourceRecord]] | None:
        finding = self._store.findings.get(finding_id)
        if finding is None or finding.tenant_id != tenant_id:
            return None
        asset = self._store.assets.get(finding.asset_id)
        vuln = self._store.vulnerabilities.get(finding.vulnerability_id)
        if asset is None or vuln is None:
            return None
        sources = [
            fs
            for fs in self._store.finding_sources.values()
            if fs.tenant_id == tenant_id and fs.finding_id == finding.id
        ]
        return finding, asset, vuln, sources

    async def list_merge_events(
        self,
        *,
        tenant_id: UUID,
        limit: int = 50,
    ) -> list[FakeAssetMergeEventRecord]:
        events = [e for e in self._store.merge_events.values() if e.tenant_id == tenant_id]
        events.sort(key=lambda e: e.created_at, reverse=True)
        return events[:limit]


@dataclass
class FakeEnrichmentSyncStateRecord:
    feed_name: str
    status: str = EnrichmentSyncStatus.IDLE.value
    last_sync_at: datetime | None = None
    last_success_at: datetime | None = None
    cursor: dict[str, Any] | None = None
    items_synced: int = 0
    findings_recomputed: int = 0
    consecutive_failures: int = 0
    next_retry_at: datetime | None = None
    last_error: str | None = None
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = field(default_factory=lambda: datetime.now(UTC))


@dataclass
class FakeTenantRiskScoringConfigRecord:
    id: UUID
    tenant_id: UUID
    cvss_weight: float = 25.0
    epss_weight: float = 20.0
    kev_weight: float = 15.0
    vendor_score_weight: float = 15.0
    asset_criticality_weight: float = 15.0
    internet_exposure_weight: float = 10.0
    sla_critical_days: int = 7
    sla_high_days: int = 14
    sla_medium_days: int = 30
    sla_low_days: int = 90
    kev_sla_override: bool = True
    updated_by_user_id: UUID | None = None
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = field(default_factory=lambda: datetime.now(UTC))


class FakeEnrichmentRepository:
    def __init__(
        self,
        store: InMemoryStore,
        *,
        acquired_locks_tracker: set[int] | None = None,
    ) -> None:
        self._store = store
        self._acquired_locks_tracker = acquired_locks_tracker

    async def try_acquire_enrichment_lock(self, feed_name: str) -> bool:
        key = enrichment_advisory_lock_key(feed_name)
        if key in self._store.held_advisory_locks:
            return False
        self._store.held_advisory_locks.add(key)
        if self._acquired_locks_tracker is not None:
            self._acquired_locks_tracker.add(key)
        return True

    async def get_or_create_sync_state(self, feed_name: str) -> FakeEnrichmentSyncStateRecord:
        existing = self._store.enrichment_sync_states.get(feed_name)
        if existing is not None:
            return existing
        created = FakeEnrichmentSyncStateRecord(feed_name=feed_name)
        self._store.enrichment_sync_states[feed_name] = created
        return created

    async def list_sync_states(self) -> list[FakeEnrichmentSyncStateRecord]:
        ordered: list[FakeEnrichmentSyncStateRecord] = []
        for feed in (EnrichmentFeed.NVD, EnrichmentFeed.CISA_KEV, EnrichmentFeed.EPSS):
            row = self._store.enrichment_sync_states.get(feed.value)
            if row is None:
                row = FakeEnrichmentSyncStateRecord(feed_name=feed.value)
            ordered.append(row)
        return ordered

    async def save_sync_state(
        self, state: FakeEnrichmentSyncStateRecord
    ) -> FakeEnrichmentSyncStateRecord:
        state.updated_at = datetime.now(UTC)
        self._store.enrichment_sync_states[state.feed_name] = state
        return state

    async def get_tenant_scoring_config(
        self, *, tenant_id: UUID
    ) -> FakeTenantRiskScoringConfigRecord | None:
        return self._store.tenant_risk_scoring_configs.get(tenant_id)

    async def upsert_tenant_scoring_config(
        self,
        *,
        tenant_id: UUID,
        cvss_weight: float,
        epss_weight: float,
        kev_weight: float,
        vendor_score_weight: float,
        asset_criticality_weight: float,
        internet_exposure_weight: float,
        sla_critical_days: int,
        sla_high_days: int,
        sla_medium_days: int,
        sla_low_days: int,
        kev_sla_override: bool,
        updated_by_user_id: UUID | None,
    ) -> FakeTenantRiskScoringConfigRecord:
        existing = self._store.tenant_risk_scoring_configs.get(tenant_id)
        now = datetime.now(UTC)
        if existing is None:
            existing = FakeTenantRiskScoringConfigRecord(
                id=uuid4(),
                tenant_id=tenant_id,
                cvss_weight=cvss_weight,
                epss_weight=epss_weight,
                kev_weight=kev_weight,
                vendor_score_weight=vendor_score_weight,
                asset_criticality_weight=asset_criticality_weight,
                internet_exposure_weight=internet_exposure_weight,
                sla_critical_days=sla_critical_days,
                sla_high_days=sla_high_days,
                sla_medium_days=sla_medium_days,
                sla_low_days=sla_low_days,
                kev_sla_override=kev_sla_override,
                updated_by_user_id=updated_by_user_id,
                created_at=now,
                updated_at=now,
            )
            self._store.tenant_risk_scoring_configs[tenant_id] = existing
        else:
            existing.cvss_weight = cvss_weight
            existing.epss_weight = epss_weight
            existing.kev_weight = kev_weight
            existing.vendor_score_weight = vendor_score_weight
            existing.asset_criticality_weight = asset_criticality_weight
            existing.internet_exposure_weight = internet_exposure_weight
            existing.sla_critical_days = sla_critical_days
            existing.sla_high_days = sla_high_days
            existing.sla_medium_days = sla_medium_days
            existing.sla_low_days = sla_low_days
            existing.kev_sla_override = kev_sla_override
            existing.updated_by_user_id = updated_by_user_id
            existing.updated_at = now
        return existing

    async def list_distinct_cve_ids(
        self,
        *,
        tenant_id: UUID | None = None,
        limit: int = 500,
    ) -> list[str]:
        vulns = [
            v
            for v in self._store.vulnerabilities.values()
            if tenant_id is None or v.tenant_id == tenant_id
        ]
        vulns.sort(
            key=lambda v: (
                v.enriched_at is not None,
                v.enriched_at or datetime.min.replace(tzinfo=UTC),
            )
        )
        seen: list[str] = []
        seen_set: set[str] = set()
        for vuln in vulns:
            canonical = extract_canonical_cve(cve_id=vuln.cve_id, external_id_hint=vuln.external_id)
            if canonical and canonical not in seen_set:
                seen_set.add(canonical)
                seen.append(canonical)
                if len(seen) >= limit:
                    break
        return seen

    def _find_vulns_by_cves(
        self,
        *,
        cve_ids: list[str],
        tenant_id: UUID | None = None,
    ) -> list[FakeVulnerability]:
        targets = {c.strip().upper() for c in cve_ids if c and c.strip()}
        matched: list[FakeVulnerability] = []
        for vuln in self._store.vulnerabilities.values():
            if tenant_id is not None and vuln.tenant_id != tenant_id:
                continue
            canonical = extract_canonical_cve(cve_id=vuln.cve_id, external_id_hint=vuln.external_id)
            if (canonical and canonical.upper() in targets) or (
                vuln.external_id.strip().upper() in targets
            ):
                matched.append(vuln)
        return matched

    async def apply_nvd_records(
        self,
        records: Any,
        *,
        tenant_id: UUID | None = None,
        now: datetime | None = None,
    ) -> dict[UUID, set[UUID]]:
        if not records:
            return {}
        by_cve = {r.cve_id.upper(): r for r in records}
        vulns = self._find_vulns_by_cves(cve_ids=list(by_cve.keys()), tenant_id=tenant_id)
        ts = now or datetime.now(UTC)
        affected: dict[UUID, set[UUID]] = {}
        for vuln in vulns:
            canonical = extract_canonical_cve(cve_id=vuln.cve_id, external_id_hint=vuln.external_id)
            if not canonical or canonical not in by_cve:
                continue
            rec = by_cve[canonical]
            vuln.cve_id = canonical
            if rec.title and (not vuln.title or vuln.title.upper() == canonical):
                vuln.title = rec.title[:300]
            if rec.description:
                vuln.description = rec.description
            if rec.cvss_score is not None:
                vuln.cvss_score = rec.cvss_score
            if rec.cvss_vector:
                vuln.cvss_vector = rec.cvss_vector[:128]
            if rec.cwe:
                vuln.cwe = rec.cwe[:64]
                vuln.cwe_id = rec.cwe[:32]
            if rec.references:
                vuln.references = list(
                    dict.fromkeys(
                        [*(vuln.references or []), *sanitize_reference_urls(rec.references)]
                    )
                )
            if rec.published_at is not None:
                vuln.nvd_published_at = rec.published_at
            if rec.last_modified_at is not None:
                vuln.nvd_last_modified_at = rec.last_modified_at
            vuln.enriched_at = ts
            vuln.updated_at = ts
            affected.setdefault(vuln.tenant_id, set()).add(vuln.id)
        return affected

    async def apply_kev_entries(
        self,
        entries: Any,
        *,
        tenant_id: UUID | None = None,
        now: datetime | None = None,
    ) -> dict[UUID, set[UUID]]:
        if not entries:
            return {}
        by_cve = {e.cve_id.upper(): e for e in entries}
        vulns = self._find_vulns_by_cves(cve_ids=list(by_cve.keys()), tenant_id=tenant_id)
        ts = now or datetime.now(UTC)
        affected: dict[UUID, set[UUID]] = {}
        for vuln in vulns:
            canonical = extract_canonical_cve(cve_id=vuln.cve_id, external_id_hint=vuln.external_id)
            if not canonical or canonical not in by_cve:
                continue
            entry = by_cve[canonical]
            vuln.cve_id = canonical
            vuln.is_kev = True
            vuln.kev_due_date = entry.due_date
            vuln.kev_date_added = entry.date_added
            vuln.kev_ransomware_use = entry.known_ransomware_use
            if entry.cwe and not vuln.cwe:
                vuln.cwe = entry.cwe[:64]
                vuln.cwe_id = entry.cwe[:32]
            if entry.required_action and not vuln.remediation:
                vuln.remediation = entry.required_action
            if entry.short_description and not vuln.description:
                vuln.description = entry.short_description
            vuln.enriched_at = ts
            vuln.updated_at = ts
            affected.setdefault(vuln.tenant_id, set()).add(vuln.id)
        return affected

    async def apply_epss_entries(
        self,
        entries: Any,
        *,
        tenant_id: UUID | None = None,
        now: datetime | None = None,
    ) -> dict[UUID, set[UUID]]:
        if not entries:
            return {}
        by_cve = {e.cve_id.upper(): e for e in entries}
        vulns = self._find_vulns_by_cves(cve_ids=list(by_cve.keys()), tenant_id=tenant_id)
        ts = now or datetime.now(UTC)
        affected: dict[UUID, set[UUID]] = {}
        for vuln in vulns:
            canonical = extract_canonical_cve(cve_id=vuln.cve_id, external_id_hint=vuln.external_id)
            if not canonical or canonical not in by_cve:
                continue
            entry = by_cve[canonical]
            vuln.cve_id = canonical
            vuln.epss_score = entry.epss_score
            vuln.epss_percentile = entry.epss_percentile
            vuln.enriched_at = ts
            vuln.updated_at = ts
            affected.setdefault(vuln.tenant_id, set()).add(vuln.id)
        return affected

    async def recompute_findings_risk(
        self,
        *,
        tenant_id: UUID,
        asset_id: UUID | None = None,
        vulnerability_ids: Any = None,
        finding_ids: Any = None,
        now: datetime | None = None,
    ) -> int:
        config = await self.get_tenant_scoring_config(tenant_id=tenant_id)
        weights, sla_policy = weights_and_sla_from_config(config)  # type: ignore[arg-type]
        vuln_id_set = set(vulnerability_ids) if vulnerability_ids is not None else None
        finding_id_set = set(finding_ids) if finding_ids is not None else None
        if vuln_id_set is not None and not vuln_id_set:
            return 0
        if finding_id_set is not None and not finding_id_set:
            return 0

        severity_sla_policy = self._store.tenant_sla_policies.get(tenant_id)
        sev_policy = (
            SeveritySlaPolicy(
                critical_days=int(severity_sla_policy.critical_days),
                high_days=int(severity_sla_policy.high_days),
                medium_days=int(severity_sla_policy.medium_days),
                low_days=int(severity_sla_policy.low_days),
                info_days=int(severity_sla_policy.info_days),
                approaching_threshold_hours=int(severity_sla_policy.approaching_threshold_hours),
                kev_sla_override=bool(severity_sla_policy.kev_sla_override),
            )
            if severity_sla_policy is not None
            else None
        )

        ts = now or datetime.now(UTC)
        recomputed = 0
        for finding in self._store.findings.values():
            if finding.tenant_id != tenant_id:
                continue
            if asset_id is not None and finding.asset_id != asset_id:
                continue
            if vuln_id_set is not None and finding.vulnerability_id not in vuln_id_set:
                continue
            if finding_id_set is not None and finding.id not in finding_id_set:
                continue
            asset = self._store.assets.get(finding.asset_id)
            vuln = self._store.vulnerabilities.get(finding.vulnerability_id)
            if asset is None or asset.deleted_at is not None or vuln is None:
                continue
            fs_rows = [
                fs
                for fs in self._store.finding_sources.values()
                if fs.tenant_id == tenant_id and fs.finding_id == finding.id
            ]
            vendor_scores = extract_vendor_scores(
                references=vuln.references or (),
                finding_sources=fs_rows,
            )
            result = compute_finding_risk_score(
                RiskScoreInputs(
                    cvss_score=vuln.cvss_score,
                    epss_score=vuln.epss_score,
                    epss_percentile=vuln.epss_percentile,
                    is_kev=bool(vuln.is_kev),
                    kev_due_date=vuln.kev_due_date,
                    vendor_scores=vendor_scores,
                    asset_criticality=int(asset.criticality),
                    internet_exposed=bool(asset.internet_exposed),
                ),
                weights=weights,
            )
            if sev_policy is not None:
                sla_due = compute_severity_sla_due(
                    severity=finding.severity,
                    first_seen_at=finding.first_seen_at,
                    status=finding.status,
                    policy=sev_policy,
                    is_kev=bool(vuln.is_kev),
                    kev_due_date=vuln.kev_due_date,
                )
            else:
                sla_due = compute_sla_due(
                    risk_score=result.score,
                    first_seen_at=finding.first_seen_at,
                    status=finding.status,
                    is_kev=bool(vuln.is_kev),
                    kev_due_date=vuln.kev_due_date,
                    sla_policy=sla_policy,
                )
            finding.risk_score = result.score
            finding.risk_breakdown = result.to_dict()
            finding.sla_due = sla_due
            finding.risk_scored_at = ts
            finding.updated_at = ts
            recomputed += 1
        return recomputed

    async def list_tenant_vulnerabilities(
        self,
        *,
        tenant_id: UUID,
        allowed_group_ids: set[UUID] | None,
        search: str | None = None,
        is_kev: bool | None = None,
        min_epss: float | None = None,
        severity: str | None = None,
        limit: int = 100,
    ) -> tuple[list[tuple[FakeVulnerability, list[tuple[FakeFinding, FakeAsset]]]], int, int]:
        if allowed_group_ids is not None and not allowed_group_ids:
            return [], 0, 0
        term = search.strip().lower() if search and search.strip() else None
        vulns: list[FakeVulnerability] = []
        for vuln in self._store.vulnerabilities.values():
            if vuln.tenant_id != tenant_id:
                continue
            if is_kev is not None and bool(vuln.is_kev) != is_kev:
                continue
            if min_epss is not None and (vuln.epss_score is None or vuln.epss_score < min_epss):
                continue
            if severity is not None and vuln.severity != severity:
                continue
            if term:
                haystack = " ".join(
                    filter(
                        None,
                        [vuln.external_id, vuln.cve_id, vuln.title, vuln.cwe],
                    )
                ).lower()
                if term not in haystack:
                    continue
            vulns.append(vuln)

        paired: list[tuple[FakeVulnerability, list[tuple[FakeFinding, FakeAsset]]]] = []
        kev_count = 0
        for vuln in vulns:
            f_list: list[tuple[FakeFinding, FakeAsset]] = []
            for f in self._store.findings.values():
                if f.tenant_id != tenant_id or f.vulnerability_id != vuln.id:
                    continue
                asset = self._store.assets.get(f.asset_id)
                if asset is None or asset.deleted_at is not None:
                    continue
                if allowed_group_ids is not None and asset.owner_group_id not in allowed_group_ids:
                    continue
                f_list.append((f, asset))
            if allowed_group_ids is not None and not f_list:
                continue
            if vuln.is_kev:
                kev_count += 1
            paired.append((vuln, f_list))

        paired.sort(
            key=lambda item: (
                max((f.risk_score for f, _ in item[1]), default=0.0),
                1 if item[0].is_kev else 0,
                item[0].cvss_score or 0.0,
            ),
            reverse=True,
        )
        return paired[:limit], len(paired), kev_count

    async def get_vulnerability_detail(
        self,
        *,
        tenant_id: UUID,
        vulnerability_id: UUID,
        allowed_group_ids: set[UUID] | None,
    ) -> (
        tuple[FakeVulnerability, list[tuple[FakeFinding, FakeAsset, list[FakeFindingSourceRecord]]]]
        | None
    ):
        vuln = self._store.vulnerabilities.get(vulnerability_id)
        if vuln is None or vuln.tenant_id != tenant_id:
            return None
        detailed: list[tuple[FakeFinding, FakeAsset, list[FakeFindingSourceRecord]]] = []
        if allowed_group_ids is None or allowed_group_ids:
            for f in self._store.findings.values():
                if f.tenant_id != tenant_id or f.vulnerability_id != vuln.id:
                    continue
                asset = self._store.assets.get(f.asset_id)
                if asset is None or asset.deleted_at is not None:
                    continue
                if allowed_group_ids is not None and asset.owner_group_id not in allowed_group_ids:
                    continue
                fs_rows = [
                    fs
                    for fs in self._store.finding_sources.values()
                    if fs.tenant_id == tenant_id and fs.finding_id == f.id
                ]
                detailed.append((f, asset, fs_rows))
        detailed.sort(key=lambda item: (item[0].risk_score, item[0].last_seen_at), reverse=True)
        return vuln, detailed


class _RecordingSlackResponse:
    def __init__(self, status_code: int = 200) -> None:
        self.status_code = status_code
        self.text = "ok"


class _RecordingSlackHttpClient:
    def __init__(self, store: InMemoryStore) -> None:
        self._store = store

    async def post(
        self, url: str, *, json: dict[str, Any], timeout: float = 8.0
    ) -> _RecordingSlackResponse:
        self._store.sent_slack_webhooks.append({"url": url, "json": json})
        return _RecordingSlackResponse(200)


def make_recording_dispatcher(store: InMemoryStore, settings: Settings) -> NotificationDispatcher:
    async def _email_sender(to_email: str, subject: str, body: str) -> None:
        store.sent_emails.append({"to_email": to_email, "subject": subject, "body": body})

    return NotificationDispatcher(
        settings=settings,
        http_client=_RecordingSlackHttpClient(store),
        email_sender=_email_sender,
    )


class FakeFindingRepository:
    """In-memory tenant-scoped FindingRepository mirroring FindingRepository."""

    def __init__(self, store: InMemoryStore) -> None:
        self._store = store

    async def get_tenant_user(self, *, tenant_id: UUID, user_id: UUID) -> FakeUser | None:
        user = self._store.users.get(user_id)
        if user is None or user.tenant_id != tenant_id or not user.is_active:
            return None
        return user

    async def get_tenant_group(self, *, tenant_id: UUID, group_id: UUID) -> FakeGroup | None:
        grp = self._store.groups.get(group_id)
        if grp is None or grp.tenant_id != tenant_id:
            return None
        return grp

    async def list_group_member_users(self, *, tenant_id: UUID, group_id: UUID) -> list[FakeUser]:
        return [
            u
            for u in self._store.users.values()
            if u.tenant_id == tenant_id and u.is_active and group_id in u.group_ids
        ]

    async def list_tenant_admin_users(self, *, tenant_id: UUID) -> list[FakeUser]:
        return [
            u
            for u in self._store.users.values()
            if u.tenant_id == tenant_id
            and u.is_active
            and u.role_name in ("tenant_admin", "platform_admin", "admin")
        ]

    async def list_findings(
        self,
        *,
        tenant_id: UUID,
        allowed_group_ids: set[UUID] | None,
        statuses: Any = None,
        severities: Any = None,
        asset_id: UUID | None = None,
        assigned_to_user_id: UUID | None = None,
        assigned_to_group_id: UUID | None = None,
        unassigned_only: bool = False,
        scanner: str | None = None,
        is_kev: bool | None = None,
        overdue_only: bool = False,
        search: str | None = None,
        limit: int = 100,
        offset: int = 0,
        now: datetime | None = None,
    ) -> tuple[list[dict[str, Any]], int, dict[str, int]]:
        if allowed_group_ids is not None and not allowed_group_ids:
            return [], 0, {}
        ts = now or datetime.now(UTC)
        status_set = {s.strip().lower() for s in statuses if s and s.strip()} if statuses else None
        sev_set = {s.strip().lower() for s in severities if s and s.strip()} if severities else None
        term = search.strip().lower() if search and search.strip() else None

        rows: list[tuple[FakeFinding, FakeAsset, FakeVulnerability]] = []
        for f in self._store.findings.values():
            if f.tenant_id != tenant_id:
                continue
            asset = self._store.assets.get(f.asset_id)
            vuln = self._store.vulnerabilities.get(f.vulnerability_id)
            if asset is None or asset.deleted_at is not None or vuln is None:
                continue
            if allowed_group_ids is not None and asset.owner_group_id not in allowed_group_ids:
                if f.assigned_to_group_id not in allowed_group_ids:
                    continue
            if status_set and f.status not in status_set:
                continue
            if sev_set and f.severity not in sev_set:
                continue
            if asset_id is not None and f.asset_id != asset_id:
                continue
            if assigned_to_user_id is not None and f.assigned_to_user_id != assigned_to_user_id:
                continue
            if assigned_to_group_id is not None and f.assigned_to_group_id != assigned_to_group_id:
                continue
            if unassigned_only and (
                f.assigned_to_user_id is not None or f.assigned_to_group_id is not None
            ):
                continue
            if scanner and scanner.strip() and scanner.strip().lower() not in f.scanner.lower():
                continue
            if is_kev is not None and bool(vuln.is_kev) != is_kev:
                continue
            if overdue_only and (
                f.sla_due is None or f.sla_due > ts or f.status in CLOSED_SLA_STATUSES
            ):
                continue
            if term:
                hay = " ".join(
                    filter(
                        None, [vuln.title, vuln.external_id, vuln.cve_id, asset.name, f.location]
                    )
                ).lower()
                if term not in hay:
                    continue
            rows.append((f, asset, vuln))

        rows.sort(
            key=lambda item: (float(item[0].risk_score or 0.0), item[0].last_seen_at), reverse=True
        )
        total = len(rows)
        by_status: dict[str, int] = {}
        for f, _a, _v in rows:
            by_status[f.status] = by_status.get(f.status, 0) + 1

        sliced = rows[offset : offset + limit]
        items: list[dict[str, Any]] = []
        for f, asset, vuln in sliced:
            u = self._store.users.get(f.assigned_to_user_id) if f.assigned_to_user_id else None
            g = self._store.groups.get(f.assigned_to_group_id) if f.assigned_to_group_id else None
            items.append(
                {
                    "finding": f,
                    "asset": asset,
                    "vulnerability": vuln,
                    "assigned_to_email": u.email if u else None,
                    "assigned_to_group_name": g.name if g else None,
                    "comments_count": sum(
                        1
                        for c in self._store.finding_comments.values()
                        if c.tenant_id == tenant_id and c.finding_id == f.id
                    ),
                    "attachments_count": sum(
                        1
                        for a in self._store.finding_attachments.values()
                        if a.tenant_id == tenant_id and a.finding_id == f.id
                    ),
                    "pending_exceptions_count": sum(
                        1
                        for e in self._store.finding_exceptions.values()
                        if e.tenant_id == tenant_id
                        and e.finding_id == f.id
                        and e.status == ExceptionStatus.PENDING.value
                    ),
                }
            )
        return items, total, by_status

    async def get_finding_bundle(
        self,
        *,
        tenant_id: UUID,
        finding_id: UUID,
    ) -> dict[str, Any] | None:
        f = self._store.findings.get(finding_id)
        if f is None or f.tenant_id != tenant_id:
            return None
        asset = self._store.assets.get(f.asset_id)
        vuln = self._store.vulnerabilities.get(f.vulnerability_id)
        if asset is None or asset.deleted_at is not None or vuln is None:
            return None
        u = self._store.users.get(f.assigned_to_user_id) if f.assigned_to_user_id else None
        g = self._store.groups.get(f.assigned_to_group_id) if f.assigned_to_group_id else None
        sources = sorted(
            (
                s
                for s in self._store.finding_sources.values()
                if s.tenant_id == tenant_id and s.finding_id == f.id
            ),
            key=lambda s: s.last_seen,
            reverse=True,
        )
        return {
            "finding": f,
            "asset": asset,
            "vulnerability": vuln,
            "assigned_to_email": u.email if u else None,
            "assigned_to_group_name": g.name if g else None,
            "sources": sources,
            "comments": await self.list_comments(tenant_id=tenant_id, finding_id=f.id),
            "attachments": await self.list_attachments(tenant_id=tenant_id, finding_id=f.id),
            "exceptions": await self.list_exceptions(tenant_id=tenant_id, finding_id=f.id),
            "activities": await self.list_activities(tenant_id=tenant_id, finding_id=f.id),
            "verifications": await self.list_verifications_for_finding(
                tenant_id=tenant_id, finding_id=f.id
            ),
        }

    async def list_verifications_for_finding(
        self, *, tenant_id: UUID, finding_id: UUID
    ) -> list[FindingVerification]:
        rows = [
            v
            for v in self._store.finding_verifications.values()
            if v.tenant_id == tenant_id and v.finding_id == finding_id
        ]
        rows.sort(key=lambda v: v.scheduled_at, reverse=True)
        return rows

    async def create_verification(self, row: FindingVerification) -> FindingVerification:
        now = datetime.now(UTC)
        if getattr(row, "id", None) is None:
            row.id = uuid4()
        if getattr(row, "created_at", None) is None:
            row.created_at = now
        if getattr(row, "updated_at", None) is None:
            row.updated_at = now
        if getattr(row, "scheduled_at", None) is None:
            row.scheduled_at = now
        self._store.finding_verifications[row.id] = row
        return row

    async def complete_open_verifications_for_finding(
        self,
        *,
        tenant_id: UUID,
        finding_id: UUID,
        status: str,
        completed_at: datetime,
        evidence: dict[str, Any] | None = None,
    ) -> int:
        count = 0
        for row in self._store.finding_verifications.values():
            if (
                row.tenant_id == tenant_id
                and row.finding_id == finding_id
                and row.status in ("scheduled", "verifying")
            ):
                row.status = status
                row.completed_at = completed_at
                if evidence:
                    merged = dict(row.evidence or {})
                    merged.update(evidence)
                    row.evidence = merged
                row.updated_at = completed_at
                count += 1
        return count

    async def list_agent_candidates_for_asset(
        self, *, tenant_id: UUID, asset_id: UUID
    ) -> list[AgentCandidate]:
        out: list[AgentCandidate] = []
        for ag in self._store.agents.values():
            if (
                getattr(ag, "tenant_id", None) == tenant_id
                and getattr(ag, "asset_id", None) == asset_id
                and getattr(ag, "status", "") in ("active", "offline")
            ):
                out.append(
                    AgentCandidate(
                        agent_id=str(ag.id),
                        asset_id=str(ag.asset_id),
                        status=str(ag.status),
                        hostname=getattr(ag, "hostname", None),
                        version=getattr(ag, "version", None),
                    )
                )
        return out

    async def list_approved_scope_candidates(self, *, tenant_id: UUID) -> list[ScanScopeCandidate]:
        collectors = [
            c
            for c in self._store.collectors.values()
            if c.tenant_id == tenant_id and c.status == "active"
        ]
        if not collectors:
            return []
        out: list[ScanScopeCandidate] = []
        for scope in self._store.scan_scopes.values():
            if (
                getattr(scope, "tenant_id", None) != tenant_id
                or getattr(scope, "status", "") != "approved"
            ):
                continue
            coll = next(
                (
                    c
                    for c in collectors
                    if c.owner_group_id == getattr(scope, "owner_group_id", None)
                ),
                collectors[0],
            )
            out.append(
                ScanScopeCandidate(
                    scope_id=str(scope.id),
                    collector_id=str(coll.id),
                    collector_status=str(coll.status),
                    owner_group_id=str(getattr(scope, "owner_group_id", "")),
                    name=str(getattr(scope, "name", "")),
                    status=str(scope.status),
                    cidrs=tuple(getattr(scope, "cidrs", ()) or ()),
                    allowlist_cidrs=tuple(getattr(scope, "allowlist_cidrs", ()) or ()),
                    denylist_cidrs=tuple(getattr(scope, "denylist_cidrs", ()) or ()),
                    hostnames=tuple(getattr(scope, "hostnames", ()) or ()),
                    allowlist_hostnames=tuple(getattr(scope, "allowlist_hostnames", ()) or ()),
                    denylist_hostnames=tuple(getattr(scope, "denylist_hostnames", ()) or ()),
                    allowed_engines=tuple(getattr(scope, "allowed_engines", ()) or ()),
                    max_rate_limit_rps=int(getattr(scope, "max_rate_limit_rps", 20) or 20),
                    max_concurrency=int(getattr(scope, "max_concurrency", 5) or 5),
                )
            )
        return out

    async def schedule_targeted_scan_job(
        self,
        *,
        tenant_id: UUID,
        scope_id: UUID,
        collector_id: UUID,
        engine: str,
        targets: dict[str, list[str]],
        rate_limit_rps: int,
        concurrency: int,
        requested_by_user_id: UUID | None,
        requested_by_email: str | None,
        finding_id: UUID,
        signing_master_key: str,
        now: datetime,
    ) -> UUID | None:
        if getattr(self._store.platform_scan_control, "global_kill_switch", False):
            return None
        t_ctrl = self._store.tenant_scan_controls.get(tenant_id)
        if t_ctrl is not None and getattr(t_ctrl, "kill_switch_active", False):
            return None
        scope = self._store.scan_scopes.get(scope_id)
        coll = self._store.collectors.get(collector_id)
        if scope is None or coll is None or coll.status != "active":
            return None
        job_id = uuid4()
        self._store.scan_jobs[job_id] = SimpleNamespace(
            id=job_id,
            tenant_id=tenant_id,
            scope_id=scope_id,
            collector_id=collector_id,
            engine=engine,
            targets=dict(targets),
            options={"verification_finding_id": str(finding_id), "targeted_verification": True},
            allow_intrusive=False,
            rate_limit_rps=rate_limit_rps,
            concurrency=concurrency,
            status="queued",
            job_nonce=f"verify_{uuid4().hex}",
            issued_at=now,
            expires_at=now + timedelta(hours=2),
            requested_by_user_id=requested_by_user_id,
            requested_by_email=requested_by_email,
            signing_master_key=signing_master_key,
            created_at=now,
        )
        return job_id

    async def save_finding(self, finding: FakeFinding) -> FakeFinding:
        finding.updated_at = datetime.now(UTC)
        self._store.findings[finding.id] = finding
        return finding

    async def list_comments(self, *, tenant_id: UUID, finding_id: UUID) -> list[FindingComment]:
        rows = [
            c
            for c in self._store.finding_comments.values()
            if c.tenant_id == tenant_id and c.finding_id == finding_id
        ]
        rows.sort(key=lambda c: c.created_at)
        return rows

    async def create_comment(self, comment: FindingComment) -> FindingComment:
        now = datetime.now(UTC)
        if getattr(comment, "id", None) is None:
            comment.id = uuid4()
        if getattr(comment, "created_at", None) is None:
            comment.created_at = now
        if getattr(comment, "updated_at", None) is None:
            comment.updated_at = now
        self._store.finding_comments[comment.id] = comment
        return comment

    async def list_attachments(
        self, *, tenant_id: UUID, finding_id: UUID
    ) -> list[FindingAttachment]:
        rows = [
            a
            for a in self._store.finding_attachments.values()
            if a.tenant_id == tenant_id and a.finding_id == finding_id
        ]
        rows.sort(key=lambda a: a.created_at)
        return rows

    async def get_attachment(
        self, *, tenant_id: UUID, finding_id: UUID, attachment_id: UUID
    ) -> FindingAttachment | None:
        att = self._store.finding_attachments.get(attachment_id)
        if att is None or att.tenant_id != tenant_id or att.finding_id != finding_id:
            return None
        return att

    async def create_attachment(self, attachment: FindingAttachment) -> FindingAttachment:
        now = datetime.now(UTC)
        if getattr(attachment, "id", None) is None:
            attachment.id = uuid4()
        if getattr(attachment, "created_at", None) is None:
            attachment.created_at = now
        self._store.finding_attachments[attachment.id] = attachment
        return attachment

    async def list_activities(self, *, tenant_id: UUID, finding_id: UUID) -> list[FindingActivity]:
        rows = [
            a
            for a in self._store.finding_activities.values()
            if a.tenant_id == tenant_id and a.finding_id == finding_id
        ]
        rows.sort(key=lambda a: a.created_at, reverse=True)
        return rows

    async def create_activity(self, activity: FindingActivity) -> FindingActivity:
        now = datetime.now(UTC)
        if getattr(activity, "id", None) is None:
            activity.id = uuid4()
        if getattr(activity, "created_at", None) is None:
            activity.created_at = now
        self._store.finding_activities[activity.id] = activity
        return activity

    async def list_exceptions(self, *, tenant_id: UUID, finding_id: UUID) -> list[FindingException]:
        rows = [
            e
            for e in self._store.finding_exceptions.values()
            if e.tenant_id == tenant_id and e.finding_id == finding_id
        ]
        rows.sort(key=lambda e: e.created_at, reverse=True)
        return rows

    async def get_exception_by_id(
        self, *, tenant_id: UUID, finding_id: UUID, exception_id: UUID
    ) -> FindingException | None:
        exc = self._store.finding_exceptions.get(exception_id)
        if exc is None or exc.tenant_id != tenant_id or exc.finding_id != finding_id:
            return None
        return exc

    async def create_exception(self, exc_row: FindingException) -> FindingException:
        now = datetime.now(UTC)
        if getattr(exc_row, "id", None) is None:
            exc_row.id = uuid4()
        if getattr(exc_row, "created_at", None) is None:
            exc_row.created_at = now
        if getattr(exc_row, "updated_at", None) is None:
            exc_row.updated_at = now
        self._store.finding_exceptions[exc_row.id] = exc_row
        return exc_row

    async def save_exception(self, exc_row: FindingException) -> FindingException:
        exc_row.updated_at = datetime.now(UTC)
        self._store.finding_exceptions[exc_row.id] = exc_row
        return exc_row

    async def find_due_expired_exceptions(
        self, *, tenant_id: UUID, now: datetime
    ) -> list[tuple[FindingException, FakeFinding, FakeAsset, FakeVulnerability]]:
        rows: list[tuple[FindingException, FakeFinding, FakeAsset, FakeVulnerability]] = []
        for exc in self._store.finding_exceptions.values():
            if (
                exc.tenant_id == tenant_id
                and exc.status == ExceptionStatus.APPROVED.value
                and exc.expires_at <= now
            ):
                f = self._store.findings.get(exc.finding_id)
                if f is None or f.tenant_id != tenant_id:
                    continue
                asset = self._store.assets.get(f.asset_id)
                vuln = self._store.vulnerabilities.get(f.vulnerability_id)
                if asset is None or asset.deleted_at is not None or vuln is None:
                    continue
                rows.append((exc, f, asset, vuln))
        return rows

    async def list_active_findings_with_sla(
        self, *, tenant_id: UUID
    ) -> list[tuple[FakeFinding, FakeAsset, FakeVulnerability]]:
        rows: list[tuple[FakeFinding, FakeAsset, FakeVulnerability]] = []
        for f in self._store.findings.values():
            if (
                f.tenant_id == tenant_id
                and f.sla_due is not None
                and f.status not in CLOSED_SLA_STATUSES
            ):
                asset = self._store.assets.get(f.asset_id)
                vuln = self._store.vulnerabilities.get(f.vulnerability_id)
                if asset is None or asset.deleted_at is not None or vuln is None:
                    continue
                rows.append((f, asset, vuln))
        return rows

    async def list_all_findings_for_sla_recompute(
        self, *, tenant_id: UUID
    ) -> list[tuple[FakeFinding, FakeVulnerability]]:
        rows: list[tuple[FakeFinding, FakeVulnerability]] = []
        for f in self._store.findings.values():
            if f.tenant_id == tenant_id:
                vuln = self._store.vulnerabilities.get(f.vulnerability_id)
                if vuln is not None:
                    rows.append((f, vuln))
        return rows

    async def get_sla_policy(self, *, tenant_id: UUID) -> TenantSlaPolicy | None:
        return self._store.tenant_sla_policies.get(tenant_id)

    async def upsert_sla_policy(
        self,
        *,
        tenant_id: UUID,
        critical_days: int,
        high_days: int,
        medium_days: int,
        low_days: int,
        info_days: int,
        approaching_threshold_hours: int,
        kev_sla_override: bool,
        updated_by_user_id: UUID | None,
    ) -> TenantSlaPolicy:
        now = datetime.now(UTC)
        existing = self._store.tenant_sla_policies.get(tenant_id)
        if existing is None:
            existing = TenantSlaPolicy(
                id=uuid4(),
                tenant_id=tenant_id,
                critical_days=critical_days,
                high_days=high_days,
                medium_days=medium_days,
                low_days=low_days,
                info_days=info_days,
                approaching_threshold_hours=approaching_threshold_hours,
                kev_sla_override=kev_sla_override,
                updated_by_user_id=updated_by_user_id,
                created_at=now,
                updated_at=now,
            )
            self._store.tenant_sla_policies[tenant_id] = existing
        else:
            existing.critical_days = critical_days
            existing.high_days = high_days
            existing.medium_days = medium_days
            existing.low_days = low_days
            existing.info_days = info_days
            existing.approaching_threshold_hours = approaching_threshold_hours
            existing.kev_sla_override = kev_sla_override
            existing.updated_by_user_id = updated_by_user_id
            existing.updated_at = now
        return existing

    async def list_saved_filters(
        self, *, tenant_id: UUID, user_id: UUID
    ) -> list[FindingSavedFilter]:
        rows = [
            item
            for item in self._store.finding_saved_filters.values()
            if item.tenant_id == tenant_id
            and (item.owner_user_id == user_id or bool(item.is_shared))
        ]
        rows.sort(key=lambda item: item.name.lower())
        return rows

    async def get_saved_filter(
        self, *, tenant_id: UUID, filter_id: UUID
    ) -> FindingSavedFilter | None:
        item = self._store.finding_saved_filters.get(filter_id)
        if item is None or item.tenant_id != tenant_id:
            return None
        return item

    async def create_saved_filter(self, item: FindingSavedFilter) -> FindingSavedFilter:
        now = datetime.now(UTC)
        if getattr(item, "id", None) is None:
            item.id = uuid4()
        if getattr(item, "created_at", None) is None:
            item.created_at = now
        if getattr(item, "updated_at", None) is None:
            item.updated_at = now
        self._store.finding_saved_filters[item.id] = item
        return item

    async def delete_saved_filter(self, item: FindingSavedFilter) -> None:
        self._store.finding_saved_filters.pop(item.id, None)

    async def list_in_app_notifications(
        self,
        *,
        tenant_id: UUID,
        user_id: UUID,
        unread_only: bool = False,
        limit: int = 50,
    ) -> tuple[list[InAppNotification], int]:
        matching = [
            n
            for n in self._store.in_app_notifications.values()
            if n.tenant_id == tenant_id and (n.user_id == user_id or n.user_id is None)
        ]
        matching.sort(key=lambda n: n.created_at, reverse=True)
        unread_count = sum(1 for n in matching if n.read_at is None)
        if unread_only:
            matching = [n for n in matching if n.read_at is None]
        return matching[:limit], unread_count

    async def mark_notification_read(
        self,
        *,
        tenant_id: UUID,
        user_id: UUID,
        notification_id: UUID,
    ) -> int:
        n = self._store.in_app_notifications.get(notification_id)
        if (
            n is not None
            and n.tenant_id == tenant_id
            and (n.user_id == user_id or n.user_id is None)
            and n.read_at is None
        ):
            n.read_at = datetime.now(UTC)
            return 1
        return 0

    async def mark_all_notifications_read(self, *, tenant_id: UUID, user_id: UUID) -> int:
        now = datetime.now(UTC)
        count = 0
        for n in self._store.in_app_notifications.values():
            if (
                n.tenant_id == tenant_id
                and (n.user_id == user_id or n.user_id is None)
                and n.read_at is None
            ):
                n.read_at = now
                count += 1
        return count

    async def create_in_app_notification(
        self, notification: InAppNotification
    ) -> InAppNotification:
        now = datetime.now(UTC)
        if getattr(notification, "id", None) is None:
            notification.id = uuid4()
        if getattr(notification, "created_at", None) is None:
            notification.created_at = now
        self._store.in_app_notifications[notification.id] = notification
        return notification

    async def get_notification_channel(
        self, *, tenant_id: UUID
    ) -> TenantNotificationChannel | None:
        return self._store.tenant_notification_channels.get(tenant_id)

    async def upsert_notification_channel(
        self, channel: TenantNotificationChannel
    ) -> TenantNotificationChannel:
        now = datetime.now(UTC)
        if getattr(channel, "id", None) is None:
            channel.id = uuid4()
        if getattr(channel, "created_at", None) is None:
            channel.created_at = now
        channel.updated_at = now
        self._store.tenant_notification_channels[channel.tenant_id] = channel
        return channel

    async def create_delivery_log(
        self, log_entry: NotificationDeliveryLog
    ) -> NotificationDeliveryLog:
        now = datetime.now(UTC)
        if getattr(log_entry, "id", None) is None:
            log_entry.id = uuid4()
        if getattr(log_entry, "created_at", None) is None:
            log_entry.created_at = now
        self._store.notification_delivery_logs[log_entry.id] = log_entry
        return log_entry

    async def list_tenant_ids_needing_sweep(self, *, now: datetime) -> list[UUID]:
        seen: list[UUID] = []
        seen_set: set[UUID] = set()
        for exc in self._store.finding_exceptions.values():
            if exc.status == ExceptionStatus.APPROVED.value and exc.expires_at <= now:
                if exc.tenant_id not in seen_set:
                    seen_set.add(exc.tenant_id)
                    seen.append(exc.tenant_id)
        for f in self._store.findings.values():
            if f.sla_due is not None and f.status not in CLOSED_SLA_STATUSES:
                if f.tenant_id not in seen_set:
                    seen_set.add(f.tenant_id)
                    seen.append(f.tenant_id)
        return seen

    async def list_user_notification_preferences(
        self,
        *,
        tenant_id: UUID,
        user_ids: list[UUID] | tuple[UUID, ...] = (),
        emails: list[str] | tuple[str, ...] = (),
    ) -> dict[str, FakeNotificationPreference]:
        wanted_uids = set(user_ids)
        wanted_emails = {e.strip().lower() for e in emails if e and e.strip()}
        result: dict[str, FakeNotificationPreference] = {}
        for u in self._store.users.values():
            if u.tenant_id != tenant_id:
                continue
            email_lower = u.email.strip().lower()
            if u.id in wanted_uids or email_lower in wanted_emails:
                pref = self._store.notification_preferences.get((tenant_id, u.id))
                if pref is not None:
                    result[email_lower] = pref
        return result


def _fake_public_dns_resolver(hostname: str) -> list[str]:
    cleaned = (hostname or "").strip().lower()
    if cleaned in ("localhost", "127.0.0.1", "metadata.google.internal") or cleaned.endswith(
        (".localhost", ".local", ".internal")
    ):
        return ["127.0.0.1"]
    return ["93.184.216.34"]


class _RecordingIntegrationHttpClient:
    """In-memory fake HTTP client for Jira, ServiceNow, and Outbound Webhooks."""

    def __init__(self, store: InMemoryStore) -> None:
        self._store = store
        self._jira_counter = 100
        self._sn_counter = 200

    async def post(
        self,
        url: str,
        *,
        content: bytes | str | None = None,
        headers: dict[str, str] | None = None,
        json: Any = None,
    ) -> HttpxResponse:
        raw_bytes = content.encode("utf-8") if isinstance(content, str) else bytes(content or b"")
        self._store.outbound_webhook_requests.append(
            {
                "url": url,
                "headers": dict(headers or {}),
                "raw_body": raw_bytes,
                "json": json,
            }
        )
        code = int(self._store.mock_webhook_status_code)
        return HttpxResponse(status_code=code, json={"received": code < 300})

    async def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        json_body: dict[str, Any] | None = None,
        json: dict[str, Any] | None = None,
    ) -> HttpxResponse:
        payload = json if json is not None else (json_body or {})
        self._store.ticketing_http_requests.append(
            {
                "method": method,
                "url": url,
                "headers": dict(headers or {}),
                "json": payload,
            }
        )
        if "/rest/api/3/issue" in url:
            if url.endswith("/transitions"):
                return HttpxResponse(status_code=204, content=b"")
            self._jira_counter += 1
            key = f"SEC-{self._jira_counter}"
            code = int(self._store.mock_jira_status_code)
            return HttpxResponse(
                status_code=code,
                json={"id": f"{10000 + self._jira_counter}", "key": key},
            )
        if "/api/now/table/" in url:
            if method.upper() == "PATCH":
                return HttpxResponse(status_code=200, json={"result": payload})
            self._sn_counter += 1
            num = f"INC{self._sn_counter:07d}"
            sys_id = uuid4().hex
            code = int(self._store.mock_servicenow_status_code)
            return HttpxResponse(
                status_code=code,
                json={"result": {"sys_id": sys_id, "number": num, "state": "1"}},
            )
        return HttpxResponse(status_code=200, json={"ok": True})


class FakeIntegrationRepository:
    """In-memory repository mirroring IntegrationRepository for tests."""

    def __init__(self, store: InMemoryStore) -> None:
        self._store = store

    async def list_integrations(self, *, tenant_id: UUID) -> list[TenantIntegration]:
        rows = [
            row for row in self._store.tenant_integrations.values() if row.tenant_id == tenant_id
        ]
        rows.sort(key=lambda r: r.provider)
        return rows

    async def get_integration_by_id(
        self, *, tenant_id: UUID, integration_id: UUID
    ) -> TenantIntegration | None:
        row = self._store.tenant_integrations.get(integration_id)
        if row is None or row.tenant_id != tenant_id:
            return None
        return row

    async def get_integration_by_provider(
        self, *, tenant_id: UUID, provider: str
    ) -> TenantIntegration | None:
        clean = provider.strip().lower()
        for row in self._store.tenant_integrations.values():
            if row.tenant_id == tenant_id and row.provider == clean:
                return row
        return None

    async def save_integration(self, integration: TenantIntegration) -> TenantIntegration:
        now = datetime.now(UTC)
        if getattr(integration, "id", None) is None:
            integration.id = uuid4()
        if getattr(integration, "created_at", None) is None:
            integration.created_at = now
        integration.updated_at = now
        self._store.tenant_integrations[integration.id] = integration
        return integration

    async def delete_integration(self, integration: TenantIntegration) -> None:
        self._store.tenant_integrations.pop(integration.id, None)

    async def list_tickets_for_finding(
        self, *, tenant_id: UUID, finding_id: UUID
    ) -> list[FindingTicket]:
        rows = [
            t
            for t in self._store.finding_tickets.values()
            if t.tenant_id == tenant_id and t.finding_id == finding_id
        ]
        rows.sort(key=lambda t: t.created_at, reverse=True)
        return rows

    async def get_ticket_by_finding_and_provider(
        self, *, tenant_id: UUID, finding_id: UUID, provider: str
    ) -> FindingTicket | None:
        clean = provider.strip().lower()
        for t in self._store.finding_tickets.values():
            if t.tenant_id == tenant_id and t.finding_id == finding_id and t.provider == clean:
                return t
        return None

    async def get_ticket_by_external_key(
        self, *, tenant_id: UUID, provider: str, external_ticket_key: str
    ) -> FindingTicket | None:
        clean_p = provider.strip().lower()
        clean_k = external_ticket_key.strip()
        for t in self._store.finding_tickets.values():
            if (
                t.tenant_id == tenant_id
                and t.provider == clean_p
                and t.external_ticket_key == clean_k
            ):
                return t
        return None

    async def save_ticket(self, ticket: FindingTicket) -> FindingTicket:
        now = datetime.now(UTC)
        if getattr(ticket, "id", None) is None:
            ticket.id = uuid4()
        if getattr(ticket, "created_at", None) is None:
            ticket.created_at = now
        ticket.updated_at = now
        self._store.finding_tickets[ticket.id] = ticket
        return ticket

    async def list_api_keys(self, *, tenant_id: UUID) -> list[TenantApiKey]:
        rows = [k for k in self._store.tenant_api_keys.values() if k.tenant_id == tenant_id]
        rows.sort(key=lambda k: k.created_at, reverse=True)
        return rows

    async def get_api_key_by_id(self, *, tenant_id: UUID, key_id: UUID) -> TenantApiKey | None:
        k = self._store.tenant_api_keys.get(key_id)
        if k is None or k.tenant_id != tenant_id:
            return None
        return k

    async def get_api_key_by_hash(self, *, key_hash: str) -> TenantApiKey | None:
        for k in self._store.tenant_api_keys.values():
            if k.key_hash == key_hash:
                return k
        return None

    async def save_api_key(self, api_key: TenantApiKey) -> TenantApiKey:
        now = datetime.now(UTC)
        if getattr(api_key, "id", None) is None:
            api_key.id = uuid4()
        if getattr(api_key, "created_at", None) is None:
            api_key.created_at = now
        api_key.updated_at = now
        self._store.tenant_api_keys[api_key.id] = api_key
        return api_key

    async def list_webhooks(self, *, tenant_id: UUID) -> list[OutboundWebhook]:
        rows = [w for w in self._store.outbound_webhooks.values() if w.tenant_id == tenant_id]
        rows.sort(key=lambda w: w.created_at, reverse=True)
        return rows

    async def list_active_webhooks_for_event(
        self, *, tenant_id: UUID, event_type: str
    ) -> list[OutboundWebhook]:
        return [
            w
            for w in self._store.outbound_webhooks.values()
            if w.tenant_id == tenant_id and bool(w.is_active) and event_type in (w.events or [])
        ]

    async def get_webhook_by_id(
        self, *, tenant_id: UUID, webhook_id: UUID
    ) -> OutboundWebhook | None:
        w = self._store.outbound_webhooks.get(webhook_id)
        if w is None or w.tenant_id != tenant_id:
            return None
        return w

    async def save_webhook(self, webhook: OutboundWebhook) -> OutboundWebhook:
        now = datetime.now(UTC)
        if getattr(webhook, "id", None) is None:
            webhook.id = uuid4()
        if getattr(webhook, "created_at", None) is None:
            webhook.created_at = now
        webhook.updated_at = now
        self._store.outbound_webhooks[webhook.id] = webhook
        return webhook

    async def delete_webhook(self, webhook: OutboundWebhook) -> None:
        self._store.outbound_webhooks.pop(webhook.id, None)

    async def list_deliveries_for_webhook(
        self, *, tenant_id: UUID, webhook_id: UUID, limit: int = 50
    ) -> list[OutboundWebhookDelivery]:
        rows = [
            d
            for d in self._store.outbound_webhook_deliveries.values()
            if d.tenant_id == tenant_id and d.webhook_id == webhook_id
        ]
        rows.sort(key=lambda d: d.created_at, reverse=True)
        return rows[:limit]

    async def get_delivery_by_id(
        self, *, tenant_id: UUID, webhook_id: UUID, delivery_id: UUID
    ) -> OutboundWebhookDelivery | None:
        d = self._store.outbound_webhook_deliveries.get(delivery_id)
        if d is None or d.tenant_id != tenant_id or d.webhook_id != webhook_id:
            return None
        return d

    async def save_delivery(self, delivery: OutboundWebhookDelivery) -> OutboundWebhookDelivery:
        now = datetime.now(UTC)
        if getattr(delivery, "id", None) is None:
            delivery.id = uuid4()
        if getattr(delivery, "created_at", None) is None:
            delivery.created_at = now
        delivery.updated_at = now
        self._store.outbound_webhook_deliveries[delivery.id] = delivery
        return delivery

    async def list_due_deliveries(
        self, *, tenant_id: UUID, now: datetime, limit: int = 50
    ) -> list[tuple[OutboundWebhookDelivery, OutboundWebhook]]:
        due: list[tuple[OutboundWebhookDelivery, OutboundWebhook]] = []
        for d in self._store.outbound_webhook_deliveries.values():
            if d.tenant_id != tenant_id:
                continue
            if d.status not in (
                WebhookDeliveryStatus.PENDING.value,
                WebhookDeliveryStatus.RETRYING.value,
            ):
                continue
            if d.next_attempt_at > now:
                continue
            wh = self._store.outbound_webhooks.get(d.webhook_id)
            if wh is not None and wh.tenant_id == tenant_id and bool(wh.is_active):
                due.append((d, wh))
        due.sort(key=lambda item: item[0].next_attempt_at)
        return due[:limit]

    async def list_tenants_with_due_webhook_deliveries(self, *, now: datetime) -> list[UUID]:
        seen: list[UUID] = []
        seen_set: set[UUID] = set()
        for d in self._store.outbound_webhook_deliveries.values():
            if (
                d.status
                in (
                    WebhookDeliveryStatus.PENDING.value,
                    WebhookDeliveryStatus.RETRYING.value,
                )
                and d.next_attempt_at <= now
                and d.tenant_id not in seen_set
            ):
                seen_set.add(d.tenant_id)
                seen.append(d.tenant_id)
        return seen


class _DummySavepoint:
    async def __aenter__(self) -> _DummySavepoint:
        return self

    async def __aexit__(self, *_args: object) -> None:
        return None


class DummyAsyncSession:
    async def commit(self) -> None:
        return None

    async def flush(self) -> None:
        return None

    async def rollback(self) -> None:
        return None

    def begin_nested(self) -> _DummySavepoint:
        return _DummySavepoint()


@pytest.fixture
def test_settings() -> Settings:
    get_settings.cache_clear()
    return get_settings()


@pytest.fixture
def org_id() -> UUID:
    return uuid4()


@pytest.fixture
def other_org_id() -> UUID:
    return uuid4()


@pytest.fixture
def store(org_id: UUID, other_org_id: UUID) -> InMemoryStore:
    s = InMemoryStore()
    s.ensure_tenant(org_id, name="Tenant Alpha", slug="tenant-alpha")
    s.ensure_tenant(other_org_id, name="Tenant Beta", slug="tenant-beta")
    return s


@pytest.fixture
def fake_health_repo() -> FakeHealthRepository:
    return FakeHealthRepository(pg_ok=True, redis_ok=True)


class FakeDashboardCache:
    def __init__(self, store: InMemoryStore) -> None:
        self._store = store

    async def get(self, key: str) -> str | None:
        val = self._store.dashboard_cache_store.get(key)
        if val is None:
            self._store.dashboard_cache_misses += 1
        else:
            self._store.dashboard_cache_hits += 1
        return val

    async def set(self, key: str, value: str, *, ttl_seconds: int = 300) -> bool:
        self._store.dashboard_cache_store[key] = value
        return True

    async def delete(self, key: str) -> bool:
        self._store.dashboard_cache_store.pop(key, None)
        return True


class FakeReportingRepository:
    def __init__(self, store: InMemoryStore) -> None:
        self._store = store

    async def resolve_domain_group_ids(
        self,
        *,
        tenant_id: UUID,
        domain_ids: tuple[UUID, ...] | list[UUID],
    ) -> list[UUID]:
        dset = set(domain_ids)
        return [
            g.id
            for g in self._store.groups.values()
            if g.tenant_id == tenant_id and g.domain_id in dset
        ]

    async def load_metric_snapshot(
        self,
        *,
        tenant_id: UUID,
        group_ids: list[UUID] | None = None,
        scope_key: str = "tenant",
    ) -> DashboardMetricSnapshotInput:
        self._store.dashboard_snapshot_loads += 1
        scoped_set = set(group_ids) if group_ids is not None else None

        if scoped_set is not None and len(scoped_set) == 0:
            return DashboardMetricSnapshotInput(tenant_id=tenant_id, scope_key=scope_key)

        groups = [
            MetricGroupRecord(id=g.id, name=g.name)
            for g in self._store.groups.values()
            if g.tenant_id == tenant_id and (scoped_set is None or g.id in scoped_set)
        ]
        assets = [
            MetricAssetRecord(
                id=a.id,
                name=a.name,
                environment=a.environment,
                criticality=a.criticality,
                internet_exposed=a.internet_exposed,
                owner_group_id=a.owner_group_id,
            )
            for a in self._store.assets.values()
            if a.tenant_id == tenant_id
            and a.deleted_at is None
            and a.merged_into_asset_id is None
            and (scoped_set is None or a.owner_group_id in scoped_set)
        ]
        asset_ids = {a.id for a in assets}

        findings: list[MetricFindingRecord] = []
        finding_asset_map: dict[UUID, UUID] = {}
        for f in self._store.findings.values():
            if f.tenant_id != tenant_id or f.asset_id not in asset_ids:
                continue
            vuln = self._store.vulnerabilities.get(f.vulnerability_id)
            finding_asset_map[f.id] = f.asset_id
            findings.append(
                MetricFindingRecord(
                    id=f.id,
                    asset_id=f.asset_id,
                    vulnerability_id=f.vulnerability_id,
                    severity=f.severity,
                    status=f.status,
                    risk_score=float(f.risk_score),
                    first_seen_at=f.first_seen_at,
                    last_seen_at=f.last_seen_at,
                    updated_at=f.updated_at,
                    sla_due=f.sla_due,
                    fixed_at=f.fixed_at,
                    verified_at=f.verified_at,
                    cve_id=vuln.cve_id if vuln else None,
                    title=vuln.title if vuln else "Untitled vulnerability",
                    is_kev=bool(vuln.is_kev) if vuln else False,
                    kev_due_date=vuln.kev_due_date if vuln else None,
                    scanner=f.scanner,
                    seen_sources=tuple(f.seen_sources or ()),
                    assigned_to_group_id=f.assigned_to_group_id,
                    reopened_count=int(getattr(f, "reopened_count", 0) or 0),
                )
            )

        source_links: list[MetricSourceLinkRecord] = []
        for fs in self._store.finding_sources.values():
            if fs.tenant_id != tenant_id:
                continue
            aid = finding_asset_map.get(fs.finding_id)
            if aid is not None:
                source_links.append(
                    MetricSourceLinkRecord(
                        finding_id=fs.finding_id,
                        asset_id=aid,
                        source=fs.source,
                        state=fs.state,
                    )
                )

        alerts_by_conn: dict[UUID, int] = {}
        for alert in self._store.connector_alerts.values():
            if alert.tenant_id == tenant_id and alert.status in ("open", "acknowledged"):
                alerts_by_conn[alert.connector_id] = alerts_by_conn.get(alert.connector_id, 0) + 1

        connectors = [
            MetricConnectorRecord(
                id=c.id,
                name=c.name,
                type=c.type,
                status=c.status,
                schedule=c.schedule,
                consecutive_failures=c.consecutive_failures,
                last_success_at=c.last_success_at,
                last_error=c.last_error,
                open_alerts_count=alerts_by_conn.get(c.id, 0),
            )
            for c in self._store.connectors.values()
            if c.tenant_id == tenant_id and (scoped_set is None or c.owner_group_id in scoped_set)
        ]

        collectors = [
            MetricCollectorRecord(
                id=c.id,
                name=c.name,
                status=c.status,
                last_heartbeat=c.last_heartbeat,
                queue_depth=c.queue_depth,
            )
            for c in self._store.collectors.values()
            if c.tenant_id == tenant_id and (scoped_set is None or c.owner_group_id in scoped_set)
        ]

        agents = [
            MetricAgentRecord(
                id=ag.id,
                asset_id=ag.asset_id,
                status=str(getattr(ag, "status", "active")),
            )
            for ag in self._store.agents.values()
            if getattr(ag, "tenant_id", None) == tenant_id
            and getattr(ag, "asset_id", None) in asset_ids
            and getattr(ag, "status", "") in ("active", "offline")
        ]

        return DashboardMetricSnapshotInput(
            tenant_id=tenant_id,
            scope_key=scope_key,
            groups=groups,
            assets=assets,
            findings=findings,
            source_links=source_links,
            connectors=connectors,
            collectors=collectors,
            agents=agents,
        )

    async def create_report_export(self, record: ReportExport) -> ReportExport:
        now = datetime.now(UTC)
        if getattr(record, "id", None) is None:
            record.id = uuid4()
        if getattr(record, "created_at", None) is None:
            record.created_at = now
        if getattr(record, "updated_at", None) is None:
            record.updated_at = now
        self._store.report_exports[record.id] = record
        return record

    async def list_report_exports_for_requester(
        self,
        *,
        tenant_id: UUID,
        requested_by_user_id: UUID,
        now: datetime,
        limit: int = 50,
    ) -> list[ReportExport]:
        items = [
            r
            for r in self._store.report_exports.values()
            if r.tenant_id == tenant_id
            and r.requested_by_user_id == requested_by_user_id
            and r.expires_at > now
        ]
        items.sort(key=lambda r: r.created_at, reverse=True)
        return items[:limit]

    async def get_report_export(
        self,
        *,
        tenant_id: UUID,
        report_id: UUID,
    ) -> ReportExport | None:
        rec = self._store.report_exports.get(report_id)
        if rec is None or rec.tenant_id != tenant_id:
            return None
        return rec


class FakeAssessmentRepository:
    def __init__(self, store: InMemoryStore) -> None:
        self._store = store

    async def resolve_domain_exists(self, *, tenant_id: UUID, domain_id: UUID) -> bool:
        domain = self._store.domains.get(domain_id)
        return domain is not None and domain.tenant_id == tenant_id

    async def resolve_group_domain(self, *, tenant_id: UUID, group_id: UUID) -> UUID | None:
        group = self._store.groups.get(group_id)
        if group is None or group.tenant_id != tenant_id:
            return None
        return group.domain_id

    async def resolve_domain_group_ids(
        self,
        *,
        tenant_id: UUID,
        domain_ids: list[UUID] | tuple[UUID, ...],
    ) -> list[UUID]:
        dset = set(domain_ids)
        return [
            g.id
            for g in self._store.groups.values()
            if g.tenant_id == tenant_id and g.domain_id in dset
        ]

    async def list_tenant_group_ids(self, *, tenant_id: UUID) -> list[UUID]:
        return [g.id for g in self._store.groups.values() if g.tenant_id == tenant_id]

    async def load_scoped_inputs(
        self,
        *,
        tenant_id: UUID,
        group_ids: list[UUID] | None = None,
        asset_ids: list[UUID] | None = None,
    ) -> tuple[
        list[AssessmentAssetInput],
        list[AssessmentInventoryInput],
        list[AssessmentKbFeedInput],
        list[AssessmentFindingInput],
        list[AssessmentConfigResultInput],
    ]:
        if group_ids is not None and len(group_ids) == 0:
            return [], [], [], [], []
        if asset_ids is not None and len(asset_ids) == 0:
            return [], [], [], [], []

        gset = set(group_ids) if group_ids is not None else None
        aset = set(asset_ids) if asset_ids is not None else None
        agent_os_by_asset: dict[UUID, tuple[str | None, str | None, str | None]] = {}
        for agent in sorted(
            (
                a
                for a in self._store.agents.values()
                if getattr(a, "tenant_id", None) == tenant_id
                and getattr(a, "status", "active") in ("active", "offline")
            ),
            key=lambda a: getattr(a, "last_seen", datetime.min.replace(tzinfo=UTC))
            or datetime.min.replace(tzinfo=UTC),
            reverse=True,
        ):
            aid = agent.asset_id
            if aid not in agent_os_by_asset:
                agent_os_by_asset[aid] = (
                    getattr(agent, "os_family", None),
                    getattr(agent, "os_name", None),
                    getattr(agent, "os_version", None),
                )

        assets: list[AssessmentAssetInput] = []
        for a in self._store.assets.values():
            if (
                a.tenant_id != tenant_id
                or a.deleted_at is not None
                or a.merged_into_asset_id is not None
            ):
                continue
            if gset is not None and a.owner_group_id not in gset:
                continue
            if aset is not None and a.id not in aset:
                continue
            grp = self._store.groups.get(a.owner_group_id)
            os_fam, os_name, os_ver = agent_os_by_asset.get(a.id, (None, None, None))
            assets.append(
                AssessmentAssetInput(
                    id=a.id,
                    name=a.name,
                    environment=a.environment,
                    asset_type=a.type,
                    criticality=int(a.criticality),
                    internet_exposed=bool(a.internet_exposed),
                    owner_group_id=a.owner_group_id,
                    owner_group_name=grp.name if grp else "Unknown",
                    os_family=os_fam,
                    os_name=os_name,
                    os_version=os_ver,
                )
            )
        target_asset_ids = {a.id for a in assets}

        inv_inputs = [
            AssessmentInventoryInput(
                agent_id=s.agent_id,
                asset_id=s.asset_id,
                snapshot_id=s.snapshot_id,
                sequence=int(s.sequence),
                state_hash=s.state_hash,
                taken_at=s.taken_at,
                package_count=int(getattr(s, "package_count", 0)),
                port_count=int(getattr(s, "port_count", 0)),
                config_check_count=int(getattr(s, "config_check_count", 0)),
            )
            for s in self._store.inventory_snapshots
            if getattr(s, "tenant_id", tenant_id) == tenant_id
            and s.asset_id in target_asset_ids
            and getattr(s, "is_latest", True)
        ]

        findings: list[AssessmentFindingInput] = []
        for f in self._store.findings.values():
            if f.tenant_id != tenant_id or f.asset_id not in target_asset_ids:
                continue
            vuln = self._store.vulnerabilities.get(f.vulnerability_id)
            if vuln is None:
                continue
            findings.append(
                AssessmentFindingInput(
                    id=f.id,
                    asset_id=f.asset_id,
                    vulnerability_id=f.vulnerability_id,
                    external_id=vuln.external_id,
                    cve_id=vuln.cve_id,
                    title=vuln.title,
                    severity=f.severity,
                    status=f.status,
                    risk_score=float(f.risk_score),
                    scanner=f.scanner,
                    first_seen_at=f.first_seen_at,
                    last_seen_at=f.last_seen_at,
                    sla_due=f.sla_due,
                    cvss_score=float(vuln.cvss_score) if vuln.cvss_score is not None else None,
                    epss_score=float(vuln.epss_score) if vuln.epss_score is not None else None,
                    is_kev=bool(vuln.is_kev),
                    match_confidence=getattr(f, "match_confidence", None),
                    match_explanation=getattr(f, "match_explanation", None),
                    match_evidence=getattr(f, "match_evidence", None),
                    evidence=f.evidence,
                    remediation_text=vuln.remediation,
                    location=f.location,
                    port=f.port,
                    protocol=f.protocol,
                )
            )

        cfg_inputs = [
            AssessmentConfigResultInput(
                asset_id=c.asset_id,
                check_id=c.check_id,
                benchmark=c.benchmark,
                title=c.title,
                status=c.status,
                expected=getattr(c, "expected", None),
                observed_summary=getattr(c, "observed_summary", None),
                checked_at=c.checked_at,
            )
            for c in self._store.asset_config_results
            if getattr(c, "tenant_id", tenant_id) == tenant_id and c.asset_id in target_asset_ids
        ]

        kb_feeds = [
            AssessmentKbFeedInput(
                feed_key=k.feed_key,
                source=k.source,
                status=k.status,
                etag=getattr(k, "etag", None),
                last_modified=getattr(k, "last_modified", None),
                last_success_at=getattr(k, "last_success_at", None),
                items_upserted=int(getattr(k, "items_upserted", 0)),
            )
            for k in self._store.kb_sync_states.values()
        ]

        return assets, inv_inputs, kb_feeds, findings, cfg_inputs

    async def create_assessment(self, record: VulnerabilityAssessment) -> VulnerabilityAssessment:
        now = datetime.now(UTC)
        if not getattr(record, "created_at", None):
            record.created_at = now
        if not getattr(record, "updated_at", None):
            record.updated_at = now
        self._store.assessments[record.id] = record
        return record

    async def get_assessment(
        self,
        *,
        tenant_id: UUID,
        assessment_id: UUID,
    ) -> VulnerabilityAssessment | None:
        rec = self._store.assessments.get(assessment_id)
        if rec is None or rec.tenant_id != tenant_id:
            return None
        return rec

    async def list_assessments(
        self,
        *,
        tenant_id: UUID,
        limit: int = 50,
    ) -> list[VulnerabilityAssessment]:
        items = [r for r in self._store.assessments.values() if r.tenant_id == tenant_id]
        items.sort(key=lambda r: (r.captured_at, r.created_at), reverse=True)
        return items[:limit]

    async def find_latest_comparable_assessment(
        self,
        *,
        tenant_id: UUID,
        scope_type: str,
        scope_id: UUID | None,
        normalized_asset_ids: list[str],
    ) -> VulnerabilityAssessment | None:
        items = [
            r
            for r in self._store.assessments.values()
            if r.tenant_id == tenant_id and r.scope_type == scope_type and r.status == "completed"
        ]
        items.sort(key=lambda r: r.captured_at, reverse=True)
        for cand in items:
            if scope_type in {"domain", "group"} and cand.scope_id == scope_id:
                return cand
            if scope_type == "tenant":
                return cand
            if scope_type == "assets" and sorted(cand.asset_ids or []) == sorted(
                normalized_asset_ids
            ):
                return cand
        return None

    async def create_report(self, record: AssessmentReportExport) -> AssessmentReportExport:
        now = datetime.now(UTC)
        if not getattr(record, "created_at", None):
            record.created_at = now
        if not getattr(record, "updated_at", None):
            record.updated_at = now
        self._store.assessment_reports[record.id] = record
        return record

    async def list_reports_for_assessment(
        self,
        *,
        tenant_id: UUID,
        assessment_id: UUID,
        now: datetime,
        limit: int = 50,
    ) -> list[AssessmentReportExport]:
        items = [
            r
            for r in self._store.assessment_reports.values()
            if r.tenant_id == tenant_id and r.assessment_id == assessment_id and r.expires_at > now
        ]
        items.sort(key=lambda r: r.created_at, reverse=True)
        return items[:limit]

    async def get_report(
        self,
        *,
        tenant_id: UUID,
        report_id: UUID,
    ) -> AssessmentReportExport | None:
        rec = self._store.assessment_reports.get(report_id)
        if rec is None or rec.tenant_id != tenant_id:
            return None
        return rec


@pytest.fixture
def rate_limiter() -> AuthRateLimiter:
    return AuthRateLimiter(redis_client=None)


@pytest.fixture
def scan_dispatcher() -> RecordingScanTaskDispatcher:
    return RecordingScanTaskDispatcher()


@pytest.fixture
def scan_service(
    store: InMemoryStore,
    test_settings: Settings,
    scan_dispatcher: RecordingScanTaskDispatcher,
) -> ScanService:
    return ScanService(
        scan_repo=FakeScanRepository(store),  # type: ignore[arg-type]
        asset_repo=FakeAssetRepository(store),  # type: ignore[arg-type]
        iam_repo=FakeIamRepository(store),  # type: ignore[arg-type]
        audit_repo=FakeAuditRepository(store),  # type: ignore[arg-type]
        max_upload_bytes=test_settings.scan_max_upload_bytes,
        task_dispatcher=scan_dispatcher,
    )


@pytest.fixture
def app(
    test_settings: Settings,
    fake_health_repo: FakeHealthRepository,
    store: InMemoryStore,
    rate_limiter: AuthRateLimiter,
    scan_service: ScanService,
) -> FastAPI:
    application = create_app(settings=test_settings)
    audit_repo = FakeAuditRepository(store)
    auth_repo = FakeAuthRepository(store)
    iam_repo = FakeIamRepository(store)
    asset_repo = FakeAssetRepository(store)
    tenant_repo = FakeTenantRepository(store)
    session_repo = FakeSessionRepository(store)
    notification_repo = FakeNotificationRepository(store)

    async def _dummy_session() -> AsyncIterator[DummyAsyncSession]:
        yield DummyAsyncSession()

    async def _fake_db_session(tenant_id: UUID) -> AsyncIterator[DummyAsyncSession]:
        _ = tenant_id
        yield DummyAsyncSession()

    auth_svc = AuthService(
        auth_repo=auth_repo,  # type: ignore[arg-type]
        audit_repo=audit_repo,  # type: ignore[arg-type]
        settings=test_settings,
        session_repo=session_repo,  # type: ignore[arg-type]
        notification_repo=notification_repo,  # type: ignore[arg-type]
    )
    tenant_svc = TenantService(
        tenant_repo=tenant_repo,  # type: ignore[arg-type]
        iam_repo=iam_repo,  # type: ignore[arg-type]
        audit_repo=audit_repo,  # type: ignore[arg-type]
        settings=test_settings,
    )
    session_svc = SessionService(
        session_repo=session_repo,  # type: ignore[arg-type]
        auth_repo=auth_repo,  # type: ignore[arg-type]
        notification_repo=notification_repo,  # type: ignore[arg-type]
        audit_repo=audit_repo,  # type: ignore[arg-type]
    )
    finding_repo = FakeFindingRepository(store)
    dispatcher = make_recording_dispatcher(store, test_settings)

    notification_svc = NotificationService(
        notification_repo=notification_repo,  # type: ignore[arg-type]
        session_repo=session_repo,  # type: ignore[arg-type]
        audit_repo=audit_repo,  # type: ignore[arg-type]
        finding_repo=finding_repo,  # type: ignore[arg-type]
        settings=test_settings,
        dispatcher=dispatcher,
    )
    oidc_pkce_svc = OidcPkceService(
        auth_repo=auth_repo,  # type: ignore[arg-type]
        audit_repo=audit_repo,  # type: ignore[arg-type]
        auth_service=auth_svc,
        settings=test_settings,
    )

    application.dependency_overrides[get_db_session] = _dummy_session
    application.dependency_overrides[get_auth_db_session] = _dummy_session
    application.dependency_overrides[get_self_db_session] = _dummy_session
    application.dependency_overrides[get_tenant_db_session] = _dummy_session
    application.dependency_overrides[get_platform_db_session] = _dummy_session
    application.dependency_overrides[get_auth_rate_limiter] = lambda: rate_limiter
    application.dependency_overrides[get_denial_audit_recorder] = lambda: audit_repo.create_event
    application.dependency_overrides[get_health_service] = lambda: HealthService(
        repository=fake_health_repo,  # type: ignore[arg-type]
        settings=test_settings,
    )
    application.dependency_overrides[get_auth_service] = lambda: auth_svc
    application.dependency_overrides[get_tenant_auth_service] = lambda: auth_svc
    application.dependency_overrides[get_oidc_pkce_service] = lambda: oidc_pkce_svc
    application.dependency_overrides[get_session_service] = lambda: session_svc
    application.dependency_overrides[get_notification_service] = lambda: notification_svc
    application.dependency_overrides[get_invite_acceptance_service] = lambda: tenant_svc
    application.dependency_overrides[get_tenant_service] = lambda: tenant_svc
    application.dependency_overrides[get_platform_tenant_service] = lambda: tenant_svc
    application.dependency_overrides[get_iam_service] = lambda: IamService(
        iam_repo=iam_repo,  # type: ignore[arg-type]
        auth_repo=auth_repo,  # type: ignore[arg-type]
        audit_repo=audit_repo,  # type: ignore[arg-type]
    )
    application.dependency_overrides[get_asset_service] = lambda: AssetService(
        asset_repo=asset_repo,  # type: ignore[arg-type]
        iam_repo=iam_repo,  # type: ignore[arg-type]
        audit_repo=audit_repo,  # type: ignore[arg-type]
        enrichment_repo=FakeEnrichmentRepository(store),
    )
    application.dependency_overrides[get_scan_service] = lambda: scan_service

    def _make_connector_service() -> ConnectorService:
        return ConnectorService(
            connector_repo=FakeConnectorRepository(store),  # type: ignore[arg-type]
            iam_repo=iam_repo,  # type: ignore[arg-type]
            audit_repo=audit_repo,  # type: ignore[arg-type]
            encryption_service=CredentialEncryptionService.from_settings(test_settings),
            time_budget_seconds=test_settings.connector_time_budget_seconds,
        )

    application.dependency_overrides[get_connector_service] = _make_connector_service
    application.dependency_overrides[get_webhook_connector_service] = _make_connector_service
    application.dependency_overrides[get_webhook_db_session] = _fake_db_session

    def _make_collector_service() -> CollectorService:
        return CollectorService(
            collector_repo=FakeCollectorRepository(store),  # type: ignore[arg-type]
            connector_repo=FakeConnectorRepository(store),  # type: ignore[arg-type]
            iam_repo=iam_repo,  # type: ignore[arg-type]
            audit_repo=audit_repo,  # type: ignore[arg-type]
            encryption_service=CredentialEncryptionService.from_settings(test_settings),
            rate_limiter=rate_limiter,
            settings=test_settings,
            scan_service=scan_service,
        )

    application.dependency_overrides[get_collector_service] = _make_collector_service
    application.dependency_overrides[get_collector_machine_service] = _make_collector_service

    def _make_connector_alert_service() -> ConnectorAlertService:
        return ConnectorAlertService(
            scheduler_repo=FakeSchedulerRepository(store),  # type: ignore[arg-type]
            audit_repo=audit_repo,  # type: ignore[arg-type]
        )

    def _make_scheduler_service() -> SchedulerService:
        return SchedulerService(
            settings=test_settings,
            session_provider=FakeSchedulerSessionProvider(
                store=store,
                iam_repo=iam_repo,
                audit_repo=audit_repo,
                settings=test_settings,
            ),
        )

    application.dependency_overrides[get_connector_alert_service] = _make_connector_alert_service
    application.dependency_overrides[get_scheduler_service] = _make_scheduler_service

    def _make_identity_service() -> IdentityService:
        return IdentityService(
            identity_repo=FakeIdentityRepository(store),  # type: ignore[arg-type]
            audit_repo=audit_repo,  # type: ignore[arg-type]
        )

    application.dependency_overrides[get_identity_service] = _make_identity_service

    def _make_vulnerability_risk_service() -> VulnerabilityRiskService:
        return VulnerabilityRiskService(
            enrichment_repo=FakeEnrichmentRepository(store),  # type: ignore[arg-type]
            audit_repo=audit_repo,  # type: ignore[arg-type]
            settings=test_settings,
        )

    application.dependency_overrides[get_vulnerability_risk_service] = (
        _make_vulnerability_risk_service
    )

    integration_repo = FakeIntegrationRepository(store)
    integration_http_client = _RecordingIntegrationHttpClient(store)
    encryption_svc = CredentialEncryptionService.from_settings(test_settings)

    def _make_api_key_service() -> ApiKeyService:
        return ApiKeyService(
            integration_repo=integration_repo,  # type: ignore[arg-type]
            audit_repo=audit_repo,  # type: ignore[arg-type]
        )

    def _make_outbound_webhook_service() -> OutboundWebhookService:
        return OutboundWebhookService(
            integration_repo=integration_repo,  # type: ignore[arg-type]
            audit_repo=audit_repo,  # type: ignore[arg-type]
            settings=test_settings,
            encryption_service=encryption_svc,
            http_client=integration_http_client,
            dns_resolver=_fake_public_dns_resolver,
        )

    def _make_ticketing_service() -> TicketingIntegrationService:
        return TicketingIntegrationService(
            integration_repo=integration_repo,  # type: ignore[arg-type]
            finding_repo=finding_repo,  # type: ignore[arg-type]
            audit_repo=audit_repo,  # type: ignore[arg-type]
            settings=test_settings,
            encryption_service=encryption_svc,
            http_client=integration_http_client,
            outbound_webhook_service=_make_outbound_webhook_service(),
            dns_resolver=_fake_public_dns_resolver,
        )

    def _make_finding_service() -> FindingService:
        return FindingService(
            finding_repo=finding_repo,  # type: ignore[arg-type]
            audit_repo=audit_repo,  # type: ignore[arg-type]
            settings=test_settings,
            dispatcher=dispatcher,
            ticketing_service=_make_ticketing_service(),
            outbound_webhook_service=_make_outbound_webhook_service(),
        )

    async def _fake_api_key_authenticator(raw_key: str, client_ip: str | None) -> Principal:
        key_hash = hash_opaque_token(raw_key.strip())
        record = await integration_repo.get_api_key_by_hash(key_hash=key_hash)
        if record is None:
            raise AuthenticationError("Invalid or unrecognized API key.")
        now = datetime.now(UTC)
        if record.revoked_at is not None:
            raise AuthenticationError("This API key has been revoked.")
        if record.expires_at is not None and record.expires_at <= now:
            raise AuthenticationError("This API key has expired.")
        record.last_used_at = now
        if client_ip:
            record.last_used_ip = client_ip[:64]
        await integration_repo.save_api_key(record)
        return Principal(
            user_id=record.created_by_user_id or record.id,
            tenant_id=record.tenant_id,
            email=f"api-key:{record.key_prefix}",
            role=Role(record.role),
            auth_provider="api_key",
            auth_method="api_key",
            api_key_id=record.id,
            api_key_scopes=tuple(record.scopes or ()),
        )

    def _make_reporting_service() -> ReportingService:
        return ReportingService(
            reporting_repo=FakeReportingRepository(store),
            audit_repo=audit_repo,  # type: ignore[arg-type]
            cache=FakeDashboardCache(store),
            settings=test_settings,
        )

    def _make_assessment_service() -> AssessmentService:
        return AssessmentService(
            assessment_repo=FakeAssessmentRepository(store),  # type: ignore[arg-type]
            audit_repo=audit_repo,  # type: ignore[arg-type]
            settings=test_settings,
        )

    application.dependency_overrides[get_api_key_authenticator] = (
        lambda: _fake_api_key_authenticator
    )
    application.dependency_overrides[get_api_key_service] = _make_api_key_service
    application.dependency_overrides[get_outbound_webhook_service] = _make_outbound_webhook_service
    application.dependency_overrides[get_ticketing_service] = _make_ticketing_service
    application.dependency_overrides[get_webhook_ticketing_dependencies] = lambda: (
        _make_ticketing_service(),
        _make_finding_service(),
    )
    application.dependency_overrides[get_finding_service] = _make_finding_service
    application.dependency_overrides[get_reporting_service] = _make_reporting_service
    application.dependency_overrides[get_assessment_service] = _make_assessment_service
    return application


@pytest.fixture
async def client(app: FastAPI) -> AsyncIterator[AsyncClient]:
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as async_client:
        yield async_client


def seed_tenant(
    store: InMemoryStore,
    *,
    name: str,
    slug: str,
    tenant_id: UUID | None = None,
    settings: dict[str, Any] | None = None,
) -> FakeTenant:
    tenant = FakeTenant(
        id=tenant_id or uuid4(),
        name=name,
        slug=slug,
        settings=dict(settings or {}),
    )
    store.tenants[tenant.id] = tenant
    return tenant


def seed_domain(
    store: InMemoryStore,
    *,
    tenant_id: UUID,
    name: str,
    slug: str | None = None,
    description: str | None = None,
) -> FakeDomain:
    store.ensure_tenant(tenant_id)
    resolved_slug = slug or name.strip().lower().replace(" ", "-")
    domain = FakeDomain(
        id=uuid4(),
        tenant_id=tenant_id,
        name=name,
        slug=resolved_slug,
        description=description,
    )
    store.domains[domain.id] = domain
    return domain


def seed_group(
    store: InMemoryStore,
    *,
    tenant_id: UUID,
    name: str,
    slug: str | None = None,
    domain_id: UUID | None = None,
    description: str | None = None,
) -> FakeGroup:
    resolved_domain_id = domain_id or store.ensure_default_domain(tenant_id).id
    resolved_slug = slug or name.strip().lower().replace(" ", "-")
    group = FakeGroup(
        id=uuid4(),
        tenant_id=tenant_id,
        domain_id=resolved_domain_id,
        name=name,
        slug=resolved_slug,
        description=description,
    )
    store.groups[group.id] = group
    if resolved_domain_id in store.domains:
        store.domains[resolved_domain_id].groups.append(group)
    return group


def seed_team(
    store: InMemoryStore,
    *,
    organization_id: UUID,
    name: str,
    slug: str,
    domain_id: UUID | None = None,
) -> FakeGroup:
    return seed_group(
        store,
        tenant_id=organization_id,
        domain_id=domain_id,
        name=name,
        slug=slug,
    )


def seed_user(
    store: InMemoryStore,
    *,
    organization_id: UUID | None = None,
    tenant_id: UUID | None = None,
    role: Role,
    email: str,
    password: str = "KavachStrong!2026",
    full_name: str = "Test User",
    team_ids: tuple[UUID, ...] = (),
    group_ids: tuple[UUID, ...] = (),
    domain_ids: tuple[UUID, ...] = (),
    group_roles: dict[UUID, Role] | None = None,
    domain_roles: dict[UUID, Role] | None = None,
    mfa_enabled: bool = False,
    password_hash: str | None = None,
) -> FakeUser:
    tid = tenant_id or organization_id
    assert tid is not None
    store.ensure_tenant(tid)
    user_id = uuid4()
    resolved_groups = tuple(dict.fromkeys((*group_ids, *team_ids)))
    g_roles = group_roles or {}
    d_roles = domain_roles or {}

    d_memberships = [
        FakeDomainMembership(
            tenant_id=tid,
            domain_id=did,
            user_id=user_id,
            role=d_roles.get(did, role).value,
        )
        for did in domain_ids
    ]
    g_memberships = [
        FakeGroupMembership(
            tenant_id=tid,
            group_id=gid,
            user_id=user_id,
            role=g_roles.get(gid, role).value,
        )
        for gid in resolved_groups
    ]
    user = FakeUser(
        id=user_id,
        tenant_id=tid,
        role_record=store.roles[role.value],
        email=email.lower(),
        full_name=full_name,
        password_hash=password_hash if password_hash is not None else hash_password(password),
        mfa_enabled=mfa_enabled,
        domain_memberships=d_memberships,
        group_memberships=g_memberships,
    )
    store.users[user_id] = user
    for dm in d_memberships:
        if dm.domain_id in store.domains:
            store.domains[dm.domain_id].memberships.append(dm)
    for gm in g_memberships:
        if gm.group_id in store.groups:
            store.groups[gm.group_id].memberships.append(gm)
    return user


def auth_headers_for(
    user: FakeUser,
    settings: Settings,
    *,
    store: InMemoryStore | None = None,
    mfa_verified: bool | None = None,
) -> dict[str, str]:
    effective_group_ids = set(user.group_ids)
    if store is not None and user.domain_ids:
        dset = set(user.domain_ids)
        for group in store.groups.values():
            if group.tenant_id == user.tenant_id and group.domain_id in dset:
                effective_group_ids.add(group.id)

    token, _ = create_access_token(
        user_id=user.id,
        tenant_id=user.tenant_id,
        email=user.email,
        role=user.role_name,
        domain_ids=user.domain_ids,
        group_ids=tuple(effective_group_ids),
        domain_roles=user.domain_roles,
        group_roles=user.group_roles,
        mfa_verified=user.mfa_enabled if mfa_verified is None else mfa_verified,
        settings=settings,
    )
    return {"Authorization": f"Bearer {token}"}


def make_principal(
    *,
    role: Role,
    organization_id: UUID | None = None,
    tenant_id: UUID | None = None,
    team_ids: tuple[UUID, ...] = (),
    group_ids: tuple[UUID, ...] = (),
    domain_ids: tuple[UUID, ...] = (),
) -> Principal:
    tid = tenant_id or organization_id
    assert tid is not None
    return Principal(
        user_id=uuid4(),
        tenant_id=tid,
        email=f"{role.value}@kavach.local",
        role=role,
        domain_ids=domain_ids,
        group_ids=group_ids or team_ids,
    )


def seed_asset(
    store: InMemoryStore,
    *,
    organization_id: UUID | None = None,
    tenant_id: UUID | None = None,
    owner_team_id: UUID | None = None,
    owner_group_id: UUID | None = None,
    name: str,
    asset_type: str = "host",
    hostname: str | None = "app-01.internal",
    ip: str | None = "10.20.1.15",
    environment: str = "prod",
    criticality: int = 4,
    internet_exposed: bool = False,
    tags: dict[str, str] | None = None,
) -> FakeAsset:
    tid = tenant_id or organization_id
    gid = owner_group_id or owner_team_id
    assert tid is not None and gid is not None
    asset = FakeAsset(
        id=uuid4(),
        tenant_id=tid,
        owner_group_id=gid,
        name=name,
        type=asset_type,
        hostname=hostname,
        ip=ip,
        environment=environment,
        criticality=criticality,
        internet_exposed=internet_exposed,
        tags=dict(tags or {}),
    )
    store.assets[asset.id] = asset
    return asset


def override_principal(app: FastAPI, principal: Principal) -> None:
    async def _provider() -> Principal:
        return principal

    app.dependency_overrides[get_current_principal] = _provider
