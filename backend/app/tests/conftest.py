from __future__ import annotations

import os
from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any
from uuid import UUID, uuid4

import pytest
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient

os.environ.setdefault("APP_ENV", "test")
os.environ.setdefault("SECRET_KEY", "test-only-secret-key-with-at-least-32-chars!!")
os.environ.setdefault("ENCRYPTION_KEY", "k1:test-only-connector-encryption-key-32-chars!!")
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

from app.api.assets import get_asset_service
from app.api.auth import (
    get_auth_service,
    get_invite_acceptance_service,
    get_oidc_pkce_service,
    get_tenant_auth_service,
)
from app.api.connectors import get_connector_service
from app.api.webhooks import get_webhook_connector_service, get_webhook_db_session
from app.api.health import get_health_service
from app.api.iam import get_iam_service
from app.api.notifications import get_notification_service
from app.api.scans import get_scan_service
from app.api.sessions import get_session_service
from app.api.tenants import get_platform_tenant_service, get_tenant_service
from app.connectors.base import NormalizedAsset, NormalizedAssetIdentifier, NormalizedFinding
from app.core.config import Settings, get_settings
from app.core.crypto import create_access_token, hash_password
from app.core.encryption import CredentialEncryptionService
from app.core.database import (
    get_auth_db_session,
    get_db_session,
    get_platform_db_session,
    get_tenant_db_session,
)
from app.core.pagination import decode_cursor, encode_cursor
from app.core.rate_limit import AuthRateLimiter, get_auth_rate_limiter
from app.core.security import Principal, Role, get_current_principal, get_denial_audit_recorder
from app.main import create_app
from app.models.connector import (
    ConnectorStatus,
    FindingSourceState,
    SyncRunStatus,
)
from app.models.mobile import ClientType, DigestFrequency
from app.models.scan import FindingStatus
from app.repositories.health_repository import ProbeResult
from app.schemas.asset import AssetSortField, SortDirection
from app.services.asset_service import AssetService
from app.services.auth_service import AuthService
from app.services.connector_service import ConnectorService
from app.services.health_service import HealthService
from app.services.iam_service import IamService
from app.services.jobs import JobDispatchResult, ScanJobRunner
from app.services.notification_service import NotificationService
from app.services.oidc_pkce_service import OidcPkceService
from app.services.scan_service import ScanService
from app.services.session_service import SessionService
from app.services.tenant_service import TenantService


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
    description: str | None = None
    cvss_score: float | None = None
    cwe_id: str | None = None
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
        self.refresh_tokens: dict[str, FakeRefreshToken] = {}
        self.device_sessions: dict[UUID, FakeDeviceSession] = {}
        self.push_tokens: dict[UUID, FakePushToken] = {}
        self.notification_preferences: dict[tuple[UUID, UUID], FakeNotificationPreference] = {}
        self.recovery_codes: list[FakeRecoveryCode] = []
        self.audit_logs: list[FakeAuditLog] = []
        self.tenant_invites: dict[UUID, FakeTenantInvite] = {}

    def ensure_tenant(self, tenant_id: UUID, *, name: str | None = None, slug: str | None = None) -> FakeTenant:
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
            items = [c for c in items if (c.created_at, c.id) < (decoded.sort_value, decoded.item_id)]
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
            items = [r for r in items if (r.created_at, r.id) < (decoded.sort_value, decoded.item_id)]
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
        matched: FakeAsset | None = None
        if normalized_asset.identifiers:
            pairs = {(i.kind.value, i.value.strip()) for i in normalized_asset.identifiers if i.value.strip()}
            for ident in self._store.asset_identifiers.values():
                if ident.tenant_id == tenant_id and (ident.kind, ident.value) in pairs:
                    candidate = self._store.assets.get(ident.asset_id)
                    if candidate is not None and candidate.tenant_id == tenant_id and candidate.deleted_at is None:
                        matched = candidate
                        break

        if matched is None:
            name_lower = normalized_asset.name.strip().lower()
            host_lower = (normalized_asset.hostname or "").strip().lower()
            ip_clean = (normalized_asset.ip_address or "").strip()
            for asset in self._store.assets.values():
                if asset.tenant_id != tenant_id or asset.deleted_at is not None:
                    continue
                if (
                    asset.name.strip().lower() == name_lower
                    or (host_lower and (asset.hostname or "").strip().lower() == host_lower)
                    or (ip_clean and asset.ip == ip_clean)
                ):
                    matched = asset
                    break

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
            matched = FakeAsset(
                id=uuid4(),
                tenant_id=tenant_id,
                owner_group_id=owner_group_id,
                name=normalized_asset.name.strip()[:160],
                type=normalized_asset.asset_type.value,
                environment=normalized_asset.environment.value,
                ip=normalized_asset.ip_address,
                hostname=normalized_asset.hostname,
                criticality=resolved_criticality,
                tags=incoming_tags,
            )
            self._store.assets[matched.id] = matched
        else:
            if normalized_asset.hostname and not matched.hostname:
                matched.hostname = normalized_asset.hostname
            if normalized_asset.ip_address and not matched.ip:
                matched.ip = normalized_asset.ip_address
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
            identifiers=normalized_asset.identifiers,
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
        connector_id: UUID,
        source: str,
        asset: FakeAsset,
        normalized: NormalizedFinding,
    ) -> str:
        if normalized.plugin_id and normalized.plugin_id.strip():
            ext_vuln = f"{source}:plugin:{normalized.plugin_id.strip()}"[:160]
        elif normalized.cve_id and normalized.cve_id.strip():
            ext_vuln = normalized.cve_id.strip().upper()[:160]
        else:
            ext_vuln = f"{source}:{normalized.source_finding_id}"[:160]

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
        if vuln is None:
            vuln = FakeVulnerability(
                id=uuid4(),
                tenant_id=tenant_id,
                external_id=ext_vuln,
                title=normalized.title,
                severity=normalized.severity.value,
                description=normalized.description,
                cvss_score=normalized.cvss_score,
                remediation=normalized.remediation,
                references=references,
            )
            self._store.vulnerabilities[vuln.id] = vuln
        else:
            vuln.title = normalized.title
            vuln.severity = normalized.severity.value
            if normalized.description:
                vuln.description = normalized.description
            if normalized.cvss_score is not None:
                vuln.cvss_score = normalized.cvss_score
            if normalized.remediation:
                vuln.remediation = normalized.remediation
            if references:
                vuln.references = list(dict.fromkeys([*(vuln.references or []), *references]))
            vuln.updated_at = datetime.now(UTC)

        finding = next(
            (
                f
                for f in self._store.findings.values()
                if f.tenant_id == tenant_id
                and f.asset_id == asset.id
                and f.vulnerability_id == vuln.id
                and f.scanner == source[:32]
            ),
            None,
        )
        if normalized.state in (FindingSourceState.FIXED, FindingSourceState.CLOSED):
            target_status = FindingStatus.FIXED.value
        elif normalized.state == FindingSourceState.SUPPRESSED:
            target_status = FindingStatus.ACCEPTED_RISK.value
        elif normalized.state == FindingSourceState.REOPENED:
            target_status = FindingStatus.REOPENED.value
        else:
            target_status = FindingStatus.OPEN.value

        if finding is None:
            finding = FakeFinding(
                id=uuid4(),
                tenant_id=tenant_id,
                asset_id=asset.id,
                vulnerability_id=vuln.id,
                scanner=source[:32],
                status=target_status,
                severity=normalized.severity.value,
                port=normalized.port,
                protocol=normalized.protocol,
                location=normalized.location,
                evidence=normalized.evidence,
                first_seen_at=normalized.first_seen,
                last_seen_at=normalized.last_seen,
                last_scan_id=None,
                reopened_count=1 if target_status == FindingStatus.REOPENED.value else 0,
            )
            self._store.findings[finding.id] = finding
            outcome = "closed" if target_status == FindingStatus.FIXED.value else "new"
        else:
            if target_status == FindingStatus.FIXED.value:
                finding.status = FindingStatus.FIXED.value
                outcome = "closed"
            elif target_status == FindingStatus.ACCEPTED_RISK.value:
                finding.status = FindingStatus.ACCEPTED_RISK.value
                outcome = "updated"
            elif target_status == FindingStatus.REOPENED.value:
                if finding.status != FindingStatus.REOPENED.value:
                    finding.reopened_count += 1
                finding.status = FindingStatus.REOPENED.value
                outcome = "updated"
            elif finding.status == FindingStatus.FIXED.value:
                finding.status = FindingStatus.REOPENED.value
                finding.reopened_count += 1
                outcome = "updated"
            else:
                outcome = "updated"
            finding.severity = normalized.severity.value
            finding.last_seen_at = max(finding.last_seen_at, normalized.last_seen)
            if normalized.evidence:
                finding.evidence = normalized.evidence
            finding.updated_at = datetime.now(UTC)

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
                source=source,
                source_finding_id=normalized.source_finding_id,
                source_severity=normalized.source_severity,
                source_score=normalized.source_score,
                first_seen=normalized.first_seen,
                last_seen=normalized.last_seen,
                state=normalized.state.value,
                payload_sha256=normalized.payload_sha256,
            )
            self._store.finding_sources[fs.id] = fs
        else:
            existing_source.finding_id = finding.id
            existing_source.connector_id = connector_id
            existing_source.source_severity = normalized.source_severity
            existing_source.source_score = normalized.source_score
            existing_source.last_seen = max(existing_source.last_seen, normalized.last_seen)
            existing_source.state = normalized.state.value
            existing_source.payload_sha256 = normalized.payload_sha256
            existing_source.updated_at = datetime.now(UTC)

        return outcome

    async def close_finding_sources(
        self,
        *,
        tenant_id: UUID,
        source: str,
        source_finding_ids: Any,
    ) -> int:
        ids = {str(item).strip() for item in source_finding_ids if str(item).strip()}
        now = datetime.now(UTC)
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
                row.updated_at = now
                finding = self._store.findings.get(row.finding_id)
                if finding is not None and finding.tenant_id == tenant_id:
                    finding.status = FindingStatus.FIXED.value
                    finding.updated_at = now
                closed += 1
        return closed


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

    async def update_tenant_settings(self, tenant: FakeTenant, *, settings: dict[str, Any]) -> FakeTenant:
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
            (d for d in self._store.domains.values() if d.tenant_id == tenant_id and d.slug == target),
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
            (g for g in self._store.groups.values() if g.tenant_id == tenant_id and g.slug == target),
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

    async def save_user(self, user: FakeUser) -> FakeUser:
        self._store.users[user.id] = user
        return user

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

    async def get_user_by_email_in_org(self, *, organization_id: UUID, email: str) -> FakeUser | None:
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
            (g for g in self._store.groups.values() if g.tenant_id == tenant_id and g.slug == cleaned),
            None,
        )

    async def get_team_by_slug_in_org(self, *, organization_id: UUID, slug: str) -> FakeGroup | None:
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
            a
            for a in self._store.assets.values()
            if a.tenant_id == tid and a.deleted_at is None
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
        for vuln in self._store.vulnerabilities.values():
            if vuln.tenant_id == tid and vuln.external_id == external_id:
                if not vuln.description and description:
                    vuln.description = description
                if vuln.cvss_score is None and cvss_score is not None:
                    vuln.cvss_score = cvss_score
                if not vuln.cwe_id and cwe_id:
                    vuln.cwe_id = cwe_id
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
            title=title,
            severity=severity,
            description=description,
            cvss_score=cvss_score,
            cwe_id=cwe_id,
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
        scanner: str,
    ) -> FakeFinding | None:
        return next(
            (
                f
                for f in self._store.findings.values()
                if f.tenant_id == tenant_id
                and f.asset_id == asset_id
                and f.vulnerability_id == vulnerability_id
                and f.scanner == scanner
            ),
            None,
        )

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
            if (
                finding.tenant_id == tid
                and finding.asset_id in asset_ids
                and finding.scanner == scanner
                and finding.status in active
                and finding.id not in seen_finding_ids
            ):
                finding.status = FindingStatus.POSSIBLY_FIXED.value
                finding.last_scan_id = scan_id
                finding.updated_at = now
                updated += 1
        return updated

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

    async def get_push_token_by_id(self, *, tenant_id: UUID, token_id: UUID) -> FakePushToken | None:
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


class DummyAsyncSession:
    async def commit(self) -> None:
        return None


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
    notification_svc = NotificationService(
        notification_repo=notification_repo,  # type: ignore[arg-type]
        session_repo=session_repo,  # type: ignore[arg-type]
        audit_repo=audit_repo,  # type: ignore[arg-type]
    )
    oidc_pkce_svc = OidcPkceService(
        auth_repo=auth_repo,  # type: ignore[arg-type]
        audit_repo=audit_repo,  # type: ignore[arg-type]
        auth_service=auth_svc,
        settings=test_settings,
    )

    application.dependency_overrides[get_db_session] = _dummy_session
    application.dependency_overrides[get_auth_db_session] = _dummy_session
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
    slug: str,
    description: str | None = None,
) -> FakeDomain:
    store.ensure_tenant(tenant_id)
    domain = FakeDomain(
        id=uuid4(),
        tenant_id=tenant_id,
        name=name,
        slug=slug,
        description=description,
    )
    store.domains[domain.id] = domain
    return domain


def seed_group(
    store: InMemoryStore,
    *,
    tenant_id: UUID,
    name: str,
    slug: str,
    domain_id: UUID | None = None,
    description: str | None = None,
) -> FakeGroup:
    resolved_domain_id = domain_id or store.ensure_default_domain(tenant_id).id
    group = FakeGroup(
        id=uuid4(),
        tenant_id=tenant_id,
        domain_id=resolved_domain_id,
        name=name,
        slug=slug,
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
        password_hash=hash_password(password),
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
        mfa_verified=user.mfa_enabled,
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
