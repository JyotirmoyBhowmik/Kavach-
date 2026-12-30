from __future__ import annotations

import uuid
from datetime import datetime
from enum import StrEnum
from typing import Any

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    Float,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, TimestampMixin, UUIDPrimaryKeyMixin


class ConnectorStatus(StrEnum):
    """Operational lifecycle state of a tenant connector."""

    ACTIVE = "active"
    DISABLED = "disabled"
    ERROR = "error"


class SyncRunStatus(StrEnum):
    """Execution status of an idempotent, resumable connector sync run."""

    QUEUED = "queued"
    RUNNING = "running"
    PARTIAL = "partial"
    COMPLETED = "completed"
    FAILED = "failed"


class AssetIdentifierKind(StrEnum):
    """Canonical cross-vendor asset correlation identifier kinds."""

    HOSTNAME = "hostname"
    IP = "ip"
    FQDN = "fqdn"
    MAC = "mac"
    CLOUD_INSTANCE_ID = "cloud_instance_id"
    AZURE_RESOURCE_ID = "azure_resource_id"
    TENABLE_ASSET_UUID = "tenable_asset_uuid"
    CROWDSTRIKE_AID = "crowdstrike_aid"
    AGENT_ID = "agent_id"
    CONTAINER_IMAGE_DIGEST = "container_image_digest"
    AWS_RESOURCE_ARN = "aws_resource_arn"
    MDE_DEVICE_ID = "mde_device_id"
    MACHINE_ID_HASH = "machine_id_hash"
    BIOS_UUID = "bios_uuid"


class FindingSourceState(StrEnum):
    """Source-reported lifecycle state for a canonical finding_source link."""

    OPEN = "open"
    FIXED = "fixed"
    REOPENED = "reopened"
    SUPPRESSED = "suppressed"
    CLOSED = "closed"
    STALE = "stale"


class Connector(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Tenant-scoped external scanner/cloud/EDR connector configuration (credentials encrypted at rest)."""

    __tablename__ = "connectors"
    __table_args__ = (
        UniqueConstraint("tenant_id", "id", name="uq_connectors_tenant_id"),
        UniqueConstraint("tenant_id", "name", name="uq_connectors_tenant_name"),
        ForeignKeyConstraint(
            ["tenant_id", "owner_group_id"],
            ["groups.tenant_id", "groups.id"],
            name="fk_connectors_tenant_group",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "created_by_user_id"],
            ["users.tenant_id", "users.id"],
            name="fk_connectors_tenant_created_by",
        ),
        CheckConstraint(
            "status IN ('active', 'disabled', 'error')",
            name="ck_connectors_status_valid",
        ),
        Index("ix_connectors_tenant_id", "tenant_id"),
        Index("ix_connectors_tenant_type", "tenant_id", "type"),
        Index("ix_connectors_tenant_group", "tenant_id", "owner_group_id"),
        Index("ix_connectors_tenant_status", "tenant_id", "status"),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
    )
    owner_group_id: Mapped[uuid.UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    type: Mapped[str] = mapped_column(String(32), nullable=False)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    config: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    credentials_encrypted: Mapped[str] = mapped_column(Text, nullable=False)
    credentials_key_id: Mapped[str] = mapped_column(String(64), nullable=False, default="primary")
    status: Mapped[str] = mapped_column(
        String(24),
        nullable=False,
        default=ConnectorStatus.ACTIVE.value,
    )
    schedule: Mapped[str] = mapped_column(String(64), nullable=False, default="manual")
    last_success_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    consecutive_failures: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    next_retry_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    failure_alerted_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    created_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), nullable=True
    )


class SyncRun(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Resumable checkpointed execution record for a tenant connector sync."""

    __tablename__ = "sync_runs"
    __table_args__ = (
        UniqueConstraint("tenant_id", "id", name="uq_sync_runs_tenant_id"),
        ForeignKeyConstraint(
            ["tenant_id", "connector_id"],
            ["connectors.tenant_id", "connectors.id"],
            name="fk_sync_runs_tenant_connector",
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "triggered_by_user_id"],
            ["users.tenant_id", "users.id"],
            name="fk_sync_runs_tenant_triggered_by",
        ),
        CheckConstraint(
            "status IN ('queued', 'running', 'partial', 'completed', 'failed')",
            name="ck_sync_runs_status_valid",
        ),
        Index("ix_sync_runs_tenant_id", "tenant_id"),
        Index("ix_sync_runs_tenant_connector_created", "tenant_id", "connector_id", "created_at"),
        Index("ix_sync_runs_tenant_status", "tenant_id", "status"),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
    )
    connector_id: Mapped[uuid.UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    triggered_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), nullable=True
    )
    status: Mapped[str] = mapped_column(
        String(24),
        nullable=False,
        default=SyncRunStatus.QUEUED.value,
    )
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    cursor: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    new_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    updated_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    closed_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    failed_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    error_summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    last_payload_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)


class AssetIdentifier(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Canonical cross-vendor asset identifier used to correlate assets across connectors."""

    __tablename__ = "asset_identifiers"
    __table_args__ = (
        UniqueConstraint(
            "tenant_id",
            "kind",
            "value",
            "source",
            name="uq_asset_identifiers_tenant_kind_value_source",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "asset_id"],
            ["assets.tenant_id", "assets.id"],
            name="fk_asset_identifiers_tenant_asset",
            ondelete="CASCADE",
        ),
        CheckConstraint(
            "kind IN ('hostname', 'ip', 'fqdn', 'mac', 'cloud_instance_id', "
            "'azure_resource_id', 'tenable_asset_uuid', 'crowdstrike_aid', 'agent_id', "
            "'container_image_digest', 'aws_resource_arn', 'mde_device_id', "
            "'machine_id_hash', 'bios_uuid')",
            name="ck_asset_identifiers_kind_valid",
        ),
        Index("ix_asset_identifiers_tenant_id", "tenant_id"),
        Index("ix_asset_identifiers_tenant_asset", "tenant_id", "asset_id"),
        Index("ix_asset_identifiers_tenant_lookup", "tenant_id", "kind", "value"),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
    )
    asset_id: Mapped[uuid.UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    kind: Mapped[str] = mapped_column(String(32), nullable=False)
    value: Mapped[str] = mapped_column(String(512), nullable=False)
    source: Mapped[str] = mapped_column(String(64), nullable=False)


class FindingSource(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Provenance record linking a canonical Kavach finding to an external connector finding."""

    __tablename__ = "finding_sources"
    __table_args__ = (
        UniqueConstraint(
            "tenant_id",
            "source",
            "source_finding_id",
            name="uq_finding_sources_tenant_source_external_id",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "finding_id"],
            ["findings.tenant_id", "findings.id"],
            name="fk_finding_sources_tenant_finding",
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "connector_id"],
            ["connectors.tenant_id", "connectors.id"],
            name="fk_finding_sources_tenant_connector",
            ondelete="SET NULL",
        ),
        CheckConstraint(
            "state IN ('open', 'fixed', 'reopened', 'suppressed', 'closed', 'stale')",
            name="ck_finding_sources_state_valid",
        ),
        Index("ix_finding_sources_tenant_id", "tenant_id"),
        Index("ix_finding_sources_tenant_finding", "tenant_id", "finding_id"),
        Index("ix_finding_sources_tenant_connector", "tenant_id", "connector_id"),
        Index("ix_finding_sources_tenant_state", "tenant_id", "state"),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
    )
    finding_id: Mapped[uuid.UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    connector_id: Mapped[uuid.UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True)
    source: Mapped[str] = mapped_column(String(64), nullable=False)
    source_finding_id: Mapped[str] = mapped_column(String(255), nullable=False)
    source_severity: Mapped[str] = mapped_column(String(32), nullable=False)
    source_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    state: Mapped[str] = mapped_column(
        String(24),
        nullable=False,
        default=FindingSourceState.OPEN.value,
    )
    verified_fix_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    source_asset_id: Mapped[uuid.UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True)
    payload_sha256: Mapped[str] = mapped_column(String(64), nullable=False)


class ConnectorMappingTemplate(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Tenant-scoped reusable generic connector mapping template (save/export/import per tenant)."""

    __tablename__ = "connector_mapping_templates"
    __table_args__ = (
        UniqueConstraint("tenant_id", "id", name="uq_connector_mapping_templates_tenant_id"),
        UniqueConstraint("tenant_id", "name", name="uq_connector_mapping_templates_tenant_name"),
        ForeignKeyConstraint(
            ["tenant_id", "created_by_user_id"],
            ["users.tenant_id", "users.id"],
            name="fk_connector_mapping_templates_tenant_created_by",
        ),
        CheckConstraint(
            "mode IN ('rest_pull', 'webhook', 'file_fetch')",
            name="ck_connector_mapping_templates_mode_valid",
        ),
        Index("ix_connector_mapping_templates_tenant_id", "tenant_id"),
        Index("ix_connector_mapping_templates_tenant_mode", "tenant_id", "mode"),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
    )
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    mode: Mapped[str] = mapped_column(String(24), nullable=False, default="rest_pull")
    vendor_hint: Mapped[str | None] = mapped_column(String(80), nullable=True)
    schema_version: Mapped[str] = mapped_column(String(16), nullable=False, default="1.0")
    definition: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    created_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), nullable=True
    )


class ConnectorAlertType(StrEnum):
    """Alert categories raised by the serverless sync scheduler for tenant administrators."""

    REPEATED_FAILURE = "repeated_failure"
    STUCK_RUN = "stuck_run"


class ConnectorAlertStatus(StrEnum):
    """Lifecycle status of a tenant-scoped connector failure alert."""

    OPEN = "open"
    ACKNOWLEDGED = "acknowledged"
    RESOLVED = "resolved"


class ConnectorAlert(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Tenant-scoped repeated-failure / stuck-run alert surfaced to tenant administrators."""

    __tablename__ = "connector_alerts"
    __table_args__ = (
        UniqueConstraint("tenant_id", "id", name="uq_connector_alerts_tenant_id"),
        ForeignKeyConstraint(
            ["tenant_id", "connector_id"],
            ["connectors.tenant_id", "connectors.id"],
            name="fk_connector_alerts_tenant_connector",
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "owner_group_id"],
            ["groups.tenant_id", "groups.id"],
            name="fk_connector_alerts_tenant_group",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "acknowledged_by_user_id"],
            ["users.tenant_id", "users.id"],
            name="fk_connector_alerts_tenant_ack_by",
        ),
        CheckConstraint(
            "alert_type IN ('repeated_failure', 'stuck_run')",
            name="ck_connector_alerts_type_valid",
        ),
        CheckConstraint(
            "severity IN ('warning', 'critical')",
            name="ck_connector_alerts_severity_valid",
        ),
        CheckConstraint(
            "status IN ('open', 'acknowledged', 'resolved')",
            name="ck_connector_alerts_status_valid",
        ),
        Index("ix_connector_alerts_tenant_id", "tenant_id"),
        Index("ix_connector_alerts_tenant_status", "tenant_id", "status"),
        Index("ix_connector_alerts_tenant_connector", "tenant_id", "connector_id"),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
    )
    connector_id: Mapped[uuid.UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    owner_group_id: Mapped[uuid.UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    alert_type: Mapped[str] = mapped_column(
        String(32), nullable=False, default=ConnectorAlertType.REPEATED_FAILURE.value
    )
    severity: Mapped[str] = mapped_column(String(16), nullable=False, default="critical")
    status: Mapped[str] = mapped_column(
        String(24), nullable=False, default=ConnectorAlertStatus.OPEN.value
    )
    consecutive_failures: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    message: Mapped[str] = mapped_column(Text, nullable=False)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    notified_admin_emails: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    acknowledged_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), nullable=True
    )
    acknowledged_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class InternalJobNonce(Base):
    """Replay-protection ledger recording consumed HMAC nonces for /internal/jobs/run."""

    __tablename__ = "internal_job_nonces"
    __table_args__ = (Index("ix_internal_job_nonces_expires_at", "expires_at"),)

    nonce: Mapped[str] = mapped_column(String(128), primary_key=True, nullable=False)
    endpoint: Mapped[str] = mapped_column(String(128), nullable=False)
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class MatchConfidenceTier(StrEnum):
    """Ordered asset identity matching confidence tiers."""

    CLOUD_ID = "cloud_id"
    AGENT_ID = "agent_id"
    FQDN = "fqdn"
    HOSTNAME_IP = "hostname_ip"
    HOSTNAME_ONLY = "hostname_only"
    IP_ONLY = "ip_only"


class AssetMatchCandidateStatus(StrEnum):
    """Review lifecycle of a flagged low-confidence asset match."""

    PENDING = "pending"
    MERGED = "merged"
    DISMISSED = "dismissed"


class AssetMatchCandidate(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Flagged low-confidence asset match awaiting manual merge or dismissal."""

    __tablename__ = "asset_match_candidates"
    __table_args__ = (
        UniqueConstraint("tenant_id", "id", name="uq_asset_match_candidates_tenant_id"),
        ForeignKeyConstraint(
            ["tenant_id", "source_asset_id"],
            ["assets.tenant_id", "assets.id"],
            name="fk_asset_match_candidates_source_asset",
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "target_asset_id"],
            ["assets.tenant_id", "assets.id"],
            name="fk_asset_match_candidates_target_asset",
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "resolved_by_user_id"],
            ["users.tenant_id", "users.id"],
            name="fk_asset_match_candidates_resolved_by",
        ),
        CheckConstraint(
            "status IN ('pending', 'merged', 'dismissed')",
            name="ck_asset_match_candidates_status_valid",
        ),
        CheckConstraint(
            "source_asset_id <> target_asset_id",
            name="ck_asset_match_candidates_distinct_assets",
        ),
        Index("ix_asset_match_candidates_tenant_status", "tenant_id", "status"),
        Index(
            "ix_asset_match_candidates_tenant_assets",
            "tenant_id",
            "source_asset_id",
            "target_asset_id",
        ),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
    )
    source_asset_id: Mapped[uuid.UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    target_asset_id: Mapped[uuid.UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    match_kind: Mapped[str] = mapped_column(String(32), nullable=False)
    match_value: Mapped[str] = mapped_column(String(512), nullable=False)
    confidence_tier: Mapped[str] = mapped_column(
        String(32), nullable=False, default=MatchConfidenceTier.IP_ONLY.value
    )
    confidence_score: Mapped[int] = mapped_column(Integer, nullable=False, default=35)
    status: Mapped[str] = mapped_column(
        String(24), nullable=False, default=AssetMatchCandidateStatus.PENDING.value
    )
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    detected_source: Mapped[str] = mapped_column(String(64), nullable=False)
    resolved_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), nullable=True
    )
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class AssetMergeEvent(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Immutable tenant-scoped audit lineage of manual asset merges and splits."""

    __tablename__ = "asset_merge_events"
    __table_args__ = (
        UniqueConstraint("tenant_id", "id", name="uq_asset_merge_events_tenant_id"),
        ForeignKeyConstraint(
            ["tenant_id", "primary_asset_id"],
            ["assets.tenant_id", "assets.id"],
            name="fk_asset_merge_events_primary_asset",
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "secondary_asset_id"],
            ["assets.tenant_id", "assets.id"],
            name="fk_asset_merge_events_secondary_asset",
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "actor_user_id"],
            ["users.tenant_id", "users.id"],
            name="fk_asset_merge_events_actor",
        ),
        CheckConstraint(
            "action IN ('merge', 'split')",
            name="ck_asset_merge_events_action_valid",
        ),
        Index("ix_asset_merge_events_tenant_created", "tenant_id", "created_at"),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
    )
    action: Mapped[str] = mapped_column(String(16), nullable=False)
    primary_asset_id: Mapped[uuid.UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    secondary_asset_id: Mapped[uuid.UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    moved_identifiers: Mapped[list[dict[str, Any]]] = mapped_column(
        JSONB, nullable=False, default=list
    )
    moved_finding_sources: Mapped[list[dict[str, Any]]] = mapped_column(
        JSONB, nullable=False, default=list
    )
    actor_user_id: Mapped[uuid.UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True)
    reason: Mapped[str | None] = mapped_column(Text, nullable=True)


class TenantSourcePriority(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Per-tenant configurable source priority order for multi-source finding deduplication."""

    __tablename__ = "tenant_source_priorities"
    __table_args__ = (
        UniqueConstraint("tenant_id", name="uq_tenant_source_priorities_tenant_id"),
        ForeignKeyConstraint(
            ["tenant_id", "updated_by_user_id"],
            ["users.tenant_id", "users.id"],
            name="fk_tenant_source_priorities_updated_by",
        ),
        Index("ix_tenant_source_priorities_tenant_id", "tenant_id"),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
    )
    source_order: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    updated_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), nullable=True
    )
