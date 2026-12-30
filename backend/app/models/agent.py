from __future__ import annotations

import uuid
from datetime import datetime
from enum import StrEnum
from typing import Any

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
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


class AgentStatus(StrEnum):
    """Lifecycle status of an enrolled endpoint agent."""

    ACTIVE = "active"
    OFFLINE = "offline"
    REVOKED = "revoked"
    DECOMMISSIONED = "decommissioned"
    SUPERSEDED = "superseded"


class PackageEcosystem(StrEnum):
    """Supported read-only OS & language package ecosystems reported by agents."""

    DEB = "deb"
    RPM = "rpm"
    APK = "apk"
    SNAP = "snap"
    FLATPAK = "flatpak"
    ARCH = "arch"
    HOMEBREW = "homebrew"
    PKGUTIL = "pkgutil"
    WINDOWS_MSI = "windows_msi"
    WINDOWS_APPX = "windows_appx"
    WINDOWS_UPDATE = "windows_update"
    WINGET = "winget"
    PYPI = "pypi"
    NPM = "npm"
    GO = "go"
    CARGO = "cargo"
    MAVEN = "maven"
    NUGET = "nuget"
    GEM = "gem"
    OS_KERNEL = "os_kernel"


class ListeningProtocol(StrEnum):
    """Network socket protocols collected on endpoints."""

    TCP = "tcp"
    TCP6 = "tcp6"
    UDP = "udp"
    UDP6 = "udp6"


class ConfigCheckStatus(StrEnum):
    """Normalized posture result for read-only configuration checks."""

    PASS = "pass"  # noqa: S105
    FAIL = "fail"
    WARN = "warn"
    NOT_APPLICABLE = "not_applicable"
    ERROR = "error"


class EnrollmentToken(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Short-lived, tenant- and group-scoped agent enrollment token (hashed SHA-256 at rest)."""

    __tablename__ = "enrollment_tokens"
    __table_args__ = (
        UniqueConstraint("tenant_id", "id", name="uq_enrollment_tokens_tenant_id"),
        UniqueConstraint("token_hash", name="uq_enrollment_tokens_token_hash"),
        ForeignKeyConstraint(
            ["tenant_id", "owner_group_id"],
            ["groups.tenant_id", "groups.id"],
            name="fk_enrollment_tokens_tenant_group",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "created_by_user_id"],
            ["users.tenant_id", "users.id"],
            name="fk_enrollment_tokens_created_by",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "revoked_by_user_id"],
            ["users.tenant_id", "users.id"],
            name="fk_enrollment_tokens_revoked_by",
        ),
        CheckConstraint("max_uses >= 1 AND max_uses <= 100", name="ck_enrollment_tokens_max_uses"),
        CheckConstraint(
            "uses_remaining >= 0 AND uses_remaining <= max_uses",
            name="ck_enrollment_tokens_uses_remaining",
        ),
        Index("ix_enrollment_tokens_tenant_id", "tenant_id"),
        Index("ix_enrollment_tokens_tenant_group", "tenant_id", "owner_group_id"),
        Index("ix_enrollment_tokens_expires_at", "tenant_id", "expires_at"),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
    )
    owner_group_id: Mapped[uuid.UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    label: Mapped[str] = mapped_column(String(120), nullable=False)
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    max_uses: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    uses_remaining: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), nullable=True
    )
    created_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), nullable=True
    )
    allowed_cidr: Mapped[str | None] = mapped_column(String(64), nullable=True)
    scope_config: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)


class Agent(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Enrolled read-only Kavach endpoint agent linked strictly to a single tenant & asset."""

    __tablename__ = "agents"
    __table_args__ = (
        UniqueConstraint("tenant_id", "id", name="uq_agents_tenant_id"),
        ForeignKeyConstraint(
            ["tenant_id", "owner_group_id"],
            ["groups.tenant_id", "groups.id"],
            name="fk_agents_tenant_group",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "asset_id"],
            ["assets.tenant_id", "assets.id"],
            name="fk_agents_tenant_asset",
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "enrollment_token_id"],
            ["enrollment_tokens.tenant_id", "enrollment_tokens.id"],
            name="fk_agents_tenant_enrollment_token",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "revoked_by_user_id"],
            ["users.tenant_id", "users.id"],
            name="fk_agents_tenant_revoked_by",
        ),
        CheckConstraint(
            "status IN ('active', 'offline', 'revoked', 'decommissioned', 'superseded')",
            name="ck_agents_status_valid",
        ),
        Index("ix_agents_tenant_id", "tenant_id"),
        Index("ix_agents_tenant_asset", "tenant_id", "asset_id"),
        Index("ix_agents_tenant_group", "tenant_id", "owner_group_id"),
        Index("ix_agents_tenant_status", "tenant_id", "status"),
        Index("ix_agents_cert_fingerprint", "credential_fingerprint"),
        Index("ix_agents_prev_cert_fingerprint", "previous_credential_fingerprint"),
        Index("ix_agents_tenant_machine_id", "tenant_id", "machine_id_sha256"),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
    )
    owner_group_id: Mapped[uuid.UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    asset_id: Mapped[uuid.UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    enrollment_token_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), nullable=True
    )
    hostname: Mapped[str] = mapped_column(String(255), nullable=False)
    status: Mapped[str] = mapped_column(
        String(24), nullable=False, default=AgentStatus.ACTIVE.value
    )
    version: Mapped[str] = mapped_column(String(64), nullable=False)
    os_family: Mapped[str] = mapped_column(String(16), nullable=False)
    os_name: Mapped[str] = mapped_column(String(80), nullable=False)
    os_version: Mapped[str] = mapped_column(String(64), nullable=False)
    os_arch: Mapped[str] = mapped_column(String(16), nullable=False)
    kernel_release: Mapped[str | None] = mapped_column(String(128), nullable=True)
    machine_id_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    bios_system_uuid: Mapped[str | None] = mapped_column(String(64), nullable=True)
    boot_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    last_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    uptime_seconds: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    resource_use: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    health_status: Mapped[str] = mapped_column(String(24), nullable=False, default="healthy")
    credential_fingerprint: Mapped[str | None] = mapped_column(String(64), nullable=True)
    previous_credential_fingerprint: Mapped[str | None] = mapped_column(String(64), nullable=True)
    credential_expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    credential_grace_until: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    pop_public_key_jwk: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    config_version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    config: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    last_snapshot_id: Mapped[uuid.UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True)
    last_inventory_sequence: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    last_inventory_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    collector_errors: Mapped[list[dict[str, Any]]] = mapped_column(
        JSONB, nullable=False, default=list
    )
    last_state_digest_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    update_status: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    update_reported_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    offline_alerted_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), nullable=True
    )
    revoked_reason: Mapped[str | None] = mapped_column(Text, nullable=True)


class AgentReleaseChannel(StrEnum):
    """Release rollout channels for signed endpoint agent auto-updates."""

    CANARY = "canary"
    EARLY = "early"
    STABLE = "stable"


class AgentRelease(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Signed endpoint agent release manifest with tenant-scoped staged rollout and min-version policy."""

    __tablename__ = "agent_releases"
    __table_args__ = (
        UniqueConstraint("tenant_id", "id", name="uq_agent_releases_tenant_id"),
        UniqueConstraint("tenant_id", "version", name="uq_agent_releases_tenant_version"),
        ForeignKeyConstraint(
            ["tenant_id", "created_by_user_id"],
            ["users.tenant_id", "users.id"],
            name="fk_agent_releases_created_by",
        ),
        CheckConstraint(
            "channel IN ('canary', 'early', 'stable')",
            name="ck_agent_releases_channel_valid",
        ),
        CheckConstraint(
            "rollout_percent >= 0 AND rollout_percent <= 100",
            name="ck_agent_releases_rollout_range",
        ),
        Index("ix_agent_releases_tenant_id", "tenant_id"),
        Index("ix_agent_releases_tenant_active", "tenant_id", "is_active", "channel"),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
    )
    version: Mapped[str] = mapped_column(String(64), nullable=False)
    channel: Mapped[str] = mapped_column(
        String(16), nullable=False, default=AgentReleaseChannel.STABLE.value
    )
    rollout_percent: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    target_group_ids: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    min_supported_version: Mapped[str | None] = mapped_column(String(64), nullable=True)
    artifacts: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, nullable=False, default=list)
    key_id: Mapped[str] = mapped_column(String(64), nullable=False)
    signature: Mapped[str] = mapped_column(String(256), nullable=False)
    release_notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    issued_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    halted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    halted_reason: Mapped[str | None] = mapped_column(String(240), nullable=True)
    created_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), nullable=True
    )


class AgentIngestRecord(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Idempotency ledger preventing duplicate agent inventory replays & digest tampering."""

    __tablename__ = "agent_ingest_records"
    __table_args__ = (
        UniqueConstraint(
            "tenant_id",
            "agent_id",
            "idempotency_key",
            name="uq_agent_ingest_records_idempotency",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "agent_id"],
            ["agents.tenant_id", "agents.id"],
            name="fk_agent_ingest_records_tenant_agent",
            ondelete="CASCADE",
        ),
        Index("ix_agent_ingest_records_tenant_id", "tenant_id"),
        Index("ix_agent_ingest_records_expires_at", "expires_at"),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
    )
    agent_id: Mapped[uuid.UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    idempotency_key: Mapped[str] = mapped_column(String(128), nullable=False)
    endpoint_type: Mapped[str] = mapped_column(String(32), nullable=False)
    payload_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    snapshot_id: Mapped[uuid.UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True)
    response_summary: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
