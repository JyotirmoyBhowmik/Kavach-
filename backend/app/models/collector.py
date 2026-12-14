from __future__ import annotations

import uuid
from datetime import datetime
from enum import StrEnum
from typing import Any

from sqlalchemy import (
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


class CollectorStatus(StrEnum):
    """Operational lifecycle state of a private-network Kavach Collector."""

    PENDING_ENROLLMENT = "pending_enrollment"
    ACTIVE = "active"
    OFFLINE = "offline"
    REVOKED = "revoked"


class CollectorBatchType(StrEnum):
    """Type of signed payload accepted from a Kavach Collector."""

    FINDINGS = "findings"
    SCAN_FILE = "scan_file"


class Collector(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Tenant-scoped private-network collector registration, rotating credentials, and heartbeat state."""

    __tablename__ = "collectors"
    __table_args__ = (
        UniqueConstraint("tenant_id", "id", name="uq_collectors_tenant_id"),
        UniqueConstraint("tenant_id", "name", name="uq_collectors_tenant_name"),
        UniqueConstraint("enrollment_token_hash", name="uq_collectors_enrollment_token_hash"),
        ForeignKeyConstraint(
            ["tenant_id", "owner_group_id"],
            ["groups.tenant_id", "groups.id"],
            name="fk_collectors_tenant_group",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "created_by_user_id"],
            ["users.tenant_id", "users.id"],
            name="fk_collectors_tenant_created_by",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "revoked_by_user_id"],
            ["users.tenant_id", "users.id"],
            name="fk_collectors_tenant_revoked_by",
        ),
        CheckConstraint(
            "status IN ('pending_enrollment', 'active', 'offline', 'revoked')",
            name="ck_collectors_status_valid",
        ),
        CheckConstraint(
            "rate_limit_per_minute >= 1 AND rate_limit_per_minute <= 1000",
            name="ck_collectors_rate_limit_valid",
        ),
        CheckConstraint(
            "queue_depth >= 0",
            name="ck_collectors_queue_depth_non_negative",
        ),
        Index("ix_collectors_tenant_id", "tenant_id"),
        Index("ix_collectors_tenant_status", "tenant_id", "status"),
        Index("ix_collectors_tenant_group", "tenant_id", "owner_group_id"),
        Index("ix_collectors_tenant_heartbeat", "tenant_id", "last_heartbeat"),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
    )
    owner_group_id: Mapped[uuid.UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    status: Mapped[str] = mapped_column(
        String(24),
        nullable=False,
        default=CollectorStatus.PENDING_ENROLLMENT.value,
    )
    version: Mapped[str | None] = mapped_column(String(64), nullable=True)
    last_heartbeat: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    host_info: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    queue_depth: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

    # Signed server-controlled collector configuration (folder watch, local connectors, heartbeat interval)
    config: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    config_version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)

    # Single-use enrollment token (SHA-256 hash only; cleared immediately upon exchange)
    enrollment_token_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    enrollment_token_expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    # Scoped, rotating collector API credential + AES-GCM encrypted HMAC signing secret
    credential_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    credential_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    signing_secret_encrypted: Mapped[str | None] = mapped_column(Text, nullable=True)
    signing_secret_key_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    credential_expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    # Previous rotating credential retained briefly during zero-downtime key rotation
    previous_credential_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    previous_signing_secret_encrypted: Mapped[str | None] = mapped_column(Text, nullable=True)
    previous_credential_grace_until: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    # Optional mTLS client certificate SHA-256 fingerprint pinning (validated from reverse proxy header)
    mtls_cert_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)

    # Per-collector ingest rate limit (requests per minute)
    rate_limit_per_minute: Mapped[int] = mapped_column(Integer, nullable=False, default=60)

    # Offline alert state (populated when heartbeat exceeds threshold; cleared on recovery)
    offline_alerted_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), nullable=True
    )
    created_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), nullable=True
    )


class CollectorBatch(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Idempotency ledger for signed collector batch and scan-file uploads (no raw vendor payloads)."""

    __tablename__ = "collector_batches"
    __table_args__ = (
        UniqueConstraint("tenant_id", "id", name="uq_collector_batches_tenant_id"),
        UniqueConstraint(
            "tenant_id",
            "collector_id",
            "idempotency_key",
            name="uq_collector_batches_idempotency",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "collector_id"],
            ["collectors.tenant_id", "collectors.id"],
            name="fk_collector_batches_tenant_collector",
            ondelete="CASCADE",
        ),
        CheckConstraint(
            "batch_type IN ('findings', 'scan_file')",
            name="ck_collector_batches_type_valid",
        ),
        Index("ix_collector_batches_tenant_id", "tenant_id"),
        Index("ix_collector_batches_tenant_collector", "tenant_id", "collector_id"),
        Index("ix_collector_batches_received_at", "tenant_id", "received_at"),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
    )
    collector_id: Mapped[uuid.UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    idempotency_key: Mapped[str] = mapped_column(String(128), nullable=False)
    batch_type: Mapped[str] = mapped_column(
        String(24),
        nullable=False,
        default=CollectorBatchType.FINDINGS.value,
    )
    payload_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    source: Mapped[str] = mapped_column(String(64), nullable=False, default="collector")
    new_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    updated_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    closed_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    failed_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    scan_id: Mapped[uuid.UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True)
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
