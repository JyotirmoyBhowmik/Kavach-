from __future__ import annotations

import uuid
from datetime import datetime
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
    UniqueConstraint,
    desc,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, TimestampMixin, UUIDPrimaryKeyMixin


class InventorySnapshot(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Deduplicated bounded inventory history record per agent & asset."""

    __tablename__ = "inventory_snapshots"
    __table_args__ = (
        UniqueConstraint("tenant_id", "id", name="uq_inventory_snapshots_tenant_id"),
        UniqueConstraint(
            "tenant_id",
            "agent_id",
            "sequence",
            name="uq_inventory_snapshots_agent_sequence",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "agent_id"],
            ["agents.tenant_id", "agents.id"],
            name="fk_inventory_snapshots_tenant_agent",
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "asset_id"],
            ["assets.tenant_id", "assets.id"],
            name="fk_inventory_snapshots_tenant_asset",
            ondelete="CASCADE",
        ),
        CheckConstraint(
            "snapshot_kind IN ('full', 'delta')",
            name="ck_inventory_snapshots_kind_valid",
        ),
        Index("ix_inventory_snapshots_tenant_id", "tenant_id"),
        Index(
            "ix_inventory_snapshots_agent_taken",
            "tenant_id",
            "agent_id",
            desc("taken_at"),
        ),
        Index("ix_inventory_snapshots_tenant_hash", "tenant_id", "agent_id", "state_hash"),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
    )
    agent_id: Mapped[uuid.UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    asset_id: Mapped[uuid.UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    snapshot_id: Mapped[uuid.UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    sequence: Mapped[int] = mapped_column(Integer, nullable=False)
    snapshot_kind: Mapped[str] = mapped_column(String(16), nullable=False, default="full")
    base_snapshot_id: Mapped[uuid.UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True)
    state_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    taken_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    os_info: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    kernel_info: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    services: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, nullable=False, default=list)
    package_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    port_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    service_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    config_check_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    delta_summary: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    is_latest: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)


class AssetPackage(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Current software package inventory associated with an asset (normalized for CVE matching)."""

    __tablename__ = "asset_packages"
    __table_args__ = (
        UniqueConstraint(
            "tenant_id",
            "asset_id",
            "ecosystem",
            "name",
            "version",
            "arch",
            name="uq_asset_packages_identity",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "asset_id"],
            ["assets.tenant_id", "assets.id"],
            name="fk_asset_packages_tenant_asset",
            ondelete="CASCADE",
        ),
        Index("ix_asset_packages_tenant_id", "tenant_id"),
        Index("ix_asset_packages_tenant_asset", "tenant_id", "asset_id"),
        Index("ix_asset_packages_tenant_pkg_lookup", "tenant_id", "ecosystem", "name"),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
    )
    asset_id: Mapped[uuid.UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    ecosystem: Mapped[str] = mapped_column(String(32), nullable=False)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    version: Mapped[str] = mapped_column(String(128), nullable=False)
    release: Mapped[str | None] = mapped_column(String(64), nullable=True)
    epoch: Mapped[str | None] = mapped_column(String(16), nullable=True)
    arch: Mapped[str] = mapped_column(String(32), nullable=False)
    source: Mapped[str] = mapped_column(String(128), nullable=False)
    purl: Mapped[str | None] = mapped_column(String(512), nullable=True)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class AssetListeningPort(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Current listening socket posture per asset reported read-only by endpoint agent."""

    __tablename__ = "asset_listening_ports"
    __table_args__ = (
        UniqueConstraint(
            "tenant_id",
            "asset_id",
            "protocol",
            "bind_address",
            "port",
            name="uq_asset_listening_ports_identity",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "asset_id"],
            ["assets.tenant_id", "assets.id"],
            name="fk_asset_listening_ports_tenant_asset",
            ondelete="CASCADE",
        ),
        CheckConstraint(
            "protocol IN ('tcp', 'tcp6', 'udp', 'udp6')",
            name="ck_asset_listening_ports_protocol_valid",
        ),
        CheckConstraint(
            "port >= 0 AND port <= 65535",
            name="ck_asset_listening_ports_port_range",
        ),
        Index("ix_asset_listening_ports_tenant_id", "tenant_id"),
        Index("ix_asset_listening_ports_tenant_asset", "tenant_id", "asset_id"),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
    )
    asset_id: Mapped[uuid.UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    protocol: Mapped[str] = mapped_column(String(8), nullable=False)
    bind_address: Mapped[str] = mapped_column(String(45), nullable=False)
    port: Mapped[int] = mapped_column(Integer, nullable=False)
    process_name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    pid: Mapped[int | None] = mapped_column(Integer, nullable=True)
    loopback_only: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class AssetConfigResult(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Normalized CIS/STIG read-only configuration check status per asset."""

    __tablename__ = "asset_config_results"
    __table_args__ = (
        UniqueConstraint(
            "tenant_id",
            "asset_id",
            "check_id",
            "benchmark",
            name="uq_asset_config_results_identity",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "asset_id"],
            ["assets.tenant_id", "assets.id"],
            name="fk_asset_config_results_tenant_asset",
            ondelete="CASCADE",
        ),
        CheckConstraint(
            "status IN ('pass', 'fail', 'warn', 'not_applicable', 'error')",
            name="ck_asset_config_results_status_valid",
        ),
        Index("ix_asset_config_results_tenant_id", "tenant_id"),
        Index("ix_asset_config_results_tenant_asset", "tenant_id", "asset_id"),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
    )
    asset_id: Mapped[uuid.UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    check_id: Mapped[str] = mapped_column(String(64), nullable=False)
    benchmark: Mapped[str] = mapped_column(String(64), nullable=False)
    title: Mapped[str] = mapped_column(String(240), nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False)
    expected: Mapped[str | None] = mapped_column(String(160), nullable=True)
    observed_summary: Mapped[str | None] = mapped_column(String(160), nullable=True)
    checked_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
