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
    SmallInteger,
    String,
    UniqueConstraint,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, TimestampMixin, UUIDPrimaryKeyMixin


class AssetType(StrEnum):
    """Supported asset classifications tracked in Kavach."""

    HOST = "host"
    APPLICATION = "application"
    CONTAINER = "container"
    CLOUD_RESOURCE = "cloud_resource"


class Environment(StrEnum):
    """Deployment lifecycle environments for assets."""

    PROD = "prod"
    STAGING = "staging"
    DEV = "dev"


class Asset(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Tenant- and group-scoped technical asset with soft-delete support and composite tenant FK."""

    __tablename__ = "assets"
    __table_args__ = (
        UniqueConstraint("tenant_id", "id", name="uq_assets_tenant_id"),
        ForeignKeyConstraint(
            ["tenant_id", "owner_group_id"],
            ["groups.tenant_id", "groups.id"],
            name="fk_assets_tenant_group",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "criticality >= 1 AND criticality <= 5", name="ck_assets_criticality_range"
        ),
        CheckConstraint(
            "type IN ('host', 'application', 'container', 'cloud_resource')",
            name="ck_assets_type_valid",
        ),
        CheckConstraint(
            "environment IN ('prod', 'staging', 'dev')",
            name="ck_assets_environment_valid",
        ),
        Index("ix_assets_tenant_id", "tenant_id"),
        Index("ix_assets_tenant_active", "tenant_id", "deleted_at"),
        Index("ix_assets_tenant_group", "tenant_id", "owner_group_id"),
        Index("ix_assets_tenant_env_crit", "tenant_id", "environment", "criticality"),
        Index(
            "ux_assets_tenant_active_name",
            "tenant_id",
            "name",
            unique=True,
            postgresql_where=text("deleted_at IS NULL"),
        ),
        Index(
            "ix_assets_tenant_active_updated_id",
            "tenant_id",
            text("updated_at DESC"),
            "id",
            postgresql_where=text("deleted_at IS NULL"),
        ),
        Index(
            "ix_assets_tenant_active_unmerged_group",
            "tenant_id",
            "owner_group_id",
            "id",
            postgresql_where=text("deleted_at IS NULL AND merged_into_asset_id IS NULL"),
        ),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
    )
    owner_group_id: Mapped[uuid.UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    type: Mapped[str] = mapped_column(String(32), nullable=False)
    hostname: Mapped[str | None] = mapped_column(String(255), nullable=True)
    ip: Mapped[str | None] = mapped_column(String(45), nullable=True)
    environment: Mapped[str] = mapped_column(String(16), nullable=False)
    criticality: Mapped[int] = mapped_column(SmallInteger, nullable=False, default=3)
    internet_exposed: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    edr_active: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    firewall_active: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    host_role_tags: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    cvss_context: Mapped[dict[str, str] | None] = mapped_column(JSONB, nullable=True)
    tags: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    merged_into_asset_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), nullable=True
    )
    last_inventory_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    @property
    def organization_id(self) -> uuid.UUID:
        return self.tenant_id

    @property
    def owner_team_id(self) -> uuid.UUID:
        return self.owner_group_id
