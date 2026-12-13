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
    Index,
    SmallInteger,
    String,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID as PG_UUID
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
    """Tenant- and team-scoped technical asset with soft-delete support."""

    __tablename__ = "assets"
    __table_args__ = (
        CheckConstraint("criticality >= 1 AND criticality <= 5", name="ck_assets_criticality_range"),
        CheckConstraint(
            "type IN ('host', 'application', 'container', 'cloud_resource')",
            name="ck_assets_type_valid",
        ),
        CheckConstraint(
            "environment IN ('prod', 'staging', 'dev')",
            name="ck_assets_environment_valid",
        ),
        Index("ix_assets_org_active", "organization_id", "deleted_at"),
        Index("ix_assets_org_team", "organization_id", "owner_team_id"),
        Index("ix_assets_org_env_crit", "organization_id", "environment", "criticality"),
    )

    organization_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("organizations.id", ondelete="CASCADE"),
        nullable=False,
    )
    owner_team_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("teams.id", ondelete="RESTRICT"),
        nullable=False,
    )
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    type: Mapped[str] = mapped_column(String(32), nullable=False)
    hostname: Mapped[str | None] = mapped_column(String(255), nullable=True)
    ip: Mapped[str | None] = mapped_column(String(45), nullable=True)
    environment: Mapped[str] = mapped_column(String(16), nullable=False)
    criticality: Mapped[int] = mapped_column(SmallInteger, nullable=False, default=3)
    internet_exposed: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    tags: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
