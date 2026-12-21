from __future__ import annotations

import uuid
from datetime import date, datetime
from typing import Any

from sqlalchemy import (
    CheckConstraint,
    Date,
    DateTime,
    Float,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    String,
    UniqueConstraint,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, TimestampMixin, UUIDPrimaryKeyMixin


class TenantRatingConfig(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Per-tenant configurable security rating weights, diminishing caps, and A-F thresholds."""

    __tablename__ = "tenant_rating_configs"
    __table_args__ = (
        UniqueConstraint("tenant_id", name="uq_tenant_rating_configs_tenant_id"),
        CheckConstraint(
            "risk_score_weight >= 0 AND kev_extra_weight >= 0 AND exposure_extra_weight >= 0 "
            "AND (risk_score_weight + kev_extra_weight + exposure_extra_weight) > 0",
            name="ck_tenant_rating_configs_weights_positive",
        ),
        CheckConstraint(
            "low_diminishing_cap >= 1 AND low_diminishing_cap <= medium_diminishing_cap "
            "AND medium_diminishing_cap <= high_diminishing_cap "
            "AND high_diminishing_cap <= critical_diminishing_cap "
            "AND critical_diminishing_cap <= 100",
            name="ck_tenant_rating_configs_caps_ordered",
        ),
        CheckConstraint(
            "grade_a_min <= 100 AND grade_a_min > grade_b_min AND grade_b_min > grade_c_min "
            "AND grade_c_min > grade_d_min AND grade_d_min > 0",
            name="ck_tenant_rating_configs_grades_ordered",
        ),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
    )
    risk_score_weight: Mapped[float] = mapped_column(Float, nullable=False, default=1.0)
    kev_extra_weight: Mapped[float] = mapped_column(Float, nullable=False, default=30.0)
    exposure_extra_weight: Mapped[float] = mapped_column(Float, nullable=False, default=15.0)
    low_diminishing_cap: Mapped[float] = mapped_column(Float, nullable=False, default=12.0)
    medium_diminishing_cap: Mapped[float] = mapped_column(Float, nullable=False, default=25.0)
    high_diminishing_cap: Mapped[float] = mapped_column(Float, nullable=False, default=45.0)
    critical_diminishing_cap: Mapped[float] = mapped_column(Float, nullable=False, default=70.0)
    grade_a_min: Mapped[float] = mapped_column(Float, nullable=False, default=90.0)
    grade_b_min: Mapped[float] = mapped_column(Float, nullable=False, default=80.0)
    grade_c_min: Mapped[float] = mapped_column(Float, nullable=False, default=70.0)
    grade_d_min: Mapped[float] = mapped_column(Float, nullable=False, default=60.0)
    updated_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), nullable=True
    )


class AssetRating(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Latest computed 0-100 posture score, A-F grade, and contribution breakdown per asset."""

    __tablename__ = "asset_ratings"
    __table_args__ = (
        UniqueConstraint("tenant_id", "asset_id", name="uq_asset_ratings_tenant_asset"),
        ForeignKeyConstraint(
            ["tenant_id", "asset_id"],
            ["assets.tenant_id", "assets.id"],
            name="fk_asset_ratings_tenant_asset",
            ondelete="CASCADE",
        ),
        CheckConstraint("score >= 0 AND score <= 100", name="ck_asset_ratings_score_range"),
        CheckConstraint(
            "grade IN ('A', 'B', 'C', 'D', 'F')",
            name="ck_asset_ratings_grade_valid",
        ),
        Index("ix_asset_ratings_tenant_group", "tenant_id", "owner_group_id"),
        Index("ix_asset_ratings_tenant_domain", "tenant_id", "domain_id"),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
    )
    asset_id: Mapped[uuid.UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    owner_group_id: Mapped[uuid.UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    domain_id: Mapped[uuid.UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True)
    score: Mapped[float] = mapped_column(Float, nullable=False, default=100.0)
    grade: Mapped[str] = mapped_column(String(1), nullable=False, default="A")
    open_findings_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    kev_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    internet_exposed_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    breakdown_json: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    computed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class RatingSnapshot(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Daily historical rating snapshot for tenant, domain, and group 90-day trend lines."""

    __tablename__ = "rating_snapshots"
    __table_args__ = (
        UniqueConstraint(
            "tenant_id",
            "scope_key",
            "snapshot_date",
            name="uq_rating_snapshots_tenant_scope_date",
        ),
        CheckConstraint(
            "scope_type IN ('tenant', 'domain', 'group')",
            name="ck_rating_snapshots_scope_type_valid",
        ),
        CheckConstraint("score >= 0 AND score <= 100", name="ck_rating_snapshots_score_range"),
        CheckConstraint(
            "grade IN ('A', 'B', 'C', 'D', 'F')",
            name="ck_rating_snapshots_grade_valid",
        ),
        Index("ix_rating_snapshots_lookup", "tenant_id", "scope_key", "snapshot_date"),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
    )
    scope_type: Mapped[str] = mapped_column(String(16), nullable=False)
    scope_id: Mapped[uuid.UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True)
    scope_key: Mapped[str] = mapped_column(String(64), nullable=False)
    snapshot_date: Mapped[date] = mapped_column(Date, nullable=False)
    score: Mapped[float] = mapped_column(Float, nullable=False, default=100.0)
    grade: Mapped[str] = mapped_column(String(1), nullable=False, default="A")
    asset_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    open_findings_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    kev_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    grade_distribution_json: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, default=dict
    )
