from __future__ import annotations

import uuid
from datetime import date, datetime

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    Date,
    DateTime,
    Float,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, UUIDPrimaryKeyMixin


class GroupDailyRollup(UUIDPrimaryKeyMixin, Base):
    """Pre-aggregated daily group counts & aging buckets for fast leaderboards and burn-down."""

    __tablename__ = "group_daily_rollups"
    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "owner_group_id"],
            ["groups.tenant_id", "groups.id"],
            name="fk_group_daily_rollups_tenant_group",
            ondelete="CASCADE",
        ),
        UniqueConstraint(
            "tenant_id",
            "owner_group_id",
            "bucket_date",
            name="uq_group_daily_rollups_tenant_group_day",
        ),
        CheckConstraint(
            "open_critical >= 0 AND open_high >= 0 AND open_medium >= 0 AND open_low >= 0 "
            "AND open_kev >= 0 AND overdue_count >= 0 AND closed_count >= 0 "
            "AND age_0_7d >= 0 AND age_8_30d >= 0 AND age_31_90d >= 0 AND age_90_plus_d >= 0",
            name="ck_group_daily_rollups_counts_non_negative",
        ),
        CheckConstraint(
            "avg_risk_score >= 0.0 AND avg_risk_score <= 100.0",
            name="ck_group_daily_rollups_avg_risk_range",
        ),
        Index(
            "ix_group_daily_rollups_tenant_day_group",
            "tenant_id",
            "bucket_date",
            "owner_group_id",
        ),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
    )
    owner_group_id: Mapped[uuid.UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    bucket_date: Mapped[date] = mapped_column(Date, nullable=False)
    open_critical: Mapped[int] = mapped_column(Integer, nullable=False, server_default="0")
    open_high: Mapped[int] = mapped_column(Integer, nullable=False, server_default="0")
    open_medium: Mapped[int] = mapped_column(Integer, nullable=False, server_default="0")
    open_low: Mapped[int] = mapped_column(Integer, nullable=False, server_default="0")
    open_kev: Mapped[int] = mapped_column(Integer, nullable=False, server_default="0")
    overdue_count: Mapped[int] = mapped_column(Integer, nullable=False, server_default="0")
    closed_count: Mapped[int] = mapped_column(Integer, nullable=False, server_default="0")
    avg_risk_score: Mapped[float] = mapped_column(Float, nullable=False, server_default="0")
    age_0_7d: Mapped[int] = mapped_column(Integer, nullable=False, server_default="0")
    age_8_30d: Mapped[int] = mapped_column(Integer, nullable=False, server_default="0")
    age_31_90d: Mapped[int] = mapped_column(Integer, nullable=False, server_default="0")
    age_90_plus_d: Mapped[int] = mapped_column(Integer, nullable=False, server_default="0")
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    )


class PackagePatchRollup(UUIDPrimaryKeyMixin, Base):
    """Pre-aggregated per-package remediation metrics for instant Fix-First & What-If queries."""

    __tablename__ = "package_patch_rollups"
    __table_args__ = (
        UniqueConstraint(
            "tenant_id",
            "ecosystem",
            "package_name",
            name="uq_package_patch_rollups_tenant_eco_pkg",
        ),
        CheckConstraint(
            "hosts_affected >= 0 AND cves_resolved_count >= 0 AND total_risk_reduction >= 0.0",
            name="ck_package_patch_rollups_non_negative",
        ),
        CheckConstraint(
            "highest_cvss IS NULL OR (highest_cvss >= 0.0 AND highest_cvss <= 10.0)",
            name="ck_package_patch_rollups_cvss_range",
        ),
        Index(
            "ix_package_patch_rollups_tenant_risk_desc",
            "tenant_id",
            text("total_risk_reduction DESC"),
        ),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
    )
    ecosystem: Mapped[str] = mapped_column(String(48), nullable=False)
    package_name: Mapped[str] = mapped_column(String(255), nullable=False)
    hosts_affected: Mapped[int] = mapped_column(Integer, nullable=False, server_default="0")
    cves_resolved_count: Mapped[int] = mapped_column(Integer, nullable=False, server_default="0")
    total_risk_reduction: Mapped[float] = mapped_column(Float, nullable=False, server_default="0")
    highest_cvss: Mapped[float | None] = mapped_column(Float, nullable=True)
    has_kev: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text("false"))
    reboot_required: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default=text("false")
    )
    suggested_command: Mapped[str | None] = mapped_column(Text, nullable=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    )
