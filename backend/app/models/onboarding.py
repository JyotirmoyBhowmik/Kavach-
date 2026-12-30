"""ORM model for privacy-respecting per-tenant onboarding & time-to-first-finding metrics."""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import DateTime, ForeignKey, Index, String, UniqueConstraint
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, TimestampMixin, UUIDPrimaryKeyMixin


class TenantOnboardingMetrics(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Stores milestone timestamps for under-15-minute first-finding onboarding."""

    __tablename__ = "tenant_onboarding_metrics"
    __table_args__ = (
        UniqueConstraint("tenant_id", name="uq_tenant_onboarding_metrics_tenant"),
        Index("ix_tenant_onboarding_metrics_tenant", "tenant_id"),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
    )
    tenant_created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    kb_ready_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    first_agent_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    first_inventory_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    first_finding_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    first_closed_finding_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    wizard_completed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    onboarding_step: Mapped[str] = mapped_column(
        String(48), nullable=False, default="kb_readiness"
    )
