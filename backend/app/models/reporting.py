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
    LargeBinary,
    String,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, TimestampMixin, UUIDPrimaryKeyMixin


class ReportFormat(StrEnum):
    """Supported downloadable report export formats."""

    CSV = "csv"
    PDF = "pdf"


class ReportType(StrEnum):
    """Supported security dashboard report types."""

    EXECUTIVE = "executive"
    ANALYST = "analyst"


class ReportExport(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Tenant- and requester-scoped generated CSV/PDF dashboard report artifact."""

    __tablename__ = "report_exports"
    __table_args__ = (
        UniqueConstraint("tenant_id", "id", name="uq_report_exports_tenant_id"),
        ForeignKeyConstraint(
            ["tenant_id", "requested_by_user_id"],
            ["users.tenant_id", "users.id"],
            name="fk_report_exports_tenant_requester",
            ondelete="CASCADE",
        ),
        CheckConstraint(
            "format IN ('csv', 'pdf')",
            name="ck_report_exports_format_valid",
        ),
        CheckConstraint(
            "report_type IN ('executive', 'analyst')",
            name="ck_report_exports_type_valid",
        ),
        CheckConstraint(
            "size_bytes >= 0",
            name="ck_report_exports_size_non_negative",
        ),
        Index(
            "ix_report_exports_tenant_requester", "tenant_id", "requested_by_user_id", "created_at"
        ),
        Index("ix_report_exports_expires_at", "expires_at"),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
    )
    requested_by_user_id: Mapped[uuid.UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    report_type: Mapped[str] = mapped_column(
        String(24), nullable=False, default=ReportType.EXECUTIVE.value
    )
    format: Mapped[str] = mapped_column(String(16), nullable=False, default=ReportFormat.PDF.value)
    title: Mapped[str] = mapped_column(String(160), nullable=False)
    filename: Mapped[str] = mapped_column(String(180), nullable=False)
    content_type: Mapped[str] = mapped_column(String(96), nullable=False)
    size_bytes: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    scope_key: Mapped[str] = mapped_column(String(96), nullable=False, default="tenant")
    summary_json: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    payload_bytes: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
