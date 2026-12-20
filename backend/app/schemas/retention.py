"""Pydantic v2 schemas for per-tenant data retention policy endpoints."""

from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class RetentionPolicyResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tenant_id: UUID
    audit_logs_days: int = Field(ge=90, le=3650)
    agent_snapshots_days: int = Field(ge=7, le=730)
    scan_raw_artifacts_days: int = Field(ge=7, le=730)
    report_exports_days: int = Field(ge=1, le=365)
    sync_runs_days: int = Field(ge=14, le=730)
    revoked_sessions_days: int = Field(ge=7, le=365)
    notifications_days: int = Field(ge=7, le=365)
    legal_hold_enabled: bool
    auto_purge_enabled: bool
    pseudonymize_erased_users: bool
    is_default: bool = False
    last_purge_at: datetime | None = None
    last_purge_summary: dict[str, Any] | None = None
    updated_at: datetime | None = None


class RetentionPolicyUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    audit_logs_days: int | None = Field(default=None, ge=90, le=3650)
    agent_snapshots_days: int | None = Field(default=None, ge=7, le=730)
    scan_raw_artifacts_days: int | None = Field(default=None, ge=7, le=730)
    report_exports_days: int | None = Field(default=None, ge=1, le=365)
    sync_runs_days: int | None = Field(default=None, ge=14, le=730)
    revoked_sessions_days: int | None = Field(default=None, ge=7, le=365)
    notifications_days: int | None = Field(default=None, ge=7, le=365)
    legal_hold_enabled: bool | None = None
    auto_purge_enabled: bool | None = None
    pseudonymize_erased_users: bool | None = None


class RetentionPurgeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    dry_run: bool = True
    batch_limit: int = Field(default=500, ge=1, le=5000)


class RetentionPurgeCategoryResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    category: str
    retention_days: int
    cutoff_at: datetime
    eligible_count: int = Field(ge=0)
    deleted_count: int = Field(ge=0)
    action: str


class RetentionPurgeResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tenant_id: UUID
    dry_run: bool
    skipped: bool = False
    skip_reason: str | None = None
    executed_at: datetime
    categories: list[RetentionPurgeCategoryResult] = Field(default_factory=list)
    total_eligible: int = Field(ge=0)
    total_deleted: int = Field(ge=0)
