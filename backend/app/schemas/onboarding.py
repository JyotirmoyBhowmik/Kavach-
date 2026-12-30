"""Pydantic v2 schemas for onboarding wizard, KB readiness, demo tenant & TTFV metrics."""

from __future__ import annotations

from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, Field


class OnboardingStepStatus(BaseModel):
    step: str
    label: str
    completed: bool
    blocked: bool = False
    detail: str


class KbReadinessStatus(BaseModel):
    ready: bool
    seed_bundle_loaded: bool
    advisory_count: int = 0
    feeds_loaded: list[str] = Field(default_factory=list)
    block_reason: str | None = None


class OnboardingStatusResponse(BaseModel):
    tenant_id: UUID
    tenant_name: str
    is_demo: bool = False
    kb_readiness: KbReadinessStatus
    agent_online: bool = False
    inventory_received: bool = False
    matching_complete: bool = False
    findings_count: int = 0
    steps: list[OnboardingStepStatus] = Field(default_factory=list)
    install_commands: dict[str, str] = Field(default_factory=dict)


class DemoTenantResponse(BaseModel):
    tenant_id: UUID
    name: str
    slug: str
    is_demo: bool = True
    warning: str = "Synthetic demo tenant — never mix with production customer data."


class TenantTtfvMetricItem(BaseModel):
    tenant_id: UUID
    tenant_name: str
    is_demo: bool
    tenant_created_at: datetime
    minutes_to_first_agent: float | None = None
    minutes_to_first_finding: float | None = None
    minutes_to_first_closed_finding: float | None = None
    onboarding_step: str


class PlatformOnboardingMetricsResponse(BaseModel):
    items: list[TenantTtfvMetricItem]
    total: int
