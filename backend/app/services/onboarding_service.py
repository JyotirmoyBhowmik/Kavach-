"""Pure helper logic & DB orchestration for onboarding wizard, demo tenants & TTFV metrics."""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import UUID, uuid4

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.errors import ConflictError, NotFoundError
from app.models.agent import Agent, AgentStatus
from app.models.agent_inventory import InventorySnapshot
from app.models.iam import Domain, Group, Tenant
from app.models.knowledge_base import KbAdvisory
from app.models.matching import MatchJobStatus, VulnerabilityMatchJob
from app.models.onboarding import TenantOnboardingMetrics
from app.models.scan import Finding, FindingStatus
from app.schemas.onboarding import (
    DemoTenantResponse,
    KbReadinessStatus,
    OnboardingStatusResponse,
    OnboardingStepStatus,
    PlatformOnboardingMetricsResponse,
    TenantTtfvMetricItem,
)

CLOSED_STATUSES = (
    FindingStatus.FIXED.value,
    FindingStatus.VERIFIED.value,
    FindingStatus.FALSE_POSITIVE.value,
    FindingStatus.RISK_ACCEPTED.value,
    FindingStatus.ACCEPTED_RISK.value,
)


def compute_minutes_between(start: datetime | None, end: datetime | None) -> float | None:
    """Return elapsed minutes between two timestamps, or None if either is missing."""
    if start is None or end is None:
        return None
    s = start if start.tzinfo is not None else start.replace(tzinfo=UTC)
    e = end if end.tzinfo is not None else end.replace(tzinfo=UTC)
    return round(max(0.0, (e - s).total_seconds() / 60.0), 1)


def build_install_commands(
    *, api_origin: str, enrollment_token: str | None = None
) -> dict[str, str]:
    """Return OS-specific one-line agent install commands using the real download endpoints."""
    base = api_origin.rstrip("/")
    token = enrollment_token or "<TOKEN>"
    return {
        "linux": (
            f"curl -fsSL {base}/api/v1/agents/downloads/linux-amd64 -o /tmp/kavach-agent "
            f"&& chmod +x /tmp/kavach-agent "
            f"&& sudo /tmp/kavach-agent install --server {base} --token {token}"
        ),
        "macos": (
            f"curl -fsSL {base}/api/v1/agents/downloads/darwin-arm64 -o /tmp/kavach-agent "
            f"&& chmod +x /tmp/kavach-agent "
            f"&& sudo /tmp/kavach-agent install --server {base} --token {token}"
        ),
        "windows": (
            f"Invoke-WebRequest -Uri '{base}/api/v1/agents/downloads/windows-amd64.exe' "
            f"-OutFile '$env:TEMP\\kavach-agent.exe'; "
            f"& '$env:TEMP\\kavach-agent.exe' install "
            f"--server '{base}' --token '{token}'"
        ),
    }


def evaluate_kb_readiness(
    *,
    advisory_count: int,
    feeds_loaded: list[str],
) -> KbReadinessStatus:
    """Block the first scan with a clear message whenever KB/seed data is not loaded."""
    ready = advisory_count > 0
    block_reason = (
        None
        if ready
        else (
            "Knowledge base is empty: load the offline seed bundle or run a KB feed sync "
            "before starting your first scan so Kavach does not report zero findings."
        )
    )
    return KbReadinessStatus(
        ready=ready,
        seed_bundle_loaded=ready,
        advisory_count=advisory_count,
        feeds_loaded=sorted(set(feeds_loaded)),
        block_reason=block_reason,
    )


async def get_onboarding_status(
    *,
    session: AsyncSession,
    tenant_id: UUID,
    api_origin: str,
) -> OnboardingStatusResponse:
    tenant = (
        await session.execute(select(Tenant).where(Tenant.id == tenant_id))
    ).scalar_one_or_none()
    if tenant is None:
        raise NotFoundError("Tenant not found.")

    adv_count = int(
        (await session.execute(select(func.count()).select_from(KbAdvisory))).scalar() or 0
    )
    feed_rows = (
        await session.execute(select(KbAdvisory.source).distinct().limit(25))
    ).scalars().all()
    kb = evaluate_kb_readiness(advisory_count=adv_count, feeds_loaded=[str(f) for f in feed_rows])

    agent_count = int(
        (
            await session.execute(
                select(func.count())
                .select_from(Agent)
                .where(Agent.tenant_id == tenant_id, Agent.status == AgentStatus.ONLINE.value)
            )
        ).scalar()
        or 0
    )
    inv_count = int(
        (
            await session.execute(
                select(func.count())
                .select_from(InventorySnapshot)
                .where(InventorySnapshot.tenant_id == tenant_id)
            )
        ).scalar()
        or 0
    )
    job = (
        await session.execute(
            select(VulnerabilityMatchJob).where(VulnerabilityMatchJob.tenant_id == tenant_id)
        )
    ).scalar_one_or_none()
    matching_complete = job is not None and job.status == MatchJobStatus.COMPLETED.value

    findings_count = int(
        (
            await session.execute(
                select(func.count()).select_from(Finding).where(Finding.tenant_id == tenant_id)
            )
        ).scalar()
        or 0
    )

    steps = [
        OnboardingStepStatus(
            step="tenant",
            label="Tenant & admin ready",
            completed=True,
            detail=f"Active tenant: {tenant.name}" + (" (DEMO)" if tenant.is_demo else ""),
        ),
        OnboardingStepStatus(
            step="kb_readiness",
            label="Knowledge base loaded",
            completed=kb.ready,
            blocked=not kb.ready,
            detail=(
                f"{kb.advisory_count} advisories loaded across {len(kb.feeds_loaded)} feed(s)."
                if kb.ready
                else (kb.block_reason or "Knowledge base not ready.")
            ),
        ),
        OnboardingStepStatus(
            step="agent_online",
            label="Agent online",
            completed=agent_count > 0,
            detail=(
                f"{agent_count} endpoint agent(s) checked in."
                if agent_count > 0
                else "Waiting for first agent check-in."
            ),
        ),
        OnboardingStepStatus(
            step="inventory_received",
            label="Inventory received",
            completed=inv_count > 0,
            detail=(
                f"{inv_count} inventory snapshot(s) received."
                if inv_count > 0
                else "Waiting for package & service inventory."
            ),
        ),
        OnboardingStepStatus(
            step="matching_complete",
            label="Matching complete",
            completed=matching_complete,
            detail=(
                "Initial vulnerability matching completed."
                if matching_complete
                else "Matching will run automatically after inventory arrives."
            ),
        ),
        OnboardingStepStatus(
            step="first_findings",
            label="First findings",
            completed=findings_count > 0,
            detail=(
                f"{findings_count} finding(s) available."
                if findings_count > 0
                else "No findings generated yet."
            ),
        ),
    ]

    return OnboardingStatusResponse(
        tenant_id=tenant.id,
        tenant_name=tenant.name,
        is_demo=bool(tenant.is_demo),
        kb_readiness=kb,
        agent_online=agent_count > 0,
        inventory_received=inv_count > 0,
        matching_complete=matching_complete,
        findings_count=findings_count,
        steps=steps,
        install_commands=build_install_commands(api_origin=api_origin),
    )


async def create_synthetic_demo_tenant(*, session: AsyncSession) -> DemoTenantResponse:
    """Create an isolated, clearly labelled synthetic demo tenant for sales calls."""
    suffix = uuid4().hex[:6]
    tenant = Tenant(
        name=f"DEMO — Synthetic Corp ({suffix})",
        slug=f"demo-synthetic-{suffix}",
        is_active=True,
        is_demo=True,
        status="active",
        settings={"demo": True},
    )
    session.add(tenant)
    await session.flush()

    domain = Domain(
        tenant_id=tenant.id,
        name="Demo Business Unit",
        slug=f"demo-bu-{suffix}",
    )
    session.add(domain)
    await session.flush()

    group = Group(
        tenant_id=tenant.id,
        domain_id=domain.id,
        name="Demo Security Ops",
        slug=f"demo-secops-{suffix}",
    )
    session.add(group)
    metrics = TenantOnboardingMetrics(
        tenant_id=tenant.id,
        tenant_created_at=datetime.now(UTC),
        onboarding_step="demo_ready",
    )
    session.add(metrics)
    await session.flush()
    return DemoTenantResponse(tenant_id=tenant.id, name=tenant.name, slug=tenant.slug)


async def delete_synthetic_demo_tenant(*, session: AsyncSession, tenant_id: UUID) -> None:
    """Delete a synthetic demo tenant ONLY. Refuses to delete real customer tenants."""
    tenant = (
        await session.execute(select(Tenant).where(Tenant.id == tenant_id))
    ).scalar_one_or_none()
    if tenant is None:
        raise NotFoundError("Demo tenant not found.")
    if not tenant.is_demo:
        raise ConflictError("Refusing to delete a non-demo tenant through the demo endpoint.")
    await session.delete(tenant)
    await session.flush()


async def record_onboarding_milestone(
    *,
    session: AsyncSession,
    tenant_id: UUID,
    milestone: str,
    at: datetime | None = None,
) -> None:
    """Idempotently record the earliest timestamp for an onboarding TTFV milestone."""
    allowed = {
        "kb_ready_at",
        "first_agent_at",
        "first_inventory_at",
        "first_finding_at",
        "first_closed_finding_at",
        "wizard_completed_at",
    }
    if milestone not in allowed:
        raise ValueError(f"Unsupported onboarding milestone: {milestone}")
    ts = at or datetime.now(UTC)
    row = (
        await session.execute(
            select(TenantOnboardingMetrics).where(
                TenantOnboardingMetrics.tenant_id == tenant_id
            )
        )
    ).scalar_one_or_none()
    if row is None:
        tenant = (
            await session.execute(select(Tenant).where(Tenant.id == tenant_id))
        ).scalar_one_or_none()
        created = tenant.created_at if tenant is not None else ts
        row = TenantOnboardingMetrics(
            tenant_id=tenant_id,
            tenant_created_at=created,
            onboarding_step=milestone.removesuffix("_at"),
        )
        session.add(row)
    if getattr(row, milestone) is None:
        setattr(row, milestone, ts)
        row.onboarding_step = milestone.removesuffix("_at")
    await session.flush()


async def list_platform_onboarding_metrics(
    *,
    session: AsyncSession,
) -> PlatformOnboardingMetricsResponse:
    tenants = list(
        (
            await session.execute(
                select(Tenant).order_by(Tenant.created_at.desc()).limit(200)
            )
        )
        .scalars()
        .all()
    )
    metrics_rows = {
        m.tenant_id: m
        for m in (await session.execute(select(TenantOnboardingMetrics))).scalars().all()
    }
    items: list[TenantTtfvMetricItem] = []
    for t in tenants:
        m = metrics_rows.get(t.id)
        created_at = m.tenant_created_at if m is not None else t.created_at
        items.append(
            TenantTtfvMetricItem(
                tenant_id=t.id,
                tenant_name=t.name,
                is_demo=bool(t.is_demo),
                tenant_created_at=created_at,
                minutes_to_first_agent=compute_minutes_between(
                    created_at, m.first_agent_at if m else None
                ),
                minutes_to_first_finding=compute_minutes_between(
                    created_at, m.first_finding_at if m else None
                ),
                minutes_to_first_closed_finding=compute_minutes_between(
                    created_at, m.first_closed_finding_at if m else None
                ),
                onboarding_step=m.onboarding_step if m else "kb_readiness",
            )
        )
    return PlatformOnboardingMetricsResponse(items=items, total=len(items))
