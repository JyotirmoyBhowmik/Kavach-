"""Pure helpers for group/aging rollups, package patch rollups, and PostgreSQL FTS queries."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, date, datetime
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.rollups import GroupDailyRollup, PackagePatchRollup

CLOSED_FINDING_STATUSES: frozenset[str] = frozenset(
    {"fixed", "verified", "risk_accepted", "accepted_risk", "false_positive"}
)


def classify_finding_aging_bucket(first_seen_at: datetime, *, as_of: datetime) -> str:
    """Classify an open finding into a deterministic aging bucket key."""
    age_days = max(0, (as_of - first_seen_at).days)
    if age_days <= 7:
        return "age_0_7d"
    if age_days <= 30:
        return "age_8_30d"
    if age_days <= 90:
        return "age_31_90d"
    return "age_90_plus_d"


@dataclass(frozen=True)
class FindingRollupSample:
    """Minimal projected finding fields needed to compute a daily group rollup."""

    status: str
    severity: str
    is_kev: bool
    is_overdue: bool
    risk_score: float
    first_seen_at: datetime


def build_group_daily_rollup(
    *,
    tenant_id: UUID,
    owner_group_id: UUID,
    bucket_date: date,
    samples: list[FindingRollupSample],
    as_of: datetime,
) -> dict[str, Any]:
    """Aggregate finding samples into a single group_daily_rollups row dictionary."""
    open_critical = 0
    open_high = 0
    open_medium = 0
    open_low = 0
    open_kev = 0
    overdue_count = 0
    closed_count = 0
    risk_sum = 0.0
    open_total = 0
    aging: dict[str, int] = {
        "age_0_7d": 0,
        "age_8_30d": 0,
        "age_31_90d": 0,
        "age_90_plus_d": 0,
    }

    for sample in samples:
        if sample.status in CLOSED_FINDING_STATUSES:
            closed_count += 1
            continue
        open_total += 1
        risk_sum += max(0.0, min(100.0, sample.risk_score))
        if sample.severity == "critical":
            open_critical += 1
        elif sample.severity == "high":
            open_high += 1
        elif sample.severity == "medium":
            open_medium += 1
        elif sample.severity == "low":
            open_low += 1
        if sample.is_kev:
            open_kev += 1
        if sample.is_overdue:
            overdue_count += 1
        bucket = classify_finding_aging_bucket(sample.first_seen_at, as_of=as_of)
        aging[bucket] += 1

    avg_risk = round(risk_sum / open_total, 2) if open_total > 0 else 0.0
    return {
        "tenant_id": tenant_id,
        "owner_group_id": owner_group_id,
        "bucket_date": bucket_date,
        "open_critical": open_critical,
        "open_high": open_high,
        "open_medium": open_medium,
        "open_low": open_low,
        "open_kev": open_kev,
        "overdue_count": overdue_count,
        "closed_count": closed_count,
        "avg_risk_score": avg_risk,
        **aging,
    }


def normalize_fts_query(raw_query: str, *, max_length: int = 200) -> str:
    """Normalize user text for parameterized PostgreSQL websearch_to_tsquery('english', :q)."""
    collapsed = " ".join(raw_query.strip().split())
    return collapsed[:max_length]


async def upsert_group_daily_rollup(
    session: AsyncSession,
    row: dict[str, Any],
) -> None:
    """Idempotently upsert one group_daily_rollups row using the tenant/group/day unique key."""
    payload = {**row, "id": row.get("id") or uuid4(), "updated_at": datetime.now(UTC)}
    stmt = pg_insert(GroupDailyRollup).values(**payload)
    update_cols = {
        k: stmt.excluded[k]
        for k in (
            "open_critical",
            "open_high",
            "open_medium",
            "open_low",
            "open_kev",
            "overdue_count",
            "closed_count",
            "avg_risk_score",
            "age_0_7d",
            "age_8_30d",
            "age_31_90d",
            "age_90_plus_d",
            "updated_at",
        )
    }
    stmt = stmt.on_conflict_do_update(
        constraint="uq_group_daily_rollups_tenant_group_day",
        set_=update_cols,
    )
    await session.execute(stmt)


async def upsert_package_patch_rollup(
    session: AsyncSession,
    row: dict[str, Any],
) -> None:
    """Idempotently upsert one package_patch_rollups row using tenant/ecosystem/package key."""
    payload = {**row, "id": row.get("id") or uuid4(), "updated_at": datetime.now(UTC)}
    stmt = pg_insert(PackagePatchRollup).values(**payload)
    update_cols = {
        k: stmt.excluded[k]
        for k in (
            "hosts_affected",
            "cves_resolved_count",
            "total_risk_reduction",
            "highest_cvss",
            "has_kev",
            "reboot_required",
            "suggested_command",
            "updated_at",
        )
    }
    stmt = stmt.on_conflict_do_update(
        constraint="uq_package_patch_rollups_tenant_eco_pkg",
        set_=update_cols,
    )
    await session.execute(stmt)
