from __future__ import annotations

from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from uuid import UUID

from app.models.scan import FindingStatus, Severity
from app.schemas.rating import RatingTrendPointResponse, ScopeRatingItemResponse
from app.schemas.reporting import (
    AgentCoverageResponse,
    CollectorHealthItem,
    ConnectorHealthItem,
    ConnectorHealthResponse,
    DashboardMetricsResponse,
    GroupFindingsItem,
    MttrBySeverityResponse,
    MttrSeverityItem,
    OpenFindingsBySeverityResponse,
    OpenKevItem,
    OpenKevResponse,
    ReopenRateResponse,
    RiskyAssetItem,
    SeverityCountItem,
    SlaComplianceResponse,
    SourceCoverageItem,
    SourceCoverageResponse,
    Trend90dResponse,
    TrendPoint,
)
from app.services.ratings import (
    DEFAULT_RATING_CONFIG,
    DailyRatingSnapshotPoint,
    RatingConfig,
    RatingFindingInput,
    ScopeAssetRatingInput,
    build_rating_trend_90d,
    compute_asset_rating,
    compute_scope_rating,
)
from app.services.remediation_loop import (
    compute_agent_coverage,
    compute_reopen_metrics,
)
from app.services.risk_scoring import CLOSED_SLA_STATUSES

SEVERITY_ORDER: tuple[str, ...] = (
    Severity.CRITICAL.value,
    Severity.HIGH.value,
    Severity.MEDIUM.value,
    Severity.LOW.value,
    Severity.INFO.value,
)

OPEN_METRIC_STATUSES: frozenset[str] = frozenset(
    {
        FindingStatus.OPEN.value,
        FindingStatus.ASSIGNED.value,
        FindingStatus.IN_PROGRESS.value,
        FindingStatus.REOPENED.value,
        FindingStatus.POSSIBLY_FIXED.value,
    }
)

RESOLVED_MTTR_STATUSES: frozenset[str] = frozenset(
    {
        FindingStatus.FIXED.value,
        FindingStatus.VERIFIED.value,
    }
)

SLA_APPROACHING_HOURS = 48
TREND_DAYS = 90


def _ensure_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


@dataclass(frozen=True)
class MetricGroupRecord:
    id: UUID
    name: str


@dataclass(frozen=True)
class MetricAssetRecord:
    id: UUID
    name: str
    environment: str
    criticality: int
    internet_exposed: bool
    owner_group_id: UUID


@dataclass(frozen=True)
class MetricFindingRecord:
    id: UUID
    asset_id: UUID
    vulnerability_id: UUID
    severity: str
    status: str
    risk_score: float
    first_seen_at: datetime
    last_seen_at: datetime
    updated_at: datetime
    sla_due: datetime | None = None
    fixed_at: datetime | None = None
    verified_at: datetime | None = None
    cve_id: str | None = None
    title: str = "Untitled vulnerability"
    is_kev: bool = False
    kev_due_date: date | None = None
    scanner: str = "manual"
    seen_sources: tuple[str, ...] = ()
    assigned_to_group_id: UUID | None = None
    reopened_count: int = 0


@dataclass(frozen=True)
class MetricSourceLinkRecord:
    finding_id: UUID
    asset_id: UUID
    source: str
    state: str


@dataclass(frozen=True)
class MetricConnectorRecord:
    id: UUID
    name: str
    type: str
    status: str
    schedule: str
    consecutive_failures: int
    last_success_at: datetime | None
    last_error: str | None
    open_alerts_count: int = 0


@dataclass(frozen=True)
class MetricCollectorRecord:
    id: UUID
    name: str
    status: str
    last_heartbeat: datetime | None
    queue_depth: int


@dataclass(frozen=True)
class MetricAgentRecord:
    id: UUID
    asset_id: UUID
    status: str


@dataclass(frozen=True)
class DashboardMetricSnapshotInput:
    tenant_id: UUID
    scope_key: str
    groups: Sequence[MetricGroupRecord] = field(default_factory=tuple)
    assets: Sequence[MetricAssetRecord] = field(default_factory=tuple)
    findings: Sequence[MetricFindingRecord] = field(default_factory=tuple)
    source_links: Sequence[MetricSourceLinkRecord] = field(default_factory=tuple)
    connectors: Sequence[MetricConnectorRecord] = field(default_factory=tuple)
    collectors: Sequence[MetricCollectorRecord] = field(default_factory=tuple)
    agents: Sequence[MetricAgentRecord] = field(default_factory=tuple)
    rating_config: RatingConfig | None = None
    rating_snapshots: Sequence[DailyRatingSnapshotPoint] = field(default_factory=tuple)


def compute_dashboard_metrics(
    snapshot: DashboardMetricSnapshotInput,
    *,
    now: datetime | None = None,
    trend_days: int = TREND_DAYS,
    cache_hit: bool = False,
) -> DashboardMetricsResponse:
    """Pure, deterministic aggregation of all 10 Kavach security dashboard metrics."""
    current_time = _ensure_utc(now or datetime.now(UTC))
    approaching_cutoff = current_time + timedelta(hours=SLA_APPROACHING_HOURS)

    groups_by_id: dict[UUID, MetricGroupRecord] = {g.id: g for g in snapshot.groups}
    assets_by_id: dict[UUID, MetricAssetRecord] = {a.id: a for a in snapshot.assets}
    findings_by_id: dict[UUID, MetricFindingRecord] = {f.id: f for f in snapshot.findings}

    # 1. Open findings by severity
    severity_counts: dict[str, int] = {sev: 0 for sev in SEVERITY_ORDER}
    open_findings: list[MetricFindingRecord] = []
    for finding in snapshot.findings:
        sev = finding.severity.lower()
        if finding.status in OPEN_METRIC_STATUSES:
            open_findings.append(finding)
            if sev in severity_counts:
                severity_counts[sev] += 1
            else:
                severity_counts[Severity.INFO.value] += 1

    open_by_sev_response = OpenFindingsBySeverityResponse(
        total_open=len(open_findings),
        items=[
            SeverityCountItem(severity=sev, count=severity_counts[sev]) for sev in SEVERITY_ORDER
        ],
        cache_hit=cache_hit,
        generated_at=current_time,
    )

    # 2. MTTR by severity (fixed / verified findings using COALESCE(fixed_at, verified_at) - first_seen_at)
    mttr_buckets: dict[str, list[float]] = {sev: [] for sev in SEVERITY_ORDER}
    all_mttr_hours: list[float] = []
    for finding in snapshot.findings:
        if finding.status not in RESOLVED_MTTR_STATUSES:
            continue
        resolved_at = finding.fixed_at or finding.verified_at
        if resolved_at is None:
            continue
        hours = max(
            0.0,
            (_ensure_utc(resolved_at) - _ensure_utc(finding.first_seen_at)).total_seconds()
            / 3600.0,
        )
        sev = finding.severity.lower()
        if sev not in mttr_buckets:
            sev = Severity.INFO.value
        mttr_buckets[sev].append(hours)
        all_mttr_hours.append(hours)

    mttr_items: list[MttrSeverityItem] = []
    for sev in SEVERITY_ORDER:
        bucket = mttr_buckets[sev]
        if bucket:
            avg_h = round(sum(bucket) / len(bucket), 2)
            mttr_items.append(
                MttrSeverityItem(
                    severity=sev,
                    resolved_count=len(bucket),
                    avg_mttr_hours=avg_h,
                    avg_mttr_days=round(avg_h / 24.0, 2),
                )
            )
        else:
            mttr_items.append(
                MttrSeverityItem(
                    severity=sev,
                    resolved_count=0,
                    avg_mttr_hours=None,
                    avg_mttr_days=None,
                )
            )

    overall_avg_hours = (
        round(sum(all_mttr_hours) / len(all_mttr_hours), 2) if all_mttr_hours else None
    )
    mttr_response = MttrBySeverityResponse(
        overall_resolved_count=len(all_mttr_hours),
        overall_avg_mttr_hours=overall_avg_hours,
        overall_avg_mttr_days=(
            round(overall_avg_hours / 24.0, 2) if overall_avg_hours is not None else None
        ),
        items=mttr_items,
        cache_hit=cache_hit,
        generated_at=current_time,
    )

    # 3. SLA compliance % & overdue count
    total_evaluated = 0
    compliant_count = 0
    overdue_count = 0
    approaching_count = 0
    for finding in snapshot.findings:
        if finding.sla_due is None:
            continue
        sla_due_utc = _ensure_utc(finding.sla_due)
        if finding.status in OPEN_METRIC_STATUSES:
            total_evaluated += 1
            if sla_due_utc < current_time:
                overdue_count += 1
            else:
                compliant_count += 1
                if sla_due_utc <= approaching_cutoff:
                    approaching_count += 1
        elif finding.status in RESOLVED_MTTR_STATUSES:
            total_evaluated += 1
            resolved_ref = finding.fixed_at or finding.verified_at or finding.updated_at
            if _ensure_utc(resolved_ref) <= sla_due_utc:
                compliant_count += 1

    compliance_pct = (
        round((compliant_count / total_evaluated) * 100.0, 2) if total_evaluated > 0 else 100.0
    )
    sla_response = SlaComplianceResponse(
        total_evaluated=total_evaluated,
        compliant_count=compliant_count,
        overdue_count=overdue_count,
        approaching_count=approaching_count,
        compliance_pct=compliance_pct,
        cache_hit=cache_hit,
        generated_at=current_time,
    )

    # 4. Top 10 risky assets & per-asset ratings
    active_rating_cfg = snapshot.rating_config or DEFAULT_RATING_CONFIG
    open_by_asset: dict[UUID, list[MetricFindingRecord]] = defaultdict(list)
    for finding in open_findings:
        open_by_asset[finding.asset_id].append(finding)

    asset_ratings_by_id = {}
    all_scope_rating_inputs: list[ScopeAssetRatingInput] = []
    group_rating_inputs: dict[UUID, list[ScopeAssetRatingInput]] = defaultdict(list)
    for asset in snapshot.assets:
        a_open = open_by_asset.get(asset.id, [])
        a_rating = compute_asset_rating(
            (
                RatingFindingInput(
                    risk_score=float(f.risk_score),
                    status=f.status,
                    is_kev=f.is_kev,
                    internet_exposed=asset.internet_exposed,
                )
                for f in a_open
            ),
            config=active_rating_cfg,
            internet_exposed=asset.internet_exposed,
        )
        asset_ratings_by_id[asset.id] = a_rating
        s_in = ScopeAssetRatingInput(
            score=a_rating.score,
            grade=a_rating.grade,
            criticality=asset.criticality,
            open_findings_count=a_rating.open_findings_count,
            kev_count=a_rating.kev_count,
            internet_exposed_count=a_rating.internet_exposed_count,
        )
        all_scope_rating_inputs.append(s_in)
        group_rating_inputs[asset.owner_group_id].append(s_in)

    tenant_rating_summary = compute_scope_rating(all_scope_rating_inputs, config=active_rating_cfg)
    tenant_rating_item = ScopeRatingItemResponse(
        scope_type="tenant" if snapshot.scope_key == "tenant" else "group",
        scope_id=None,
        scope_name="Organization" if snapshot.scope_key == "tenant" else "Assigned Groups",
        score=tenant_rating_summary.score,
        grade=tenant_rating_summary.grade,
        asset_count=tenant_rating_summary.asset_count,
        open_findings_count=tenant_rating_summary.open_findings_count,
        kev_count=tenant_rating_summary.kev_count,
        internet_exposed_count=tenant_rating_summary.internet_exposed_count,
        worst_asset_score=tenant_rating_summary.worst_asset_score,
        grade_distribution=tenant_rating_summary.grade_distribution,
    )

    risky_assets: list[RiskyAssetItem] = []
    for asset_id, asset_findings in open_by_asset.items():
        r_asset = assets_by_id.get(asset_id)
        if r_asset is None:
            continue
        group = groups_by_id.get(r_asset.owner_group_id)
        group_name = group.name if group else "Unassigned Group"
        scores = [float(f.risk_score) for f in asset_findings]
        crit_high = sum(1 for f in asset_findings if f.severity.lower() in ("critical", "high"))
        kev_cnt = sum(1 for f in asset_findings if f.is_kev)
        asset_rating = asset_ratings_by_id.get(r_asset.id)
        risky_assets.append(
            RiskyAssetItem(
                asset_id=r_asset.id,
                asset_name=r_asset.name,
                environment=r_asset.environment,
                criticality=r_asset.criticality,
                internet_exposed=r_asset.internet_exposed,
                owner_group_id=r_asset.owner_group_id,
                owner_group_name=group_name,
                open_count=len(asset_findings),
                critical_high_count=crit_high,
                kev_count=kev_cnt,
                max_risk_score=round(max(scores), 2),
                avg_risk_score=round(sum(scores) / len(scores), 2),
                aggregate_risk_score=round(sum(scores), 2),
                rating_score=asset_rating.score if asset_rating is not None else None,
                rating_grade=asset_rating.grade if asset_rating is not None else None,
            )
        )

    risky_assets.sort(
        key=lambda item: (
            -item.aggregate_risk_score,
            -item.max_risk_score,
            -item.kev_count,
            -item.open_count,
            item.asset_name.lower(),
        )
    )
    top_risky_assets = risky_assets[:10]

    # 5. New vs closed trend over 90 days
    today_date = current_time.date()
    start_date = today_date - timedelta(days=trend_days - 1)
    daily_new: dict[date, int] = defaultdict(int)
    daily_closed: dict[date, int] = defaultdict(int)

    for finding in snapshot.findings:
        first_day = _ensure_utc(finding.first_seen_at).date()
        if start_date <= first_day <= today_date:
            daily_new[first_day] += 1
        if finding.status in CLOSED_SLA_STATUSES:
            closed_ts = finding.fixed_at or finding.verified_at or finding.updated_at
            closed_day = _ensure_utc(closed_ts).date()
            if start_date <= closed_day <= today_date:
                daily_closed[closed_day] += 1

    trend_items: list[TrendPoint] = []
    for offset in range(trend_days):
        day = start_date + timedelta(days=offset)
        trend_items.append(
            TrendPoint(
                date=day.isoformat(),
                new_count=daily_new[day],
                closed_count=daily_closed[day],
            )
        )

    trend_response = Trend90dResponse(
        days=trend_days,
        total_new=sum(p.new_count for p in trend_items),
        total_closed=sum(p.closed_count for p in trend_items),
        items=trend_items,
        cache_hit=cache_hit,
        generated_at=current_time,
    )

    # 6. Open KEV findings
    kev_items: list[OpenKevItem] = []
    overdue_kev_count = 0
    for finding in open_findings:
        if not finding.is_kev:
            continue
        k_asset = assets_by_id.get(finding.asset_id)
        is_overdue = bool(
            finding.sla_due is not None and _ensure_utc(finding.sla_due) < current_time
        )
        if is_overdue:
            overdue_kev_count += 1
        kev_items.append(
            OpenKevItem(
                finding_id=finding.id,
                asset_id=finding.asset_id,
                asset_name=k_asset.name if k_asset else str(finding.asset_id),
                cve_id=finding.cve_id,
                title=finding.title,
                severity=finding.severity,
                status=finding.status,
                risk_score=round(float(finding.risk_score), 2),
                sla_due=finding.sla_due,
                is_overdue=is_overdue,
                kev_due_date=finding.kev_due_date,
            )
        )

    kev_items.sort(key=lambda item: (-item.risk_score, item.cve_id or "", item.title.lower()))
    kev_response = OpenKevResponse(
        total_open_kev=len(kev_items),
        overdue_kev_count=overdue_kev_count,
        items=kev_items[:50],
        cache_hit=cache_hit,
        generated_at=current_time,
    )

    # 7. Findings by group
    group_findings_map: dict[UUID, list[MetricFindingRecord]] = defaultdict(list)
    for finding in open_findings:
        g_asset = assets_by_id.get(finding.asset_id)
        group_id = g_asset.owner_group_id if g_asset else finding.assigned_to_group_id
        if group_id is not None:
            group_findings_map[group_id].append(finding)

    all_group_ids = set(groups_by_id.keys()) | set(group_findings_map.keys())
    group_items: list[GroupFindingsItem] = []
    for gid in all_group_ids:
        g_findings = group_findings_map.get(gid, [])
        group_rec = groups_by_id.get(gid)
        g_name = group_rec.name if group_rec else f"Group {str(gid)[:8]}"
        scores = [float(f.risk_score) for f in g_findings]
        g_crit_high = sum(1 for f in g_findings if f.severity.lower() in ("critical", "high"))
        g_overdue = sum(
            1 for f in g_findings if f.sla_due is not None and _ensure_utc(f.sla_due) < current_time
        )
        g_kev = sum(1 for f in g_findings if f.is_kev)
        g_rating = compute_scope_rating(group_rating_inputs.get(gid, ()), config=active_rating_cfg)
        group_items.append(
            GroupFindingsItem(
                group_id=gid,
                group_name=g_name,
                open_count=len(g_findings),
                critical_high_count=g_crit_high,
                overdue_count=g_overdue,
                kev_count=g_kev,
                avg_risk_score=round(sum(scores) / len(scores), 2) if scores else 0.0,
                rating_score=g_rating.score,
                rating_grade=g_rating.grade,
            )
        )

    group_items.sort(
        key=lambda item: (-item.open_count, -item.avg_risk_score, item.group_name.lower())
    )

    # 8. Coverage by source
    source_findings: dict[str, set[UUID]] = defaultdict(set)
    source_open_findings: dict[str, set[UUID]] = defaultdict(set)
    source_assets: dict[str, set[UUID]] = defaultdict(set)
    covered_asset_ids: set[UUID] = set()

    linked_finding_ids: set[UUID] = set()
    for link in snapshot.source_links:
        l_finding = findings_by_id.get(link.finding_id)
        if l_finding is None:
            continue
        linked_finding_ids.add(link.finding_id)
        src = link.source.strip().lower() or "unknown"
        source_findings[src].add(link.finding_id)
        source_assets[src].add(link.asset_id)
        covered_asset_ids.add(link.asset_id)
        if l_finding.status in OPEN_METRIC_STATUSES:
            source_open_findings[src].add(link.finding_id)

    for finding in snapshot.findings:
        if finding.id in linked_finding_ids:
            continue
        sources = finding.seen_sources if finding.seen_sources else (finding.scanner,)
        for raw_src in sources:
            src = raw_src.strip().lower() or "manual"
            source_findings[src].add(finding.id)
            source_assets[src].add(finding.asset_id)
            covered_asset_ids.add(finding.asset_id)
            if finding.status in OPEN_METRIC_STATUSES:
                source_open_findings[src].add(finding.id)

    coverage_items = [
        SourceCoverageItem(
            source=src,
            findings_count=len(f_ids),
            open_count=len(source_open_findings.get(src, set())),
            assets_count=len(source_assets.get(src, set())),
        )
        for src, f_ids in source_findings.items()
    ]
    coverage_items.sort(key=lambda item: (-item.assets_count, -item.findings_count, item.source))
    coverage_response = SourceCoverageResponse(
        total_assets=len(snapshot.assets),
        covered_assets=len(covered_asset_ids),
        items=coverage_items,
        cache_hit=cache_hit,
        generated_at=current_time,
    )

    # 9. Connector & collector health
    healthy_connectors = 0
    error_connectors = 0
    disabled_connectors = 0
    open_alerts_total = 0
    connector_items: list[ConnectorHealthItem] = []

    for conn in snapshot.connectors:
        open_alerts_total += conn.open_alerts_count
        if conn.status == "disabled":
            disabled_connectors += 1
        elif conn.status == "error" or conn.consecutive_failures > 0:
            error_connectors += 1
        else:
            healthy_connectors += 1

        connector_items.append(
            ConnectorHealthItem(
                connector_id=conn.id,
                name=conn.name,
                type=conn.type,
                status=conn.status,
                schedule=conn.schedule,
                consecutive_failures=conn.consecutive_failures,
                last_success_at=conn.last_success_at,
                last_error=conn.last_error,
                open_alerts_count=conn.open_alerts_count,
            )
        )

    connector_items.sort(
        key=lambda item: (
            0 if item.status == "error" else 1 if item.consecutive_failures > 0 else 2,
            item.name.lower(),
        )
    )

    collectors_online = sum(1 for c in snapshot.collectors if c.status == "active")
    collectors_offline = sum(1 for c in snapshot.collectors if c.status == "offline")
    collector_items = [
        CollectorHealthItem(
            collector_id=c.id,
            name=c.name,
            status=c.status,
            last_heartbeat=c.last_heartbeat,
            queue_depth=c.queue_depth,
        )
        for c in sorted(snapshot.collectors, key=lambda item: item.name.lower())
    ]

    connector_health_response = ConnectorHealthResponse(
        connectors_total=len(snapshot.connectors),
        healthy_count=healthy_connectors,
        error_count=error_connectors,
        disabled_count=disabled_connectors,
        open_alerts_count=open_alerts_total,
        collectors_total=len(snapshot.collectors),
        collectors_online=collectors_online,
        collectors_offline=collectors_offline,
        connectors=connector_items,
        collectors=collector_items,
        cache_hit=cache_hit,
        generated_at=current_time,
    )

    # 10. Closed-loop reopen rate & endpoint agent coverage
    reopen_raw = compute_reopen_metrics((f.status, f.reopened_count) for f in snapshot.findings)
    reopen_response = ReopenRateResponse(
        ever_resolved_count=reopen_raw.ever_resolved_count,
        reopened_findings_count=reopen_raw.reopened_findings_count,
        total_reopened_events=reopen_raw.total_reopened_events,
        reopen_rate_pct=reopen_raw.reopen_rate_pct,
        cache_hit=cache_hit,
        generated_at=current_time,
    )

    cov_raw = compute_agent_coverage(
        (str(a.id) for a in snapshot.assets),
        ((str(ag.asset_id), ag.status) for ag in snapshot.agents),
    )
    agent_coverage_response = AgentCoverageResponse(
        total_assets=cov_raw.total_assets,
        assets_with_agent=cov_raw.assets_with_agent,
        assets_without_agent=cov_raw.assets_without_agent,
        active_agents=cov_raw.active_agents,
        offline_agents=cov_raw.offline_agents,
        coverage_pct=cov_raw.coverage_pct,
        cache_hit=cache_hit,
        generated_at=current_time,
    )

    rating_trend_points = build_rating_trend_90d(
        snapshot.rating_snapshots,
        today=today_date,
        days=trend_days,
        fallback_score=tenant_rating_summary.score,
        fallback_grade=tenant_rating_summary.grade,
        fallback_asset_count=tenant_rating_summary.asset_count,
        fallback_open_count=tenant_rating_summary.open_findings_count,
        fallback_kev_count=tenant_rating_summary.kev_count,
        config=active_rating_cfg,
    )
    rating_trend_response = [
        RatingTrendPointResponse(
            date=p.snapshot_date.isoformat(),
            score=p.score,
            grade=p.grade,
            asset_count=p.asset_count,
            open_findings_count=p.open_findings_count,
            kev_count=p.kev_count,
            observed=p.observed,
        )
        for p in rating_trend_points
    ]

    return DashboardMetricsResponse(
        tenant_id=snapshot.tenant_id,
        scope_key=snapshot.scope_key,
        generated_at=current_time,
        cache_hit=cache_hit,
        open_findings_by_severity=open_by_sev_response,
        mttr_by_severity=mttr_response,
        sla_compliance=sla_response,
        top_risky_assets=top_risky_assets,
        trend_90d=trend_response,
        open_kev_findings=kev_response,
        findings_by_group=group_items,
        coverage_by_source=coverage_response,
        connector_health=connector_health_response,
        reopen_metrics=reopen_response,
        agent_coverage=agent_coverage_response,
        security_rating=tenant_rating_item,
        rating_trend_90d=rating_trend_response,
    )
