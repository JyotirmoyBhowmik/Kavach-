import type {
  AgentSummary,
  AssetRecord,
  CollectorRecord,
  ConnectorAlertRecord,
  ConnectorRecord,
  DashboardMetricsResponse,
  FindingListItem,
  MttrSeverityItem,
  TeamRecord,
  TrendPoint,
} from '../types/api';
import { computeAgentCoverageClient, computeReopenMetricsClient } from './findingDomain';
import {
  buildRatingTrend90dClient,
  computeAssetRating,
  computeScopeRating,
} from './ratingDomain';
import {
  computeGroupFindingsBreakdown,
  computeOpenKevSummary,
  computeSourceCoverageAndInfraHealth,
  computeTopRiskyAssets,
  OPEN_METRIC_STATUSES,
  round2,
} from './reportingBreakdowns';

export { OPEN_METRIC_STATUSES };

export const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low', 'info'] as const;

export const SEVERITY_COLORS: Record<string, string> = {
  critical: '#DC2626',
  high: '#EA580C',
  medium: '#D97706',
  low: '#475569',
  info: '#94A3B8',
};

export const RESOLVED_MTTR_STATUSES = new Set<string>(['fixed', 'verified']);

export const CLOSED_TREND_STATUSES = new Set<string>([
  'fixed',
  'verified',
  'risk_accepted',
  'accepted_risk',
  'false_positive',
]);

function toUtcDateKey(isoOrDate: string | Date): string {
  const d = typeof isoOrDate === 'string' ? new Date(isoOrDate) : isoOrDate;
  if (Number.isNaN(d.getTime())) return '';
  return d.toISOString().slice(0, 10);
}

type SeverityBucketKey = (typeof SEVERITY_ORDER)[number];

function toSeverityBucketKey(raw: string): SeverityBucketKey {
  const normalized = raw.toLowerCase();
  if (
    normalized === 'critical' ||
    normalized === 'high' ||
    normalized === 'medium' ||
    normalized === 'low' ||
    normalized === 'info'
  ) {
    return normalized;
  }
  return 'info';
}

export function computeDashboardMetricsClient(input: {
  tenantId: string;
  scopeKey: string;
  groups: readonly TeamRecord[];
  assets: readonly AssetRecord[];
  findings: readonly FindingListItem[];
  connectors: readonly ConnectorRecord[];
  connectorAlerts: readonly ConnectorAlertRecord[];
  collectors: readonly CollectorRecord[];
  agents?: readonly Pick<AgentSummary, 'id' | 'asset_id' | 'status'>[];
  now?: Date;
  trendDays?: number;
}): DashboardMetricsResponse {
  const now = input.now ?? new Date();
  const nowIso = now.toISOString();
  const nowMs = now.getTime();
  const approachingMs = nowMs + 48 * 3600 * 1000;
  const trendDays = input.trendDays ?? 90;

  const groupsById = new Map(input.groups.map((g) => [g.id, g]));
  const activeAssets = input.assets.filter((a) => !a.deleted_at);
  const assetsById = new Map(activeAssets.map((a) => [a.id, a]));

  const sevCounts: Record<SeverityBucketKey, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
  };
  const openFindings: FindingListItem[] = [];
  for (const f of input.findings) {
    if (OPEN_METRIC_STATUSES.has(f.status)) {
      openFindings.push(f);
      sevCounts[toSeverityBucketKey(f.severity)] += 1;
    }
  }

  const mttrBuckets: Record<SeverityBucketKey, number[]> = {
    critical: [],
    high: [],
    medium: [],
    low: [],
    info: [],
  };
  const allMttr: number[] = [];
  for (const f of input.findings) {
    if (!RESOLVED_MTTR_STATUSES.has(f.status)) continue;
    const resolvedIso = f.fixed_at ?? f.verified_at;
    if (!resolvedIso) continue;
    const startMs = new Date(f.first_seen_at).getTime();
    const endMs = new Date(resolvedIso).getTime();
    if (Number.isNaN(startMs) || Number.isNaN(endMs)) continue;
    const hours = Math.max(0, (endMs - startMs) / 3_600_000);
    mttrBuckets[toSeverityBucketKey(f.severity)].push(hours);
    allMttr.push(hours);
  }

  const mttrItems: MttrSeverityItem[] = SEVERITY_ORDER.map((sev) => {
    const bucket = mttrBuckets[sev];
    if (!bucket.length) {
      return { severity: sev, resolved_count: 0, avg_mttr_hours: null, avg_mttr_days: null };
    }
    const avgHours = round2(bucket.reduce((acc, v) => acc + v, 0) / bucket.length);
    return {
      severity: sev,
      resolved_count: bucket.length,
      avg_mttr_hours: avgHours,
      avg_mttr_days: round2(avgHours / 24),
    };
  });
  const overallAvgHours = allMttr.length
    ? round2(allMttr.reduce((acc, v) => acc + v, 0) / allMttr.length)
    : null;

  let totalEvaluated = 0;
  let compliantCount = 0;
  let overdueCount = 0;
  let approachingCount = 0;
  for (const f of input.findings) {
    if (!f.sla_due) continue;
    const dueMs = new Date(f.sla_due).getTime();
    if (Number.isNaN(dueMs)) continue;
    if (OPEN_METRIC_STATUSES.has(f.status)) {
      totalEvaluated += 1;
      if (dueMs < nowMs) {
        overdueCount += 1;
      } else {
        compliantCount += 1;
        if (dueMs <= approachingMs) approachingCount += 1;
      }
    } else if (RESOLVED_MTTR_STATUSES.has(f.status)) {
      totalEvaluated += 1;
      const resolvedRef = f.fixed_at ?? f.verified_at ?? f.last_seen_at;
      const resolvedMs = new Date(resolvedRef).getTime();
      if (!Number.isNaN(resolvedMs) && resolvedMs <= dueMs) compliantCount += 1;
    }
  }
  const compliancePct = totalEvaluated > 0 ? round2((compliantCount / totalEvaluated) * 100) : 100;

  const topRiskyAssets = computeTopRiskyAssets(openFindings, assetsById, groupsById);

  const dailyNew = new Map<string, number>();
  const dailyClosed = new Map<string, number>();
  for (const f of input.findings) {
    const firstKey = toUtcDateKey(f.first_seen_at);
    if (firstKey) dailyNew.set(firstKey, (dailyNew.get(firstKey) ?? 0) + 1);
    if (CLOSED_TREND_STATUSES.has(f.status)) {
      const closedKey = toUtcDateKey(f.fixed_at ?? f.verified_at ?? f.last_seen_at);
      if (closedKey) dailyClosed.set(closedKey, (dailyClosed.get(closedKey) ?? 0) + 1);
    }
  }
  const todayUtc = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate()));
  const trendItems: TrendPoint[] = [];
  for (let i = trendDays - 1; i >= 0; i -= 1) {
    const d = new Date(todayUtc.getTime() - i * 86_400_000);
    const key = d.toISOString().slice(0, 10);
    trendItems.push({
      date: key,
      new_count: dailyNew.get(key) ?? 0,
      closed_count: dailyClosed.get(key) ?? 0,
    });
  }

  const kevSummary = computeOpenKevSummary(openFindings, nowMs);
  const findingsByGroup = computeGroupFindingsBreakdown(
    openFindings,
    input.groups,
    assetsById,
    groupsById,
    nowMs,
  );
  const infraHealth = computeSourceCoverageAndInfraHealth({
    findings: input.findings,
    connectors: input.connectors,
    connectorAlerts: input.connectorAlerts,
    collectors: input.collectors,
    activeAssetsCount: activeAssets.length,
    nowIso,
  });

  const openByAsset = new Map<string, FindingListItem[]>();
  for (const f of openFindings) {
    const bucket = openByAsset.get(f.asset_id) ?? [];
    bucket.push(f);
    openByAsset.set(f.asset_id, bucket);
  }
  const scopeRatingSummary = computeScopeRating(
    activeAssets.map((a) => {
      const aFindings = openByAsset.get(a.id) ?? [];
      const r = computeAssetRating(
        aFindings.map((f) => ({
          risk_score: Number(f.risk_score),
          status: f.status,
          is_kev: f.is_kev,
          internet_exposed: a.internet_exposed,
        })),
        { internetExposed: a.internet_exposed },
      );
      return {
        score: r.score,
        grade: r.grade,
        criticality: a.criticality,
        open_findings_count: r.open_findings_count,
        kev_count: r.kev_count,
        internet_exposed_count: r.internet_exposed_count,
      };
    }),
  );
  const securityRating = {
    scope_type: input.scopeKey === 'tenant' ? ('tenant' as const) : ('group' as const),
    scope_id: null,
    scope_name: input.scopeKey === 'tenant' ? 'Organization' : 'Assigned Groups',
    ...scopeRatingSummary,
  };
  const ratingTrend90d = buildRatingTrend90dClient([], {
    now,
    days: trendDays,
    fallbackScore: scopeRatingSummary.score,
    fallbackAssetCount: scopeRatingSummary.asset_count,
    fallbackOpenCount: scopeRatingSummary.open_findings_count,
    fallbackKevCount: scopeRatingSummary.kev_count,
  });

  const reopenMetrics = computeReopenMetricsClient(input.findings, nowIso);
  const agentCoverage = computeAgentCoverageClient({
    assets: activeAssets,
    agents: input.agents ?? [],
    nowIso,
  });

  return {
    tenant_id: input.tenantId,
    scope_key: input.scopeKey,
    generated_at: nowIso,
    cache_hit: false,
    open_findings_by_severity: {
      total_open: openFindings.length,
      items: SEVERITY_ORDER.map((sev) => ({ severity: sev, count: sevCounts[sev] })),
      cache_hit: false,
      generated_at: nowIso,
    },
    mttr_by_severity: {
      overall_resolved_count: allMttr.length,
      overall_avg_mttr_hours: overallAvgHours,
      overall_avg_mttr_days: overallAvgHours !== null ? round2(overallAvgHours / 24) : null,
      items: mttrItems,
      cache_hit: false,
      generated_at: nowIso,
    },
    sla_compliance: {
      total_evaluated: totalEvaluated,
      compliant_count: compliantCount,
      overdue_count: overdueCount,
      approaching_count: approachingCount,
      compliance_pct: compliancePct,
      cache_hit: false,
      generated_at: nowIso,
    },
    top_risky_assets: topRiskyAssets,
    trend_90d: {
      days: trendDays,
      total_new: trendItems.reduce((acc, p) => acc + p.new_count, 0),
      total_closed: trendItems.reduce((acc, p) => acc + p.closed_count, 0),
      items: trendItems,
      cache_hit: false,
      generated_at: nowIso,
    },
    open_kev_findings: {
      total_open_kev: kevSummary.items.length,
      overdue_kev_count: kevSummary.overdueKevCount,
      items: kevSummary.items.slice(0, 50),
      cache_hit: false,
      generated_at: nowIso,
    },
    findings_by_group: findingsByGroup,
    ...infraHealth,
    reopen_metrics: reopenMetrics,
    agent_coverage: agentCoverage,
    security_rating: securityRating,
    rating_trend_90d: ratingTrend90d,
  };
}
