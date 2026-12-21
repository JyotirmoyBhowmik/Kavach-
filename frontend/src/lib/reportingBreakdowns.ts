import type {
  AssetRecord,
  CollectorRecord,
  ConnectorAlertRecord,
  ConnectorRecord,
  FindingListItem,
  GroupFindingsItem,
  OpenKevItem,
  RiskyAssetItem,
  SourceCoverageItem,
  TeamRecord,
} from '../types/api';
import { computeAssetRating, computeScopeRating } from './ratingDomain';

export const OPEN_METRIC_STATUSES = new Set<string>([
  'open',
  'assigned',
  'in_progress',
  'reopened',
  'possibly_fixed',
]);

export function round2(n: number): number {
  return Math.round(n * 100) / 100;
}

function addToSetMap(map: Map<string, Set<string>>, key: string, item: string): void {
  const existing = map.get(key);
  if (existing) {
    existing.add(item);
    return;
  }
  map.set(key, new Set([item]));
}

export function computeTopRiskyAssets(
  openFindings: readonly FindingListItem[],
  assetsById: ReadonlyMap<string, AssetRecord>,
  groupsById: ReadonlyMap<string, TeamRecord>,
): RiskyAssetItem[] {
  const openByAsset = new Map<string, FindingListItem[]>();
  for (const f of openFindings) {
    const list = openByAsset.get(f.asset_id) ?? [];
    list.push(f);
    openByAsset.set(f.asset_id, list);
  }
  const riskyAssets: RiskyAssetItem[] = [];
  for (const [assetId, list] of openByAsset.entries()) {
    const asset = assetsById.get(assetId);
    if (!asset) continue;
    const grp = groupsById.get(asset.owner_team_id);
    const scores = list.map((f) => Number(f.risk_score));
    const agg = round2(scores.reduce((a, b) => a + b, 0));
    const rating = computeAssetRating(
      list.map((f) => ({
        risk_score: Number(f.risk_score),
        status: f.status,
        is_kev: f.is_kev,
        internet_exposed: asset.internet_exposed,
      })),
      { internetExposed: asset.internet_exposed },
    );
    riskyAssets.push({
      asset_id: asset.id,
      asset_name: asset.name,
      environment: asset.environment,
      criticality: asset.criticality,
      internet_exposed: asset.internet_exposed,
      owner_group_id: asset.owner_team_id,
      owner_group_name: grp?.name ?? 'Unassigned Group',
      open_count: list.length,
      critical_high_count: list.filter((f) => f.severity === 'critical' || f.severity === 'high')
        .length,
      kev_count: list.filter((f) => f.is_kev).length,
      max_risk_score: round2(Math.max(...scores)),
      avg_risk_score: round2(agg / scores.length),
      aggregate_risk_score: agg,
      rating_score: rating.score,
      rating_grade: rating.grade,
    });
  }
  riskyAssets.sort(
    (a, b) =>
      b.aggregate_risk_score - a.aggregate_risk_score ||
      b.max_risk_score - a.max_risk_score ||
      b.kev_count - a.kev_count ||
      b.open_count - a.open_count ||
      a.asset_name.localeCompare(b.asset_name),
  );
  return riskyAssets.slice(0, 10);
}

export function computeOpenKevSummary(
  openFindings: readonly FindingListItem[],
  nowMs: number,
): { overdueKevCount: number; items: OpenKevItem[] } {
  const kevItems: OpenKevItem[] = [];
  let overdueKevCount = 0;
  for (const f of openFindings) {
    if (!f.is_kev) continue;
    const isOverdue = Boolean(f.sla_due && new Date(f.sla_due).getTime() < nowMs);
    if (isOverdue) overdueKevCount += 1;
    kevItems.push({
      finding_id: f.id,
      asset_id: f.asset_id,
      asset_name: f.asset_name,
      cve_id: f.cve_id,
      title: f.title,
      severity: f.severity,
      status: f.status,
      risk_score: round2(Number(f.risk_score)),
      sla_due: f.sla_due,
      is_overdue: isOverdue,
      kev_due_date: null,
    });
  }
  kevItems.sort((a, b) => b.risk_score - a.risk_score || a.title.localeCompare(b.title));
  return { overdueKevCount, items: kevItems };
}

export function computeGroupFindingsBreakdown(
  openFindings: readonly FindingListItem[],
  groups: readonly TeamRecord[],
  assetsById: ReadonlyMap<string, AssetRecord>,
  groupsById: ReadonlyMap<string, TeamRecord>,
  nowMs: number,
): GroupFindingsItem[] {
  const openByGroup = new Map<string, FindingListItem[]>();
  for (const f of openFindings) {
    const asset = assetsById.get(f.asset_id);
    const gid = asset?.owner_team_id ?? f.assigned_to_group_id;
    if (!gid) continue;
    const list = openByGroup.get(gid) ?? [];
    list.push(f);
    openByGroup.set(gid, list);
  }
  const allGroupIds = new Set<string>([...groups.map((g) => g.id), ...openByGroup.keys()]);
  const findingsByGroup: GroupFindingsItem[] = [];
  for (const gid of allGroupIds) {
    const list = openByGroup.get(gid) ?? [];
    const grp = groupsById.get(gid);
    const scores = list.map((f) => Number(f.risk_score));
    const groupAssets = Array.from(assetsById.values()).filter((a) => a.owner_team_id === gid);
    const openByAsset = new Map<string, FindingListItem[]>();
    for (const f of list) {
      const bucket = openByAsset.get(f.asset_id) ?? [];
      bucket.push(f);
      openByAsset.set(f.asset_id, bucket);
    }
    const gRating = computeScopeRating(
      groupAssets.map((a) => {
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
    findingsByGroup.push({
      group_id: gid,
      group_name: grp?.name ?? `Group ${gid.slice(0, 8)}`,
      open_count: list.length,
      critical_high_count: list.filter((f) => f.severity === 'critical' || f.severity === 'high')
        .length,
      overdue_count: list.filter((f) => f.sla_due && new Date(f.sla_due).getTime() < nowMs).length,
      kev_count: list.filter((f) => f.is_kev).length,
      avg_risk_score: scores.length ? round2(scores.reduce((a, b) => a + b, 0) / scores.length) : 0,
      rating_score: gRating.score,
      rating_grade: gRating.grade,
    });
  }
  findingsByGroup.sort(
    (a, b) =>
      b.open_count - a.open_count ||
      b.avg_risk_score - a.avg_risk_score ||
      a.group_name.localeCompare(b.group_name),
  );
  return findingsByGroup;
}

export function computeSourceCoverageAndInfraHealth(input: {
  findings: readonly FindingListItem[];
  connectors: readonly ConnectorRecord[];
  connectorAlerts: readonly ConnectorAlertRecord[];
  collectors: readonly CollectorRecord[];
  activeAssetsCount: number;
  nowIso: string;
}) {
  const sourceFindings = new Map<string, Set<string>>();
  const sourceOpen = new Map<string, Set<string>>();
  const sourceAssets = new Map<string, Set<string>>();
  const coveredAssets = new Set<string>();
  for (const f of input.findings) {
    const srcs = f.seen_sources.length > 0 ? f.seen_sources : [f.scanner];
    for (const raw of srcs) {
      const src = raw.trim().toLowerCase() || 'manual';
      addToSetMap(sourceFindings, src, f.id);
      addToSetMap(sourceAssets, src, f.asset_id);
      coveredAssets.add(f.asset_id);
      if (OPEN_METRIC_STATUSES.has(f.status)) {
        addToSetMap(sourceOpen, src, f.id);
      }
    }
  }
  const coverageItems: SourceCoverageItem[] = Array.from(sourceFindings.entries())
    .map(([src, fSet]) => ({
      source: src,
      findings_count: fSet.size,
      open_count: sourceOpen.get(src)?.size ?? 0,
      assets_count: sourceAssets.get(src)?.size ?? 0,
    }))
    .sort((a, b) => b.assets_count - a.assets_count || b.findings_count - a.findings_count);

  const openAlertsByConn = new Map<string, number>();
  for (const alert of input.connectorAlerts) {
    if (alert.status === 'open' || alert.status === 'acknowledged') {
      openAlertsByConn.set(alert.connector_id, (openAlertsByConn.get(alert.connector_id) ?? 0) + 1);
    }
  }
  let healthyCount = 0;
  let errorCount = 0;
  let disabledCount = 0;
  let openAlertsTotal = 0;
  const connItems = input.connectors.map((c) => {
    const alertCnt = openAlertsByConn.get(c.id) ?? 0;
    const failures = c.consecutive_failures ?? 0;
    openAlertsTotal += alertCnt;
    if (c.status === 'disabled') disabledCount += 1;
    else if (c.status === 'error' || failures > 0) errorCount += 1;
    else healthyCount += 1;
    return {
      connector_id: c.id,
      name: c.name,
      type: c.type,
      status: c.status,
      schedule: c.schedule,
      consecutive_failures: failures,
      last_success_at: c.last_success_at,
      last_error: c.last_error,
      open_alerts_count: alertCnt,
    };
  });

  const collectorItems = input.collectors.map((c) => ({
    collector_id: c.id,
    name: c.name,
    status: c.status,
    last_heartbeat: c.last_heartbeat,
    queue_depth: c.queue_depth,
  }));

  return {
    coverage_by_source: {
      total_assets: input.activeAssetsCount,
      covered_assets: coveredAssets.size,
      items: coverageItems,
      cache_hit: false,
      generated_at: input.nowIso,
    },
    connector_health: {
      connectors_total: input.connectors.length,
      healthy_count: healthyCount,
      error_count: errorCount,
      disabled_count: disabledCount,
      open_alerts_count: openAlertsTotal,
      collectors_total: input.collectors.length,
      collectors_online: input.collectors.filter((c) => c.status === 'active').length,
      collectors_offline: input.collectors.filter((c) => c.status === 'offline').length,
      connectors: connItems,
      collectors: collectorItems,
      cache_hit: false,
      generated_at: input.nowIso,
    },
  };
}
