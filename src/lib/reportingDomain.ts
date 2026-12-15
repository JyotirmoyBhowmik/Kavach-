import type {
  AssetRecord,
  CollectorRecord,
  ConnectorAlertRecord,
  ConnectorRecord,
  DashboardMetricsResponse,
  FindingListItem,
  GroupFindingsItem,
  MttrSeverityItem,
  OpenKevItem,
  RiskyAssetItem,
  SourceCoverageItem,
  TeamRecord,
  TrendPoint,
} from '../types/api';

export const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low', 'info'] as const;

export const SEVERITY_COLORS: Record<string, string> = {
  critical: '#DC2626',
  high: '#EA580C',
  medium: '#D97706',
  low: '#475569',
  info: '#94A3B8',
};

export const OPEN_METRIC_STATUSES = new Set<string>([
  'open',
  'assigned',
  'in_progress',
  'reopened',
  'possibly_fixed',
]);

export const RESOLVED_MTTR_STATUSES = new Set<string>(['fixed', 'verified']);

export const CLOSED_TREND_STATUSES = new Set<string>([
  'fixed',
  'verified',
  'risk_accepted',
  'accepted_risk',
  'false_positive',
]);

function round2(n: number): number {
  return Math.round(n * 100) / 100;
}

function toUtcDateKey(isoOrDate: string | Date): string {
  const d = typeof isoOrDate === 'string' ? new Date(isoOrDate) : isoOrDate;
  if (Number.isNaN(d.getTime())) return '';
  return d.toISOString().slice(0, 10);
}

export function sanitizeCsvCellClient(value: unknown): string {
  const str = value === null || value === undefined ? '' : String(value);
  if (!str) return str;
  const trimmedLeft = str.replace(/^ +/, '');
  const firstChar = str[0];
  const firstTrimmedChar = trimmedLeft[0];
  if (
    (firstChar !== undefined && ['=', '+', '-', '@', '\t', '\r', '\n'].includes(firstChar)) ||
    (firstTrimmedChar !== undefined && ['=', '+', '-', '@'].includes(firstTrimmedChar))
  ) {
    return `'${str}`;
  }
  return str;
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

  // 1. Open findings by severity
  type SeverityBucketKey = (typeof SEVERITY_ORDER)[number];
  const toSeverityBucketKey = (raw: string): SeverityBucketKey => {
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
  };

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

  // 2. MTTR by severity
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
      return {
        severity: sev,
        resolved_count: 0,
        avg_mttr_hours: null,
        avg_mttr_days: null,
      };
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

  // 3. SLA compliance & overdue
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
        if (dueMs <= approachingMs) {
          approachingCount += 1;
        }
      }
    } else if (RESOLVED_MTTR_STATUSES.has(f.status)) {
      totalEvaluated += 1;
      const resolvedRef = f.fixed_at ?? f.verified_at ?? f.last_seen_at;
      const resolvedMs = new Date(resolvedRef).getTime();
      if (!Number.isNaN(resolvedMs) && resolvedMs <= dueMs) {
        compliantCount += 1;
      }
    }
  }
  const compliancePct = totalEvaluated > 0 ? round2((compliantCount / totalEvaluated) * 100) : 100;

  // 4. Top 10 risky assets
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
    const scores = list.map((f) => Number(f.risk_score ?? 0));
    const agg = round2(scores.reduce((a, b) => a + b, 0));
    riskyAssets.push({
      asset_id: asset.id,
      asset_name: asset.name,
      environment: asset.environment,
      criticality: asset.criticality,
      internet_exposed: asset.internet_exposed,
      owner_group_id: asset.owner_team_id,
      owner_group_name: grp?.name ?? 'Unassigned Group',
      open_count: list.length,
      critical_high_count: list.filter(
        (f) => f.severity === 'critical' || f.severity === 'high',
      ).length,
      kev_count: list.filter((f) => f.is_kev).length,
      max_risk_score: round2(Math.max(...scores)),
      avg_risk_score: round2(agg / scores.length),
      aggregate_risk_score: agg,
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
  const topRiskyAssets = riskyAssets.slice(0, 10);

  // 5. 90-day trend
  const dailyNew = new Map<string, number>();
  const dailyClosed = new Map<string, number>();
  for (const f of input.findings) {
    const firstKey = toUtcDateKey(f.first_seen_at);
    if (firstKey) {
      dailyNew.set(firstKey, (dailyNew.get(firstKey) ?? 0) + 1);
    }
    if (CLOSED_TREND_STATUSES.has(f.status)) {
      const closedKey = toUtcDateKey(f.fixed_at ?? f.verified_at ?? f.last_seen_at);
      if (closedKey) {
        dailyClosed.set(closedKey, (dailyClosed.get(closedKey) ?? 0) + 1);
      }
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

  // 6. Open KEV findings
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
      risk_score: round2(Number(f.risk_score ?? 0)),
      sla_due: f.sla_due,
      is_overdue: isOverdue,
      kev_due_date: null,
    });
  }
  kevItems.sort((a, b) => b.risk_score - a.risk_score || a.title.localeCompare(b.title));

  // 7. Findings by group
  const openByGroup = new Map<string, FindingListItem[]>();
  for (const f of openFindings) {
    const asset = assetsById.get(f.asset_id);
    const gid = asset?.owner_team_id ?? f.assigned_to_group_id;
    if (!gid) continue;
    const list = openByGroup.get(gid) ?? [];
    list.push(f);
    openByGroup.set(gid, list);
  }
  const allGroupIds = new Set<string>([
    ...input.groups.map((g) => g.id),
    ...openByGroup.keys(),
  ]);
  const findingsByGroup: GroupFindingsItem[] = [];
  for (const gid of allGroupIds) {
    const list = openByGroup.get(gid) ?? [];
    const grp = groupsById.get(gid);
    const scores = list.map((f) => Number(f.risk_score ?? 0));
    findingsByGroup.push({
      group_id: gid,
      group_name: grp?.name ?? `Group ${gid.slice(0, 8)}`,
      open_count: list.length,
      critical_high_count: list.filter(
        (f) => f.severity === 'critical' || f.severity === 'high',
      ).length,
      overdue_count: list.filter((f) => f.sla_due && new Date(f.sla_due).getTime() < nowMs).length,
      kev_count: list.filter((f) => f.is_kev).length,
      avg_risk_score: scores.length ? round2(scores.reduce((a, b) => a + b, 0) / scores.length) : 0,
    });
  }
  findingsByGroup.sort(
    (a, b) =>
      b.open_count - a.open_count ||
      b.avg_risk_score - a.avg_risk_score ||
      a.group_name.localeCompare(b.group_name),
  );

  // 8. Coverage by source
  const sourceFindings = new Map<string, Set<string>>();
  const sourceOpen = new Map<string, Set<string>>();
  const sourceAssets = new Map<string, Set<string>>();
  const coveredAssets = new Set<string>();
  for (const f of input.findings) {
    const srcs = f.seen_sources.length > 0 ? f.seen_sources : [f.scanner];
    for (const raw of srcs) {
      const src = raw.trim().toLowerCase() || 'manual';
      if (!sourceFindings.has(src)) sourceFindings.set(src, new Set());
      if (!sourceOpen.has(src)) sourceOpen.set(src, new Set());
      if (!sourceAssets.has(src)) sourceAssets.set(src, new Set());
      sourceFindings.get(src)!.add(f.id);
      sourceAssets.get(src)!.add(f.asset_id);
      coveredAssets.add(f.asset_id);
      if (OPEN_METRIC_STATUSES.has(f.status)) {
        sourceOpen.get(src)!.add(f.id);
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

  // 9. Connector & collector health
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
      total_open_kev: kevItems.length,
      overdue_kev_count: overdueKevCount,
      items: kevItems.slice(0, 50),
      cache_hit: false,
      generated_at: nowIso,
    },
    findings_by_group: findingsByGroup,
    coverage_by_source: {
      total_assets: activeAssets.length,
      covered_assets: coveredAssets.size,
      items: coverageItems,
      cache_hit: false,
      generated_at: nowIso,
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
      generated_at: nowIso,
    },
  };
}

export function buildDashboardCsvStringClient(
  metrics: DashboardMetricsResponse,
  reportType: 'executive' | 'analyst',
): string {
  const rows: unknown[][] = [
    [
      'section',
      'category',
      'metric_or_asset',
      'severity_or_env',
      'count_or_value',
      'extra_1',
      'extra_2',
      'extra_3',
    ],
    [
      'summary',
      reportType,
      'generated_at',
      'utc',
      metrics.generated_at,
      `scope=${metrics.scope_key}`,
      `total_open=${metrics.open_findings_by_severity.total_open}`,
      `sla_compliance_pct=${metrics.sla_compliance.compliance_pct}`,
    ],
    [
      'summary',
      'sla',
      'overdue_findings',
      'active',
      metrics.sla_compliance.overdue_count,
      `compliant=${metrics.sla_compliance.compliant_count}`,
      `evaluated=${metrics.sla_compliance.total_evaluated}`,
      `approaching=${metrics.sla_compliance.approaching_count}`,
    ],
    [
      'summary',
      'kev',
      'open_kev_findings',
      'active',
      metrics.open_kev_findings.total_open_kev,
      `overdue_kev=${metrics.open_kev_findings.overdue_kev_count}`,
      '',
      '',
    ],
    [
      'summary',
      'trend_90d',
      'new_vs_closed',
      `${metrics.trend_90d.days}d`,
      metrics.trend_90d.total_new,
      `closed=${metrics.trend_90d.total_closed}`,
      `net=${metrics.trend_90d.total_new - metrics.trend_90d.total_closed}`,
      '',
    ],
    ...metrics.open_findings_by_severity.items.map((item) => [
      'severity',
      'open_findings',
      item.severity,
      item.severity,
      item.count,
      '',
      '',
      '',
    ]),
    ...metrics.mttr_by_severity.items.map((item) => [
      'mttr',
      'remediation_velocity',
      item.severity,
      item.severity,
      item.avg_mttr_hours ?? '',
      `resolved=${item.resolved_count}`,
      item.avg_mttr_days !== null ? `days=${item.avg_mttr_days}` : '',
      '',
    ]),
    ...metrics.top_risky_assets.map((asset) => [
      'top_risky_assets',
      asset.owner_group_name,
      asset.asset_name,
      asset.environment,
      asset.aggregate_risk_score,
      `max_score=${asset.max_risk_score}`,
      `open=${asset.open_count}`,
      `kev=${asset.kev_count}`,
    ]),
    ...metrics.open_kev_findings.items.slice(0, 25).map((kev) => [
      'open_kev',
      kev.cve_id ?? 'NO-CVE',
      kev.title.slice(0, 120),
      kev.severity,
      kev.risk_score,
      kev.asset_name,
      kev.is_overdue ? 'overdue' : 'within_sla',
      kev.status,
    ]),
    ...metrics.findings_by_group.map((group) => [
      'findings_by_group',
      'group',
      group.group_name,
      'all',
      group.open_count,
      `crit_high=${group.critical_high_count}`,
      `overdue=${group.overdue_count}`,
      `avg_risk=${group.avg_risk_score}`,
    ]),
    ...metrics.coverage_by_source.items.map((src) => [
      'source_coverage',
      src.source,
      src.source,
      'scanner',
      src.assets_count,
      `findings=${src.findings_count}`,
      `open=${src.open_count}`,
      '',
    ]),
    ...metrics.connector_health.connectors.map((conn) => [
      'connector_health',
      conn.type,
      conn.name,
      conn.status,
      conn.consecutive_failures,
      `schedule=${conn.schedule}`,
      `open_alerts=${conn.open_alerts_count}`,
      conn.last_error ? conn.last_error.slice(0, 80) : '',
    ]),
  ];

  return rows
    .map((row) =>
      row
        .map((cell) => {
          const safe = sanitizeCsvCellClient(cell);
          return /[",\n\r]/.test(safe) ? `"${safe.replace(/"/g, '""')}"` : safe;
        })
        .join(','),
    )
    .join('\r\n');
}

function escapePdfTextClient(text: string): string {
  const ascii = text
    .replace(/[\r\n\t]+/g, ' ')
    .replace(/[^\x20-\x7e]/g, '?');
  return ascii.replace(/\\/g, '\\\\').replace(/\(/g, '\\(').replace(/\)/g, '\\)');
}

function padRight(text: string, width: number): string {
  return text.length >= width ? text.slice(0, width) : text + ' '.repeat(width - text.length);
}

export function buildCompactSecurityPdfClient(
  metrics: DashboardMetricsResponse,
  reportType: 'executive' | 'analyst',
  title?: string,
): string {
  const resolvedTitle =
    title?.trim() ||
    (reportType === 'executive'
      ? 'Kavach Executive Security Posture Report'
      : 'Kavach Analyst Risk & SLA Report');
  const generatedStr = new Date(metrics.generated_at).toISOString().replace('T', ' ').slice(0, 16) + ' UTC';

  const lines: Array<[string, number, string]> = [
    ['F2', 15, resolvedTitle],
    ['F1', 9, `Generated: ${generatedStr}  |  Scope: ${metrics.scope_key}  |  Type: ${reportType.toUpperCase()}`],
    ['F1', 9, '-'.repeat(94)],
    ['F2', 11, '1. Executive Summary'],
    [
      'F1',
      9,
      `Open Findings: ${metrics.open_findings_by_severity.total_open}    ` +
        `Open KEV: ${metrics.open_kev_findings.total_open_kev} ` +
        `(Overdue KEV: ${metrics.open_kev_findings.overdue_kev_count})    ` +
        `Covered Assets: ${metrics.coverage_by_source.covered_assets}/${metrics.coverage_by_source.total_assets}`,
    ],
    [
      'F1',
      9,
      'Open by Severity: ' +
        metrics.open_findings_by_severity.items
          .map((item) => `${item.severity.toUpperCase()}: ${item.count}`)
          .join(' | '),
    ],
    [
      'F1',
      9,
      metrics.mttr_by_severity.overall_avg_mttr_hours !== null
        ? `Overall MTTR: ${metrics.mttr_by_severity.overall_avg_mttr_hours.toFixed(1)} hrs (${metrics.mttr_by_severity.overall_resolved_count} resolved)`
        : 'Overall MTTR: No resolved findings recorded in window',
    ],
    ['F1', 9, ''],
    ['F2', 11, '2. SLA Status & Remediation Velocity'],
    [
      'F1',
      9,
      `SLA Compliance: ${metrics.sla_compliance.compliance_pct.toFixed(1)}%    ` +
        `Compliant: ${metrics.sla_compliance.compliant_count}/${metrics.sla_compliance.total_evaluated}    ` +
        `Overdue: ${metrics.sla_compliance.overdue_count}    ` +
        `Approaching (48h): ${metrics.sla_compliance.approaching_count}`,
    ],
    [
      'F1',
      9,
      `90-Day Trend: +${metrics.trend_90d.total_new} new  /  -${metrics.trend_90d.total_closed} closed    ` +
        `Connectors Healthy: ${metrics.connector_health.healthy_count}/${metrics.connector_health.connectors_total}    ` +
        `Collectors Online: ${metrics.connector_health.collectors_online}/${metrics.connector_health.collectors_total}`,
    ],
  ];

  for (const mttrItem of metrics.mttr_by_severity.items) {
    const label =
      mttrItem.avg_mttr_hours !== null
        ? `${mttrItem.avg_mttr_hours.toFixed(1)}h (${mttrItem.resolved_count} fixed)`
        : 'n/a (0 fixed)';
    lines.push(['F3', 8, `  MTTR ${padRight(mttrItem.severity.toUpperCase(), 8)} -> ${label}`]);
  }

  lines.push(['F1', 9, '']);
  lines.push(['F2', 11, '3. Top Risks - Top 10 Risky Assets']);
  if (metrics.top_risky_assets.length === 0) {
    lines.push(['F1', 9, '  No open findings recorded on active assets.']);
  } else {
    lines.push([
      'F3',
      8,
      `  ${padRight('Asset', 26)} ${padRight('Env', 8)} ${padRight('Crit', 4)} ${padRight('Open', 5)} ${padRight('KEV', 4)} ${padRight('Max', 6)} ${padRight('AggRisk', 8)} Group`,
    ]);
    for (const asset of metrics.top_risky_assets.slice(0, 10)) {
      lines.push([
        'F3',
        8,
        `  ${padRight(asset.asset_name, 26)} ${padRight(asset.environment, 8)} ` +
          `${padRight(String(asset.criticality), 4)} ${padRight(String(asset.open_count), 5)} ` +
          `${padRight(String(asset.kev_count), 4)} ${padRight(asset.max_risk_score.toFixed(1), 6)} ` +
          `${padRight(asset.aggregate_risk_score.toFixed(1), 8)} ${asset.owner_group_name.slice(0, 18)}`,
      ]);
    }
  }

  lines.push(['F1', 9, '']);
  lines.push(['F2', 11, '4. Open CISA KEV Findings (Top 10)']);
  if (metrics.open_kev_findings.items.length === 0) {
    lines.push(['F1', 9, '  No active CISA KEV findings.']);
  } else {
    for (const kev of metrics.open_kev_findings.items.slice(0, 10)) {
      const slaFlag = kev.is_overdue ? 'OVERDUE' : 'ON_TRACK';
      lines.push([
        'F3',
        8,
        `  ${padRight(kev.cve_id ?? 'NO-CVE', 15)} ${padRight(kev.severity.toUpperCase(), 8)} ` +
          `Score ${padRight(kev.risk_score.toFixed(1), 5)} ${padRight(slaFlag, 9)} ` +
          `${padRight(kev.asset_name, 20)} ${kev.title.slice(0, 28)}`,
      ]);
    }
  }

  if (metrics.findings_by_group.length > 0) {
    lines.push(['F1', 9, '']);
    lines.push(['F2', 11, '5. Findings by Group']);
    for (const grp of metrics.findings_by_group.slice(0, 12)) {
      lines.push([
        'F3',
        8,
        `  ${padRight(grp.group_name, 27)} Open:${padRight(String(grp.open_count), 4)} ` +
          `Crit/High:${padRight(String(grp.critical_high_count), 4)} ` +
          `Overdue:${padRight(String(grp.overdue_count), 4)} AvgRisk:${grp.avg_risk_score.toFixed(1)}`,
      ]);
    }
  }

  // Paginate content streams (US Letter 612x792)
  const pagesOps: string[] = [];
  let currentOps: string[] = ['BT'];
  let y = 752;
  for (const [fontKey, fontSize, text] of lines) {
    const step = fontSize + 4;
    if (y - step < 50) {
      currentOps.push('ET');
      pagesOps.push(currentOps.join('\n'));
      currentOps = ['BT'];
      y = 752;
    }
    currentOps.push(`/${fontKey} ${fontSize} Tf 1 0 0 1 42 ${y} Tm (${escapePdfTextClient(text)}) Tj`);
    y -= step;
  }
  currentOps.push('ET');
  pagesOps.push(currentOps.join('\n'));

  const pagePairs: Array<{ pageId: number; contentId: number; stream: string }> = [];
  let nextObjId = 6;
  for (const stream of pagesOps) {
    pagePairs.push({ pageId: nextObjId, contentId: nextObjId + 1, stream });
    nextObjId += 2;
  }

  const kidsStr = pagePairs.map((p) => `${p.pageId} 0 R`).join(' ');
  const objects: string[] = [
    '1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n',
    `2 0 obj\n<< /Type /Pages /Kids [ ${kidsStr} ] /Count ${pagePairs.length} >>\nendobj\n`,
    '3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n',
    '4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>\nendobj\n',
    '5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>\nendobj\n',
  ];

  for (const pair of pagePairs) {
    objects.push(
      `${pair.pageId} 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> /Contents ${pair.contentId} 0 R >>\nendobj\n`,
    );
    objects.push(
      `${pair.contentId} 0 obj\n<< /Length ${pair.stream.length} >>\nstream\n${pair.stream}\nendstream\nendobj\n`,
    );
  }

  let output = '%PDF-1.4\n% Kavach Compact Security Report\n';
  const offsets: number[] = [0];
  for (const obj of objects) {
    offsets.push(output.length);
    output += obj;
  }

  const xrefPos = output.length;
  const totalObjs = objects.length + 1;
  output += `xref\n0 ${totalObjs}\n0000000000 65535 f \n`;
  for (let i = 1; i < offsets.length; i += 1) {
    output += `${String(offsets[i]).padStart(10, '0')} 00000 n \n`;
  }
  output += `trailer\n<< /Size ${totalObjs} /Root 1 0 R >>\nstartxref\n${xrefPos}\n%%EOF\n`;
  return output;
}
