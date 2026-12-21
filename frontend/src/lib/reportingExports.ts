import type { DashboardMetricsResponse } from '../types/api';

export function sanitizeCsvCellClient(value: unknown): string {
  if (value === null || value === undefined) return '';
  let str: string;
  if (typeof value === 'string') str = value;
  else if (typeof value === 'number' || typeof value === 'boolean') str = String(value);
  else return '';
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
      `total_open=${String(metrics.open_findings_by_severity.total_open)}`,
      `sla_compliance_pct=${String(metrics.sla_compliance.compliance_pct)}`,
    ],
    [
      'summary',
      'sla',
      'overdue_findings',
      'active',
      metrics.sla_compliance.overdue_count,
      `compliant=${String(metrics.sla_compliance.compliant_count)}`,
      `evaluated=${String(metrics.sla_compliance.total_evaluated)}`,
      `approaching=${String(metrics.sla_compliance.approaching_count)}`,
    ],
    [
      'summary',
      'kev',
      'open_kev_findings',
      'active',
      metrics.open_kev_findings.total_open_kev,
      `overdue_kev=${String(metrics.open_kev_findings.overdue_kev_count)}`,
      '',
      '',
    ],
    [
      'summary',
      'trend_90d',
      'new_vs_closed',
      `${String(metrics.trend_90d.days)}d`,
      metrics.trend_90d.total_new,
      `closed=${String(metrics.trend_90d.total_closed)}`,
      `net=${String(metrics.trend_90d.total_new - metrics.trend_90d.total_closed)}`,
      '',
    ],
    [
      'summary',
      'reopen_rate',
      'regression_rate_pct',
      'all',
      metrics.reopen_metrics.reopen_rate_pct,
      `reopened_findings=${String(metrics.reopen_metrics.reopened_findings_count)}`,
      `ever_resolved=${String(metrics.reopen_metrics.ever_resolved_count)}`,
      `total_events=${String(metrics.reopen_metrics.total_reopened_events)}`,
    ],
    [
      'summary',
      'agent_coverage',
      'endpoint_coverage_pct',
      'active_assets',
      metrics.agent_coverage.coverage_pct,
      `with_agent=${String(metrics.agent_coverage.assets_with_agent)}`,
      `without_agent=${String(metrics.agent_coverage.assets_without_agent)}`,
      `active_agents=${String(metrics.agent_coverage.active_agents)}`,
    ],
    ...(metrics.security_rating
      ? [
          [
            'summary',
            'security_rating',
            metrics.security_rating.scope_name,
            metrics.security_rating.grade,
            metrics.security_rating.score,
            `assets=${String(metrics.security_rating.asset_count)}`,
            `open=${String(metrics.security_rating.open_findings_count)}`,
            `kev=${String(metrics.security_rating.kev_count)}`,
          ],
        ]
      : []),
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
      `resolved=${String(item.resolved_count)}`,
      item.avg_mttr_days !== null ? `days=${String(item.avg_mttr_days)}` : '',
      '',
    ]),
    ...metrics.top_risky_assets.map((asset) => [
      'top_risky_assets',
      asset.owner_group_name,
      asset.asset_name,
      asset.environment,
      asset.aggregate_risk_score,
      `max_score=${String(asset.max_risk_score)}`,
      asset.rating_score !== null && asset.rating_score !== undefined && asset.rating_grade
        ? `rating=${asset.rating_score.toFixed(1)}(${asset.rating_grade})`
        : `open=${String(asset.open_count)}`,
      `open=${String(asset.open_count)};kev=${String(asset.kev_count)}`,
    ]),
    ...metrics.open_kev_findings.items
      .slice(0, 25)
      .map((kev) => [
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
      `crit_high=${String(group.critical_high_count)}`,
      `overdue=${String(group.overdue_count)}`,
      group.rating_score !== null && group.rating_score !== undefined && group.rating_grade
        ? `avg_risk=${String(group.avg_risk_score)};rating=${group.rating_score.toFixed(1)}(${group.rating_grade})`
        : `avg_risk=${String(group.avg_risk_score)}`,
    ]),
    ...metrics.coverage_by_source.items.map((src) => [
      'source_coverage',
      src.source,
      src.source,
      'scanner',
      src.assets_count,
      `findings=${String(src.findings_count)}`,
      `open=${String(src.open_count)}`,
      '',
    ]),
    ...metrics.connector_health.connectors.map((conn) => [
      'connector_health',
      conn.type,
      conn.name,
      conn.status,
      conn.consecutive_failures,
      `schedule=${conn.schedule}`,
      `open_alerts=${String(conn.open_alerts_count)}`,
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
  const ascii = text.replace(/[\r\n\t]+/g, ' ').replace(/[^\x20-\x7e]/g, '?');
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
  const generatedStr =
    new Date(metrics.generated_at).toISOString().replace('T', ' ').slice(0, 16) + ' UTC';

  const lines: Array<[string, number, string]> = [
    ['F2', 15, resolvedTitle],
    [
      'F1',
      9,
      `Generated: ${generatedStr}  |  Scope: ${metrics.scope_key}  |  Type: ${reportType.toUpperCase()}`,
    ],
    ['F1', 9, '-'.repeat(94)],
    ['F2', 11, '1. Executive Summary'],
    [
      'F1',
      9,
      `Open Findings: ${String(metrics.open_findings_by_severity.total_open)}    ` +
        `Open KEV: ${String(metrics.open_kev_findings.total_open_kev)} ` +
        `(Overdue KEV: ${String(metrics.open_kev_findings.overdue_kev_count)})    ` +
        `Covered Assets: ${String(metrics.coverage_by_source.covered_assets)}/${String(metrics.coverage_by_source.total_assets)}` +
        (metrics.security_rating
          ? `    Rating: ${metrics.security_rating.score.toFixed(1)} (${metrics.security_rating.grade})`
          : ''),
    ],
    [
      'F1',
      9,
      'Open by Severity: ' +
        metrics.open_findings_by_severity.items
          .map((item) => `${item.severity.toUpperCase()}: ${String(item.count)}`)
          .join(' | '),
    ],
    [
      'F1',
      9,
      metrics.mttr_by_severity.overall_avg_mttr_hours !== null
        ? `Overall MTTR: ${metrics.mttr_by_severity.overall_avg_mttr_hours.toFixed(1)} hrs (${String(metrics.mttr_by_severity.overall_resolved_count)} resolved)`
        : 'Overall MTTR: No resolved findings recorded in window',
    ],
    ['F1', 9, ''],
    ['F2', 11, '2. SLA Status & Remediation Velocity'],
    [
      'F1',
      9,
      `SLA Compliance: ${metrics.sla_compliance.compliance_pct.toFixed(1)}%    ` +
        `Compliant: ${String(metrics.sla_compliance.compliant_count)}/${String(metrics.sla_compliance.total_evaluated)}    ` +
        `Overdue: ${String(metrics.sla_compliance.overdue_count)}    ` +
        `Approaching (48h): ${String(metrics.sla_compliance.approaching_count)}`,
    ],
    [
      'F1',
      9,
      `90-Day Trend: +${String(metrics.trend_90d.total_new)} new  /  -${String(metrics.trend_90d.total_closed)} closed    ` +
        `Connectors Healthy: ${String(metrics.connector_health.healthy_count)}/${String(metrics.connector_health.connectors_total)}    ` +
        `Collectors Online: ${String(metrics.connector_health.collectors_online)}/${String(metrics.connector_health.collectors_total)}`,
    ],
    [
      'F1',
      9,
      `Reopen Rate: ${metrics.reopen_metrics.reopen_rate_pct.toFixed(1)}% (${String(metrics.reopen_metrics.reopened_findings_count)}/${String(metrics.reopen_metrics.ever_resolved_count)} resolved)    ` +
        `Agent Coverage: ${metrics.agent_coverage.coverage_pct.toFixed(1)}% (${String(metrics.agent_coverage.assets_with_agent)}/${String(metrics.agent_coverage.total_assets)} assets)`,
    ],
  ];

  for (const mttrItem of metrics.mttr_by_severity.items) {
    const label =
      mttrItem.avg_mttr_hours !== null
        ? `${mttrItem.avg_mttr_hours.toFixed(1)}h (${String(mttrItem.resolved_count)} fixed)`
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
      `  ${padRight('Asset', 22)} ${padRight('Env', 7)} ${padRight('Crit', 4)} ${padRight('Open', 5)} ${padRight('KEV', 4)} ${padRight('Rating', 9)} ${padRight('AggRisk', 8)} Group`,
    ]);
    for (const asset of metrics.top_risky_assets.slice(0, 10)) {
      const ratingLabel =
        asset.rating_score !== null && asset.rating_score !== undefined && asset.rating_grade
          ? `${asset.rating_score.toFixed(1)}(${asset.rating_grade})`
          : 'n/a';
      lines.push([
        'F3',
        8,
        `  ${padRight(asset.asset_name, 22)} ${padRight(asset.environment, 7)} ` +
          `${padRight(String(asset.criticality), 4)} ${padRight(String(asset.open_count), 5)} ` +
          `${padRight(String(asset.kev_count), 4)} ${padRight(ratingLabel, 9)} ` +
          `${padRight(asset.aggregate_risk_score.toFixed(1), 8)} ${asset.owner_group_name.slice(0, 16)}`,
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
      const ratingSuffix =
        grp.rating_score !== null && grp.rating_score !== undefined && grp.rating_grade
          ? ` Rating:${grp.rating_score.toFixed(1)}(${grp.rating_grade})`
          : '';
      lines.push([
        'F3',
        8,
        `  ${padRight(grp.group_name, 23)} Open:${padRight(String(grp.open_count), 4)} ` +
          `Crit/High:${padRight(String(grp.critical_high_count), 4)} ` +
          `Overdue:${padRight(String(grp.overdue_count), 4)} AvgRisk:${grp.avg_risk_score.toFixed(1)}${ratingSuffix}`,
      ]);
    }
  }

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
    currentOps.push(
      `/${fontKey} ${String(fontSize)} Tf 1 0 0 1 42 ${String(y)} Tm (${escapePdfTextClient(text)}) Tj`,
    );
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

  const kidsStr = pagePairs.map((p) => `${String(p.pageId)} 0 R`).join(' ');
  const objects: string[] = [
    '1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n',
    `2 0 obj\n<< /Type /Pages /Kids [ ${kidsStr} ] /Count ${String(pagePairs.length)} >>\nendobj\n`,
    '3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n',
    '4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>\nendobj\n',
    '5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>\nendobj\n',
  ];

  for (const pair of pagePairs) {
    objects.push(
      `${String(pair.pageId)} 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> /Contents ${String(pair.contentId)} 0 R >>\nendobj\n`,
    );
    objects.push(
      `${String(pair.contentId)} 0 obj\n<< /Length ${String(pair.stream.length)} >>\nstream\n${pair.stream}\nendstream\nendobj\n`,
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
  output += `xref\n0 ${String(totalObjs)}\n0000000000 65535 f \n`;
  for (let i = 1; i < offsets.length; i += 1) {
    output += `${String(offsets[i]).padStart(10, '0')} 00000 n \n`;
  }
  output += `trailer\n<< /Size ${String(totalObjs)} /Root 1 0 R >>\nstartxref\n${String(xrefPos)}\n%%EOF\n`;
  return output;
}
