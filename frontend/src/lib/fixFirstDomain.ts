import type { FleetPatchAction } from '../types/patchPlan';

export interface FixFirstRow {
  rank: number;
  packageName: string;
  ecosystem: string;
  riskReduction: number;
  effortScore: number;
  riskReductionPerEffort: number;
  hostsAffected: number;
  cvesResolvedCount: number;
  cvesResolved: string[];
  hasKev: boolean;
  rebootRequired: boolean;
  reasons: string;
  owner: string;
  sla: string;
  suggestedCommand: string;
}

export function estimateEffortScore(action: FleetPatchAction): number {
  const hostFactor = Math.max(1, action.hosts_affected);
  const rebootPenalty = action.reboot_required ? 1.5 : 0;
  return Number((1 + Math.log2(hostFactor) * 0.5 + rebootPenalty).toFixed(2));
}

export function buildFixFirstRows(
  actions: readonly FleetPatchAction[],
  limit: number,
): FixFirstRow[] {
  const scored = actions.map((action) => {
    const effortScore = estimateEffortScore(action);
    const riskReduction = Number(action.total_risk_reduction.toFixed(1));
    const ratio =
      effortScore > 0 ? Number((riskReduction / effortScore).toFixed(2)) : riskReduction;
    const reasonParts: string[] = [];
    if (action.has_kev) reasonParts.push('KEV');
    if (action.highest_cvss !== null) reasonParts.push(`CVSS ${action.highest_cvss.toFixed(1)}`);
    reasonParts.push(
      `resolves ${String(action.cves_resolved_count)} CVE${action.cves_resolved_count === 1 ? '' : 's'}`,
    );
    reasonParts.push(
      `affects ${String(action.hosts_affected)} host${action.hosts_affected === 1 ? '' : 's'}`,
    );
    if (action.reboot_required) reasonParts.push('reboot required');

    const owner =
      action.asset_names.length === 1 ? (action.asset_names[0] ?? 'Platform') : 'Fleet Ops';
    const sla = action.has_kev
      ? 'KEV / 7d'
      : riskReduction >= 80
        ? '7d'
        : riskReduction >= 40
          ? '14d'
          : '30d';

    return {
      rank: 0,
      packageName: action.package_name,
      ecosystem: action.ecosystem,
      riskReduction,
      effortScore,
      riskReductionPerEffort: ratio,
      hostsAffected: action.hosts_affected,
      cvesResolvedCount: action.cves_resolved_count,
      cvesResolved: action.cves_resolved,
      hasKev: action.has_kev,
      rebootRequired: action.reboot_required,
      reasons: reasonParts.join(', '),
      owner,
      sla,
      suggestedCommand: action.suggested_command,
    };
  });

  scored.sort((a, b) => b.riskReductionPerEffort - a.riskReductionPerEffort);
  return scored.slice(0, Math.max(1, limit)).map((row, idx) => ({ ...row, rank: idx + 1 }));
}

function csvCell(value: string | number | boolean): string {
  const s = String(value);
  if (s.includes(',') || s.includes('"') || s.includes('\n')) {
    return `"${s.replace(/"/g, '""')}"`;
  }
  return s;
}

export function fixFirstRowsToCsv(rows: readonly FixFirstRow[]): string {
  const header = [
    'Rank',
    'Package',
    'Ecosystem',
    'Risk Reduction',
    'Effort Score',
    'Risk Reduction / Effort',
    'Hosts',
    'CVEs Resolved',
    'KEV',
    'Owner',
    'SLA',
    'Reasons',
    'Suggested Command',
  ].join(',');
  const lines = rows.map((r) =>
    [
      r.rank,
      r.packageName,
      r.ecosystem,
      r.riskReduction,
      r.effortScore,
      r.riskReductionPerEffort,
      r.hostsAffected,
      r.cvesResolvedCount,
      r.hasKev ? 'yes' : 'no',
      r.owner,
      r.sla,
      r.reasons,
      r.suggestedCommand,
    ]
    .map(csvCell)
    .join(','),
  );
  return [header, ...lines].join('\n');
}

export interface FixFirstWhatIfSummary {
  selectedCount: number;
  remainingCount: number;
  riskReduced: number;
  totalRisk: number;
  reductionPct: number;
  kevResolved: number;
  totalKev: number;
  cvesResolved: number;
  hostsTouched: number;
  rebootCount: number;
}

export function fixFirstRowKey(row: Pick<FixFirstRow, 'ecosystem' | 'packageName'>): string {
  return `${row.ecosystem}:${row.packageName}`;
}

export function computeWhatIfSummary(
  rows: readonly FixFirstRow[],
  selectedKeys: ReadonlySet<string>,
): FixFirstWhatIfSummary {
  let totalRisk = 0;
  let riskReduced = 0;
  let totalKev = 0;
  let kevResolved = 0;
  let selectedCount = 0;
  let cvesResolved = 0;
  let hostsTouched = 0;
  let rebootCount = 0;

  for (const row of rows) {
    totalRisk += row.riskReduction;
    if (row.hasKev) totalKev += 1;
    if (selectedKeys.has(fixFirstRowKey(row))) {
      selectedCount += 1;
      riskReduced += row.riskReduction;
      if (row.hasKev) kevResolved += 1;
      cvesResolved += row.cvesResolvedCount;
      hostsTouched += row.hostsAffected;
      if (row.rebootRequired) rebootCount += 1;
    }
  }

  const roundedTotal = Number(totalRisk.toFixed(1));
  const roundedReduced = Number(riskReduced.toFixed(1));
  const reductionPct =
    roundedTotal > 0 ? Number(((roundedReduced / roundedTotal) * 100).toFixed(1)) : 0;

  return {
    selectedCount,
    remainingCount: Math.max(0, rows.length - selectedCount),
    riskReduced: roundedReduced,
    totalRisk: roundedTotal,
    reductionPct,
    kevResolved,
    totalKev,
    cvesResolved,
    hostsTouched,
    rebootCount,
  };
}

export function buildRunbookMarkdown(
  rows: readonly FixFirstRow[],
  selectedKeys: ReadonlySet<string>,
): string {
  const chosen = rows.filter((row) => selectedKeys.has(fixFirstRowKey(row)));
  const summary = computeWhatIfSummary(rows, selectedKeys);
  const lines: string[] = [
    '# Kavach Remediation Runbook',
    '',
    `- **Selected actions:** ${String(summary.selectedCount)}`,
    `- **Projected risk reduction:** ${summary.riskReduced.toFixed(1)} (${summary.reductionPct.toFixed(1)}% of Top-${String(rows.length)})`,
    `- **KEV actions cleared:** ${String(summary.kevResolved)} / ${String(summary.totalKev)}`,
    `- **CVEs resolved:** ${String(summary.cvesResolved)}`,
    `- **Reboots required:** ${String(summary.rebootCount)}`,
    '',
    '## Action Checklist',
    '',
  ];

  for (const row of chosen) {
    const rebootNote = row.rebootRequired ? ' (reboot required)' : '';
    const kevNote = row.hasKev ? ' [KEV]' : '';
    lines.push(
      `### ${String(row.rank)}. \`${row.packageName}\` (${row.ecosystem})${kevNote}${rebootNote}`,
    );
    lines.push(`- **Owner:** ${row.owner} · **SLA:** ${row.sla}`);
    lines.push(
      `- **Impact:** Risk Δ ${row.riskReduction.toFixed(1)} · ${String(row.hostsAffected)} host(s) · ${String(row.cvesResolvedCount)} CVE(s)`,
    );
    lines.push(`- **CVEs:** ${row.cvesResolved.join(', ') || 'See finding details'}`);
    lines.push(`- **Command:** \`${row.suggestedCommand}\``);
    lines.push('');
  }

  return lines.join('\n').trimEnd() + '\n';
}
