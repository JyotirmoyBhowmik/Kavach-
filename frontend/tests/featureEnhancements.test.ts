import { describe, expect, it } from 'vitest';
import {
  ASSISTANT_PLAYBOOKS,
  formatAssistantResponseMarkdown,
} from '../src/lib/assistantPlaybooks';
import { exportRowsToCsv, slugifyFilename } from '../src/lib/chartExport';
import { toggleHiddenColumn } from '../src/lib/columnVisibility';
import {
  clampGraphZoom,
  filterExposurePaths,
  MAX_GRAPH_ZOOM,
  MIN_GRAPH_ZOOM,
} from '../src/lib/exposureGraphUi';
import {
  readAssetFiltersFromSearch,
  readFindingFiltersFromSearch,
  writeAssetFiltersToSearch,
  writeFindingFiltersToSearch,
} from '../src/lib/filterUrlSync';
import {
  buildPaletteItems,
  filterPaletteItems,
  orderPaletteItems,
  recordRecentRoute,
  togglePinnedRoute,
} from '../src/lib/commandPalette';
import {
  buildRunbookMarkdown,
  computeWhatIfSummary,
  fixFirstRowKey,
  type FixFirstRow,
} from '../src/lib/fixFirstDomain';
import type { ResolvedNavGroup } from '../src/lib/navLayout';
import { buildEvaluateRulesPayload } from '../src/lib/ruleBuilder';
import { buildHourlyCheckinSlots, detectScheduleOverlaps } from '../src/lib/scheduleTimeline';
import { densityCellClass } from '../src/lib/tableDensity';
import { buildTeamLeaderboard } from '../src/lib/teamLeaderboard';

describe('commandPalette', () => {
  const groups: ResolvedNavGroup[] = [
    {
      id: 'exposure',
      label: 'Operations',
      collapsed: false,
      items: [
        { id: 'fix-first', label: 'Fix First', allowedRoles: [] },
        { id: 'findings', label: 'Findings', allowedRoles: [] },
      ],
    },
    {
      id: 'governance',
      label: 'Governance',
      collapsed: false,
      items: [{ id: 'compliance', label: 'Compliance', allowedRoles: [] }],
    },
  ];

  it('builds deduplicated palette items and filters by multi-token query', () => {
    const items = buildPaletteItems(groups);
    expect(items.map((i) => i.id)).toEqual(['fix-first', 'findings', 'compliance']);

    expect(filterPaletteItems(items, '')).toHaveLength(3);
    expect(filterPaletteItems(items, 'oper fix').map((i) => i.id)).toEqual(['fix-first']);
    expect(filterPaletteItems(items, 'nonexistent')).toEqual([]);

    let prefs = { pinnedIds: [] as typeof items[number]['id'][], recentIds: [] as typeof items[number]['id'][] };
    prefs = recordRecentRoute(prefs, 'findings');
    prefs = recordRecentRoute(prefs, 'compliance');
    prefs = togglePinnedRoute(prefs, 'compliance');
    expect(orderPaletteItems(items, prefs).map((i) => i.id)).toEqual([
      'compliance',
      'findings',
      'fix-first',
    ]);
  });
});

describe('chartExport', () => {
  it('exports chart rows to escaped CSV and slugifies filenames', () => {
    expect(slugifyFilename('MTTR by Severity (Hours)')).toBe('mttr-by-severity-hours');
    const csv = exportRowsToCsv([
      { severity: 'critical', avg_mttr_hours: 12.5, note: 'urgent, kev' },
      { severity: 'low', avg_mttr_hours: 96, note: '' },
    ]);
    expect(csv).toBe('severity,avg_mttr_hours,note\ncritical,12.5,"urgent, kev"\nlow,96,');
    expect(exportRowsToCsv([])).toBe('');
  });
});

describe('computeWhatIfSummary', () => {
  const sampleRows: FixFirstRow[] = [
    {
      rank: 1,
      packageName: 'openssl',
      ecosystem: 'deb',
      riskReduction: 120,
      effortScore: 1.5,
      riskReductionPerEffort: 80,
      hostsAffected: 4,
      cvesResolvedCount: 3,
      cvesResolved: ['CVE-1', 'CVE-2', 'CVE-3'],
      hasKev: true,
      rebootRequired: true,
      reasons: 'KEV',
      owner: 'Fleet Ops',
      sla: 'KEV / 7d',
      suggestedCommand: 'apt upgrade openssl',
    },
    {
      rank: 2,
      packageName: 'curl',
      ecosystem: 'deb',
      riskReduction: 80,
      effortScore: 1.0,
      riskReductionPerEffort: 80,
      hostsAffected: 2,
      cvesResolvedCount: 1,
      cvesResolved: ['CVE-4'],
      hasKev: false,
      rebootRequired: false,
      reasons: 'CVSS 7.5',
      owner: 'Fleet Ops',
      sla: '14d',
      suggestedCommand: 'apt upgrade curl',
    },
  ];

  it('computes empty and partial remediation projections accurately', () => {
    const empty = computeWhatIfSummary(sampleRows, new Set());
    expect(empty.selectedCount).toBe(0);
    expect(empty.remainingCount).toBe(2);
    expect(empty.totalRisk).toBe(200);
    expect(empty.reductionPct).toBe(0);
    expect(empty.totalKev).toBe(1);

    const firstRow = sampleRows[0];
    if (!firstRow) throw new Error('expected sample row');
    const firstOnly = computeWhatIfSummary(sampleRows, new Set([fixFirstRowKey(firstRow)]));
    expect(firstOnly.selectedCount).toBe(1);
    expect(firstOnly.remainingCount).toBe(1);
    expect(firstOnly.riskReduced).toBe(120);
    expect(firstOnly.reductionPct).toBe(60);
    expect(firstOnly.kevResolved).toBe(1);
    expect(firstOnly.cvesResolved).toBe(3);
    expect(firstOnly.hostsTouched).toBe(4);
    expect(firstOnly.rebootCount).toBe(1);

    const runbook = buildRunbookMarkdown(sampleRows, new Set([fixFirstRowKey(firstRow)]));
    expect(runbook).toContain('# Kavach Remediation Runbook');
    expect(runbook).toContain('`openssl`');
    expect(runbook).toContain('apt upgrade openssl');
    expect(runbook).toContain('CVE-1, CVE-2, CVE-3');
    expect(runbook).not.toContain('`curl`');
  });
});

describe('buildTeamLeaderboard', () => {
  it('ranks teams by on-time SLA percentage and computes exact metrics', () => {
    const ranked = buildTeamLeaderboard([
      {
        group_id: 'g-1',
        group_name: 'Legacy Ops',
        open_count: 10,
        critical_high_count: 4,
        overdue_count: 4,
        kev_count: 2,
        avg_risk_score: 70.25,
        rating_grade: 'C',
      },
      {
        group_id: 'g-2',
        group_name: 'Platform Core',
        open_count: 20,
        critical_high_count: 2,
        overdue_count: 1,
        kev_count: 0,
        avg_risk_score: 42.8,
        rating_grade: 'A',
      },
    ]);

    expect(ranked.map((r) => r.groupName)).toEqual(['Platform Core', 'Legacy Ops']);
    expect(ranked[0]?.rank).toBe(1);
    expect(ranked[0]?.onTimePct).toBe(95);
    expect(ranked[1]?.onTimePct).toBe(60);
  });
});

describe('assistantPlaybooks', () => {
  it('provides curated playbooks and formats markdown responses cleanly', () => {
    expect(ASSISTANT_PLAYBOOKS.length).toBeGreaterThanOrEqual(4);
    const md = formatAssistantResponseMarkdown({
      query: 'Morning triage',
      answer: 'Patch OpenSSL first.',
      structuredQuery: { tool: 'list_findings', params: { is_kev: true }, read_only: true },
    });
    expect(md).toContain('**Prompt:** Morning triage');
    expect(md).toContain('Patch OpenSSL first.');
    expect(md).toContain('"list_findings"');
  });
});

describe('exposureGraphUi', () => {
  it('clamps zoom bounds and filters paths by confidence and multi-token search', () => {
    expect(clampGraphZoom(0.1)).toBe(MIN_GRAPH_ZOOM);
    expect(clampGraphZoom(5)).toBe(MAX_GRAPH_ZOOM);
    expect(clampGraphZoom(1.25)).toBe(1.25);

    const rows = [
      {
        chain: ['internet', 'api-gw-01', 'db-prod'],
        sources: 'aws_sg',
        confidence: 'high' as const,
        toxicReason: 'public ingress + critical CVE',
      },
      {
        chain: ['vpn', 'bastion', 'ci-runner'],
        sources: 'nmap',
        confidence: 'low' as const,
        toxicReason: null,
      },
    ];
    expect(filterExposurePaths(rows, 'all', 'api aws')).toHaveLength(1);
    expect(filterExposurePaths(rows, 'high', '')).toHaveLength(1);
    expect(filterExposurePaths(rows, 'low', 'api')).toEqual([]);
  });
});

describe('filterUrlSync', () => {
  it('round-trips finding and asset filters safely and ignores invalid enum values', () => {
    const fSearch = writeFindingFiltersToSearch('?keep=1', {
      search: 'CVE-2026-1234',
      status: 'open',
      severity: 'critical',
      kevOnly: true,
      overdueOnly: false,
      unassignedOnly: true,
    });
    expect(fSearch).toContain('keep=1');
    expect(readFindingFiltersFromSearch(fSearch)).toEqual({
      search: 'CVE-2026-1234',
      status: 'open',
      severity: 'critical',
      kevOnly: true,
      overdueOnly: false,
      unassignedOnly: true,
    });
    expect(readFindingFiltersFromSearch('?f_status=bogus&f_sev=nope')).toEqual({
      search: '',
      status: '',
      severity: '',
      kevOnly: false,
      overdueOnly: false,
      unassignedOnly: false,
    });

    const aSearch = writeAssetFiltersToSearch('?f_kev=1', {
      search: 'web-01',
      type: 'host',
      env: 'prod',
      crit: 5,
      exposure: 'exposed',
      team: 'team-1',
    });
    expect(aSearch).toContain('f_kev=1');
    expect(readAssetFiltersFromSearch(aSearch)).toEqual({
      search: 'web-01',
      type: 'host',
      env: 'prod',
      crit: 5,
      exposure: 'exposed',
      team: 'team-1',
    });
    expect(readAssetFiltersFromSearch('?a_crit=99&a_env=qa&a_exp=weird')).toEqual({
      search: '',
      type: 'all',
      env: 'all',
      crit: 'all',
      exposure: 'all',
      team: 'all',
    });
  });
});

describe('tableDensity and scheduleTimeline', () => {
  it('returns distinct density classes and flags overlapping enabled schedules', () => {
    expect(densityCellClass('compact')).toBe('px-3 py-1.5');
    expect(densityCellClass('comfortable')).toBe('px-4 py-3');

    const baseSchedule = {
      snapshot_interval_hours: 24,
      heartbeat_interval_seconds: 60,
      jitter_percent: 10,
      offline_threshold_seconds: 300,
      bulk_offline_min_count: 5,
      bulk_offline_percent: 30,
      is_custom: true,
      config_version: 1,
      updated_at: '2027-01-02T00:00:00Z',
    };
    const schedules = [
      { ...baseSchedule, owner_group_id: 'g1', group_name: 'Core', inventory_interval_seconds: 21600, enabled: true },
      { ...baseSchedule, owner_group_id: 'g2', group_name: 'Edge', inventory_interval_seconds: 21600, enabled: true },
      { ...baseSchedule, owner_group_id: 'g3', group_name: 'Disabled', inventory_interval_seconds: 21600, enabled: false },
    ];
    const warnings = detectScheduleOverlaps(schedules);
    expect(warnings).toHaveLength(1);
    expect(warnings[0]?.groupNames).toEqual(['Core', 'Edge']);

    const slots = buildHourlyCheckinSlots(schedules);
    expect(slots).toHaveLength(24);
    expect(slots[0]).toBe(2);
    expect(slots[6]).toBe(2);
    expect(slots[1]).toBe(0);
  });
});

describe('columnVisibility', () => {
  it('toggles column IDs cleanly without mutating the source array', () => {
    const initial: readonly string[] = ['cvss'];
    expect(toggleHiddenColumn(initial, 'epss')).toEqual(['cvss', 'epss']);
    expect(toggleHiddenColumn(['cvss', 'epss'], 'cvss')).toEqual(['epss']);
    expect(initial).toEqual(['cvss']);
  });
});

describe('buildEvaluateRulesPayload', () => {
  it('coerces booleans, numbers, and comma-separated lists for dry-run evaluation', () => {
    const payload = buildEvaluateRulesPayload({
      ruleName: 'Escalate prod KEV',
      conditions: [
        { id: 'c1', field: 'is_kev', op: 'eq', value: 'true' },
        { id: 'c2', field: 'cvss_score', op: 'gte', value: '8.5' },
        { id: 'c3', field: 'environment', op: 'in', value: 'prod, staging' },
      ],
      actions: [
        { id: 'a1', type: 'create_ticket', target: 'secops' },
        { id: 'a2', type: 'escalate_sla', target: '' },
      ],
      context: { is_kev: true, cvss_score: 9.8, environment: 'prod' },
    });

    expect(payload.dry_run).toBe(true);
    expect(payload.rules).toHaveLength(1);
    expect(payload.rules[0]?.conditions).toEqual([
      { field: 'is_kev', op: 'eq', value: true },
      { field: 'cvss_score', op: 'gte', value: 8.5 },
      { field: 'environment', op: 'in', value: ['prod', 'staging'] },
    ]);
    expect(payload.rules[0]?.actions).toEqual([
      { type: 'create_ticket', params: { target: 'secops' } },
      { type: 'escalate_sla', params: {} },
    ]);
  });
});
