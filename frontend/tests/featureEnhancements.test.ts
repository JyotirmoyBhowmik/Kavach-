import { describe, expect, it } from 'vitest';
import { buildPaletteItems, filterPaletteItems } from '../src/lib/commandPalette';
import { computeWhatIfSummary, fixFirstRowKey, type FixFirstRow } from '../src/lib/fixFirstDomain';
import type { ResolvedNavGroup } from '../src/lib/navLayout';
import { buildEvaluateRulesPayload } from '../src/lib/ruleBuilder';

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
