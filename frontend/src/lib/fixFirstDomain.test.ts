import { describe, expect, it } from 'vitest';
import { buildFixFirstRows, fixFirstRowsToCsv } from './fixFirstDomain';
import type { FleetPatchAction } from '../types/patchPlan';

const SAMPLE_ACTIONS: FleetPatchAction[] = [
  {
    package_name: 'openssl',
    ecosystem: 'deb',
    summary: 'Upgrade openssl',
    hosts_affected: 1,
    asset_ids: ['a1'],
    asset_names: ['edge-01'],
    target_versions: ['3.0.2-0ubuntu1.18'],
    cves_resolved_count: 3,
    cves_resolved: ['CVE-2024-0727', 'CVE-2024-2511', 'CVE-2024-4741'],
    highest_cvss: 7.5,
    total_risk_reduction: 180,
    has_kev: true,
    reboot_required: false,
    suggested_command: 'apt-get install --only-upgrade openssl',
    command_disclaimer: 'Verify in staging first.',
  },
  {
    package_name: 'kernel',
    ecosystem: 'rpm',
    summary: 'Upgrade kernel',
    hosts_affected: 8,
    asset_ids: ['a2'],
    asset_names: ['node-01'],
    target_versions: ['5.14.0-362.24.1.el9_3'],
    cves_resolved_count: 2,
    cves_resolved: ['CVE-2024-1086', 'CVE-2024-1087'],
    highest_cvss: 7.8,
    total_risk_reduction: 120,
    has_kev: false,
    reboot_required: true,
    suggested_command: 'dnf upgrade kernel',
    command_disclaimer: 'Verify in staging first.',
  },
];

describe('fixFirstDomain', () => {
  it('ranks higher risk-reduction-per-effort actions first', () => {
    const rows = buildFixFirstRows(SAMPLE_ACTIONS, 10);
    expect(rows).toHaveLength(2);
    expect(rows[0]?.packageName).toBe('openssl');
    expect(rows[0]?.rank).toBe(1);
    expect(rows[0]?.reasons).toContain('KEV');
    expect(rows[0]?.sla).toBe('KEV / 7d');
  });

  it('exports RFC 4180 CSV with header and quoted reasons', () => {
    const rows = buildFixFirstRows(SAMPLE_ACTIONS, 10);
    const csv = fixFirstRowsToCsv(rows);
    expect(csv.split('\n')[0]).toContain('Risk Reduction / Effort');
    expect(csv).toContain('openssl');
    expect(csv).toContain('"KEV, CVSS 7.5');
  });
});
