import { describe, expect, it } from 'vitest';
import {
  buildAssetPatchPlanClient,
  buildFleetPatchPlanClient,
  buildMitigationGuidance,
  buildOsUpgradeCommand,
  classifyFixStatus,
  detectRebootRequired,
} from '../src/lib/patchPlanDomain';
import type { FindingListItem } from '../src/types/findings';

function makeFinding(
  overrides: Partial<FindingListItem> & { id: string; asset_id: string; asset_name: string },
): FindingListItem {
  return {
    tenant_id: 't1',
    asset_environment: 'prod',
    asset_criticality: 4,
    internet_exposed: false,
    owner_group_id: 'g1',
    vulnerability_id: overrides.id,
    external_id: overrides.id,
    cve_id: overrides.id,
    title: overrides.id,
    severity: 'high',
    status: 'open',
    scanner: 'kavach_matcher',
    seen_sources: ['kavach_matcher'],
    seen_by_label: 'Seen by Kavach Matcher',
    has_source_conflict: false,
    conflict_summary: null,
    risk_score: 70,
    risk_tier: 'high',
    sla_due: null,
    sla_status: 'ok',
    is_overdue: false,
    hours_remaining: 48,
    assigned_to_user_id: null,
    assigned_to_email: null,
    assigned_to_group_id: null,
    assigned_to_group_name: null,
    assigned_at: null,
    fixed_at: null,
    verified_at: null,
    first_seen_at: '2026-12-01T00:00:00Z',
    last_seen_at: '2026-12-01T00:00:00Z',
    reopened_count: 0,
    port: null,
    protocol: null,
    location: null,
    is_kev: false,
    epss_score: 0.2,
    cvss_score: 7.5,
    match_confidence: 'high',
    vex_suppression_id: null,
    comments_count: 0,
    attachments_count: 0,
    pending_exceptions_count: 0,
    allowed_transitions: ['in_progress', 'fixed'],
    created_at: '2026-12-01T00:00:00Z',
    updated_at: '2026-12-01T00:00:00Z',
    ...overrides,
  };
}

describe('patchPlanDomain', () => {
  it('picks the single target version fixing the most CVEs and flags reboot packages', () => {
    const plan = buildAssetPatchPlanClient('a1', 'web-01', [
      makeFinding({
        id: 'CVE-2024-1001',
        asset_id: 'a1',
        asset_name: 'web-01',
        cvss_score: 7.5,
        risk_score: 68,
        match_evidence: {
          package_name: 'openssl',
          ecosystem: 'deb:debian:12',
          installed_version: '3.0.11-1~deb12u1',
          fixed_version: '3.0.11-1~deb12u2',
        },
      }),
      makeFinding({
        id: 'CVE-2024-1002',
        asset_id: 'a1',
        asset_name: 'web-01',
        cvss_score: 9.8,
        risk_score: 92,
        is_kev: true,
        match_evidence: {
          package_name: 'openssl',
          ecosystem: 'deb:debian:12',
          installed_version: '3.0.11-1~deb12u1',
          fixed_version: '3.0.14-1~deb12u1',
        },
      }),
      makeFinding({
        id: 'CVE-2024-1003',
        asset_id: 'a1',
        asset_name: 'web-01',
        cvss_score: 8.8,
        risk_score: 85,
        match_evidence: {
          package_name: 'linux-image-6.1.0-18-amd64',
          ecosystem: 'deb:debian:12',
          installed_version: '6.1.76-1',
          fixed_version: '6.1.99-1',
        },
      }),
    ]);

    expect(plan.total_fixable_cves).toBe(3);
    expect(plan.reboot_required).toBe(true);
    const openssl = plan.items.find((i) => i.package_name === 'openssl');
    expect(openssl?.target_version).toBe('3.0.14-1~deb12u1');
    expect(openssl?.cves_resolved).toHaveLength(2);
    expect(openssl?.highest_cvss).toBe(9.8);
    expect(openssl?.suggested_command).toContain('apt-get install openssl=3.0.14-1~deb12u1');
    expect(detectRebootRequired('linux-image-6.1.0-18-amd64', 'deb:debian:12').required).toBe(true);
    expect(detectRebootRequired('openssl', 'deb:debian:12').required).toBe(false);
  });

  it('builds OS-specific commands for apt, dnf, apk, and Windows KB', () => {
    expect(
      buildOsUpgradeCommand({ ecosystem: 'rpm:rocky:9', packageName: 'curl', targetVersion: '7.76.1-29.el9' })
        .command,
    ).toBe('dnf upgrade curl-7.76.1-29.el9');
    expect(
      buildOsUpgradeCommand({ ecosystem: 'apk:alpine:3.19', packageName: 'openssl', targetVersion: '3.1.5-r0' })
        .command,
    ).toBe('apk update && apk upgrade openssl');
    expect(
      buildOsUpgradeCommand({
        ecosystem: 'windows:server:2022',
        packageName: 'windows-os',
        targetVersion: null,
        missingKbs: ['KB5034129'],
      }).command,
    ).toContain('KB5034129');
  });

  it('aggregates fleet plan sorted by risk reduction and classifies wont_fix / no_fix_available', () => {
    const fleet = buildFleetPatchPlanClient([
      makeFinding({
        id: 'CVE-2024-1001',
        asset_id: 'h1',
        asset_name: 'web-1',
        risk_score: 85,
        match_evidence: { package_name: 'openssl', ecosystem: 'deb:debian:12', fixed_version: '3.0.14-1' },
      }),
      makeFinding({
        id: 'CVE-2024-1001',
        asset_id: 'h2',
        asset_name: 'web-2',
        risk_score: 80,
        match_evidence: { package_name: 'openssl', ecosystem: 'deb:debian:12', fixed_version: '3.0.14-1' },
      }),
      makeFinding({
        id: 'CVE-2024-2001',
        asset_id: 'h1',
        asset_name: 'web-1',
        risk_score: 20,
        match_evidence: { package_name: 'curl', ecosystem: 'deb:debian:12', fixed_version: '7.88.1-10' },
      }),
      makeFinding({
        id: 'CVE-2024-9001',
        asset_id: 'h1',
        asset_name: 'web-1',
        risk_score: 15,
        match_evidence: { package_name: 'wget', ecosystem: 'deb:debian:12', wont_fix: true },
      }),
    ]);

    expect(fleet.actions[0]?.summary).toBe('upgrade openssl on 2 hosts fixes 1 CVE');
    expect(fleet.actions[0]?.total_risk_reduction).toBe(165);
    expect(fleet.total_wont_fix).toBe(1);
    expect(classifyFixStatus({ wont_fix: true })).toBe('wont_fix');
    expect(
      buildMitigationGuidance({ fixStatus: 'no_fix_available', packageName: 'nginx', internetExposed: true }),
    ).toContain('firewall/WAF');
  });
});
