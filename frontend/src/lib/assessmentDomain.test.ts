import test from 'node:test';
import assert from 'node:assert/strict';
import {
  canCreateAssessmentForRole,
  filterAssessmentConfigChecks,
  filterAssessmentFindings,
  filterDiffItems,
  formatBytesCompact,
  getAllowedReportTypesForRole,
  validateCreateAssessmentInput,
} from './assessmentDomain';
import type {
  AssessmentConfigCheckItem,
  AssessmentDiffItem,
  AssessmentFindingItem,
} from '../types/api';

const SAMPLE_FINDINGS: AssessmentFindingItem[] = [
  {
    finding_id: 'f-1',
    asset_id: 'a-1',
    asset_name: 'api-gateway-01',
    asset_environment: 'prod',
    owner_group_id: 'g-1',
    owner_group_name: 'Web Tier',
    os_family: 'linux',
    os_name: 'Ubuntu 24.04',
    os_version: '24.04',
    vulnerability_id: 'v-1',
    external_id: 'CVE-2024-5535',
    cve_id: 'CVE-2024-5535',
    canonical_vuln_key: 'CVE-2024-5535',
    title: 'OpenSSL buffer over-read',
    severity: 'critical',
    status: 'open',
    is_open: true,
    risk_score: 95,
    cvss_score: 9.1,
    epss_score: 0.82,
    is_kev: true,
    sla_due: null,
    sla_status: 'overdue',
    scanner: 'kavach_kb',
    match_confidence: 'high',
    match_explanation: 'Ubuntu USN match',
    evidence: {
      package_name: 'libssl3',
      ecosystem: 'deb',
      installed_version: '3.0.13-0ubuntu3',
      fixed_version: '3.0.13-0ubuntu3.4',
    },
    remediation: {
      os_family: 'linux',
      distro: 'ubuntu',
      ecosystem: 'deb',
      package_name: 'libssl3',
      installed_version: '3.0.13-0ubuntu3',
      fixed_version: '3.0.13-0ubuntu3.4',
      kb_ids: [],
      command:
        'sudo apt-get update && sudo apt-get install --only-upgrade -y libssl3=3.0.13-0ubuntu3.4',
      notes: 'Upgrade libssl3',
      requires_testing: true,
      test_required_notice: 'TO BE TESTED IN STAGING BEFORE PRODUCTION ROLLOUT',
    },
    first_seen_at: '2026-12-01T00:00:00Z',
    last_seen_at: '2026-12-19T00:00:00Z',
  },
  {
    finding_id: 'f-2',
    asset_id: 'a-2',
    asset_name: 'worker-01',
    asset_environment: 'staging',
    owner_group_id: 'g-1',
    owner_group_name: 'Web Tier',
    os_family: 'linux',
    os_name: 'Rocky Linux 9.4',
    os_version: '9.4',
    vulnerability_id: 'v-2',
    external_id: 'CVE-2024-7264',
    cve_id: 'CVE-2024-7264',
    canonical_vuln_key: 'CVE-2024-7264',
    title: 'curl ASN.1 parser flaw',
    severity: 'high',
    status: 'fixed',
    is_open: false,
    risk_score: 72,
    cvss_score: 7.5,
    epss_score: 0.14,
    is_kev: false,
    sla_due: null,
    sla_status: 'closed',
    scanner: 'kavach_kb',
    match_confidence: 'medium',
    match_explanation: 'RPM match',
    evidence: {
      package_name: 'curl',
      ecosystem: 'rpm',
      installed_version: '7.76.1-29.el9',
      fixed_version: '7.76.1-29.el9_4.1',
    },
    remediation: {
      os_family: 'linux',
      distro: 'rocky',
      ecosystem: 'rpm',
      package_name: 'curl',
      installed_version: '7.76.1-29.el9',
      fixed_version: '7.76.1-29.el9_4.1',
      kb_ids: [],
      command: 'sudo dnf upgrade -y curl-7.76.1-29.el9_4.1',
      notes: 'Upgrade curl',
      requires_testing: true,
      test_required_notice: 'TO BE TESTED IN STAGING BEFORE PRODUCTION ROLLOUT',
    },
    first_seen_at: '2026-12-01T00:00:00Z',
    last_seen_at: '2026-12-19T00:00:00Z',
  },
];

test('filterAssessmentFindings filters by severity, status, asset, KEV, and search text', () => {
  assert.deepEqual(
    filterAssessmentFindings(SAMPLE_FINDINGS, {
      search: '',
      severity: 'all',
      status: 'open_only',
      assetId: 'all',
      confidence: 'all',
      kevOnly: true,
    }).map((f) => f.finding_id),
    ['f-1'],
  );

  assert.deepEqual(
    filterAssessmentFindings(SAMPLE_FINDINGS, {
      search: 'dnf upgrade',
      severity: 'high',
      status: 'fixed',
      assetId: 'a-2',
      confidence: 'medium',
      kevOnly: false,
    }).map((f) => f.finding_id),
    ['f-2'],
  );
});

test('filterAssessmentConfigChecks and filterDiffItems apply predicates cleanly', () => {
  const checks: AssessmentConfigCheckItem[] = [
    {
      asset_id: 'a-1',
      asset_name: 'api-gateway-01',
      owner_group_id: 'g-1',
      check_id: 'linux-ssh-root',
      benchmark: 'CIS',
      title: 'Disable root login',
      status: 'pass',
      expected: 'no',
      observed_summary: 'no',
      checked_at: null,
    },
    {
      asset_id: 'a-1',
      asset_name: 'api-gateway-01',
      owner_group_id: 'g-1',
      check_id: 'linux-fw',
      benchmark: 'CIS',
      title: 'Firewall active',
      status: 'fail',
      expected: 'active',
      observed_summary: 'inactive',
      checked_at: null,
    },
  ];
  assert.equal(
    filterAssessmentConfigChecks(checks, {
      search: 'firewall',
      status: 'fail',
      assetId: 'a-1',
    }).length,
    1,
  );

  const diffs: AssessmentDiffItem[] = [
    {
      change_type: 'new',
      asset_id: 'a-1',
      asset_name: 'api-gateway-01',
      cve_id: 'CVE-2025-1000',
      canonical_vuln_key: 'CVE-2025-1000',
      title: 'Kernel issue',
      severity: 'high',
      previous_severity: null,
      current_severity: 'high',
      previous_status: null,
      current_status: 'open',
      risk_score: 82,
      is_kev: false,
    },
    {
      change_type: 'fixed',
      asset_id: 'a-2',
      asset_name: 'worker-01',
      cve_id: 'CVE-2024-5535',
      canonical_vuln_key: 'CVE-2024-5535',
      title: 'OpenSSL issue',
      severity: 'critical',
      previous_severity: 'critical',
      current_severity: 'critical',
      previous_status: 'open',
      current_status: 'fixed',
      risk_score: 95,
      is_kev: true,
    },
  ];
  assert.equal(filterDiffItems(diffs, { changeType: 'fixed', search: 'openssl' }).length, 1);
});

test('validateCreateAssessmentInput and role checks enforce access policies', () => {
  assert.equal(canCreateAssessmentForRole('admin'), true);
  assert.equal(canCreateAssessmentForRole('analyst'), true);
  assert.equal(canCreateAssessmentForRole('executive'), false);
  assert.deepEqual(getAllowedReportTypesForRole('executive'), ['executive_summary']);
  assert.equal(getAllowedReportTypesForRole('auditor').length, 3);

  assert.notEqual(
    validateCreateAssessmentInput({
      title: 'x',
      scopeType: 'tenant',
      scopeId: '',
      assetIds: [],
    }),
    null,
  );
  assert.notEqual(
    validateCreateAssessmentInput({
      title: 'Scoped Assets',
      scopeType: 'assets',
      scopeId: '',
      assetIds: [],
    }),
    null,
  );
  assert.equal(
    validateCreateAssessmentInput({
      title: 'Web Group Snapshot',
      scopeType: 'group',
      scopeId: 'g-1',
      assetIds: [],
    }),
    null,
  );
  assert.equal(formatBytesCompact(2048), '2.0 KB');
});
