import assert from 'node:assert/strict';
import { test } from 'vitest';

import {
  DEFAULT_SEVERITY_SLA_POLICY,
  allowedTransitionsForRole,
  canAssignFindings,
  canCommentOrAttach,
  canDecideException,
  canRequestException,
  canRolePerformTransition,
  computeAgentCoverageClient,
  computeReopenMetricsClient,
  computeSeveritySlaDueClient,
  evaluateSlaStateClient,
  filterFindingsClient,
  isValidTransition,
  selectVerificationPlanClient,
  validateSlackWebhookClient,
  validateSlaPolicyUpdateClient,
} from '../src/lib/findingDomain';
import type { FindingListItem } from '../src/types/api';

function makeSampleFinding(overrides: Partial<FindingListItem> = {}): FindingListItem {
  return {
    id: 'f-1',
    tenant_id: 't-1',
    asset_id: 'a-1',
    asset_name: 'edge-api-01',
    asset_environment: 'prod',
    asset_criticality: 5,
    internet_exposed: true,
    owner_group_id: 'g-1',
    vulnerability_id: 'v-1',
    external_id: 'CVE-2024-3094',
    cve_id: 'CVE-2024-3094',
    title: 'OpenSSL RCE',
    severity: 'critical',
    status: 'open',
    scanner: 'tenable',
    seen_sources: ['tenable', 'crowdstrike'],
    seen_by_label: 'Seen by Tenable, CrowdStrike',
    has_source_conflict: false,
    conflict_summary: null,
    risk_score: 92,
    risk_tier: 'critical',
    sla_due: '2026-06-08T10:00:00.000Z',
    sla_status: 'ok',
    is_overdue: false,
    hours_remaining: 72,
    assigned_to_user_id: null,
    assigned_to_email: null,
    assigned_to_group_id: null,
    assigned_to_group_name: null,
    assigned_at: null,
    fixed_at: null,
    verified_at: null,
    first_seen_at: '2026-06-01T10:00:00.000Z',
    last_seen_at: '2026-06-05T10:00:00.000Z',
    reopened_count: 0,
    port: 443,
    protocol: 'tcp',
    location: 'libssl.so.3',
    is_kev: true,
    epss_score: 0.91,
    cvss_score: 9.8,
    match_confidence: null,
    vex_suppression_id: null,
    comments_count: 0,
    attachments_count: 0,
    pending_exceptions_count: 0,
    allowed_transitions: ['assigned', 'in_progress', 'risk_accepted', 'false_positive'],
    created_at: '2026-06-01T10:00:00.000Z',
    updated_at: '2026-06-05T10:00:00.000Z',
    ...overrides,
  };
}

test('workflow transitions enforce state-machine graph edges and RBAC restrictions', () => {
  assert.equal(isValidTransition('open', 'assigned'), true);
  assert.equal(isValidTransition('in_progress', 'fixed'), true);
  assert.equal(isValidTransition('fixed', 'verified'), true);
  assert.equal(isValidTransition('open', 'open'), false);
  assert.equal(isValidTransition('open', 'verified'), false);
  assert.equal(isValidTransition('open', 'fixed'), false);
  assert.equal(isValidTransition('fixed', 'false_positive'), false);

  assert.equal(canRolePerformTransition('remediator', 'open', 'in_progress').allowed, true);
  assert.equal(canRolePerformTransition('remediator', 'in_progress', 'fixed').allowed, true);
  assert.equal(canRolePerformTransition('remediator', 'fixed', 'verified').allowed, false);
  assert.equal(canRolePerformTransition('remediator', 'open', 'risk_accepted').allowed, false);
  assert.equal(canRolePerformTransition('remediator', 'verified', 'reopened').allowed, false);

  assert.equal(canRolePerformTransition('analyst', 'fixed', 'verified').allowed, true);
  assert.equal(canRolePerformTransition('admin', 'verified', 'reopened').allowed, true);
  assert.equal(canRolePerformTransition('auditor', 'open', 'assigned').allowed, false);
  assert.equal(canRolePerformTransition('executive', 'open', 'in_progress').allowed, false);

  assert.deepEqual(allowedTransitionsForRole('remediator', 'in_progress'), ['assigned', 'fixed']);
  assert.deepEqual(allowedTransitionsForRole('auditor', 'open'), []);
});

test('permissions and 4-eyes exception decision guard enforce role + approver != requester', () => {
  assert.equal(canAssignFindings('admin'), true);
  assert.equal(canAssignFindings('analyst'), true);
  assert.equal(canAssignFindings('remediator'), true);
  assert.equal(canAssignFindings('auditor'), false);
  assert.equal(canAssignFindings('executive'), false);

  assert.equal(canCommentOrAttach('remediator'), true);
  assert.equal(canCommentOrAttach('auditor'), false);
  assert.equal(canRequestException('remediator'), true);
  assert.equal(canRequestException('executive'), false);

  assert.equal(canDecideException('admin', 'user-1', 'user-1').allowed, false);
  assert.equal(canDecideException('analyst', 'user-2', 'user-2').allowed, false);
  assert.equal(canDecideException('remediator', 'user-2', 'user-1').allowed, false);
  assert.equal(canDecideException('auditor', 'user-2', 'user-1').allowed, false);
  assert.equal(canDecideException('analyst', 'user-2', 'user-1').allowed, true);
  assert.equal(canDecideException('admin', 'user-3', 'user-1').allowed, true);
});

test('SLA due date calculation, KEV override, and state evaluation handle boundaries accurately', () => {
  const critDue = computeSeveritySlaDueClient({
    severity: 'critical',
    first_seen_at: '2026-06-01T10:00:00.000Z',
    status: 'open',
    policy: DEFAULT_SEVERITY_SLA_POLICY,
  });
  assert.equal(critDue, '2026-06-08T10:00:00.000Z');

  const kevCapped = computeSeveritySlaDueClient({
    severity: 'high',
    first_seen_at: '2026-06-01T10:00:00.000Z',
    status: 'open',
    policy: DEFAULT_SEVERITY_SLA_POLICY,
    is_kev: true,
    kev_due_date: '2026-06-03',
  });
  assert.equal(kevCapped, '2026-06-03T23:59:59.000Z');

  assert.equal(
    computeSeveritySlaDueClient({
      severity: 'critical',
      first_seen_at: '2026-06-01T10:00:00.000Z',
      status: 'verified',
      policy: DEFAULT_SEVERITY_SLA_POLICY,
    }),
    null,
  );

  const approaching = evaluateSlaStateClient({
    sla_due: '2026-06-08T10:00:00.000Z',
    status: 'open',
    approaching_threshold_hours: 48,
    nowMs: Date.parse('2026-06-07T10:00:00.000Z'),
  });
  assert.equal(approaching.sla_status, 'approaching');
  assert.equal(approaching.is_overdue, false);
  assert.equal(approaching.hours_remaining, 24);

  const overdue = evaluateSlaStateClient({
    sla_due: '2026-06-08T10:00:00.000Z',
    status: 'in_progress',
    approaching_threshold_hours: 48,
    nowMs: Date.parse('2026-06-08T12:00:00.000Z'),
  });
  assert.equal(overdue.sla_status, 'overdue');
  assert.equal(overdue.is_overdue, true);
});

test('filterFindingsClient, Slack webhook SSRF validation, and SLA policy validation', () => {
  const f1 = makeSampleFinding({ id: 'f-1', status: 'open', severity: 'critical', is_overdue: true, is_kev: true });
  const f2 = makeSampleFinding({
    id: 'f-2',
    status: 'in_progress',
    severity: 'medium',
    assigned_to_user_id: 'u-1',
    is_overdue: false,
    is_kev: false,
    scanner: 'crowdstrike',
    title: 'Curl HTTP/2 issue',
    cve_id: 'CVE-2023-38545',
  });

  assert.equal(filterFindingsClient([f1, f2], { overdue_only: true }).length, 1);
  assert.equal(filterFindingsClient([f1, f2], { unassigned_only: true })[0].id, 'f-1');
  assert.equal(filterFindingsClient([f1, f2], { search: '38545' })[0].id, 'f-2');
  assert.equal(filterFindingsClient([f1, f2], { statuses: ['in_progress'], is_kev: false }).length, 1);

  assert.equal(
    validateSlackWebhookClient('https://hooks.slack.com/services/T01/B02/secretXYZ'),
    null,
  );
  assert.equal(
    validateSlackWebhookClient('https://hooks.slack-gov.com/services/T01/B02/secretXYZ'),
    null,
  );
  assert.ok(validateSlackWebhookClient('http://hooks.slack.com/services/T01/B02/secretXYZ'));
  assert.ok(validateSlackWebhookClient('https://169.254.169.254/services/T01/B02/secretXYZ'));
  assert.ok(validateSlackWebhookClient('https://evil.example.com/services/T01/B02/secretXYZ'));
  assert.ok(validateSlackWebhookClient('https://hooks.slack.com/services/T01?foo=bar'));
  assert.ok(validateSlackWebhookClient('https://hooks.slack.com/other/path'));

  assert.equal(validateSlaPolicyUpdateClient(DEFAULT_SEVERITY_SLA_POLICY), null);
  assert.ok(
    validateSlaPolicyUpdateClient({
      ...DEFAULT_SEVERITY_SLA_POLICY,
      critical_days: 0,
    }),
  );
});

test('closed-loop verification planning, fixed->reopened, reopen rate, and agent coverage', () => {
  assert.equal(isValidTransition('fixed', 'reopened'), true);
  assert.equal(canRolePerformTransition('analyst', 'fixed', 'reopened').allowed, true);
  assert.equal(canRolePerformTransition('remediator', 'fixed', 'reopened').allowed, false);

  const agentPlan = selectVerificationPlanClient({
    asset_id: 'a-1',
    asset_name: 'edge-api-01',
    agents: [
      { id: 'ag-off', asset_id: 'a-1', status: 'offline', hostname: 'edge-old' },
      { id: 'ag-on', asset_id: 'a-1', status: 'active', hostname: 'edge-api-01' },
    ],
  });
  assert.equal(agentPlan.method, 'agent_inventory');
  assert.equal(agentPlan.agent_id, 'ag-on');

  const rescanPlan = selectVerificationPlanClient({
    asset_id: 'a-2',
    asset_ip: '10.0.1.25',
    agents: [],
    has_approved_collector_scope: true,
  });
  assert.equal(rescanPlan.method, 'agentless_rescan');
  assert.equal(rescanPlan.requires_collector_job, true);

  const nextScanPlan = selectVerificationPlanClient({
    asset_id: 'a-3',
    asset_hostname: 'db-01.internal',
    agents: [],
    has_approved_collector_scope: false,
  });
  assert.equal(nextScanPlan.method, 'next_scan');

  const reopen = computeReopenMetricsClient([
    { status: 'open', reopened_count: 0 },
    { status: 'fixed', reopened_count: 0 },
    { status: 'reopened', reopened_count: 1 },
    { status: 'verified', reopened_count: 2 },
  ]);
  assert.equal(reopen.ever_resolved_count, 3);
  assert.equal(reopen.reopened_findings_count, 2);
  assert.equal(reopen.total_reopened_events, 3);
  assert.equal(reopen.reopen_rate_pct, 66.67);

  const cov = computeAgentCoverageClient({
    assets: [
      { id: 'a-1', deleted_at: null },
      { id: 'a-2', deleted_at: null },
      { id: 'a-3', deleted_at: null },
      { id: 'a-del', deleted_at: '2026-12-01T00:00:00Z' },
    ],
    agents: [
      { id: 'ag-1', asset_id: 'a-1', status: 'active' },
      { id: 'ag-2', asset_id: 'a-2', status: 'offline' },
      { id: 'ag-3', asset_id: 'a-3', status: 'revoked' },
    ],
  });
  assert.equal(cov.total_assets, 3);
  assert.equal(cov.assets_with_agent, 2);
  assert.equal(cov.assets_without_agent, 1);
  assert.equal(cov.active_agents, 1);
  assert.equal(cov.offline_agents, 1);
  assert.equal(cov.coverage_pct, 66.67);
});

