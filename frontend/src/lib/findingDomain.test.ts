import test from 'node:test';
import assert from 'node:assert/strict';

import {
  DEFAULT_SEVERITY_SLA_POLICY,
  allowedTransitionsForRole,
  canDecideException,
  canRolePerformTransition,
  computeAgentCoverageClient,
  computeReopenMetricsClient,
  computeSeveritySlaDueClient,
  evaluateSlaStateClient,
  isValidTransition,
  selectVerificationPlanClient,
} from './findingDomain';

test('remediation state machine allows fixed -> reopened for analyst/admin and enforces RBAC', () => {
  assert.equal(isValidTransition('in_progress', 'fixed'), true);
  assert.equal(isValidTransition('fixed', 'verified'), true);
  assert.equal(isValidTransition('fixed', 'reopened'), true);
  assert.equal(isValidTransition('verified', 'reopened'), true);
  assert.equal(isValidTransition('open', 'verified'), false);

  assert.equal(canRolePerformTransition('remediator', 'in_progress', 'fixed').allowed, true);
  assert.equal(canRolePerformTransition('remediator', 'fixed', 'verified').allowed, false);
  assert.equal(canRolePerformTransition('remediator', 'fixed', 'reopened').allowed, false);
  assert.equal(canRolePerformTransition('analyst', 'fixed', 'verified').allowed, true);
  assert.equal(canRolePerformTransition('admin', 'fixed', 'reopened').allowed, true);
  assert.deepEqual(allowedTransitionsForRole('remediator', 'in_progress'), ['assigned', 'fixed']);
});

test('targeted verification planner selects agent inventory > authorized rescan > next_scan', () => {
  const withActiveAgent = selectVerificationPlanClient({
    asset_id: 'a-1',
    agents: [
      { id: 'ag-offline', asset_id: 'a-1', status: 'offline', hostname: 'host-old' },
      { id: 'ag-active', asset_id: 'a-1', status: 'active', hostname: 'web-01' },
    ],
    has_approved_collector_scope: true,
  });
  assert.equal(withActiveAgent.method, 'agent_inventory');
  assert.equal(withActiveAgent.agent_id, 'ag-active');

  const withRescan = selectVerificationPlanClient({
    asset_id: 'a-2',
    asset_ip: '10.1.0.5',
    agents: [],
    has_approved_collector_scope: true,
  });
  assert.equal(withRescan.method, 'agentless_rescan');
  assert.equal(withRescan.requires_collector_job, true);

  const fallback = selectVerificationPlanClient({
    asset_id: 'a-3',
    asset_name: 'db-01',
    agents: [],
    has_approved_collector_scope: false,
  });
  assert.equal(fallback.method, 'next_scan');
});

test('SLA clocks, KEV override, four-eyes guard, reopen rate, and agent coverage work accurately', () => {
  const due = computeSeveritySlaDueClient({
    severity: 'high',
    first_seen_at: '2026-12-01T10:00:00.000Z',
    status: 'open',
    policy: DEFAULT_SEVERITY_SLA_POLICY,
    is_kev: true,
    kev_due_date: '2026-12-05',
  });
  assert.equal(due, '2026-12-05T23:59:59.000Z');

  const breached = evaluateSlaStateClient({
    sla_due: due,
    status: 'reopened',
    approaching_threshold_hours: 48,
    nowMs: Date.parse('2026-12-06T02:00:00.000Z'),
  });
  assert.equal(breached.sla_status, 'overdue');
  assert.equal(breached.is_overdue, true);

  assert.equal(canDecideException('admin', 'u-1', 'u-1').allowed, false);
  assert.equal(canDecideException('analyst', 'u-2', 'u-1').allowed, true);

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

  const coverage = computeAgentCoverageClient({
    assets: [
      { id: 'a1', deleted_at: null },
      { id: 'a2', deleted_at: null },
      { id: 'a3', deleted_at: null },
    ],
    agents: [
      { id: 'ag1', asset_id: 'a1', status: 'active' },
      { id: 'ag2', asset_id: 'a2', status: 'offline' },
      { id: 'ag3', asset_id: 'a3', status: 'revoked' },
    ],
  });
  assert.equal(coverage.total_assets, 3);
  assert.equal(coverage.assets_with_agent, 2);
  assert.equal(coverage.assets_without_agent, 1);
  assert.equal(coverage.coverage_pct, 66.67);
});
