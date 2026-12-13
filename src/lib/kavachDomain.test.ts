import assert from 'node:assert/strict';
import test from 'node:test';

import {
  evaluateObjectAccess,
  filterCapabilities,
  parseErrorEnvelope,
  summarizeReadiness,
  validateApiBaseUrl,
} from './kavachDomain';

test('filterCapabilities returns all 5 canonical roles by default', () => {
  const all = filterCapabilities('all', '');
  assert.equal(all.length, 5);
  assert.deepEqual(
    all.map((item) => item.role),
    ['admin', 'analyst', 'remediator', 'auditor', 'executive'],
  );
});

test('filterCapabilities filters by role and search term', () => {
  const onlyRemediator = filterCapabilities('remediator', 'team');
  assert.equal(onlyRemediator.length, 1);
  assert.equal(onlyRemediator[0]?.role, 'remediator');

  const noMatch = filterCapabilities('auditor', 'connectors');
  assert.equal(noMatch.length, 0);
});

test('evaluateObjectAccess blocks cross-tenant IDOR for all roles', () => {
  const result = evaluateObjectAccess(
    { role: 'admin', organizationId: 'org-alpha', teamIds: ['team-1'] },
    { organizationId: 'org-beta', ownerTeamId: 'team-1' },
    'read',
  );
  assert.equal(result.allowed, false);
  assert.match(result.reason, /cross-tenant IDOR blocked/i);
});

test('evaluateObjectAccess enforces remediator team ownership', () => {
  const denied = evaluateObjectAccess(
    { role: 'remediator', organizationId: 'org-alpha', teamIds: ['team-platform'] },
    { organizationId: 'org-alpha', ownerTeamId: 'team-payments' },
    'write',
  );
  assert.equal(denied.allowed, false);
  assert.match(denied.reason, /owner team/i);

  const allowed = evaluateObjectAccess(
    { role: 'remediator', organizationId: 'org-alpha', teamIds: ['team-payments'] },
    { organizationId: 'org-alpha', ownerTeamId: 'team-payments' },
    'write',
  );
  assert.equal(allowed.allowed, true);
});

test('evaluateObjectAccess keeps auditor read-only and executive dashboard-only', () => {
  const auditorWrite = evaluateObjectAccess(
    { role: 'auditor', organizationId: 'org-alpha', teamIds: [] },
    { organizationId: 'org-alpha', ownerTeamId: null },
    'write',
  );
  assert.equal(auditorWrite.allowed, false);

  const execRawRead = evaluateObjectAccess(
    { role: 'executive', organizationId: 'org-alpha', teamIds: [] },
    { organizationId: 'org-alpha', ownerTeamId: null },
    'read',
  );
  assert.equal(execRawRead.allowed, false);

  const execDashboard = evaluateObjectAccess(
    { role: 'executive', organizationId: 'org-alpha', teamIds: [] },
    { organizationId: 'org-alpha', ownerTeamId: null },
    'dashboard',
  );
  assert.equal(execDashboard.allowed, true);
});

test('validateApiBaseUrl rejects unsafe schemes and normalizes valid origins', () => {
  assert.equal(validateApiBaseUrl('javascript:alert(1)').valid, false);
  assert.equal(validateApiBaseUrl('').valid, false);
  const ok = validateApiBaseUrl('http://localhost:8000/api/v1');
  assert.equal(ok.valid, true);
  assert.equal(ok.normalized, 'http://localhost:8000');
});

test('parseErrorEnvelope normalizes backend errors and falls back gracefully', () => {
  const parsed = parseErrorEnvelope(
    {
      error: {
        code: 'FORBIDDEN',
        message: 'Role not authorized.',
        request_id: 'req-123',
        details: [],
      },
    },
    'fallback-1',
  );
  assert.equal(parsed.error.code, 'FORBIDDEN');
  assert.equal(parsed.error.request_id, 'req-123');

  const fallback = parseErrorEnvelope(null, 'fallback-2');
  assert.equal(fallback.error.code, 'CLIENT_ERROR');
  assert.equal(fallback.error.request_id, 'fallback-2');
});

test('summarizeReadiness counts passing checks accurately', () => {
  const summary = summarizeReadiness({
    status: 'degraded',
    timestamp: '2026-12-13T12:00:00Z',
    checks: {
      postgres: { status: 'ok', latency_ms: 1.8, detail: null },
      redis: { status: 'error', latency_ms: 21.0, detail: 'Timeout' },
    },
  });
  assert.equal(summary.label, 'Degraded');
  assert.equal(summary.passingCount, 1);
  assert.equal(summary.totalCount, 2);
});
