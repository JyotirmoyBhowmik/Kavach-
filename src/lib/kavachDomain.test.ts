import assert from 'node:assert/strict';
import test from 'node:test';

import {
  evaluateObjectAccess,
  extractApiErrorMessage,
  filterCapabilities,
  normalizeApiBaseUrl,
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

test('normalizeApiBaseUrl strips trailing slashes and trailing /api/v1 to avoid doubled paths', () => {
  assert.equal(normalizeApiBaseUrl(''), '');
  assert.equal(normalizeApiBaseUrl('  '), '');
  assert.equal(normalizeApiBaseUrl('https://api.example.com/'), 'https://api.example.com');
  assert.equal(normalizeApiBaseUrl('https://api.example.com/api/v1'), 'https://api.example.com');
  assert.equal(normalizeApiBaseUrl('https://api.example.com/api/v1/'), 'https://api.example.com');
  assert.equal(normalizeApiBaseUrl('http://localhost:8000/API/V1'), 'http://localhost:8000');
});

test('parseErrorEnvelope normalizes Kavach envelopes, FastAPI detail strings/arrays, and generic messages', () => {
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
  assert.equal(parsed.error.message, 'Role not authorized.');
  assert.equal(parsed.error.request_id, 'req-123');

  const fastApiDetail = parseErrorEnvelope({ detail: 'Invalid email or password' }, 'req-401');
  assert.equal(fastApiDetail.error.message, 'Invalid email or password');
  assert.equal(fastApiDetail.error.request_id, 'req-401');

  const fastApiValidation = parseErrorEnvelope(
    { detail: [{ loc: ['body', 'email'], msg: 'value is not a valid email address' }] },
    'req-422',
  );
  assert.equal(fastApiValidation.error.code, 'VALIDATION_ERROR');
  assert.equal(fastApiValidation.error.message, 'value is not a valid email address');

  const genericMessage = parseErrorEnvelope({ message: 'Account locked' }, 'req-423');
  assert.equal(genericMessage.error.message, 'Account locked');

  const fallback = parseErrorEnvelope(null, 'fallback-2');
  assert.equal(fallback.error.code, 'CLIENT_ERROR');
  assert.equal(fallback.error.request_id, 'fallback-2');
});

test('extractApiErrorMessage surfaces real server auth errors and avoids raw Not Found on 404', () => {
  const kavachAuthError = extractApiErrorMessage(
    {
      error: {
        code: 'AUTHENTICATION_REQUIRED',
        message: 'Invalid email or password.',
        request_id: 'req-auth-1',
        details: [],
      },
    },
    'req-auth-1',
    401,
    '/api/v1/auth/login',
  );
  assert.equal(kavachAuthError, 'Invalid email or password.');

  const fastApiAuthError = extractApiErrorMessage(
    { detail: 'Invalid email or password' },
    'req-auth-2',
    401,
    '/api/v1/auth/login',
  );
  assert.equal(fastApiAuthError, 'Invalid email or password');

  const raw404 = extractApiErrorMessage(
    { detail: 'Not Found' },
    'req-404',
    404,
    '/api/v1/auth/login',
  );
  assert.notEqual(raw404, 'Not Found');
  assert.match(raw404, /unreachable/i);
  assert.match(raw404, /VITE_API_BASE_URL/);

  const unparseable401 = extractApiErrorMessage(null, null, 401, '/api/v1/auth/login');
  assert.equal(unparseable401, 'Invalid email or password.');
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
