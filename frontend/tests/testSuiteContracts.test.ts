import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { test } from 'node:test';
import { startFakeConnectorServer } from '../e2e/helpers/fakeConnectorServer.ts';
import { decodeBase32, generateTotpCode, verifyTotpCode } from '../e2e/helpers/totp.ts';

const REPO_ROOT = resolve(import.meta.dirname, '..', '..');

test('RFC 6238 TOTP helper generates deterministic 6-digit codes and validates skew window', () => {
  // RFC 6238 standard Base32 test secret ("12345678901234567890")
  const rfcSecret = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
  assert.equal(decodeBase32(rfcSecret).toString('ascii'), '12345678901234567890');

  // RFC 6238 test vector at T=59s => 8-digit 94287082 => 6-digit 287082
  const codeAt59s = generateTotpCode(rfcSecret, 59_000);
  assert.equal(codeAt59s, '287082');
  assert.equal(verifyTotpCode(rfcSecret, '287082', 59_000), true);
  assert.equal(verifyTotpCode(rfcSecret, '287082', 89_000, 1), true);
  assert.equal(verifyTotpCode(rfcSecret, '000000', 59_000, 1), false);
});

test('FakeConnectorServer enforces auth, serves deterministic findings, and signs webhooks', async () => {
  const srv = await startFakeConnectorServer();
  try {
    const healthRes = await fetch(`${srv.url}/health`);
    assert.equal(healthRes.status, 200);

    const unauthRes = await fetch(`${srv.url}/v1/findings`);
    assert.equal(unauthRes.status, 401);

    const authRes = await fetch(`${srv.url}/v1/findings`, {
      headers: { Authorization: `Bearer ${srv.apiKey}` },
    });
    assert.equal(authRes.status, 200);
    const payload = (await authRes.json()) as {
      source: string;
      total: number;
      items: Array<{ cve_id: string }>;
    };
    assert.equal(payload.source, 'fake_connector');
    assert.equal(payload.total, 2);
    assert.equal(payload.items[0]?.cve_id, 'CVE-2024-3094');

    const sig1 = srv.signWebhookPayload('{"event":"sync.completed"}');
    const sig2 = srv.signWebhookPayload('{"event":"sync.completed"}');
    assert.equal(sig1, sig2);
    assert.equal(sig1.length, 64);
  } finally {
    await srv.close();
  }
});

test('Playwright E2E suite covers all 6 required journeys', async () => {
  const expectedSpecs = [
    'frontend/e2e/01-login-mfa.spec.ts',
    'frontend/e2e/02-connector-sync-fake.spec.ts',
    'frontend/e2e/03-finding-triage-to-verified.spec.ts',
    'frontend/e2e/04-exception-request-and-approve.spec.ts',
    'frontend/e2e/05-report-export.spec.ts',
    'frontend/e2e/06-cross-tenant-isolation.spec.ts',
  ];

  for (const rel of expectedSpecs) {
    const content = await readFile(resolve(REPO_ROOT, rel), 'utf8');
    assert.ok(content.includes("from '@playwright/test'"), `${rel} must import @playwright/test`);
    assert.ok(content.includes('test('), `${rel} must define at least one Playwright test`);
  }
});

test('k6 load test enforces p95 < 300ms threshold for free-tier list endpoints', async () => {
  const configSrc = await readFile(resolve(REPO_ROOT, 'loadtests/k6/config.js'), 'utf8');
  const listSrc = await readFile(resolve(REPO_ROOT, 'loadtests/k6/list_endpoints_load.js'), 'utf8');

  assert.match(configSrc, /listP95Ms:\s*300/);
  assert.match(configSrc, /errorRate:\s*0\.01/);
  assert.ok(listSrc.includes('list_findings_duration'));
  assert.ok(listSrc.includes('list_assets_duration'));
  assert.ok(listSrc.includes('list_scans_duration'));
  assert.ok(listSrc.includes('list_audit_logs_duration'));
  assert.ok(listSrc.includes('dashboard_metrics_duration'));
  assert.ok(listSrc.includes('p(95)<'));
});
