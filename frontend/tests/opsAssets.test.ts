import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { test } from 'vitest';

import {
  buildSentryEnvelope,
  parseSentryDsn,
  scrubBrowserMessage,
} from '../src/lib/observability.ts';

const REPO_ROOT = resolve(import.meta.dirname, '..', '..');

test('Frontend Sentry helper parses HTTPS DSNs, rejects insecure DSNs, and scrubs tokens/emails', () => {
  assert.equal(parseSentryDsn(''), null);
  assert.equal(parseSentryDsn('http://key@o123.ingest.sentry.io/456'), null);

  const parsed = parseSentryDsn('https://pub123abc@o999.ingest.sentry.io/42');
  assert.ok(parsed);
  assert.equal(parsed.publicKey, 'pub123abc');
  assert.equal(parsed.projectId, '42');
  assert.equal(parsed.envelopeUrl, 'https://o999.ingest.sentry.io/api/42/envelope/');

  const scrubbed = scrubBrowserMessage(
    'Failed with Bearer supersecrettoken12345 and kvk_live_secretkey99 for admin@acme.sec',
  );
  assert.ok(!scrubbed.includes('supersecrettoken12345'));
  assert.ok(!scrubbed.includes('kvk_live_secretkey99'));
  assert.ok(!scrubbed.includes('admin@acme.sec'));

  const env = buildSentryEnvelope(parsed, {
    message: 'Crash for user@example.com',
    environment: 'production',
    urlPath: '/findings',
  });
  const lines = env.split('\n');
  assert.equal(lines.length, 3);
  assert.ok(!lines[2].includes('user@example.com'));
  assert.ok(lines[2].includes('[REDACTED]'));
});

test('CI/CD workflow runs lint, test, Postgres migrations, Vitest, Playwright compose E2E, security scans, and Vercel deploy', async () => {
  const ci = await readFile(resolve(REPO_ROOT, '.github/workflows/ci.yml'), 'utf8');
  assert.ok(ci.includes('postgres:16-alpine'));
  assert.ok(ci.includes('alembic upgrade head'));
  assert.ok(ci.includes('alembic downgrade'));
  assert.ok(ci.includes('from app.main import app'));
  assert.ok(ci.includes('npm test'));
  assert.ok(ci.includes('npm run test:bundle'));
  assert.ok(ci.includes('docker compose'));
  assert.ok(ci.includes('playwright test'));
  assert.ok(ci.includes('pip-audit'));
  assert.ok(ci.includes('npm audit --audit-level=high'));
  assert.ok(ci.includes('aquasecurity/trivy-action'));
  assert.ok(ci.includes('gitleaks'));
  assert.ok(ci.includes('neondatabase/create-branch-action'));
  assert.ok(ci.includes('preview/pr-'));
  assert.ok(ci.includes('PROD_NEON_ENDPOINT_HOST'));
  assert.ok(ci.includes('vercel deploy --prebuilt'));
  assert.ok(ci.includes('vercel deploy --prebuilt --prod'));

  const prTemplate = await readFile(
    resolve(REPO_ROOT, '.github/pull_request_template.md'),
    'utf8',
  );
  assert.ok(prTemplate.includes('Definition of Done'));

  const branchProtection = await readFile(
    resolve(REPO_ROOT, 'docs/ops/branch-protection-and-quality-gates.md'),
    'utf8',
  );
  assert.ok(branchProtection.includes('Require a pull request before merging'));
  assert.ok(branchProtection.includes('Require status checks to pass before merging'));

  const cleanup = await readFile(
    resolve(REPO_ROOT, '.github/workflows/preview-branch-cleanup.yml'),
    'utf8',
  );
  assert.ok(cleanup.includes('https://console.neon.tech/api/v2/projects/'));
  assert.ok(cleanup.includes('DELETE'));
  assert.ok(cleanup.includes('MAX_PREVIEW_BRANCHES'));
});

test('Nightly encrypted backup workflow and restore script pass shell syntax check and verify RLS', async () => {
  const wf = await readFile(
    resolve(REPO_ROOT, '.github/workflows/nightly-db-backup.yml'),
    'utf8',
  );
  assert.ok(wf.includes('workflow_dispatch'));
  assert.ok(wf.includes('BACKUP_AGE_PUBLIC_KEY'));
  assert.ok(wf.includes('BACKUP_AGE_PRIVATE_KEY'));
  assert.ok(wf.includes('weekly-restore-drill'));

  const scriptPath = resolve(REPO_ROOT, 'scripts/backup_and_restore.sh');
  const scriptSrc = await readFile(scriptPath, 'utf8');
  assert.ok(scriptSrc.includes('set -euo pipefail'));
  assert.ok(scriptSrc.includes('pg_dump'));
  assert.ok(scriptSrc.includes('pg_restore'));
  assert.ok(scriptSrc.includes('relforcerowsecurity'));
  assert.ok(scriptSrc.includes('sha256sum'));

  // Validate bash syntax directly on POSIX environments (CI / Linux / macOS)
  if (process.platform !== 'win32') {
    execFileSync('bash', ['-n', scriptPath]);
  }
});

test('Production operations runbooks cover observability, Neon retention, DR, secrets rotation, IR, and scaling', async () => {
  const obs = await readFile(resolve(REPO_ROOT, 'docs/ops/observability-and-uptime.md'), 'utf8');
  assert.ok(obs.includes('/live') && obs.includes('/health') && obs.includes('/ready'));
  assert.ok(obs.includes('Sentry'));

  const backup = await readFile(resolve(REPO_ROOT, 'docs/ops/backup-and-restore.md'), 'utf8');
  assert.ok(backup.includes('24 hours'));
  assert.ok(backup.includes('pg_restore'));

  const dr = await readFile(resolve(REPO_ROOT, 'docs/ops/disaster-recovery-runbook.md'), 'utf8');
  assert.ok(dr.includes('RPO') && dr.includes('RTO'));

  const rotation = await readFile(resolve(REPO_ROOT, 'docs/ops/secrets-rotation-runbook.md'), 'utf8');
  for (const key of ['SECRET_KEY', 'ENCRYPTION_KEY', 'INTERNAL_JOB_SECRET', 'kavach_app']) {
    assert.ok(rotation.includes(key), `secrets rotation runbook missing ${key}`);
  }

  const ir = await readFile(resolve(REPO_ROOT, 'docs/ops/incident-response-checklist.md'), 'utf8');
  assert.ok(ir.includes('SEV-1') && ir.includes('audit_logs'));

  const scaling = await readFile(resolve(REPO_ROOT, 'docs/ops/free-tier-scaling-guide.md'), 'utf8');
  assert.ok(scaling.includes('Vercel') && scaling.includes('Neon') && scaling.includes('Upstash'));
});

test('Architecture ADRs, Mermaid README, auto-generated API docs, guides, DPDP checklist, and ISO 27001/SOC 2 mapping exist', async () => {
  const readme = await readFile(resolve(REPO_ROOT, 'README.md'), 'utf8');
  assert.ok(readme.includes('```mermaid'));

  const adrs = [
    'docs/adr/0001-modular-monolith.md',
    'docs/adr/0002-fastapi-async-python.md',
    'docs/adr/0003-postgresql-rls-multitenancy.md',
    'docs/adr/0004-connector-framework.md',
    'docs/adr/0005-serverless-scheduling.md',
    'docs/adr/0006-authentication-and-rbac.md',
  ];
  for (const adr of adrs) {
    const src = await readFile(resolve(REPO_ROOT, adr), 'utf8');
    assert.ok(src.includes('## Decision'), `${adr} missing Decision section`);
  }

  const apiDocs = await readFile(resolve(REPO_ROOT, 'docs/api/API-REFERENCE.md'), 'utf8');
  assert.ok(apiDocs.includes('/api/v1/findings') && apiDocs.includes('/health'));

  const adminGuide = await readFile(resolve(REPO_ROOT, 'docs/guides/admin-guide.md'), 'utf8');
  assert.ok(adminGuide.includes('tenant_admin'));

  const roleGuide = await readFile(resolve(REPO_ROOT, 'docs/guides/user-guide-by-role.md'), 'utf8');
  for (const role of ['tenant_admin', 'analyst', 'remediator', 'auditor', 'executive']) {
    assert.ok(roleGuide.includes(role), `role guide missing ${role}`);
  }

  const connectorGuide = await readFile(
    resolve(REPO_ROOT, 'docs/guides/connector-setup-guides.md'),
    'utf8',
  );
  for (const vendor of ['Tenable', 'AWS Inspector2', 'Microsoft Defender', 'CrowdStrike Falcon']) {
    assert.ok(connectorGuide.includes(vendor), `connector guide missing ${vendor}`);
  }

  const dpdp = await readFile(
    resolve(REPO_ROOT, 'docs/compliance/dpdp-act-compliance-checklist.md'),
    'utf8',
  );
  assert.ok(dpdp.includes('Data Retention') && dpdp.includes('Breach Notification'));

  const mapping = await readFile(
    resolve(REPO_ROOT, 'docs/compliance/iso27001-soc2-control-mapping.md'),
    'utf8',
  );
  assert.ok(mapping.includes('ISO 27001:2022') && mapping.includes('SOC 2'));
});
