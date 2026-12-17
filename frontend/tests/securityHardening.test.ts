import assert from 'node:assert/strict';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'vitest';

import { createKavachApiClient } from '../src/lib/apiClient.ts';
import {
  getNavRoutesForRole,
  isRoleAllowedOnRoute,
  normalizeRole,
} from '../src/lib/authDomain.ts';
import { canManageIntegrations, validateHttpsTargetUrl } from '../src/lib/integrationDomain.ts';
import { sanitizeCsvCellClient } from '../src/lib/reportingDomain.ts';
import { isSafeHttpUrl } from '../src/lib/riskScoringDomain.ts';

function collectTsFiles(dir: string): string[] {
  const results: string[] = [];
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry);
    const st = statSync(full);
    if (st.isDirectory()) {
      results.push(...collectTsFiles(full));
    } else if (full.endsWith('.ts') || full.endsWith('.tsx')) {
      results.push(full);
    }
  }
  return results;
}

test('apiClient sends double-submit X-CSRF-Token and X-Requested-With on cookie auth refresh and logout', async () => {
  const originalDoc = (globalThis as Record<string, unknown>).document;
  (globalThis as Record<string, unknown>).document = {
    cookie: 'other=1; kavach_csrf_token=csrf-secret-xyz; theme=dark',
  };

  const calls: Array<{ url: string; init: RequestInit | undefined }> = [];
  try {
    const client = createKavachApiClient({
      baseUrl: 'https://api.kavach.example',
      fetchImpl: async (input, init) => {
        calls.push({ url: String(input), init });
        return new Response(
          JSON.stringify({
            access_token: 'fresh-jwt',
            token_type: 'bearer',
            expires_in: 900,
            revoked: true,
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      },
    });

    await client.refreshSession();
    assert.equal(calls[0].url, 'https://api.kavach.example/api/v1/auth/refresh');
    assert.equal(calls[0].init?.credentials, 'include');
    const refreshHeaders = (calls[0].init?.headers ?? {}) as Record<string, string>;
    assert.equal(refreshHeaders['X-Requested-With'], 'XMLHttpRequest');
    assert.equal(refreshHeaders['X-CSRF-Token'], 'csrf-secret-xyz');

    await client.request('/api/v1/auth/logout', { method: 'POST' });
    assert.equal(calls[1].url, 'https://api.kavach.example/api/v1/auth/logout');
    assert.equal(calls[1].init?.credentials, 'include');
    const logoutHeaders = (calls[1].init?.headers ?? {}) as Record<string, string>;
    assert.equal(logoutHeaders['X-CSRF-Token'], 'csrf-secret-xyz');
  } finally {
    if (originalDoc === undefined) {
      delete (globalThis as Record<string, unknown>).document;
    } else {
      (globalThis as Record<string, unknown>).document = originalDoc;
    }
  }
});

test('frontend RBAC helpers enforce read-only executive and auditor isolation', () => {
  assert.equal(canManageIntegrations('admin'), true);
  assert.equal(canManageIntegrations('analyst'), false);
  assert.equal(canManageIntegrations('remediator'), false);
  assert.equal(canManageIntegrations('auditor'), false);
  assert.equal(canManageIntegrations('executive'), false);

  assert.equal(isRoleAllowedOnRoute('executive', 'executive'), true);
  assert.equal(isRoleAllowedOnRoute('executive', 'integrations'), false);
  assert.equal(isRoleAllowedOnRoute('executive', 'connectors'), false);
  assert.equal(isRoleAllowedOnRoute('auditor', 'integrations'), true);

  // Backend multi-tenancy roles (tenant_admin / platform_admin) must map to full admin UI permissions
  assert.equal(normalizeRole('tenant_admin'), 'admin');
  assert.equal(normalizeRole('platform_admin'), 'admin');
  assert.equal(isRoleAllowedOnRoute('tenant_admin', 'overview'), true);
  assert.equal(isRoleAllowedOnRoute('platform_admin', 'overview'), true);
  assert.equal(getNavRoutesForRole('tenant_admin').length, getNavRoutesForRole('admin').length);
});

test('SSRF URL validation, safe link checks, and CSV formula sanitization block injection vectors', () => {
  assert.notEqual(validateHttpsTargetUrl('http://hooks.example.com/ev'), null);
  assert.notEqual(validateHttpsTargetUrl('https://169.254.169.254/latest/meta-data/'), null);
  assert.notEqual(validateHttpsTargetUrl('https://metadata.google.internal/hook'), null);
  assert.equal(validateHttpsTargetUrl('https://hooks.customer.example/events'), null);

  assert.equal(isSafeHttpUrl('javascript:alert(1)'), false);
  assert.equal(isSafeHttpUrl('data:text/html,<script>alert(1)</script>'), false);
  assert.equal(isSafeHttpUrl('https://nvd.nist.gov/vuln/detail/CVE-2025-0001'), true);

  assert.equal(sanitizeCsvCellClient('=CMD|" /C calc"!A0').startsWith("'"), true);
  assert.equal(sanitizeCsvCellClient('  +1+1').startsWith("'"), true);
  assert.equal(sanitizeCsvCellClient('@SUM(A1:A2)').startsWith("'"), true);
  assert.equal(sanitizeCsvCellClient('normal-asset-01'), 'normal-asset-01');
});

test('frontend source contains zero dangerous XSS sinks (dangerouslySetInnerHTML, eval, innerHTML)', () => {
  const srcRoot = join(process.cwd(), 'src');
  const files = collectTsFiles(srcRoot);
  assert.ok(files.length > 5, 'Expected TypeScript source files under src/');

  const forbiddenPatterns = [
    /dangerouslySetInnerHTML/,
    /\.innerHTML\s*=/,
    /\beval\s*\(/,
    /\bnew\s+Function\s*\(/,
  ];

  for (const file of files) {
    const content = readFileSync(file, 'utf8');
    for (const pattern of forbiddenPatterns) {
      assert.equal(
        pattern.test(content),
        false,
        `Forbidden DOM XSS / code-execution sink ${pattern} found in ${file}`,
      );
    }
  }
});
