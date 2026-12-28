import assert from 'node:assert/strict';
import { test } from 'vitest';

import { createKavachApiClient } from '../src/api/client.ts';
import {
  getDefaultRouteForRole,
  getNavRoutesForRole,
  isRoleAllowedOnRoute,
  normalizeUserSummary,
} from '../src/lib/authDomain.ts';
import {
  filterPlatformTenants,
  formatActingRemaining,
  getActingRemainingSeconds,
  isActingSessionExpired,
  isTenantSuspended,
  slugifyTenantName,
  validateActAsInput,
  validateSuspendReason,
} from '../src/lib/platformDomain.ts';
import type { PlatformTenantCounts } from '../src/types/api.ts';

test('platform-console route and nav visibility are strictly gated to is_platform_admin', () => {
  const tenantAdminNav = getNavRoutesForRole('admin', false).map((r) => r.id);
  const platformAdminNav = getNavRoutesForRole('admin', true).map((r) => r.id);

  assert.equal(tenantAdminNav.includes('platform-console'), false);
  assert.equal(platformAdminNav.includes('platform-console'), true);

  assert.equal(getDefaultRouteForRole('admin', false), 'overview');
  assert.equal(getDefaultRouteForRole('admin', true), 'platform-console');

  assert.equal(isRoleAllowedOnRoute('admin', 'platform-console', false), false);
  assert.equal(isRoleAllowedOnRoute('admin', 'platform-console', true), true);
  assert.equal(isRoleAllowedOnRoute('analyst', 'platform-console', true), false);

  const normalized = normalizeUserSummary({
    id: 'u-1',
    organization_id: 't-1',
    email: 'admin@jyotirmoyb.com',
    full_name: 'Platform Admin',
    role: 'platform_admin',
    mfa_enabled: true,
    mfa_enrollment_required: false,
    must_change_password: false,
    is_active: true,
  });
  assert.equal(normalized.role, 'admin');
  assert.equal(normalized.is_platform_admin, true);

  const tenantAdmin = normalizeUserSummary({
    id: 'u-2',
    organization_id: 't-2',
    email: 'ta@cust.com',
    full_name: 'Tenant Admin',
    role: 'tenant_admin',
    mfa_enabled: true,
    mfa_enrollment_required: false,
    must_change_password: false,
    is_active: true,
  });
  assert.equal(tenantAdmin.role, 'admin');
  assert.equal(tenantAdmin.is_platform_admin, false);
});

test('platformDomain helpers validate reasons, countdowns, and tenant search filtering', () => {
  assert.notEqual(validateActAsInput({ tenantId: '', reason: 'Valid reason', readOnly: true }), null);
  assert.notEqual(validateActAsInput({ tenantId: 't-1', reason: 'hi', readOnly: true }), null);
  assert.equal(
    validateActAsInput({ tenantId: 't-1', reason: 'Investigate CVE-2026-0001', readOnly: false }),
    null,
  );
  assert.notEqual(validateSuspendReason('no'), null);
  assert.equal(validateSuspendReason('Billing delinquent'), null);

  assert.equal(slugifyTenantName('Meridian Cloud Security!'), 'meridian-cloud-security');
  const baseNowMs = 1_700_000_000_000;
  const twoMinFiveSecIso = new Date(baseNowMs + 125_000).toISOString();
  assert.equal(formatActingRemaining(twoMinFiveSecIso, baseNowMs), '02:05');

  const future = new Date(baseNowMs + 60_000).toISOString();
  const past = new Date(baseNowMs - 10_000).toISOString();
  assert.equal(isActingSessionExpired({ expires_at: future }, baseNowMs), false);
  assert.equal(isActingSessionExpired({ expires_at: past }, baseNowMs), true);
  assert.equal(getActingRemainingSeconds(future, baseNowMs), 60);
  assert.equal(getActingRemainingSeconds(past, baseNowMs), 0);

  const tenants: PlatformTenantCounts[] = [
    {
      id: 't1',
      name: 'Alpha Bank',
      slug: 'alpha-bank',
      is_active: true,
      status: 'active',
      suspended_at: null,
      suspended_reason: null,
      user_count: 10,
      asset_count: 50,
      agent_count: 25,
      open_finding_count: 8,
      created_at: '2026-01-01T00:00:00Z',
      updated_at: '2026-01-01T00:00:00Z',
    },
    {
      id: 't2',
      name: 'Beta Payments',
      slug: 'beta-pay',
      is_active: false,
      status: 'suspended',
      suspended_at: '2026-02-01T00:00:00Z',
      suspended_reason: 'Security hold',
      user_count: 4,
      asset_count: 12,
      agent_count: 6,
      open_finding_count: 2,
      created_at: '2026-01-01T00:00:00Z',
      updated_at: '2026-02-01T00:00:00Z',
    },
  ];
  assert.equal(isTenantSuspended(tenants[0]), false);
  assert.equal(isTenantSuspended(tenants[1]), true);
  assert.equal(filterPlatformTenants(tenants, '', 'suspended').map((t) => t.id).join(','), 't2');
  assert.equal(filterPlatformTenants(tenants, 'alpha', 'all').map((t) => t.id).join(','), 't1');
});

test('apiClient attaches acting headers only on workspace and act-as/exit calls and clears on clearSession', async () => {
  const requests: Array<{ path: string; headers: Record<string, string> }> = [];
  const client = createKavachApiClient({
    baseUrl: 'https://api.kavach.example',
    fetchImpl: async (input, init) => {
      requests.push({
        path: String(input).replace('https://api.kavach.example', ''),
        headers: (init?.headers ?? {}) as Record<string, string>,
      });
      return new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    },
  });

  client.setAccessToken('jwt-token');
  client.setActingContext({ actingToken: 'act-tok-123', targetTenantId: 'tenant-beta' });

  await client.request('/api/v1/assets');
  await client.request('/api/v1/platform/tenants');
  await client.request('/api/v1/platform/act-as/exit', { method: 'POST' });
  await client.request('/api/v1/auth/login', { method: 'POST', json: { email: 'a@b.c', password: 'pw' } });

  assert.equal(requests[0].headers['X-Kavach-Acting-Token'], 'act-tok-123');
  assert.equal(requests[0].headers['X-Kavach-Acting-Tenant'], 'tenant-beta');
  assert.equal(requests[1].headers['X-Kavach-Acting-Token'], undefined);
  assert.equal(requests[2].headers['X-Kavach-Acting-Token'], 'act-tok-123');
  assert.equal(requests[3].headers['X-Kavach-Acting-Token'], undefined);

  client.clearSession();
  await client.request('/api/v1/assets');
  assert.equal(requests[4].headers['X-Kavach-Acting-Token'], undefined);
});
