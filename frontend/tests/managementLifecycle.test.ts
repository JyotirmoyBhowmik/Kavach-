import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { test } from 'vitest';

import { filterVisibleTeams, filterVisibleUsers } from '../src/lib/authDomain.ts';
import {
  filterPlatformTenants,
  isTenantPendingDelete,
  isTenantSuspended,
} from '../src/lib/platformDomain.ts';
import type { PlatformTenantCounts, TeamRecord, UserSummary } from '../src/types/api.ts';

const SRC_DIRS = [
  path.resolve(__dirname, '../src/api'),
  path.resolve(__dirname, '../src/context'),
];

test('frontend API clients expose all tenant, org, user, agent, API key, and connector lifecycle endpoints', () => {
  const combinedSource = SRC_DIRS.flatMap((dir) =>
    fs
      .readdirSync(dir)
      .filter((f) => f.endsWith('.ts') && !f.endsWith('.d.ts'))
      .map((f) => fs.readFileSync(path.join(dir, f), 'utf-8')),
  ).join('\n');

  for (const needle of [
    '/api/v1/platform/tenants/${encodeURIComponent(tenantId)}/health',
    '/api/v1/tenants/${encodeURIComponent(tenantId)}/restore',
    '/api/v1/tenants/${encodeURIComponent(tenantId)}/first-admin',
    '/api/v1/tenants/${encodeURIComponent(tenantId)}/invites/${encodeURIComponent(inviteId)}/resend',
    '/api/v1/domains/${encodeURIComponent(domainId)}/members/${encodeURIComponent(userId)}',
    '/api/v1/groups/${encodeURIComponent(groupId)}/members/${encodeURIComponent(userId)}',
    '/api/v1/users/${encodeURIComponent(userId)}/mfa/reset',
    '/api/v1/users/${encodeURIComponent(userId)}/force-password-reset',
    '/api/v1/users/${encodeURIComponent(userId)}/sessions/revoke',
    '/api/v1/users/${encodeURIComponent(userId)}/groups',
    '/api/v1/agents/${encodeURIComponent(agentId)}/decommission',
    '/api/v1/agents/bulk',
    '/api/v1/integrations/api-keys/${encodeURIComponent(keyId)}',
    '/api/v1/connectors/${encodeURIComponent(connectorId)}/rotate-credentials',
  ]) {
    assert.ok(combinedSource.includes(needle), `Missing lifecycle client endpoint: ${needle}`);
  }
});

test('platformDomain pending_delete helpers separate active, suspended, and pending_delete tenants', () => {
  const tenants: PlatformTenantCounts[] = [
    {
      id: 't-active',
      name: 'Alpha',
      slug: 'alpha',
      is_active: true,
      status: 'active',
      suspended_at: null,
      suspended_reason: null,
      deleted_at: null,
      purge_after: null,
      user_count: 5,
      asset_count: 10,
      agent_count: 4,
      open_finding_count: 2,
      created_at: '2026-01-01T00:00:00Z',
      updated_at: '2026-01-01T00:00:00Z',
    },
    {
      id: 't-susp',
      name: 'Beta Hold',
      slug: 'beta-hold',
      is_active: false,
      status: 'suspended',
      suspended_at: '2026-02-01T00:00:00Z',
      suspended_reason: 'Hold',
      deleted_at: null,
      purge_after: null,
      user_count: 2,
      asset_count: 3,
      agent_count: 1,
      open_finding_count: 0,
      created_at: '2026-01-01T00:00:00Z',
      updated_at: '2026-02-01T00:00:00Z',
    },
    {
      id: 't-del',
      name: 'Gamma Deleting',
      slug: 'gamma-del',
      is_active: false,
      status: 'pending_delete',
      suspended_at: null,
      suspended_reason: null,
      deleted_at: '2026-03-01T00:00:00Z',
      purge_after: '2026-03-31T00:00:00Z',
      user_count: 1,
      asset_count: 0,
      agent_count: 0,
      open_finding_count: 0,
      created_at: '2026-01-01T00:00:00Z',
      updated_at: '2026-03-01T00:00:00Z',
    },
  ];

  assert.equal(isTenantPendingDelete(tenants[2]), true);
  assert.equal(isTenantSuspended(tenants[2]), false);
  assert.equal(isTenantSuspended(tenants[1]), true);
  assert.deepEqual(
    filterPlatformTenants(tenants, '', 'active').map((t) => t.id),
    ['t-active'],
  );
  assert.deepEqual(
    filterPlatformTenants(tenants, '', 'suspended').map((t) => t.id),
    ['t-susp'],
  );
  assert.deepEqual(
    filterPlatformTenants(tenants, '', 'pending_delete').map((t) => t.id),
    ['t-del'],
  );
});

test('filterVisibleUsers and filterVisibleTeams scope to acting targetTenantId instead of platform home org', () => {
  const platformAdmin: UserSummary = {
    id: 'usr-platform',
    email: 'admin@jyotirmoyb.com',
    full_name: 'Platform Admin',
    role: 'admin',
    is_platform_admin: true,
    organization_id: 'ten-platform',
    tenant_id: 'ten-platform',
    team_ids: [],
    is_active: true,
    mfa_enabled: true,
    created_at: '2026-01-01T00:00:00Z',
    updated_at: '2026-01-01T00:00:00Z',
  };
  const users: UserSummary[] = [
    platformAdmin,
    {
      ...platformAdmin,
      id: 'usr-alice',
      email: 'alice@meridian.io',
      full_name: 'Alice Rao',
      is_platform_admin: false,
      organization_id: 'ten-meridian',
      tenant_id: 'ten-meridian',
    },
    {
      ...platformAdmin,
      id: 'usr-other',
      email: 'other@other.io',
      full_name: 'Other User',
      is_platform_admin: false,
      organization_id: 'ten-other',
      tenant_id: 'ten-other',
    },
  ];
  const teams: TeamRecord[] = [
    {
      id: 'grp-platform',
      name: 'Platform Ops',
      organization_id: 'ten-platform',
      description: 'Home org',
      member_ids: [],
      created_at: '2026-01-01T00:00:00Z',
      updated_at: '2026-01-01T00:00:00Z',
    },
    {
      id: 'grp-meridian',
      name: 'Core APIs',
      organization_id: 'ten-meridian',
      description: 'Target tenant group',
      member_ids: ['usr-alice'],
      created_at: '2026-01-01T00:00:00Z',
      updated_at: '2026-01-01T00:00:00Z',
    },
  ];

  assert.deepEqual(
    filterVisibleUsers(platformAdmin, users, 'ten-meridian').map((u) => u.id),
    ['usr-alice'],
  );
  assert.deepEqual(
    filterVisibleTeams(platformAdmin, teams, 'ten-meridian').map((t) => t.id),
    ['grp-meridian'],
  );
});
