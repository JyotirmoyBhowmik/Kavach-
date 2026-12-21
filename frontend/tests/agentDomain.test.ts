import assert from 'node:assert/strict';
import { test } from 'vitest';
import {
  buildAgentInstallCommands,
  filterAssetPackages,
  formatAgentLastSeen,
  sanitizeInstallOrigin,
  summarizeAgentCounts,
  validateEnrollmentTokenForm,
} from '../src/lib/agentDomain';
import type { AgentSummary, AssetPackageRecord } from '../src/types/api';

test('validateEnrollmentTokenForm enforces bounds and CIDR rules', () => {
  const base = {
    owner_group_id: '22222222-2222-4222-8222-222222222201',
    label: 'prod-fleet-01',
    expires_in_minutes: 15,
    max_uses: 1,
    allowed_cidr: '10.20.0.0/16',
  };

  assert.equal(validateEnrollmentTokenForm(base), null);
  assert.match(
    validateEnrollmentTokenForm({ ...base, owner_group_id: '' }) ?? '',
    /owner group/i,
  );
  assert.match(validateEnrollmentTokenForm({ ...base, label: 'x' }) ?? '', /2 and 120/);
  assert.match(
    validateEnrollmentTokenForm({ ...base, expires_in_minutes: 2 }) ?? '',
    /5 and 1440/,
  );
  assert.match(validateEnrollmentTokenForm({ ...base, max_uses: 101 }) ?? '', /1 and 100/);
  assert.match(
    validateEnrollmentTokenForm({ ...base, allowed_cidr: 'not-a-cidr' }) ?? '',
    /CIDR notation/i,
  );
  assert.match(
    validateEnrollmentTokenForm({ ...base, allowed_cidr: '10.0.0.0/40' }) ?? '',
    /out of range/i,
  );
});

test('buildAgentInstallCommands embeds sanitized origin and valid enrollment token', () => {
  assert.equal(
    sanitizeInstallOrigin('https://api.kavach.example.com/api/v1'),
    'https://api.kavach.example.com',
  );
  assert.equal(sanitizeInstallOrigin('not a url'), 'https://api.kavach.example.com');

  const cmds = buildAgentInstallCommands(
    'https://api.kavach.example.com/',
    'kve_abcDEF1234567890',
  );
  assert.ok(cmds.linux.includes('--server "https://api.kavach.example.com"'));
  assert.ok(cmds.linux.includes('--enrollment-token "kve_abcDEF1234567890"'));
  assert.ok(cmds.macos.includes('install-macos.sh'));
  assert.ok(cmds.windows.includes('kavach-agent-amd64.msi'));

  const unsafe = buildAgentInstallCommands('https://api.kavach.example.com', 'bad token; rm -rf /');
  assert.ok(unsafe.linux.includes('<ENROLLMENT_TOKEN>'));
});

test('summarizeAgentCounts distinguishes online, offline, and revoked agents', () => {
  const makeAgent = (id: string, status: AgentSummary['status'], isOffline: boolean): AgentSummary => ({
    id,
    tenant_id: '11111111-1111-4111-8111-111111111111',
    owner_group_id: '22222222-2222-4222-8222-222222222201',
    asset_id: '33333333-3333-4333-8333-333333333301',
    hostname: `${id}.internal`,
    status,
    version: '1.0.0',
    os_family: 'linux',
    os_name: 'ubuntu',
    os_version: '24.04',
    os_arch: 'amd64',
    kernel_release: '6.8.0',
    last_seen: '2026-12-17T00:00:00Z',
    uptime_seconds: 100,
    health_status: 'healthy',
    resource_use: {},
    is_offline: isOffline,
    offline_alerted_at: null,
    revoked_at: null,
    revoked_reason: null,
    config_version: 1,
    created_at: '2026-12-17T00:00:00Z',
    updated_at: '2026-12-17T00:00:00Z',
  });

  const summary = summarizeAgentCounts([
    makeAgent('a1', 'active', false),
    makeAgent('a2', 'active', true),
    makeAgent('a3', 'offline', true),
    makeAgent('a4', 'revoked', false),
    makeAgent('a5', 'decommissioned', false),
  ]);

  assert.deepEqual(summary, {
    total: 5,
    active: 1,
    offline: 2,
    revokedOrInactive: 2,
  });
});

test('filterAssetPackages and formatAgentLastSeen handle empty and matching inputs', () => {
  const pkg = (name: string, ecosystem: string, version: string): AssetPackageRecord => ({
    id: `${name}-${version}`,
    ecosystem,
    name,
    version,
    release: null,
    epoch: null,
    arch: 'amd64',
    source: 'apt',
    purl: null,
    first_seen: '2026-12-17T00:00:00Z',
    last_seen: '2026-12-17T00:00:00Z',
  });

  const list = [
    pkg('openssl', 'deb', '3.0.13-1ubuntu3.4'),
    pkg('fastapi', 'pypi', '0.115.6'),
  ];

  assert.equal(filterAssetPackages(list, '', 'all').length, 2);
  assert.equal(filterAssetPackages(list, 'ssl', 'all').length, 1);
  assert.equal(filterAssetPackages(list, '', 'pypi')[0]?.name, 'fastapi');
  assert.equal(filterAssetPackages(list, 'fast', 'deb').length, 0);

  assert.equal(formatAgentLastSeen(null), 'Never checked in');
  assert.equal(formatAgentLastSeen('2026-12-17T00:00:00Z', Date.parse('2026-12-17T00:02:00Z')), '2m ago');
  assert.equal(formatAgentLastSeen('2026-12-17T00:00:00Z', Date.parse('2026-12-17T03:00:00Z')), '3h ago');
});
