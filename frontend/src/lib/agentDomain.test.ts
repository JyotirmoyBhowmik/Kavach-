import test from 'node:test';
import assert from 'node:assert/strict';
import {
  buildAgentInstallCommands,
  filterAssetPackages,
  formatAgentLastSeen,
  summarizeAgentCounts,
  validateEnrollmentTokenForm,
} from './agentDomain';
import type { AgentSummary, AssetPackageRecord } from '../types/agents';

test('validateEnrollmentTokenForm enforces bounds and CIDR rules', () => {
  assert.equal(
    validateEnrollmentTokenForm({
      owner_group_id: 'group-1',
      label: 'Prod Ubuntu Hosts',
      expires_in_minutes: 15,
      max_uses: 5,
      allowed_cidr: '10.20.0.0/16',
    }),
    null,
  );

  assert.match(
    validateEnrollmentTokenForm({
      owner_group_id: '',
      label: 'Prod',
      expires_in_minutes: 15,
      max_uses: 1,
      allowed_cidr: '',
    }) ?? '',
    /owner group/i,
  );

  assert.match(
    validateEnrollmentTokenForm({
      owner_group_id: 'g1',
      label: 'Prod',
      expires_in_minutes: 15,
      max_uses: 1,
      allowed_cidr: '10.20.0.0/33',
    }) ?? '',
    /out of range/i,
  );
});

test('buildAgentInstallCommands embeds sanitized origin and valid enrollment token', () => {
  const cmds = buildAgentInstallCommands(
    'https://kavach.example.com/api/v1/',
    'kva_enroll_abc123456789xyz',
  );
  assert.match(
    cmds.linux,
    /^curl -fsSL "https:\/\/kavach\.example\.com\/downloads\/kavach-agent\/install\.sh"/,
  );
  assert.match(cmds.linux, /--enrollment-token "kva_enroll_abc123456789xyz"/);
  assert.match(cmds.macos, /install-macos\.sh/);
  assert.match(cmds.windows, /SERVER_URL=https:\/\/kavach\.example\.com/);

  const unsafeTokenCmds = buildAgentInstallCommands('invalid-url', 'bad; rm -rf /');
  assert.ok(!unsafeTokenCmds.linux.includes('rm -rf'));
  assert.match(unsafeTokenCmds.linux, /<ENROLLMENT_TOKEN>/);
});

test('summarizeAgentCounts distinguishes online, offline, and revoked agents', () => {
  const base: Omit<AgentSummary, 'id' | 'status' | 'is_offline'> = {
    tenant_id: 't1',
    owner_group_id: 'g1',
    asset_id: 'a1',
    hostname: 'host-01',
    version: '1.0.0',
    os_family: 'linux',
    os_name: 'ubuntu',
    os_version: '24.04',
    os_arch: 'amd64',
    kernel_release: '6.8.0',
    credential_fingerprint: 'a'.repeat(64),
    credential_expires_at: null,
    last_seen: '2026-12-17T00:00:00Z',
    uptime_seconds: 120,
    health_status: 'healthy',
    config_version: 1,
    config: {
      min_agent_version: null,
      schedule: {
        heartbeat_interval_seconds: 60,
        delta_interval_seconds: 900,
        snapshot_interval_hours: 24,
        jitter_percent: 15,
      },
      enabled_collectors: {
        os: true,
        packages: true,
        package_ecosystems: ['deb'],
        listening_ports: true,
        services: true,
        configuration_checks: true,
        configuration_benchmarks: ['cis_level_1'],
      },
      resource_limits: { max_cpu_percent: 5, max_memory_mb: 128, max_spool_mb: 100 },
      update_policy: { channel: 'stable', pinned_version: null, auto_update: true },
    },
    last_inventory_sequence: 1,
    last_state_digest_sha256: 'b'.repeat(64),
    offline_alerted_at: null,
    revoked_at: null,
    created_at: '2026-12-17T00:00:00Z',
    updated_at: '2026-12-17T00:00:00Z',
  };

  const counts = summarizeAgentCounts([
    { ...base, id: '1', status: 'active', is_offline: false },
    { ...base, id: '2', status: 'active', is_offline: true },
    { ...base, id: '3', status: 'offline', is_offline: true },
    { ...base, id: '4', status: 'revoked', is_offline: false },
  ]);
  assert.deepEqual(counts, { total: 4, active: 1, offline: 2, revokedOrInactive: 1 });
});

test('filterAssetPackages and formatAgentLastSeen handle empty and matching inputs', () => {
  const packages: AssetPackageRecord[] = [
    {
      id: 'p1',
      ecosystem: 'deb',
      name: 'openssl',
      version: '3.0.13',
      release: null,
      epoch: null,
      arch: 'amd64',
      source: 'apt',
      purl: null,
      first_seen: '2026-12-17T00:00:00Z',
      last_seen: '2026-12-17T00:00:00Z',
    },
    {
      id: 'p2',
      ecosystem: 'npm',
      name: 'lodash',
      version: '4.17.21',
      release: null,
      epoch: null,
      arch: 'noarch',
      source: 'npm',
      purl: null,
      first_seen: '2026-12-17T00:00:00Z',
      last_seen: '2026-12-17T00:00:00Z',
    },
  ];
  assert.equal(filterAssetPackages(packages, 'open', 'all').length, 1);
  assert.equal(filterAssetPackages(packages, '', 'npm')[0]?.name, 'lodash');
  assert.equal(formatAgentLastSeen(null), 'Never checked in');
  assert.equal(
    formatAgentLastSeen('2026-12-17T00:00:00Z', Date.parse('2026-12-17T00:05:00Z')),
    '5m ago',
  );
});
