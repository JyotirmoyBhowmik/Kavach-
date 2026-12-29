import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'vitest';
import {
  AGENT_DOWNLOAD_ASSET_PATHS,
  AGENT_DOWNLOAD_METADATA_PATH,
  DEFAULT_AGENT_API_ORIGIN,
  buildAgentDownloadUrl,
  buildAgentInstallCommands,
  buildWindowsScriptInstallCommand,
  filterAssetPackages,
  formatAgentLastSeen,
  resolveAgentApiOrigin,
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

test('buildAgentInstallCommands uses API origin, served download paths, and no macOS target', () => {
  assert.equal(
    sanitizeInstallOrigin('https://api.kavach.jyotirmoyb.com/api/v1'),
    'https://api.kavach.jyotirmoyb.com',
  );
  assert.equal(sanitizeInstallOrigin('not a url'), DEFAULT_AGENT_API_ORIGIN);
  assert.equal(resolveAgentApiOrigin('http://localhost:8000/api/v1'), 'http://localhost:8000');

  const cmds = buildAgentInstallCommands(
    'https://api.kavach.jyotirmoyb.com/',
    'kve_abcDEF1234567890',
  );
  assert.equal('macos' in cmds, false);
  assert.ok(cmds.linux.includes('https://api.kavach.jyotirmoyb.com/api/v1/agent/downloads/install-sh'));
  assert.ok(cmds.linux.includes('--server-url "https://api.kavach.jyotirmoyb.com"'));
  assert.ok(cmds.linux.includes('--enrollment-token "kve_abcDEF1234567890"'));
  assert.ok(cmds.windows.includes('https://api.kavach.jyotirmoyb.com/api/v1/agent/downloads/windows-msi'));
  assert.ok(cmds.windows.includes("SERVER_URL=https://api.kavach.jyotirmoyb.com"));
  assert.ok(cmds.windows.includes("ENROLLMENT_TOKEN=kve_abcDEF1234567890"));
  assert.equal(cmds.windows.includes('\\"'), false);
  assert.equal(cmds.windows.includes('powershell -NoProfile -ExecutionPolicy Bypass -Command'), false);
  assert.ok(cmds.windows.includes("$ErrorActionPreference = 'Stop'"));
  assert.ok(cmds.windows.includes("Join-Path $env:TEMP 'kavach-agent.msi'"));
  assert.ok(cmds.windows.includes(`('"' + $msi + '"')`));

  const psCmd = buildWindowsScriptInstallCommand(
    'https://api.kavach.jyotirmoyb.com',
    'kve_abcDEF1234567890',
    true,
  );
  assert.ok(psCmd.includes('/api/v1/agent/downloads/install-ps1'));
  assert.ok(psCmd.includes('-AllowUnsignedForDev'));

  const unsafe = buildAgentInstallCommands('https://api.kavach.jyotirmoyb.com', 'bad token; rm -rf /');
  assert.ok(unsafe.linux.includes('<ENROLLMENT_TOKEN>'));
});

test('UI install commands and download URLs contain only paths served by the backend', () => {
  const backendRoot = join(process.cwd(), '..', 'backend', 'app');
  const routerSrc = readFileSync(join(backendRoot, 'api', 'v1', 'router.py'), 'utf8');
  const downloadsApiSrc = readFileSync(join(backendRoot, 'api', 'agent_downloads.py'), 'utf8');
  const downloadsSvcSrc = readFileSync(
    join(backendRoot, 'services', 'agent_downloads_service.py'),
    'utf8',
  );

  assert.ok(routerSrc.includes('agent_downloads_v1_router'));
  assert.ok(downloadsApiSrc.includes('prefix="/agent/downloads"'));
  assert.ok(downloadsApiSrc.includes('@agent_downloads_v1_router.get(\n    "",') || downloadsApiSrc.includes('@agent_downloads_v1_router.get(""'));
  assert.ok(downloadsApiSrc.includes('"/{asset}"'));

  const assetMatches = [...downloadsSvcSrc.matchAll(/=\s*"([a-z0-9-]+)"/g)].map((m) => m[1]);
  const backendAssets = new Set(assetMatches);

  const origin = 'https://api.kavach.jyotirmoyb.com';
  const cmds = buildAgentInstallCommands(origin, 'kvt_token_1234567890');
  const psCmd = buildWindowsScriptInstallCommand(origin, 'kvt_token_1234567890');
  const allStrings = [
    cmds.linux,
    cmds.windows,
    psCmd,
    `${origin}${AGENT_DOWNLOAD_METADATA_PATH}`,
    ...Object.keys(AGENT_DOWNLOAD_ASSET_PATHS).map((k) =>
      buildAgentDownloadUrl(origin, k as keyof typeof AGENT_DOWNLOAD_ASSET_PATHS),
    ),
  ];

  for (const snippet of allStrings) {
    assert.equal(snippet.includes('/downloads/kavach-agent'), false, `Legacy missing path found: ${snippet}`);
    assert.equal(snippet.includes('install-macos.sh'), false, `Missing macOS script referenced: ${snippet}`);

    for (const urlMatch of snippet.matchAll(/https:\/\/api\.kavach\.jyotirmoyb\.com(\/[^\s"'`]+)/g)) {
      const urlPath = urlMatch[1] ?? '';
      if (urlPath === '/api/v1/agent/downloads') {
        continue;
      }
      assert.match(urlPath, /^\/api\/v1\/agent\/downloads\/[a-z0-9-]+$/);
      const assetSlug = urlPath.replace('/api/v1/agent/downloads/', '');
      assert.ok(
        backendAssets.has(assetSlug),
        `UI referenced asset '${assetSlug}' that is not defined in AgentDownloadAsset`,
      );
    }
  }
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
