import test from 'node:test';
import assert from 'node:assert/strict';
import {
  ENGINE_LICENSE_CATALOG,
  extractMultiSourceFindings,
  formatScanWindowSummary,
  isLikelyPublicIpv4Cidr,
  isReservedOrForbiddenCidr,
  validateApproveStatement,
  validateJobTriggerDraft,
  validateScopeCreateDraft,
} from './agentlessDomain';
import { parseNmapXmlScan } from './scanParsers';
import type { FindingListItem, ScanControlStatus, ScanScopeRecord } from '../types/api';

const BASE_CONTROLS: ScanControlStatus = {
  tenant_id: 't-1',
  global_kill_switch: false,
  global_kill_switch_reason: null,
  global_kill_switch_activated_at: null,
  tenant_kill_switch: false,
  tenant_kill_switch_reason: null,
  tenant_kill_switch_activated_at: null,
  effective_kill_switch: false,
  default_denylist_cidrs: ['10.20.99.0/24'],
  default_denylist_hostnames: ['vault-core.internal'],
  always_forbidden_cidrs: ['127.0.0.0/8', '169.254.0.0/16'],
};

const APPROVED_SCOPE: ScanScopeRecord = {
  id: 'sc-1',
  tenant_id: 't-1',
  owner_group_id: 'g-1',
  name: 'Prod Internal Subnet',
  description: null,
  cidrs: ['10.20.0.0/24'],
  hostnames: ['app-prod-01.internal'],
  container_images: [],
  filesystem_paths: [],
  allowlist_cidrs: [],
  denylist_cidrs: ['10.20.0.250/32'],
  allowlist_hostnames: [],
  denylist_hostnames: [],
  allow_public_targets: false,
  public_ownership_attestation: null,
  allowed_engines: ['nmap', 'nuclei'],
  allow_intrusive_nuclei: false,
  max_rate_limit_rps: 25,
  max_concurrency: 5,
  scan_window: {
    always_open: false,
    allowed_days: [0, 1, 2, 3, 4, 5, 6],
    start_utc_hhmm: '01:00',
    end_utc_hhmm: '05:00',
  },
  status: 'approved',
  authorization_statement: 'Authorized under CHG-4418 by tenant_admin',
  created_by_email: 'admin@northstar.internal',
  approved_by_email: 'admin@northstar.internal',
  approved_at: '2026-12-19T00:00:00Z',
  rejection_reason: null,
  revoked_at: null,
  created_at: '2026-12-19T00:00:00Z',
  updated_at: '2026-12-19T00:00:00Z',
};

test('reserved/IMDS and unattested public IP checks reject unsafe ranges', () => {
  assert.equal(isReservedOrForbiddenCidr('169.254.169.254/32'), true);
  assert.equal(isReservedOrForbiddenCidr('127.0.0.1/32'), true);
  assert.equal(isReservedOrForbiddenCidr('10.20.0.0/24'), false);
  assert.equal(isLikelyPublicIpv4Cidr('8.8.8.0/24'), true);
  assert.equal(isLikelyPublicIpv4Cidr('10.20.0.0/24'), false);

  const imdsErr = validateScopeCreateDraft({
    name: 'Unsafe Metadata Scope',
    ownerGroupId: 'g-1',
    cidrsText: '169.254.169.254/32',
    hostnamesText: '',
    containerImagesText: '',
    filesystemPathsText: '',
    allowlistCidrsText: '',
    denylistCidrsText: '',
    allowPublicTargets: false,
    publicOwnershipAttestation: '',
    allowedEngines: ['nmap'],
    allowIntrusiveNuclei: false,
    maxRateLimitRps: 20,
    maxConcurrency: 4,
    alwaysOpen: true,
    startUtcHhmm: '01:00',
    endUtcHhmm: '05:00',
  });
  assert.match(imdsErr ?? '', /blocked range/i);

  const publicErr = validateScopeCreateDraft({
    name: 'Public Unattested',
    ownerGroupId: 'g-1',
    cidrsText: '198.51.100.0/24',
    hostnamesText: '',
    containerImagesText: '',
    filesystemPathsText: '',
    allowlistCidrsText: '',
    denylistCidrsText: '',
    allowPublicTargets: false,
    publicOwnershipAttestation: '',
    allowedEngines: ['nmap'],
    allowIntrusiveNuclei: false,
    maxRateLimitRps: 20,
    maxConcurrency: 4,
    alwaysOpen: true,
    startUtcHhmm: '01:00',
    endUtcHhmm: '05:00',
  });
  assert.match(publicErr ?? '', /Public IP range/i);
});

test('validateJobTriggerDraft enforces kill switch, approval, non-intrusive default, and denylist', () => {
  assert.match(
    validateApproveStatement('ok') ?? '',
    /Statement of Authorization/i,
  );
  assert.equal(
    validateApproveStatement('Authorized by tenant_admin for Q4 scan'),
    null,
  );

  // Kill switch blocks dispatch
  assert.match(
    validateJobTriggerDraft(
      {
        scopeId: 'sc-1',
        collectorId: 'col-1',
        engine: 'nmap',
        targetsText: '10.20.0.0/24',
        allowIntrusive: false,
        rateLimitRps: 10,
        concurrency: 2,
      },
      APPROVED_SCOPE,
      { ...BASE_CONTROLS, effective_kill_switch: true, tenant_kill_switch: true },
    ) ?? '',
    /kill switch/i,
  );

  // Intrusive Nuclei denied unless scope explicitly opted in
  assert.match(
    validateJobTriggerDraft(
      {
        scopeId: 'sc-1',
        collectorId: 'col-1',
        engine: 'nuclei',
        targetsText: 'app-prod-01.internal',
        allowIntrusive: true,
        rateLimitRps: 10,
        concurrency: 2,
      },
      APPROVED_SCOPE,
      BASE_CONTROLS,
    ) ?? '',
    /Intrusive Nuclei categories are disabled/i,
  );

  // Deny-listed target rejected
  assert.match(
    validateJobTriggerDraft(
      {
        scopeId: 'sc-1',
        collectorId: 'col-1',
        engine: 'nmap',
        targetsText: '10.20.99.0/24',
        allowIntrusive: false,
        rateLimitRps: 10,
        concurrency: 2,
      },
      APPROVED_SCOPE,
      BASE_CONTROLS,
    ) ?? '',
    /deny-listed/i,
  );

  assert.equal(
    validateJobTriggerDraft(
      {
        scopeId: 'sc-1',
        collectorId: 'col-1',
        engine: 'nmap',
        targetsText: '10.20.0.0/24',
        allowIntrusive: false,
        rateLimitRps: 20,
        concurrency: 4,
      },
      APPROVED_SCOPE,
      BASE_CONTROLS,
    ),
    null,
  );
  assert.equal(formatScanWindowSummary(APPROVED_SCOPE.scan_window), '01:00–05:00 UTC');
  assert.ok(ENGINE_LICENSE_CATALOG.some((e) => e.license.includes('NPSL')));
});

test('parseNmapXmlScan rejects XXE/DTD and extracts open services and CVE findings', () => {
  const xxe = '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><nmaprun><host/></nmaprun>';
  assert.match(parseNmapXmlScan(xxe).fatalError ?? '', /DTD/i);

  const validXml = `<?xml version="1.0"?>
<nmaprun scanner="nmap">
  <host>
    <status state="up"/>
    <address addr="10.20.0.12" addrtype="ipv4"/>
    <hostnames><hostname name="app-prod-01.internal"/></hostnames>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open"/>
        <service name="ssh" product="OpenSSH" version="9.2p1"/>
        <script id="vulners" output="CVE-2024-6387 8.1"/>
      </port>
      <port protocol="tcp" portid="21">
        <state state="open"/>
        <service name="ftp" product="vsftpd" version="3.0.5"/>
      </port>
    </ports>
  </host>
</nmaprun>`;
  const parsed = parseNmapXmlScan(validXml);
  assert.equal(parsed.fatalError, null);
  assert.equal(parsed.scannedAssets.length, 1);
  assert.equal(parsed.findings.length, 2);
  assert.equal(parsed.findings[0]?.vulnerabilityExternalId, 'CVE-2024-6387');
  assert.equal(parsed.findings[1]?.severity, 'medium');
});

test('extractMultiSourceFindings identifies agent + agentless corroborated findings', () => {
  const sample = [
    {
      id: 'f-1',
      asset_name: 'app-prod-01.internal',
      external_id: 'CVE-2024-6387',
      cve_id: 'CVE-2024-6387',
      title: 'OpenSSH race condition',
      severity: 'high',
      scanner: 'kavach_matcher',
      seen_sources: ['kavach_matcher', 'nmap', 'nuclei'],
    },
    {
      id: 'f-2',
      asset_name: 'db-01.internal',
      external_id: 'CVE-2024-0001',
      cve_id: 'CVE-2024-0001',
      title: 'Single source finding',
      severity: 'low',
      scanner: 'nmap',
      seen_sources: ['nmap'],
    },
  ] as unknown as FindingListItem[];

  const rows = extractMultiSourceFindings(sample);
  assert.equal(rows.length, 1);
  assert.equal(rows[0]?.findingId, 'f-1');
  assert.equal(rows[0]?.hasAgentAndAgentless, true);
});
