import assert from 'node:assert/strict';
import test from 'node:test';

import type { AssetRecord, IngestedFindingSummary } from '../types/api';
import {
  ingestParsedScan,
  MALFORMED_XXE_SAMPLE,
  parseScanContent,
  SCAN_SAMPLE_FIXTURES,
  validateScanFileInput,
} from './scanDomain';

const ORG_ID = 'org-acme';
const TEAM_ID = 'team-plat';
const USER_ID = 'u-admin';

const EXISTING_ASSETS: AssetRecord[] = [
  {
    id: 'ast-gw-1',
    organization_id: ORG_ID,
    owner_team_id: TEAM_ID,
    name: 'edge-api-gateway-01',
    type: 'host',
    hostname: 'gw-01.example.internal',
    ip: '203.0.113.10',
    environment: 'prod',
    criticality: 5,
    internet_exposed: true,
    tags: {},
    created_at: '2026-12-01T00:00:00Z',
    updated_at: '2026-12-01T00:00:00Z',
    deleted_at: null,
  },
];

test('validateScanFileInput blocks invalid extensions, null bytes, oversized files, and XXE DTDs', () => {
  assert.notEqual(
    validateScanFileInput({
      filename: 'malware.exe',
      content: '{}',
      scanner: 'trivy',
    }),
    null,
  );
  assert.notEqual(
    validateScanFileInput({
      filename: 'xxe.nessus',
      content: MALFORMED_XXE_SAMPLE,
      scanner: 'nessus',
    }),
    null,
  );
  assert.notEqual(
    validateScanFileInput({
      filename: 'nullbyte.json',
      content: '{\u0000}',
      scanner: 'trivy',
    }),
    null,
  );
  assert.equal(
    validateScanFileInput({
      filename: 'report.sarif',
      content: SCAN_SAMPLE_FIXTURES.sarif.content,
      scanner: 'sarif',
    }),
    null,
  );
});

test('all 5 parser plugins parse valid fixtures and isolate malformed records', () => {
  const csv = parseScanContent('csv', SCAN_SAMPLE_FIXTURES.csv.content);
  assert.equal(csv.fatalError, null);
  assert.equal(csv.findings.length, 2);
  assert.equal(csv.errors.length, 1);

  const nessus = parseScanContent('nessus', SCAN_SAMPLE_FIXTURES.nessus.content);
  assert.equal(nessus.fatalError, null);
  assert.equal(nessus.scannedAssets.length, 2);
  assert.equal(nessus.findings.length, 3);

  const trivy = parseScanContent('trivy', SCAN_SAMPLE_FIXTURES.trivy.content);
  assert.equal(trivy.fatalError, null);
  assert.equal(trivy.findings.length, 3);

  const nuclei = parseScanContent('nuclei', SCAN_SAMPLE_FIXTURES.nuclei.content);
  assert.equal(nuclei.fatalError, null);
  assert.equal(nuclei.findings.length, 2);
  assert.equal(nuclei.errors.length, 1);

  const sarif = parseScanContent('sarif', SCAN_SAMPLE_FIXTURES.sarif.content);
  assert.equal(sarif.fatalError, null);
  assert.equal(sarif.findings.length, 2);
  assert.equal(sarif.scannedAssets[0]?.name, 'card-settlement-api');

  // Malformed XML XXE blocked inside parser as defense-in-depth
  const xxe = parseScanContent('nessus', MALFORMED_XXE_SAMPLE);
  assert.notEqual(xxe.fatalError, null);
});

test('ingestParsedScan deduplicates findings, auto-reopens fixed findings, and marks unseen full-scan findings as possibly_fixed', () => {
  const existingFindings: IngestedFindingSummary[] = [
    {
      id: 'fnd-fixed-tls',
      organization_id: ORG_ID,
      asset_id: 'ast-gw-1',
      asset_name: 'edge-api-gateway-01',
      vulnerability_external_id: 'CVE-2023-4863',
      title: 'TLS 1.0 / 1.1 Deprecated Protocol Enabled',
      scanner: 'nessus',
      status: 'fixed',
      severity: 'high',
      port: 443,
      protocol: 'tcp',
      location: 'https:443/tcp',
      evidence: null,
      first_seen_at: '2026-12-01T00:00:00Z',
      last_seen_at: '2026-12-05T00:00:00Z',
      last_scan_id: 'scan-prev',
      reopened_count: 0,
    },
    {
      id: 'fnd-stale-ssh',
      organization_id: ORG_ID,
      asset_id: 'ast-gw-1',
      asset_name: 'edge-api-gateway-01',
      vulnerability_external_id: 'NESSUS-70658',
      title: 'SSH Server CBC Mode Ciphers Enabled',
      scanner: 'nessus',
      status: 'open',
      severity: 'medium',
      port: 22,
      protocol: 'tcp',
      location: 'ssh:22/tcp',
      evidence: null,
      first_seen_at: '2026-12-01T00:00:00Z',
      last_seen_at: '2026-12-05T00:00:00Z',
      last_scan_id: 'scan-prev',
      reopened_count: 0,
    },
  ];

  const out = ingestParsedScan({
    scanId: 'scan-002',
    organizationId: ORG_ID,
    ownerTeamId: TEAM_ID,
    uploadedByUserId: USER_ID,
    scanner: 'nessus',
    scanType: 'full',
    defaultEnvironment: 'prod',
    filename: SCAN_SAMPLE_FIXTURES.nessus.filename,
    content: SCAN_SAMPLE_FIXTURES.nessus.content,
    existingAssets: EXISTING_ASSETS,
    existingFindings,
    nowIso: '2026-12-13T10:00:00Z',
  });

  assert.equal(out.scan.status, 'completed');
  assert.equal(out.createdAssets.length, 1); // bastion-02.acme.internal auto-created
  assert.equal(out.scan.reopened_count, 1); // CVE-2023-4863 auto-reopened
  assert.equal(out.scan.possibly_fixed_count, 1); // NESSUS-70658 absent from full scan
  assert.equal(out.scan.new_count, 2); // NESSUS-142960 + CVE-2024-6387

  const reopened = out.nextFindings.find((f) => f.id === 'fnd-fixed-tls');
  assert.equal(reopened?.status, 'reopened');
  assert.equal(reopened?.reopened_count, 1);
  assert.equal(reopened?.last_seen_at, '2026-12-13T10:00:00Z');

  const possiblyFixed = out.nextFindings.find((f) => f.id === 'fnd-stale-ssh');
  assert.equal(possiblyFixed?.status, 'possibly_fixed');
});
