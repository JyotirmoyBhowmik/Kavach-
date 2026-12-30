import assert from 'node:assert/strict';
import { test } from 'vitest';
import { getNavRoutesForRole, isRoleAllowedOnRoute } from '../src/lib/authDomain';
import {
  buildCompactSecurityPdfClient,
  buildDashboardCsvStringClient,
  computeDashboardMetricsClient,
  sanitizeCsvCellClient,
} from '../src/lib/reportingDomain';
import type {
  AgentSummary,
  AssetRecord,
  CollectorRecord,
  ConnectorAlertRecord,
  ConnectorRecord,
  FindingListItem,
  TeamRecord,
} from '../src/types/api';

const NOW = new Date('2026-12-14T18:00:00.000Z');

test('dashboard route RBAC exposes executive read-only and analyst-dashboard accurately', () => {
  assert.equal(isRoleAllowedOnRoute('executive', 'executive'), true);
  assert.equal(isRoleAllowedOnRoute('executive', 'analyst-dashboard'), false);
  assert.equal(isRoleAllowedOnRoute('analyst', 'analyst-dashboard'), true);
  assert.equal(isRoleAllowedOnRoute('analyst', 'executive'), false);
  assert.equal(isRoleAllowedOnRoute('admin', 'executive'), true);
  assert.equal(isRoleAllowedOnRoute('admin', 'analyst-dashboard'), true);
  assert.equal(isRoleAllowedOnRoute('remediator', 'analyst-dashboard'), false);

  const execNav = getNavRoutesForRole('executive').map((r) => r.id);
  assert.deepEqual(execNav, [
    'executive',
    'assessments',
    'fix-first',
    'accuracy',
    'compliance',
    'exposure-graph',
    'mfa-security',
    'assistant',
  ]);
});

test('computeDashboardMetricsClient calculates all 10 metrics deterministically', () => {
  const groups: TeamRecord[] = [
    { id: 'g1', organization_id: 'org1', name: 'Platform Core', slug: 'platform-core' },
    { id: 'g2', organization_id: 'org1', name: 'Payments API', slug: 'payments-api' },
  ];
  const assets: AssetRecord[] = [
    {
      id: 'a1',
      organization_id: 'org1',
      owner_team_id: 'g1',
      name: 'edge-gw-01',
      type: 'host',
      hostname: 'edge-gw-01.prod',
      ip: '10.0.1.5',
      environment: 'prod',
      criticality: 5,
      internet_exposed: true,
      tags: {},
      deleted_at: null,
      created_at: '2026-10-01T00:00:00Z',
      updated_at: '2026-12-14T00:00:00Z',
    },
    {
      id: 'a2',
      organization_id: 'org1',
      owner_team_id: 'g2',
      name: 'payments-db-01',
      type: 'host',
      hostname: 'payments-db-01.prod',
      ip: '10.0.2.8',
      environment: 'prod',
      criticality: 5,
      internet_exposed: false,
      tags: {},
      deleted_at: null,
      created_at: '2026-10-01T00:00:00Z',
      updated_at: '2026-12-14T00:00:00Z',
    },
  ];
  const findings: FindingListItem[] = [
    {
      id: 'f1',
      tenant_id: 'org1',
      asset_id: 'a1',
      asset_name: 'edge-gw-01',
      asset_environment: 'prod',
      asset_criticality: 5,
      internet_exposed: true,
      owner_group_id: 'g1',
      vulnerability_id: 'v1',
      external_id: 'CVE-2024-0001',
      cve_id: 'CVE-2024-0001',
      title: 'Edge Gateway RCE',
      severity: 'critical',
      status: 'open',
      scanner: 'tenable',
      seen_sources: ['tenable', 'crowdstrike'],
      seen_by_label: 'Tenable, CrowdStrike',
      has_source_conflict: false,
      conflict_summary: null,
      risk_score: 95,
      risk_tier: 'critical',
      sla_due: '2026-12-12T18:00:00.000Z',
      sla_status: 'overdue',
      is_overdue: true,
      hours_remaining: -48,
      assigned_to_user_id: null,
      assigned_to_email: null,
      assigned_to_group_id: 'g1',
      assigned_to_group_name: 'Platform Core',
      assigned_at: null,
      first_seen_at: '2026-12-01T18:00:00.000Z',
      last_seen_at: '2026-12-14T17:00:00.000Z',
      fixed_at: null,
      verified_at: null,
      reopened_count: 0,
      port: 443,
      protocol: 'tcp',
      location: 'edge-gw',
      is_kev: true,
      epss_score: 0.9,
      cvss_score: 9.8,
      match_confidence: null,
      vex_suppression_id: null,
      comments_count: 0,
      attachments_count: 0,
      pending_exceptions_count: 0,
      allowed_transitions: ['assigned', 'in_progress', 'risk_accepted', 'false_positive'],
      created_at: '2026-12-01T18:00:00.000Z',
      updated_at: '2026-12-14T17:00:00.000Z',
    },
    {
      id: 'f2',
      tenant_id: 'org1',
      asset_id: 'a2',
      asset_name: 'payments-db-01',
      asset_environment: 'prod',
      asset_criticality: 5,
      internet_exposed: false,
      owner_group_id: 'g2',
      vulnerability_id: 'v2',
      external_id: 'CVE-2024-0002',
      cve_id: 'CVE-2024-0002',
      title: 'DB Auth Bypass',
      severity: 'high',
      status: 'fixed',
      scanner: 'aws_inspector',
      seen_sources: ['aws_inspector'],
      seen_by_label: 'AWS Inspector',
      has_source_conflict: false,
      conflict_summary: null,
      risk_score: 75,
      risk_tier: 'high',
      sla_due: '2026-12-20T18:00:00.000Z',
      sla_status: 'closed',
      is_overdue: false,
      hours_remaining: 144,
      assigned_to_user_id: null,
      assigned_to_email: null,
      assigned_to_group_id: 'g2',
      assigned_to_group_name: 'Payments API',
      assigned_at: null,
      first_seen_at: '2026-12-13T18:00:00.000Z',
      last_seen_at: '2026-12-14T18:00:00.000Z',
      fixed_at: '2026-12-14T18:00:00.000Z',
      verified_at: null,
      reopened_count: 0,
      port: 5432,
      protocol: 'tcp',
      location: 'db-engine',
      is_kev: false,
      epss_score: 0.4,
      cvss_score: 8.1,
      match_confidence: null,
      vex_suppression_id: null,
      comments_count: 0,
      attachments_count: 0,
      pending_exceptions_count: 0,
      allowed_transitions: ['verified', 'in_progress', 'open'],
      created_at: '2026-12-13T18:00:00.000Z',
      updated_at: '2026-12-14T18:00:00.000Z',
    },
  ];
  const connectors: ConnectorRecord[] = [
    {
      id: 'c1',
      tenant_id: 'org1',
      owner_group_id: 'g1',
      type: 'tenable',
      name: 'Tenable Cloud',
      config: {},
      has_credentials: true,
      credentials_key_id: 'k1',
      status: 'active',
      schedule: 'hourly',
      last_success_at: '2026-12-14T17:30:00.000Z',
      last_error: null,
      created_by_user_id: 'u1',
      created_at: '2026-12-01T00:00:00.000Z',
      updated_at: '2026-12-14T17:30:00.000Z',
    },
  ];
  const alerts: ConnectorAlertRecord[] = [];
  const collectors: CollectorRecord[] = [
    {
      id: 'col1',
      tenant_id: 'org1',
      owner_group_id: 'g1',
      name: 'corp-collector-01',
      status: 'active',
      version: '1.0.0',
      last_heartbeat: '2026-12-14T17:59:00.000Z',
      host_info: {},
      queue_depth: 1,
      config: { folder_watch: { enabled: false, paths: [], poll_interval_seconds: 60, allowed_scanners: [] }, local_connectors: [] },
      config_version: 1,
      rate_limit_per_minute: 60,
      mtls_required: false,
      mtls_cert_sha256: null,
      credential_id: 'cred1',
      credential_expires_at: null,
      enrollment_token_expires_at: null,
      is_offline: false,
      offline_since: null,
      offline_alerted_at: null,
      revoked_at: null,
      created_at: '2026-12-01T00:00:00.000Z',
      updated_at: '2026-12-14T17:59:00.000Z',
    },
  ];

  const agents: Pick<AgentSummary, 'id' | 'asset_id' | 'status'>[] = [
    { id: 'ag1', asset_id: 'a1', status: 'active' },
  ];

  const metrics = computeDashboardMetricsClient({
    tenantId: 'org1',
    scopeKey: 'tenant',
    groups,
    assets,
    findings,
    connectors,
    connectorAlerts: alerts,
    collectors,
    agents,
    now: NOW,
  });

  assert.equal(metrics.open_findings_by_severity.total_open, 1);
  assert.equal(metrics.open_findings_by_severity.items[0].count, 1);
  assert.equal(metrics.mttr_by_severity.overall_avg_mttr_hours, 24);
  assert.equal(metrics.sla_compliance.overdue_count, 1);
  assert.equal(metrics.sla_compliance.compliance_pct, 50);
  assert.equal(metrics.open_kev_findings.total_open_kev, 1);
  assert.equal(metrics.top_risky_assets.length, 1);
  assert.equal(metrics.top_risky_assets[0].asset_name, 'edge-gw-01');
  assert.equal(metrics.trend_90d.items.length, 90);
  assert.equal(metrics.trend_90d.total_new, 2);
  assert.equal(metrics.trend_90d.total_closed, 1);
  assert.equal(metrics.coverage_by_source.covered_assets, 2);
  assert.equal(metrics.connector_health.healthy_count, 1);
  assert.equal(metrics.connector_health.collectors_online, 1);
  assert.equal(metrics.reopen_metrics.ever_resolved_count, 1);
  assert.equal(metrics.reopen_metrics.reopen_rate_pct, 0);
  assert.equal(metrics.agent_coverage.assets_with_agent, 1);
  assert.equal(metrics.agent_coverage.assets_without_agent, 1);
  assert.equal(metrics.agent_coverage.coverage_pct, 50);

  assert.equal(sanitizeCsvCellClient('=CMD()'), "'=CMD()");
  assert.equal(sanitizeCsvCellClient('  +1+1'), "'  +1+1");
  assert.equal(sanitizeCsvCellClient('\n@SUM(A1)'), "'\n@SUM(A1)");

  const csv = buildDashboardCsvStringClient(metrics, 'executive');
  assert.match(csv, /edge-gw-01/);
  assert.match(csv, /sla_compliance_pct=50/);
  assert.match(csv, /reopen_rate/);
  assert.match(csv, /agent_coverage/);
  assert.match(csv, /trend_90d/);
  assert.match(csv, /connector_health/);

  const pdf = buildCompactSecurityPdfClient(metrics, 'executive');
  assert.ok(pdf.startsWith('%PDF-1.4'));
  assert.ok(pdf.includes('/Type /Catalog'));
  assert.ok(pdf.includes('xref'));
  assert.ok(pdf.includes('%%EOF'));
  assert.ok(pdf.includes('Top 10 Risky Assets'));
  assert.ok(pdf.includes('SLA Status'));
  assert.ok(pdf.length < 50_000);
});
