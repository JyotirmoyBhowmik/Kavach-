import test from 'node:test';
import assert from 'node:assert/strict';

import {
  buildDashboardCsvStringClient,
  buildCompactSecurityPdfClient,
  computeDashboardMetricsClient,
} from './reportingDomain';
import type {
  AgentSummary,
  AssetRecord,
  CollectorRecord,
  ConnectorAlertRecord,
  ConnectorRecord,
  FindingListItem,
  TeamRecord,
} from '../types/api';

test('dashboard metrics and exports include reopen rate and agent coverage', () => {
  const groups: TeamRecord[] = [
    {
      id: 'g1',
      organization_id: 'org1',
      name: 'Core',
      slug: 'core',
      description: null,
      member_ids: [],
      created_at: '2026-12-01T00:00:00Z',
    },
  ];
  const assets: AssetRecord[] = [
    {
      id: 'a1',
      organization_id: 'org1',
      owner_team_id: 'g1',
      name: 'api-01',
      type: 'host',
      hostname: 'api-01',
      ip: '10.0.0.10',
      environment: 'prod',
      criticality: 5,
      internet_exposed: true,
      tags: {},
      deleted_at: null,
      created_at: '2026-12-01T00:00:00Z',
      updated_at: '2026-12-01T00:00:00Z',
    },
    {
      id: 'a2',
      organization_id: 'org1',
      owner_team_id: 'g1',
      name: 'db-01',
      type: 'host',
      hostname: 'db-01',
      ip: '10.0.0.20',
      environment: 'prod',
      criticality: 4,
      internet_exposed: false,
      tags: {},
      deleted_at: null,
      created_at: '2026-12-01T00:00:00Z',
      updated_at: '2026-12-01T00:00:00Z',
    },
  ];
  const findings: FindingListItem[] = [
    {
      id: 'f1',
      tenant_id: 'org1',
      asset_id: 'a1',
      asset_name: 'api-01',
      asset_environment: 'prod',
      asset_criticality: 5,
      internet_exposed: true,
      owner_group_id: 'g1',
      vulnerability_id: 'v1',
      external_id: 'CVE-2024-0001',
      cve_id: 'CVE-2024-0001',
      title: 'TLS issue',
      severity: 'high',
      status: 'verified',
      scanner: 'trivy',
      seen_sources: ['trivy'],
      seen_by_label: 'Trivy',
      has_source_conflict: false,
      conflict_summary: null,
      risk_score: 70,
      risk_tier: 'high',
      sla_due: null,
      sla_status: 'closed',
      is_overdue: false,
      hours_remaining: null,
      assigned_to_user_id: null,
      assigned_to_email: null,
      assigned_to_group_id: null,
      assigned_to_group_name: null,
      assigned_at: null,
      fixed_at: '2026-12-10T12:00:00Z',
      verified_at: '2026-12-11T12:00:00Z',
      first_seen_at: '2026-12-10T00:00:00Z',
      last_seen_at: '2026-12-10T00:00:00Z',
      reopened_count: 1,
      port: 443,
      protocol: 'tcp',
      location: 'openssl',
      is_kev: false,
      epss_score: 0.2,
      cvss_score: 7.5,
      match_confidence: null,
      vex_suppression_id: null,
      comments_count: 0,
      attachments_count: 0,
      pending_exceptions_count: 0,
      allowed_transitions: ['reopened'],
      created_at: '2026-12-10T00:00:00Z',
      updated_at: '2026-12-11T12:00:00Z',
    },
  ];
  const connectors: ConnectorRecord[] = [];
  const alerts: ConnectorAlertRecord[] = [];
  const collectors: CollectorRecord[] = [];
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
    now: new Date('2026-12-14T00:00:00Z'),
  });

  assert.equal(metrics.reopen_metrics.ever_resolved_count, 1);
  assert.equal(metrics.reopen_metrics.reopened_findings_count, 1);
  assert.equal(metrics.reopen_metrics.reopen_rate_pct, 100);
  assert.equal(metrics.agent_coverage.assets_with_agent, 1);
  assert.equal(metrics.agent_coverage.assets_without_agent, 1);
  assert.equal(metrics.agent_coverage.coverage_pct, 50);

  const csv = buildDashboardCsvStringClient(metrics, 'executive');
  assert.match(csv, /reopen_rate/);
  assert.match(csv, /agent_coverage/);

  const pdf = buildCompactSecurityPdfClient(metrics, 'executive');
  assert.ok(pdf.startsWith('%PDF-1.4'));
  assert.ok(pdf.includes('Reopen Rate: 100.0%'));
});
