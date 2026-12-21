import assert from 'node:assert/strict';
import { test } from 'vitest';
import {
  buildRatingTrend90dClient,
  computeAssetRating,
  computeScopeRating,
  DEFAULT_RATING_CONFIG,
  gradeForScore,
  validateRatingConfig,
} from '../src/lib/ratingDomain';
import {
  buildCompactSecurityPdfClient,
  buildDashboardCsvStringClient,
  computeDashboardMetricsClient,
} from '../src/lib/reportingDomain';
import type {
  AssetRecord,
  FindingListItem,
  TeamRecord,
} from '../src/types/api';

const NOW = new Date('2026-12-21T12:00:00.000Z');

test('no findings and fully patched assets score 100 grade A', () => {
  const empty = computeAssetRating([]);
  assert.equal(empty.score, 100);
  assert.equal(empty.grade, 'A');
  assert.equal(empty.open_findings_count, 0);
  assert.equal(empty.total_penalty, 0);
  assert.equal(empty.contributions.length, 6);

  const patched = computeAssetRating(
    [
      { risk_score: 98, status: 'fixed', is_kev: true, internet_exposed: true },
      { risk_score: 90, status: 'verified', is_kev: true, internet_exposed: true },
      { risk_score: 75, status: 'false_positive' },
      { risk_score: 65, status: 'risk_accepted' },
      { risk_score: 50, status: 'accepted_risk' },
    ],
    { internetExposed: true },
  );
  assert.equal(patched.score, 100);
  assert.equal(patched.grade, 'A');
  assert.equal(patched.open_findings_count, 0);
});

test('one critical KEV finding outweighs 200 and 2000 low findings', () => {
  const criticalKev = computeAssetRating([
    { risk_score: 92, status: 'open', is_kev: true, internet_exposed: false },
  ]);
  const lows200 = computeAssetRating(
    Array.from({ length: 200 }, () => ({ risk_score: 20, status: 'open' })),
  );
  const lows2000 = computeAssetRating(
    Array.from({ length: 2000 }, () => ({ risk_score: 20, status: 'open' })),
  );

  assert.ok(criticalKev.score < lows200.score);
  assert.equal(criticalKev.grade, 'F');
  assert.ok(criticalKev.score < 50);
  assert.ok(lows200.score >= 88);
  assert.equal(lows200.grade, 'B');
  assert.ok(lows2000.score >= 88);
  assert.ok(lows200.total_penalty <= DEFAULT_RATING_CONFIG.low_diminishing_cap);
});

test('KEV and internet-exposure weights reduce score and breakdown sums accurately', () => {
  const base = computeAssetRating([{ risk_score: 85, status: 'open' }]);
  const withKev = computeAssetRating([{ risk_score: 85, status: 'open', is_kev: true }]);
  const withExp = computeAssetRating([{ risk_score: 85, status: 'open', internet_exposed: true }]);
  const assetExp = computeAssetRating([{ risk_score: 85, status: 'open' }], {
    internetExposed: true,
  });

  assert.ok(withKev.score < base.score);
  assert.ok(withExp.score < base.score);
  assert.equal(assetExp.score, withExp.score);

  const mixed = computeAssetRating([
    { risk_score: 95, status: 'open', is_kev: true, internet_exposed: true },
    { risk_score: 70, status: 'assigned' },
    { risk_score: 50, status: 'in_progress' },
    { risk_score: 25, status: 'reopened' },
    { risk_score: 15, status: 'possibly_fixed' },
  ]);
  const sum = Math.round(mixed.contributions.reduce((acc, c) => acc + c.penalty_points, 0) * 100) / 100;
  assert.equal(sum, mixed.raw_penalty);
  assert.equal(mixed.score, Math.round((100 - mixed.total_penalty) * 10) / 10);
});

test('config validation enforces bounds, non-zero weights, and descending thresholds', () => {
  assert.equal(validateRatingConfig(DEFAULT_RATING_CONFIG), null);
  assert.ok(validateRatingConfig({ ...DEFAULT_RATING_CONFIG, risk_score_weight: -1 }));
  assert.ok(
    validateRatingConfig({
      ...DEFAULT_RATING_CONFIG,
      risk_score_weight: 0,
      kev_extra_weight: 0,
      exposure_extra_weight: 0,
    }),
  );
  assert.ok(
    validateRatingConfig({
      ...DEFAULT_RATING_CONFIG,
      low_diminishing_cap: 30,
      medium_diminishing_cap: 20,
    }),
  );
  assert.ok(
    validateRatingConfig({ ...DEFAULT_RATING_CONFIG, grade_a_min: 80, grade_b_min: 80 }),
  );
  const strict = {
    ...DEFAULT_RATING_CONFIG,
    grade_a_min: 98,
    grade_b_min: 92,
    grade_c_min: 85,
    grade_d_min: 75,
  };
  assert.equal(validateRatingConfig(strict), null);
  assert.equal(gradeForScore(90, strict), 'C');
});

test('criticality-weighted scope rollup and 90-day trend carry-forward work accurately', () => {
  const empty = computeScopeRating([]);
  assert.equal(empty.score, 100);
  assert.equal(empty.grade, 'A');
  assert.equal(empty.worst_asset_score, null);

  const rolled = computeScopeRating([
    { score: 40, grade: 'F', criticality: 5, open_findings_count: 3, kev_count: 1, internet_exposed_count: 2 },
    { score: 100, grade: 'A', criticality: 1, open_findings_count: 0, kev_count: 0, internet_exposed_count: 0 },
  ]);
  assert.equal(rolled.score, 50);
  assert.equal(rolled.grade, 'F');
  assert.equal(rolled.worst_asset_score, 40);

  const trend = buildRatingTrend90dClient(
    [
      { date: '2026-09-10', score: 72, grade: 'C', asset_count: 4, open_findings_count: 6, kev_count: 1, observed: true },
      { date: '2026-11-20', score: 86.5, grade: 'B', asset_count: 4, open_findings_count: 2, kev_count: 0, observed: true },
    ],
    { now: NOW, days: 90 },
  );
  assert.equal(trend.length, 90);
  assert.equal(trend[0]?.score, 72);
  assert.equal(trend[0]?.observed, false);
  const obs = trend.find((p) => p.date === '2026-11-20');
  assert.equal(obs?.observed, true);
  assert.equal(obs?.score, 86.5);
  assert.equal(trend[89]?.score, 86.5);
});

test('dashboard metrics and CSV/PDF exports include security rating columns', () => {
  const groups: TeamRecord[] = [
    { id: 'g1', organization_id: 'org1', name: 'Edge Platform', slug: 'edge-platform' },
  ];
  const assets: AssetRecord[] = [
    {
      id: 'a1',
      organization_id: 'org1',
      owner_team_id: 'g1',
      name: 'edge-gw-01',
      type: 'host',
      hostname: 'edge-gw-01.prod',
      ip: '10.0.0.1',
      environment: 'prod',
      criticality: 5,
      internet_exposed: true,
      tags: {},
      deleted_at: null,
      created_at: '2026-10-01T00:00:00Z',
      updated_at: '2026-12-21T00:00:00Z',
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
      title: 'Gateway RCE',
      severity: 'critical',
      status: 'open',
      scanner: 'tenable',
      seen_sources: ['tenable'],
      seen_by_label: 'Tenable',
      has_source_conflict: false,
      conflict_summary: null,
      risk_score: 95,
      risk_tier: 'critical',
      sla_due: '2026-12-19T00:00:00Z',
      sla_status: 'overdue',
      is_overdue: true,
      hours_remaining: -48,
      assigned_to_user_id: null,
      assigned_to_email: null,
      assigned_to_group_id: 'g1',
      assigned_to_group_name: 'Edge Platform',
      assigned_at: null,
      first_seen_at: '2026-12-10T00:00:00Z',
      last_seen_at: '2026-12-21T00:00:00Z',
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
    },
  ];
  const metrics = computeDashboardMetricsClient({
    tenantId: 'org1',
    scopeKey: 'tenant',
    groups,
    assets,
    findings,
    connectors: [],
    connectorAlerts: [],
    collectors: [],
    now: NOW,
  });

  assert.ok(metrics.security_rating);
  assert.equal(metrics.security_rating.grade, 'F');
  assert.equal(metrics.rating_trend_90d?.length, 90);
  assert.equal(metrics.top_risky_assets[0]?.rating_grade, 'F');
  assert.equal(metrics.findings_by_group[0]?.rating_grade, 'F');

  const csv = buildDashboardCsvStringClient(metrics, 'executive');
  assert.ok(csv.includes('summary,security_rating,'));
  assert.ok(csv.includes('rating='));

  const pdf = buildCompactSecurityPdfClient(metrics, 'executive');
  assert.ok(pdf.includes('Rating:'));
});
