import assert from 'node:assert/strict';
import { test } from 'vitest';

import {
  DEFAULT_RISK_WEIGHTS,
  DEFAULT_SLA_POLICY,
  computeRiskScoreClient,
  computeSlaDueClient,
  isSafeHttpUrl,
  validateRiskScoringConfig,
} from '../src/lib/riskScoringDomain';

test('computeRiskScoreClient computes transparent 0-100 score and summing factor breakdown', () => {
  const breakdown = computeRiskScoreClient({
    cvss_score: 9.8,
    epss_score: 0.92,
    epss_percentile: 0.995,
    is_kev: true,
    kev_due_date: '2026-04-20',
    vendor_scores: [
      { source: 'tenable', label: 'Tenable VPR', raw_value: 9.1 },
      { source: 'crowdstrike', label: 'CrowdStrike ExPRT', raw_value: 'CRITICAL' },
    ],
    asset_criticality: 5,
    internet_exposed: true,
  });

  assert.equal(breakdown.factors.length, 6);
  assert.equal(breakdown.tier, 'critical');
  assert.ok(breakdown.score >= 90 && breakdown.score <= 100);

  const contributionSum = Number(
    breakdown.factors.reduce((sum, f) => sum + f.contribution, 0).toFixed(1),
  );
  assert.ok(Math.abs(contributionSum - breakdown.score) <= 0.2);

  const weightPctSum = breakdown.factors.reduce((sum, f) => sum + f.effective_weight_pct, 0);
  assert.ok(Math.abs(weightPctSum - 100) <= 0.5);

  const vendorFactor = breakdown.factors.find((f) => f.factor === 'vendor_score');
  assert.equal(vendorFactor?.normalized_score, 95);
});

test('computeRiskScoreClient scales monotonically with KEV, criticality, exposure, and custom weights', () => {
  const baseline = computeRiskScoreClient({
    cvss_score: 7.2,
    epss_score: 0.25,
    epss_percentile: 0.7,
    is_kev: false,
    kev_due_date: null,
    vendor_scores: [{ source: 'aws_inspector', label: 'AWS Inspector', raw_value: 7.0 }],
    asset_criticality: 2,
    internet_exposed: false,
  });

  const withKev = computeRiskScoreClient({
    cvss_score: 7.2,
    epss_score: 0.25,
    epss_percentile: 0.7,
    is_kev: true,
    kev_due_date: '2026-05-01',
    vendor_scores: [{ source: 'aws_inspector', label: 'AWS Inspector', raw_value: 7.0 }],
    asset_criticality: 2,
    internet_exposed: false,
  });

  const exposedCritical = computeRiskScoreClient({
    cvss_score: 7.2,
    epss_score: 0.25,
    epss_percentile: 0.7,
    is_kev: false,
    kev_due_date: null,
    vendor_scores: [{ source: 'aws_inspector', label: 'AWS Inspector', raw_value: 7.0 }],
    asset_criticality: 5,
    internet_exposed: true,
  });

  assert.ok(withKev.score > baseline.score);
  assert.ok(exposedCritical.score > baseline.score);

  const epssHeavy = computeRiskScoreClient(
    {
      cvss_score: 5.0,
      epss_score: 0.9,
      epss_percentile: 0.99,
      is_kev: false,
      kev_due_date: null,
      vendor_scores: [],
      asset_criticality: 3,
      internet_exposed: false,
    },
    {
      cvss_weight: 10,
      epss_weight: 60,
      kev_weight: 10,
      vendor_score_weight: 5,
      asset_criticality_weight: 10,
      internet_exposure_weight: 5,
    },
  );
  const epssFactor = epssHeavy.factors.find((f) => f.factor === 'epss');
  assert.equal(epssFactor?.effective_weight_pct, 60);
  assert.equal(epssFactor?.contribution, 54);
});

test('computeSlaDueClient handles tier deadlines, KEV due-date caps, and closed states', () => {
  const firstSeen = '2026-04-01T10:00:00.000Z';

  const criticalDue = computeSlaDueClient({
    risk_score: 88,
    first_seen_at: firstSeen,
    status: 'open',
  });
  assert.equal(criticalDue, '2026-04-08T10:00:00.000Z');

  const kevCappedDue = computeSlaDueClient({
    risk_score: 65,
    first_seen_at: firstSeen,
    status: 'open',
    is_kev: true,
    kev_due_date: '2026-04-03',
  });
  assert.equal(kevCappedDue, '2026-04-03T23:59:59.000Z');

  assert.equal(
    computeSlaDueClient({ risk_score: 92, first_seen_at: firstSeen, status: 'fixed' }),
    null,
  );
  assert.equal(
    computeSlaDueClient({ risk_score: 92, first_seen_at: firstSeen, status: 'accepted_risk' }),
    null,
  );
});

test('validateRiskScoringConfig and isSafeHttpUrl reject invalid inputs and unsafe schemes', () => {
  assert.equal(
    validateRiskScoringConfig({ ...DEFAULT_RISK_WEIGHTS, ...DEFAULT_SLA_POLICY }),
    null,
  );

  assert.ok(
    validateRiskScoringConfig({
      cvss_weight: 0,
      epss_weight: 0,
      kev_weight: 0,
      vendor_score_weight: 0,
      asset_criticality_weight: 0,
      internet_exposure_weight: 0,
      ...DEFAULT_SLA_POLICY,
    }),
  );

  assert.ok(
    validateRiskScoringConfig({
      ...DEFAULT_RISK_WEIGHTS,
      ...DEFAULT_SLA_POLICY,
      sla_critical_days: 0,
    }),
  );

  assert.equal(isSafeHttpUrl('https://nvd.nist.gov/vuln/detail/CVE-2024-3094'), true);
  assert.equal(isSafeHttpUrl('http://example.com/advisory'), true);
  assert.equal(isSafeHttpUrl('javascript:alert(1)'), false);
  assert.equal(isSafeHttpUrl('data:text/html,<script>alert(1)</script>'), false);
  assert.equal(isSafeHttpUrl('/relative/path'), false);
});
