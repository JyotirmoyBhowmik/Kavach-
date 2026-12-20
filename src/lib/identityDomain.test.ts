import test from 'node:test';
import assert from 'node:assert/strict';

import {
  CONFIDENCE_TIER_META,
  formatSeenByLabel,
  formatSourceDisplayName,
  moveSourcePriority,
  normalizeSourceKey,
  reconcileFindingSourcesClient,
} from './identityDomain';
import type { FindingSourceDetail } from '../types/api';

function makeSource(
  source: string,
  state: FindingSourceDetail['state'],
  lastSeen: string,
  verifiedFixAt: string | null = null,
): FindingSourceDetail {
  return {
    id: `fs-${source}`,
    finding_id: 'f-1',
    connector_id: 'c-1',
    source_asset_id: 'a-1',
    source,
    source_display_name: formatSourceDisplayName(source),
    source_finding_id: `${source}:1`,
    source_severity: 'high',
    source_score: 8.2,
    state,
    first_seen: '2026-12-01T00:00:00Z',
    last_seen: lastSeen,
    verified_fix_at: verifiedFixAt,
  };
}

test('identity confidence hierarchy, source normalization, and priority reordering', () => {
  assert.ok(CONFIDENCE_TIER_META.cloud_id.score > CONFIDENCE_TIER_META.agent_id.score);
  assert.ok(CONFIDENCE_TIER_META.agent_id.score > CONFIDENCE_TIER_META.fqdn.score);
  assert.ok(CONFIDENCE_TIER_META.fqdn.score > CONFIDENCE_TIER_META.hostname_ip.score);
  assert.equal(CONFIDENCE_TIER_META.ip_only.autoMerge, false);

  assert.equal(normalizeSourceKey('collector:trivy'), 'collector');
  assert.equal(normalizeSourceKey('defender_cloud'), 'microsoft_defender');
  assert.equal(normalizeSourceKey('spotlight'), 'crowdstrike');

  assert.equal(
    formatSeenByLabel(['crowdstrike', 'tenable', 'collector:nessus', 'tenable']),
    'Seen by CrowdStrike, Tenable, Collector (nessus)',
  );

  assert.deepEqual(moveSourcePriority(['crowdstrike', 'tenable', 'trivy'], 1, 'up'), [
    'tenable',
    'crowdstrike',
    'trivy',
  ]);
  assert.deepEqual(moveSourcePriority(['crowdstrike', 'tenable', 'trivy'], 0, 'up'), [
    'crowdstrike',
    'tenable',
    'trivy',
  ]);
});

test('reconcileFindingSourcesClient enforces open-wins unless newer verified fix, tie breaking, and stale safety', () => {
  // Open vs older closed -> stays open with conflict flagged
  const openWins = reconcileFindingSourcesClient([
    makeSource('tenable', 'open', '2026-12-10T12:00:00Z'),
    makeSource('crowdstrike', 'closed', '2026-12-10T08:00:00Z', '2026-12-10T08:00:00Z'),
  ]);
  assert.equal(openWins.status, 'open');
  assert.equal(openWins.has_source_conflict, true);
  assert.ok(openWins.conflict_summary?.includes('Tenable reports open'));

  // Newer verified fix closes open finding
  const newerFixCloses = reconcileFindingSourcesClient([
    makeSource('tenable', 'open', '2026-12-10T08:00:00Z'),
    makeSource('crowdstrike', 'closed', '2026-12-10T12:00:00Z', '2026-12-10T12:00:00Z'),
  ]);
  assert.equal(newerFixCloses.status, 'fixed');
  assert.equal(newerFixCloses.winning_source, 'crowdstrike');

  // Exact timestamp tie broken by source priority
  const tiedFixPriority = reconcileFindingSourcesClient(
    [
      makeSource('tenable', 'open', '2026-12-10T12:00:00Z'),
      makeSource('crowdstrike', 'closed', '2026-12-10T12:00:00Z', '2026-12-10T12:00:00Z'),
    ],
    ['crowdstrike', 'tenable'],
  );
  assert.equal(tiedFixPriority.status, 'fixed');

  const tiedOpenPriority = reconcileFindingSourcesClient(
    [
      makeSource('tenable', 'open', '2026-12-10T12:00:00Z'),
      makeSource('crowdstrike', 'closed', '2026-12-10T12:00:00Z', '2026-12-10T12:00:00Z'),
    ],
    ['tenable', 'crowdstrike'],
  );
  assert.equal(tiedOpenPriority.status, 'open');

  // Stale alone (e.g. CrowdStrike expired) NEVER closes as fixed
  const staleOnly = reconcileFindingSourcesClient([
    makeSource('crowdstrike', 'stale', '2026-12-01T00:00:00Z'),
  ]);
  assert.equal(staleOnly.status, 'stale');
});
