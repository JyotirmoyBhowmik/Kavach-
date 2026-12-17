import assert from 'node:assert/strict';
import { test } from 'vitest';

import {
  CONFIDENCE_TIER_META,
  DEFAULT_SOURCE_PRIORITY,
  formatSeenByLabel,
  moveSourcePriority,
  reconcileFindingSourcesClient,
} from '../src/lib/identityDomain';
import type { FindingSourceDetail } from '../src/types/api';

function makeSource(overrides: Partial<FindingSourceDetail>): FindingSourceDetail {
  return {
    id: overrides.id ?? 'fs-1',
    finding_id: overrides.finding_id ?? 'f-1',
    source: overrides.source ?? 'tenable',
    source_display_name: overrides.source_display_name ?? 'Tenable',
    source_finding_id: overrides.source_finding_id ?? 'ten-1',
    source_severity: overrides.source_severity ?? 'high',
    source_score: overrides.source_score ?? 8.2,
    state: overrides.state ?? 'open',
    first_seen: overrides.first_seen ?? '2026-04-01T10:00:00Z',
    last_seen: overrides.last_seen ?? '2026-04-01T12:00:00Z',
    verified_fix_at: overrides.verified_fix_at ?? null,
    source_asset_id: overrides.source_asset_id ?? 'asset-1',
  };
}

test('CONFIDENCE_TIER_META enforces strict confidence ordering and auto-merge boundary', () => {
  assert.ok(CONFIDENCE_TIER_META.cloud_id.score > CONFIDENCE_TIER_META.agent_id.score);
  assert.ok(CONFIDENCE_TIER_META.agent_id.score > CONFIDENCE_TIER_META.fqdn.score);
  assert.ok(CONFIDENCE_TIER_META.fqdn.score > CONFIDENCE_TIER_META.hostname_ip.score);
  assert.ok(CONFIDENCE_TIER_META.hostname_ip.score > CONFIDENCE_TIER_META.hostname_only.score);
  assert.ok(CONFIDENCE_TIER_META.hostname_only.score > CONFIDENCE_TIER_META.ip_only.score);

  assert.equal(CONFIDENCE_TIER_META.cloud_id.autoMerge, true);
  assert.equal(CONFIDENCE_TIER_META.agent_id.autoMerge, true);
  assert.equal(CONFIDENCE_TIER_META.fqdn.autoMerge, true);
  assert.equal(CONFIDENCE_TIER_META.hostname_ip.autoMerge, true);
  assert.equal(CONFIDENCE_TIER_META.hostname_only.autoMerge, false);
  assert.equal(CONFIDENCE_TIER_META.ip_only.autoMerge, false);
});

test('formatSeenByLabel formats deduplicated human-readable multi-source labels', () => {
  assert.equal(
    formatSeenByLabel(['tenable', 'crowdstrike', 'tenable']),
    'Seen by Tenable, CrowdStrike',
  );
  assert.equal(
    formatSeenByLabel(['aws_inspector', 'microsoft_defender', 'trivy']),
    'Seen by AWS Inspector, Microsoft Defender, Trivy',
  );
  assert.equal(formatSeenByLabel([]), 'Seen by unknown source');
});

test('reconcileFindingSourcesClient keeps finding open on conflict unless a strictly newer verified fix exists', () => {
  // Open at 14:00 vs fixed at 12:00 -> stays open with conflict flagged
  const openWins = reconcileFindingSourcesClient([
    makeSource({
      id: 'fs-ten',
      source: 'tenable',
      state: 'open',
      last_seen: '2026-04-01T14:00:00Z',
    }),
    makeSource({
      id: 'fs-cs',
      source: 'crowdstrike',
      state: 'fixed',
      last_seen: '2026-04-01T12:00:00Z',
      verified_fix_at: '2026-04-01T12:00:00Z',
    }),
  ]);
  assert.equal(openWins.status, 'open');
  assert.equal(openWins.has_source_conflict, true);
  assert.match(openWins.conflict_summary ?? '', /Tenable.*open.*CrowdStrike.*fixed/);
  assert.equal(openWins.seen_by_label, 'Seen by CrowdStrike, Tenable');

  // Strictly newer verified fix at 16:00 closes finding while retaining conflict indicator
  const newerFixWins = reconcileFindingSourcesClient([
    makeSource({
      id: 'fs-ten',
      source: 'tenable',
      state: 'open',
      last_seen: '2026-04-01T14:00:00Z',
    }),
    makeSource({
      id: 'fs-cs',
      source: 'crowdstrike',
      state: 'fixed',
      last_seen: '2026-04-01T16:00:00Z',
      verified_fix_at: '2026-04-01T16:00:00Z',
    }),
  ]);
  assert.equal(newerFixWins.status, 'fixed');
  assert.equal(newerFixWins.has_source_conflict, true);
});

test('reconcileFindingSourcesClient breaks exact timestamp ties using tenant source priority', () => {
  const tiedSources = [
    makeSource({
      id: 'fs-ten',
      source: 'tenable',
      state: 'open',
      last_seen: '2026-04-01T12:00:00Z',
    }),
    makeSource({
      id: 'fs-cs',
      source: 'crowdstrike',
      state: 'fixed',
      last_seen: '2026-04-01T12:00:00Z',
      verified_fix_at: '2026-04-01T12:00:00Z',
    }),
  ];

  const csFirst = reconcileFindingSourcesClient(tiedSources, ['crowdstrike', 'tenable']);
  assert.equal(csFirst.status, 'fixed');
  assert.equal(csFirst.winning_source, 'crowdstrike');

  const tenableFirst = reconcileFindingSourcesClient(tiedSources, ['tenable', 'crowdstrike']);
  assert.equal(tenableFirst.status, 'open');
  assert.equal(tenableFirst.winning_source, 'tenable');
});

test('reconcileFindingSourcesClient never allows stale sources (e.g. CrowdStrike expired) to close a finding', () => {
  const staleAlone = reconcileFindingSourcesClient([
    makeSource({
      id: 'fs-cs-stale',
      source: 'crowdstrike',
      state: 'stale',
      last_seen: '2026-04-02T12:00:00Z',
    }),
  ]);
  assert.equal(staleAlone.status, 'stale');
  assert.notEqual(staleAlone.status, 'fixed');

  const openAndStale = reconcileFindingSourcesClient([
    makeSource({
      id: 'fs-ten',
      source: 'tenable',
      state: 'open',
      last_seen: '2026-04-01T10:00:00Z',
    }),
    makeSource({
      id: 'fs-cs-stale',
      source: 'crowdstrike',
      state: 'stale',
      last_seen: '2026-04-02T12:00:00Z',
    }),
  ]);
  assert.equal(openAndStale.status, 'open');
  assert.equal(openAndStale.has_source_conflict, false);
});

test('moveSourcePriority reorders cleanly and guards boundaries', () => {
  const initial = [...DEFAULT_SOURCE_PRIORITY.slice(0, 4)]; // crowdstrike, aws_inspector, microsoft_defender, tenable
  assert.deepEqual(moveSourcePriority(initial, 0, 'up'), initial);
  assert.deepEqual(moveSourcePriority(initial, 3, 'down'), initial);
  assert.deepEqual(moveSourcePriority(initial, 3, 'up'), [
    'crowdstrike',
    'aws_inspector',
    'tenable',
    'microsoft_defender',
  ]);
  assert.deepEqual(moveSourcePriority(initial, 0, 'down'), [
    'aws_inspector',
    'crowdstrike',
    'microsoft_defender',
    'tenable',
  ]);
});
