import { describe, expect, it } from 'vitest';
import {
  canAcceptScanNowNonce,
  compareAgentSemver,
  computeAgentOperationsCoverageClient,
  computeJitterRangeSeconds,
  DEFAULT_GROUP_SCHEDULE_UPDATE,
  formatIntervalLabel,
  formatInventoryFreshness,
  validateGroupScheduleUpdate,
} from '../src/lib/agentOperations';
import type { AgentSummary } from '../src/types/agents';

const NOW_MS = Date.parse('2026-12-01T12:00:00Z');

function makeAgent(overrides: Partial<AgentSummary> & { id: string; asset_id: string }): AgentSummary {
  return {
    tenant_id: 't1',
    owner_group_id: 'g1',
    hostname: overrides.id,
    os_family: 'linux',
    os_name: 'Debian',
    os_version: '12',
    os_arch: 'amd64',
    version: '1.2.0',
    status: 'active',
    is_offline: false,
    last_seen: '2026-12-01T11:59:00Z',
    created_at: '2026-11-01T00:00:00Z',
    ...overrides,
  };
}

describe('agentOperations helpers', () => {
  it('validates group schedules and formats interval/jitter ranges', () => {
    expect(validateGroupScheduleUpdate(DEFAULT_GROUP_SCHEDULE_UPDATE)).toBeNull();
    expect(
      validateGroupScheduleUpdate({ ...DEFAULT_GROUP_SCHEDULE_UPDATE, inventory_interval_seconds: 60 }),
    ).toContain('300s');
    expect(
      validateGroupScheduleUpdate({ ...DEFAULT_GROUP_SCHEDULE_UPDATE, jitter_percent: 40 }),
    ).toContain('30%');
    expect(formatIntervalLabel(21600)).toBe('6h');
    expect(formatIntervalLabel(3600)).toBe('1h');
    expect(formatIntervalLabel(900)).toBe('15m');
    expect(computeJitterRangeSeconds(21600, 15)).toEqual({ min: 18360, max: 24840 });
  });

  it('rejects replayed, expired, and short scan-now nonces', () => {
    const validNonce = 'valid_nonce_0123456789';
    const futureExp = '2026-12-01T12:10:00Z';
    const pastExp = '2026-12-01T11:59:59Z';
    expect(canAcceptScanNowNonce(validNonce, new Set(), futureExp, NOW_MS)).toEqual({
      ok: true,
      reason: null,
    });
    expect(canAcceptScanNowNonce('short', new Set(), futureExp, NOW_MS).ok).toBe(false);
    expect(canAcceptScanNowNonce(validNonce, new Set([validNonce]), futureExp, NOW_MS).reason).toContain(
      'Replayed',
    );
    expect(canAcceptScanNowNonce(validNonce, new Set(), pastExp, NOW_MS).reason).toContain('expired');
  });

  it('formats inventory freshness levels accurately', () => {
    expect(formatInventoryFreshness(null, NOW_MS).level).toBe('never');
    expect(formatInventoryFreshness('2026-12-01T11:30:00Z', NOW_MS)).toMatchObject({
      label: '30m ago',
      level: 'fresh',
    });
    expect(formatInventoryFreshness('2026-11-30T18:00:00Z', NOW_MS)).toMatchObject({
      label: '18h ago',
      level: 'aging',
    });
    expect(formatInventoryFreshness('2026-11-28T12:00:00Z', NOW_MS)).toMatchObject({
      label: '3d ago',
      level: 'stale',
    });
  });

  it('computes coverage, outdated versions, collector errors, and bulk-offline alerts', () => {
    expect(compareAgentSemver('1.2.0', '1.10.0')).toBe(-1);
    const oldSeen = '2026-12-01T11:40:00Z';
    const coverage = computeAgentOperationsCoverageClient({
      nowMs: NOW_MS,
      assets: [
        { id: 'as1', name: 'web-1', owner_team_id: 'g1', environment: 'prod', criticality: 5, tags: {}, deleted_at: null },
        { id: 'as2', name: 'web-2', owner_team_id: 'g1', environment: 'prod', criticality: 4, tags: {}, deleted_at: null },
        { id: 'as3', name: 'web-3', owner_team_id: 'g1', environment: 'prod', criticality: 4, tags: {}, deleted_at: null },
        { id: 'as4', name: 'aws-orphan', owner_team_id: 'g2', environment: 'prod', criticality: 3, tags: { source: 'aws-connector' }, deleted_at: null },
        { id: 'as5', name: 'csv-asset', owner_team_id: 'g2', environment: 'dev', criticality: 2, tags: { source: 'csv_import' }, deleted_at: null },
      ],
      agents: [
        makeAgent({ id: 'a1', asset_id: 'as1', last_seen: oldSeen, version: '1.3.0' }),
        makeAgent({ id: 'a2', asset_id: 'as2', last_seen: oldSeen, version: '1.1.0' }),
        makeAgent({
          id: 'a3',
          asset_id: 'as3',
          last_seen: oldSeen,
          version: '1.3.0',
          collector_errors: [{ collector: 'ports', error_code: 'timeout' }],
        }),
      ],
      groupNames: new Map([['g1', 'Web Tier']]),
    });

    expect(coverage.total_assets).toBe(5);
    expect(coverage.assets_with_agent).toBe(3);
    expect(coverage.assets_without_agent).toBe(2);
    expect(coverage.coverage_pct).toBe(60);
    expect(coverage.uncovered_by_source).toEqual({ connector: 1, import: 1 });
    expect(coverage.offline_agents_count).toBe(3);
    expect(coverage.outdated_agents_count).toBe(1);
    expect(coverage.failed_collectors_count).toBe(1);
    expect(coverage.bulk_offline_alerts.map((a) => a.scope)).toEqual(['tenant', 'group']);
  });
});
