import type {
  AgentCollectorErrorItem,
  AgentGroupSchedule,
  AgentGroupScheduleUpdate,
  AgentOperationsCoverageResponse,
  BulkOfflineAlertItem,
  FailedCollectorItem,
  OfflineAgentSummaryItem,
  OutdatedAgentItem,
  UncoveredAssetItem,
} from '../types/agentOperations';
import type { AgentSummary } from '../types/agents';
import type { AssetRecord } from '../types/assets';

export const DEFAULT_GROUP_SCHEDULE_UPDATE: AgentGroupScheduleUpdate = {
  inventory_interval_seconds: 21600,
  snapshot_interval_hours: 24,
  heartbeat_interval_seconds: 60,
  jitter_percent: 15,
  offline_threshold_seconds: 300,
  bulk_offline_min_count: 3,
  bulk_offline_percent: 50,
  enabled: true,
};

export type InventoryFreshnessLevel = 'fresh' | 'aging' | 'stale' | 'never';

export interface InventoryFreshnessInfo {
  label: string;
  level: InventoryFreshnessLevel;
  title: string;
}

export function formatInventoryFreshness(
  isoTimestamp: string | null | undefined,
  nowMs = Date.now(),
  staleAfterHours = 24,
): InventoryFreshnessInfo {
  if (!isoTimestamp) {
    return {
      label: 'Never',
      level: 'never',
      title: 'No inventory snapshot has been received for this asset.',
    };
  }
  const parsed = Date.parse(isoTimestamp);
  if (!Number.isFinite(parsed)) {
    return { label: isoTimestamp, level: 'never', title: isoTimestamp };
  }
  const diffSec = Math.max(0, Math.floor((nowMs - parsed) / 1000));
  const title = new Date(parsed).toLocaleString('en-US', {
    year: 'numeric',
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    timeZoneName: 'short',
  });
  let label: string;
  if (diffSec < 60) label = `${String(diffSec)}s ago`;
  else if (diffSec < 3600) label = `${String(Math.floor(diffSec / 60))}m ago`;
  else if (diffSec < 86400) label = `${String(Math.floor(diffSec / 3600))}h ago`;
  else label = `${String(Math.floor(diffSec / 86400))}d ago`;

  const ageHours = diffSec / 3600;
  const level: InventoryFreshnessLevel =
    ageHours <= staleAfterHours / 2
      ? 'fresh'
      : ageHours <= staleAfterHours
        ? 'aging'
        : 'stale';
  return { label, level, title };
}

export function freshnessTextClass(level: InventoryFreshnessLevel): string {
  if (level === 'fresh') return 'text-emerald-700';
  if (level === 'aging') return 'text-amber-700';
  if (level === 'stale') return 'text-rose-700 font-medium';
  return 'text-slate-500';
}

export function validateGroupScheduleUpdate(values: AgentGroupScheduleUpdate): string | null {
  if (values.inventory_interval_seconds < 300 || values.inventory_interval_seconds > 86400) {
    return 'Inventory interval must be between 5 minutes (300s) and 24 hours (86400s).';
  }
  if (values.snapshot_interval_hours < 6 || values.snapshot_interval_hours > 168) {
    return 'Full snapshot interval must be between 6 and 168 hours.';
  }
  if (values.heartbeat_interval_seconds < 30 || values.heartbeat_interval_seconds > 900) {
    return 'Heartbeat interval must be between 30 and 900 seconds.';
  }
  if (values.jitter_percent < 0 || values.jitter_percent > 30) {
    return 'Jitter percent must be between 0% and 30%.';
  }
  if (values.offline_threshold_seconds < 60 || values.offline_threshold_seconds > 3600) {
    return 'Offline threshold must be between 60 and 3600 seconds.';
  }
  if (values.bulk_offline_min_count < 2 || values.bulk_offline_min_count > 500) {
    return 'Bulk-offline minimum count must be between 2 and 500 agents.';
  }
  if (values.bulk_offline_percent < 10 || values.bulk_offline_percent > 100) {
    return 'Bulk-offline percentage must be between 10% and 100%.';
  }
  return null;
}

export function formatIntervalLabel(seconds: number): string {
  if (seconds % 3600 === 0) {
    const hours = seconds / 3600;
    return hours === 1 ? '1h' : `${String(hours)}h`;
  }
  if (seconds % 60 === 0) {
    return `${String(seconds / 60)}m`;
  }
  return `${String(seconds)}s`;
}

export function computeJitterRangeSeconds(
  baseSeconds: number,
  jitterPercent: number,
): { min: number; max: number } {
  const base = Math.max(1, Math.round(baseSeconds));
  const pct = Math.max(0, Math.min(30, jitterPercent)) / 100;
  return {
    min: Math.max(1, Math.round(base * (1 - pct))),
    max: Math.max(1, Math.round(base * (1 + pct))),
  };
}

export function compareAgentSemver(a: string, b: string): number {
  const parse = (raw: string): [number, number, number, string] | null => {
    const m = /^v?(\d+)\.(\d+)\.(\d+)(?:-([A-Za-z0-9.]+))?/.exec(raw.trim());
    if (!m) return null;
    return [Number(m[1]), Number(m[2]), Number(m[3]), m[4] ?? ''];
  };
  const pa = parse(a);
  const pb = parse(b);
  if (!pa || !pb) return a === b ? 0 : a < b ? -1 : 1;
  for (let i = 0; i < 3; i += 1) {
    if (pa[i] !== pb[i]) return (pa[i] ?? 0) < (pb[i] ?? 0) ? -1 : 1;
  }
  if (pa[3] === pb[3]) return 0;
  if (!pa[3]) return 1;
  if (!pb[3]) return -1;
  return pa[3] < pb[3] ? -1 : 1;
}

export function isScanNowExpired(expiresAtIso: string, nowMs = Date.now()): boolean {
  const exp = Date.parse(expiresAtIso);
  if (!Number.isFinite(exp)) return true;
  return nowMs > exp;
}

export function canAcceptScanNowNonce(
  nonce: string,
  consumedNonces: ReadonlySet<string>,
  expiresAtIso: string,
  nowMs = Date.now(),
): { ok: boolean; reason: string | null } {
  if (nonce.trim().length < 16) {
    return { ok: false, reason: 'Invalid nonce length.' };
  }
  if (consumedNonces.has(nonce.trim())) {
    return { ok: false, reason: 'Replayed scan-now nonce rejected.' };
  }
  if (isScanNowExpired(expiresAtIso, nowMs)) {
    return { ok: false, reason: 'Scan-now directive has expired.' };
  }
  return { ok: true, reason: null };
}

export function deriveAssetSourceClient(
  tags: Record<string, string> | undefined,
  hasAgent: boolean,
): string {
  if (hasAgent) return 'agent';
  const norm = Object.fromEntries(
    Object.entries(tags ?? {}).map(([k, v]) => [k.toLowerCase(), String(v).toLowerCase()]),
  );
  const hint = norm.source ?? norm.import_source ?? norm.managed_by ?? '';
  if (/(connector|aws|azure|gcp|qualys|tenable|crowdstrike)/.test(hint)) return 'connector';
  if (/(csv|import|upload)/.test(hint)) return 'import';
  if (/(nmap|discovery|agentless|network|collector)/.test(hint)) return 'network_discovery';
  return 'manual';
}

export function computeAgentOperationsCoverageClient(input: {
  assets: readonly (Pick<
    AssetRecord,
    'id' | 'name' | 'owner_team_id' | 'environment' | 'criticality' | 'tags' | 'deleted_at'
  > & { last_inventory_at?: string | null })[];
  agents: readonly (AgentSummary & {
    last_inventory_at?: string | null;
    collector_errors?: AgentCollectorErrorItem[];
  })[];
  schedules?: readonly AgentGroupSchedule[];
  groupNames?: ReadonlyMap<string, string>;
  latestVersion?: string | null;
  defaultOfflineThresholdSeconds?: number;
  defaultBulkMinCount?: number;
  defaultBulkPct?: number;
  nowMs?: number;
}): AgentOperationsCoverageResponse {
  const nowMs = input.nowMs ?? Date.now();
  const defaultThresh = input.defaultOfflineThresholdSeconds ?? 300;
  const defaultMinCount = input.defaultBulkMinCount ?? 3;
  const defaultPct = input.defaultBulkPct ?? 50;

  const activeAssets = input.assets.filter((a) => !a.deleted_at);
  const liveAgents = input.agents.filter((a) => a.status === 'active' || a.status === 'offline');
  const coveredAssetIds = new Set(liveAgents.map((a) => a.asset_id));

  const scheduleByGroup = new Map<string, AgentGroupSchedule>();
  for (const s of input.schedules ?? []) {
    scheduleByGroup.set(s.owner_group_id, s);
  }

  let latestVer = input.latestVersion?.trim().replace(/^v/, '') || null;
  if (!latestVer) {
    for (const ag of liveAgents) {
      if (!latestVer || compareAgentSemver(ag.version, latestVer) > 0) {
        latestVer = ag.version.replace(/^v/, '');
      }
    }
  }

  let activeAgents = 0;
  const offlineAgents: OfflineAgentSummaryItem[] = [];
  const outdatedAgents: OutdatedAgentItem[] = [];
  const failedCollectors: FailedCollectorItem[] = [];
  const byGroup = new Map<string, AgentSummary[]>();
  const offlineByGroup = new Map<string, AgentSummary[]>();

  for (const ag of liveAgents) {
    const groupList = byGroup.get(ag.owner_group_id) ?? [];
    groupList.push(ag);
    byGroup.set(ag.owner_group_id, groupList);

    const thresh = scheduleByGroup.get(ag.owner_group_id)?.offline_threshold_seconds ?? defaultThresh;
    const baseMs = Date.parse(ag.last_seen ?? ag.created_at);
    const offlineSecs = Number.isFinite(baseMs) ? Math.max(0, Math.floor((nowMs - baseMs) / 1000)) : 0;
    const isOff = ag.status === 'offline' || ag.is_offline || offlineSecs > thresh;
    if (isOff) {
      offlineAgents.push({
        agent_id: ag.id,
        asset_id: ag.asset_id,
        owner_group_id: ag.owner_group_id,
        hostname: ag.hostname,
        version: ag.version,
        last_seen: ag.last_seen,
        offline_seconds: offlineSecs,
        threshold_seconds: thresh,
      });
      const og = offlineByGroup.get(ag.owner_group_id) ?? [];
      og.push(ag);
      offlineByGroup.set(ag.owner_group_id, og);
    } else {
      activeAgents += 1;
    }

    if (latestVer && compareAgentSemver(ag.version, latestVer) < 0) {
      outdatedAgents.push({
        agent_id: ag.id,
        asset_id: ag.asset_id,
        owner_group_id: ag.owner_group_id,
        hostname: ag.hostname,
        current_version: ag.version,
        latest_version: latestVer,
        last_seen: ag.last_seen,
      });
    }

    for (const err of ag.collector_errors ?? []) {
      failedCollectors.push({
        agent_id: ag.id,
        asset_id: ag.asset_id,
        owner_group_id: ag.owner_group_id,
        hostname: ag.hostname,
        collector: err.collector,
        error_code: err.error_code,
        last_seen: ag.last_seen,
      });
    }
  }

  const bulkOfflineAlerts: BulkOfflineAlertItem[] = [];
  const totalLive = liveAgents.length;
  const tenantPct = totalLive > 0 ? Math.round((offlineAgents.length / totalLive) * 1000) / 10 : 0;
  if (offlineAgents.length >= defaultMinCount && tenantPct >= defaultPct) {
    bulkOfflineAlerts.push({
      scope: 'tenant',
      group_id: null,
      group_name: 'All Groups',
      offline_count: offlineAgents.length,
      total_count: totalLive,
      offline_pct: tenantPct,
      threshold_count: defaultMinCount,
      threshold_pct: defaultPct,
      severity: tenantPct >= 75 ? 'critical' : 'high',
      message: `Bulk offline event: ${String(offlineAgents.length)} of ${String(totalLive)} agents (${tenantPct.toFixed(1)}%) are offline across the tenant.`,
      affected_agent_ids: offlineAgents.map((a) => a.agent_id),
    });
  }

  for (const [gid, groupAgents] of byGroup.entries()) {
    const sched = scheduleByGroup.get(gid);
    const minC = sched?.bulk_offline_min_count ?? defaultMinCount;
    const minP = sched?.bulk_offline_percent ?? defaultPct;
    const gOff = offlineByGroup.get(gid) ?? [];
    const gPct = groupAgents.length > 0 ? Math.round((gOff.length / groupAgents.length) * 1000) / 10 : 0;
    if (gOff.length >= minC && gPct >= minP) {
      const gName = input.groupNames?.get(gid) ?? gid;
      bulkOfflineAlerts.push({
        scope: 'group',
        group_id: gid,
        group_name: gName,
        offline_count: gOff.length,
        total_count: groupAgents.length,
        offline_pct: gPct,
        threshold_count: minC,
        threshold_pct: minP,
        severity: gPct >= 75 ? 'critical' : 'high',
        message: `Bulk offline event in group '${gName}': ${String(gOff.length)} of ${String(groupAgents.length)} agents (${gPct.toFixed(1)}%) are offline.`,
        affected_agent_ids: gOff.map((a) => a.id),
      });
    }
  }

  const uncoveredAssets: UncoveredAssetItem[] = [];
  const uncoveredBySource: Record<string, number> = {};
  for (const asset of activeAssets) {
    if (coveredAssetIds.has(asset.id)) continue;
    const source = deriveAssetSourceClient(asset.tags, false);
    uncoveredBySource[source] = (uncoveredBySource[source] ?? 0) + 1;
    uncoveredAssets.push({
      asset_id: asset.id,
      name: asset.name,
      owner_group_id: asset.owner_team_id,
      environment: asset.environment,
      criticality: asset.criticality,
      source,
      last_inventory_at: asset.last_inventory_at ?? null,
    });
  }

  const totalAssets = activeAssets.length;
  const assetsWithAgent = activeAssets.filter((a) => coveredAssetIds.has(a.id)).length;
  const assetsWithoutAgent = Math.max(0, totalAssets - assetsWithAgent);
  const coveragePct =
    totalAssets > 0 ? Math.round((assetsWithAgent / totalAssets) * 10000) / 100 : 0;

  return {
    total_assets: totalAssets,
    assets_with_agent: assetsWithAgent,
    assets_without_agent: assetsWithoutAgent,
    coverage_pct: coveragePct,
    active_agents: activeAgents,
    offline_agents_count: offlineAgents.length,
    offline_threshold_seconds: defaultThresh,
    latest_agent_version: latestVer,
    outdated_agents_count: outdatedAgents.length,
    failed_collectors_count: failedCollectors.length,
    uncovered_by_source: uncoveredBySource,
    uncovered_assets: uncoveredAssets,
    offline_agents: offlineAgents,
    outdated_agents: outdatedAgents,
    failed_collectors: failedCollectors,
    bulk_offline_alerts: bulkOfflineAlerts,
    generated_at: new Date(nowMs).toISOString(),
  };
}
