import type {
  FindingSourceDetail,
  FindingStatus,
  MatchConfidenceTier,
  Severity,
} from '../types/api';

export const DEFAULT_SOURCE_PRIORITY: readonly string[] = [
  'crowdstrike',
  'aws_inspector',
  'microsoft_defender',
  'tenable',
  'collector',
  'trivy',
  'nessus',
  'nuclei',
  'nmap',
  'sarif',
  'generic',
  'csv',
];

export const SOURCE_DISPLAY_NAMES: Record<string, string> = {
  tenable: 'Tenable',
  aws_inspector: 'AWS Inspector',
  microsoft_defender: 'Microsoft Defender',
  crowdstrike: 'CrowdStrike',
  generic: 'Generic Connector',
  collector: 'Kavach Collector',
  nessus: 'Nessus Upload',
  trivy: 'Trivy',
  nuclei: 'Nuclei',
  nmap: 'Nmap',
  sarif: 'SARIF',
  csv: 'CSV Upload',
};

export const CONFIDENCE_TIER_META: Record<
  MatchConfidenceTier,
  { label: string; score: number; autoMerge: boolean; detail: string }
> = {
  cloud_id: {
    label: 'Cloud Resource / Instance ID',
    score: 100,
    autoMerge: true,
    detail: 'AWS instance ID, Azure resource ID, ARN, or container digest.',
  },
  agent_id: {
    label: 'Agent / Scanner UUID',
    score: 90,
    autoMerge: true,
    detail: 'Tenable asset UUID, CrowdStrike AID, or MDE device ID.',
  },
  fqdn: {
    label: 'FQDN Match',
    score: 80,
    autoMerge: true,
    detail: 'Exact canonical fully-qualified domain name.',
  },
  hostname_ip: {
    label: 'Hostname + IP Match',
    score: 70,
    autoMerge: true,
    detail: 'Both hostname and IP address match with no conflicting strong IDs.',
  },
  hostname_only: {
    label: 'Hostname Only (Review)',
    score: 45,
    autoMerge: false,
    detail: 'Shared hostname with different IPs — flagged for manual review.',
  },
  ip_only: {
    label: 'IP Alone (Review)',
    score: 35,
    autoMerge: false,
    detail: 'IP-only overlap can occur from cloud IP reuse — flagged for manual review.',
  },
};

export function normalizeSourceKey(source: string): string {
  const cleaned = (source || '').trim().toLowerCase();
  if (cleaned.startsWith('collector:')) return 'collector';
  if (cleaned.startsWith('upload:')) return cleaned.slice('upload:'.length) || 'upload';
  if (cleaned === 'tenable_io' || cleaned === 'tenable.io') return 'tenable';
  if (cleaned === 'inspector' || cleaned === 'inspector2') return 'aws_inspector';
  if (
    cleaned === 'defender' ||
    cleaned === 'defender_cloud' ||
    cleaned === 'defender_endpoint' ||
    cleaned === 'mde'
  ) {
    return 'microsoft_defender';
  }
  if (cleaned === 'falcon' || cleaned === 'crowdstrike_falcon' || cleaned === 'spotlight') {
    return 'crowdstrike';
  }
  return cleaned || 'generic';
}

export function formatSourceDisplayName(source: string): string {
  const cleaned = (source || '').trim();
  if (!cleaned) return 'Unknown Source';
  const key = normalizeSourceKey(cleaned);
  if (key === 'collector' && cleaned.includes(':')) {
    const suffix = cleaned.split(':', 2)[1]?.trim();
    return suffix ? `Collector (${suffix})` : 'Kavach Collector';
  }
  return (
    SOURCE_DISPLAY_NAMES[key] ?? cleaned.replace(/_/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase())
  );
}

export function formatSeenByLabel(sources: readonly string[]): string {
  const seen: string[] = [];
  for (const src of sources) {
    const label = formatSourceDisplayName(src);
    if (!seen.includes(label)) {
      seen.push(label);
    }
  }
  if (seen.length === 0) return 'Seen by unknown source';
  return `Seen by ${seen.join(', ')}`;
}

export function moveSourcePriority(
  order: readonly string[],
  index: number,
  direction: 'up' | 'down',
): string[] {
  const target = direction === 'up' ? index - 1 : index + 1;
  if (index < 0 || index >= order.length || target < 0 || target >= order.length) {
    return [...order];
  }
  const next = [...order];
  const [moved] = next.splice(index, 1);
  if (moved !== undefined) {
    next.splice(target, 0, moved);
  }
  return next;
}

const VALID_SEVERITIES = new Set<Severity>(['critical', 'high', 'medium', 'low', 'info']);

function toPriorityRank(source: string, priority: readonly string[]): number {
  const key = normalizeSourceKey(source);
  const idx = priority.indexOf(key);
  return idx === -1 ? priority.length + 100 : idx;
}

function parseIsoMs(iso: string | null | undefined): number {
  if (!iso) return 0;
  const parsed = Date.parse(iso);
  return Number.isNaN(parsed) ? 0 : parsed;
}

export interface ClientReconciliationResult {
  status: FindingStatus;
  severity: Severity;
  winning_source: string;
  seen_sources: string[];
  seen_by_label: string;
  has_source_conflict: boolean;
  conflict_summary: string | null;
}

/**
 * Deterministic client-side mirror of Kavach's backend finding reconciliation rules.
 *
 * - Open if ANY source reports open/reopened and there is no strictly newer verified fix.
 * - Stale sources (e.g. CrowdStrike expired) NEVER close a finding by themselves.
 * - Exact timestamp ties between open and verified fix are broken by tenant source priority.
 */
export function reconcileFindingSourcesClient(
  sources: readonly FindingSourceDetail[],
  sourcePriority: readonly string[] = DEFAULT_SOURCE_PRIORITY,
): ClientReconciliationResult {
  if (sources.length === 0) {
    return {
      status: 'open',
      severity: 'info',
      winning_source: 'unknown',
      seen_sources: [],
      seen_by_label: 'Seen by unknown source',
      has_source_conflict: false,
      conflict_summary: null,
    };
  }

  const ordered = [...sources].sort((a, b) => {
    const rankDiff =
      toPriorityRank(a.source, sourcePriority) - toPriorityRank(b.source, sourcePriority);
    if (rankDiff !== 0) return rankDiff;
    return parseIsoMs(b.last_seen) - parseIsoMs(a.last_seen);
  });

  const firstOrdered = ordered[0];
  if (!firstOrdered) {
    return {
      status: 'open',
      severity: 'info',
      winning_source: 'unknown',
      seen_sources: [],
      seen_by_label: 'Seen by unknown source',
      has_source_conflict: false,
      conflict_summary: null,
    };
  }

  const seenSources: string[] = [];
  for (const row of ordered) {
    if (!seenSources.includes(row.source)) {
      seenSources.push(row.source);
    }
  }

  const openSources = ordered.filter((s) => s.state === 'open' || s.state === 'reopened');
  const fixedSources = ordered.filter((s) => s.state === 'fixed' || s.state === 'closed');
  const staleSources = ordered.filter((s) => s.state === 'stale');
  const suppressedSources = ordered.filter((s) => s.state === 'suppressed');

  const fixTs = (s: FindingSourceDetail) => parseIsoMs(s.verified_fix_at ?? s.last_seen);

  const bestOpen = openSources.length
    ? [...openSources].sort((a, b) => {
        const tsDiff = parseIsoMs(b.last_seen) - parseIsoMs(a.last_seen);
        if (tsDiff !== 0) return tsDiff;
        return toPriorityRank(a.source, sourcePriority) - toPriorityRank(b.source, sourcePriority);
      })[0]
    : null;

  const bestFix = fixedSources.length
    ? [...fixedSources].sort((a, b) => {
        const tsDiff = fixTs(b) - fixTs(a);
        if (tsDiff !== 0) return tsDiff;
        return toPriorityRank(a.source, sourcePriority) - toPriorityRank(b.source, sourcePriority);
      })[0]
    : null;

  let status: FindingStatus;
  let winner: FindingSourceDetail;

  if (bestOpen && bestFix) {
    const openMs = parseIsoMs(bestOpen.last_seen);
    const fixMs = fixTs(bestFix);
    if (fixMs > openMs) {
      status = 'fixed';
      winner = bestFix;
    } else if (fixMs === openMs) {
      if (
        toPriorityRank(bestFix.source, sourcePriority) <
        toPriorityRank(bestOpen.source, sourcePriority)
      ) {
        status = 'fixed';
        winner = bestFix;
      } else {
        status = bestOpen.state === 'reopened' ? 'reopened' : 'open';
        winner = bestOpen;
      }
    } else {
      status = bestOpen.state === 'reopened' ? 'reopened' : 'open';
      winner = bestOpen;
    }
  } else if (bestOpen) {
    status = bestOpen.state === 'reopened' ? 'reopened' : 'open';
    winner = bestOpen;
  } else if (bestFix) {
    status = 'fixed';
    winner = bestFix;
  } else if (suppressedSources[0]) {
    status = 'accepted_risk';
    winner = suppressedSources[0];
  } else {
    // Stale sources NEVER close a finding by themselves
    status = 'stale';
    winner = staleSources[0] ?? firstOrdered;
  }

  const hasConflict = openSources.length > 0 && fixedSources.length > 0;
  let conflictSummary: string | null = null;
  if (hasConflict) {
    const openNames = Array.from(
      new Set(openSources.map((s) => formatSourceDisplayName(s.source))),
    ).join(', ');
    const fixedNames = Array.from(
      new Set(fixedSources.map((s) => formatSourceDisplayName(s.source))),
    ).join(', ');
    conflictSummary = `Conflict: ${openNames} reports open; ${fixedNames} reports fixed`;
  }

  const rawSev = (firstOrdered.source_severity || 'info').toLowerCase() as Severity;
  const severity: Severity = VALID_SEVERITIES.has(rawSev) ? rawSev : 'info';

  return {
    status,
    severity,
    winning_source: winner.source,
    seen_sources: seenSources,
    seen_by_label: formatSeenByLabel(seenSources),
    has_source_conflict: hasConflict,
    conflict_summary: conflictSummary,
  };
}
