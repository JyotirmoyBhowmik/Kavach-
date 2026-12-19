import type {
  AgentCoverageResponse,
  AgentSummary,
  AssetRecord,
  FindingFilterCriteria,
  FindingListItem,
  FindingStatus,
  ReopenRateResponse,
  Role,
  Severity,
  SlaStatus,
  TenantSlaPolicy,
  TenantSlaPolicyUpdate,
  VerificationMethod,
  VerificationStatus,
} from '../types/api';

export const WORKFLOW_KANBAN_STATUSES: readonly FindingStatus[] = [
  'open',
  'reopened',
  'assigned',
  'in_progress',
  'fixed',
  'verified',
  'risk_accepted',
  'false_positive',
] as const;

export const FILTER_SEVERITIES_LIST: readonly Severity[] = [
  'critical',
  'high',
  'medium',
  'low',
  'info',
] as const;

export const FINDING_STATUS_LABELS: Record<FindingStatus, string> = {
  open: 'Open',
  assigned: 'Assigned',
  in_progress: 'In Progress',
  fixed: 'Fixed',
  verified: 'Verified',
  reopened: 'Reopened',
  possibly_fixed: 'Possibly Fixed',
  stale: 'Stale',
  risk_accepted: 'Risk Accepted',
  accepted_risk: 'Risk Accepted',
  false_positive: 'False Positive',
};

export const VERIFICATION_STATUS_LABELS: Record<VerificationStatus, string> = {
  none: 'Unscheduled',
  scheduled: 'Scheduled',
  verifying: 'Verifying',
  verified: 'Verified',
  regressed: 'Regressed',
  not_verified: 'Still Present',
};

export const VERIFICATION_METHOD_LABELS: Record<VerificationMethod, string> = {
  agent_inventory: 'Agent Inventory',
  agentless_rescan: 'Agentless Rescan',
  next_scan: 'Next Scan',
  manual: 'Manual Review',
};

export const CLOSED_REMEDIATION_STATUSES: ReadonlySet<FindingStatus> = new Set([
  'fixed',
  'verified',
  'risk_accepted',
  'accepted_risk',
  'false_positive',
]);

export const ALLOWED_STATUS_TRANSITIONS: Record<FindingStatus, readonly FindingStatus[]> = {
  open: ['assigned', 'in_progress', 'risk_accepted', 'false_positive'],
  assigned: ['open', 'in_progress', 'risk_accepted', 'false_positive'],
  in_progress: ['assigned', 'fixed', 'risk_accepted', 'false_positive'],
  fixed: ['verified', 'reopened', 'in_progress', 'open'],
  verified: ['reopened', 'open'],
  reopened: ['assigned', 'in_progress', 'risk_accepted', 'false_positive'],
  possibly_fixed: [
    'open',
    'assigned',
    'in_progress',
    'fixed',
    'verified',
    'risk_accepted',
    'false_positive',
  ],
  stale: ['open', 'assigned', 'in_progress', 'risk_accepted', 'false_positive'],
  risk_accepted: ['open', 'reopened', 'assigned'],
  accepted_risk: ['open', 'reopened', 'assigned'],
  false_positive: ['open', 'reopened', 'assigned'],
};

const REMEDIATOR_TRANSITIONS: Partial<Record<FindingStatus, readonly FindingStatus[]>> = {
  open: ['assigned', 'in_progress'],
  reopened: ['assigned', 'in_progress'],
  stale: ['assigned', 'in_progress'],
  possibly_fixed: ['assigned', 'in_progress', 'fixed'],
  assigned: ['open', 'in_progress'],
  in_progress: ['assigned', 'fixed'],
};

export const DEFAULT_SEVERITY_SLA_POLICY: TenantSlaPolicyUpdate = {
  critical_days: 7,
  high_days: 30,
  medium_days: 90,
  low_days: 180,
  info_days: 365,
  approaching_threshold_hours: 48,
  kev_sla_override: true,
};

export function createDefaultTenantSlaPolicy(tenantId: string): TenantSlaPolicy {
  return {
    tenant_id: tenantId,
    ...DEFAULT_SEVERITY_SLA_POLICY,
    is_custom: false,
    updated_at: null,
  };
}

export function isValidTransition(fromStatus: FindingStatus, toStatus: FindingStatus): boolean {
  if (fromStatus === toStatus) return false;
  return ALLOWED_STATUS_TRANSITIONS[fromStatus].includes(toStatus);
}

export function canRolePerformTransition(
  role: Role,
  fromStatus: FindingStatus,
  toStatus: FindingStatus,
): { allowed: boolean; reason: string | null } {
  if (!isValidTransition(fromStatus, toStatus)) {
    return {
      allowed: false,
      reason: `Invalid finding status transition from '${fromStatus}' to '${toStatus}'.`,
    };
  }
  if (role === 'auditor' || role === 'executive') {
    return {
      allowed: false,
      reason: `Role '${role}' is read-only and cannot change finding status.`,
    };
  }
  if (role === 'admin' || role === 'analyst') {
    return { allowed: true, reason: null };
  }
  if (toStatus === 'verified') {
    return {
      allowed: false,
      reason: 'Only an analyst or tenant_admin can verify a remediated finding.',
    };
  }
  if (
    toStatus === 'risk_accepted' ||
    toStatus === 'false_positive' ||
    toStatus === 'accepted_risk'
  ) {
    return {
      allowed: false,
      reason: 'Remediators must request an exception for approval rather than closing directly.',
    };
  }
  if ((REMEDIATOR_TRANSITIONS[fromStatus] ?? []).includes(toStatus)) {
    return { allowed: true, reason: null };
  }
  return {
    allowed: false,
    reason: `Role 'remediator' cannot transition from '${fromStatus}' to '${toStatus}'.`,
  };
}

export function allowedTransitionsForRole(
  role: Role,
  currentStatus: FindingStatus,
): FindingStatus[] {
  return ALLOWED_STATUS_TRANSITIONS[currentStatus].filter(
    (next) => canRolePerformTransition(role, currentStatus, next).allowed,
  );
}

export function canAssignFindings(role: Role): boolean {
  return role === 'admin' || role === 'analyst' || role === 'remediator';
}

export function canCommentOrAttach(role: Role): boolean {
  return role !== 'auditor' && role !== 'executive';
}

export function canRequestException(role: Role): boolean {
  return role !== 'auditor' && role !== 'executive';
}

export function canDecideException(
  role: Role,
  currentUserId: string,
  requesterUserId: string,
): { allowed: boolean; reason: string | null } {
  if (role !== 'admin' && role !== 'analyst') {
    return {
      allowed: false,
      reason: 'Only an analyst or tenant_admin may approve or reject exceptions.',
    };
  }
  if (currentUserId === requesterUserId) {
    return {
      allowed: false,
      reason: 'Four-eyes rule: requester cannot approve or reject their own exception.',
    };
  }
  return { allowed: true, reason: null };
}

export function computeSeveritySlaDueClient(input: {
  severity: Severity;
  first_seen_at: string;
  status: FindingStatus;
  policy: TenantSlaPolicyUpdate;
  is_kev?: boolean;
  kev_due_date?: string | null;
}): string | null {
  if (CLOSED_REMEDIATION_STATUSES.has(input.status)) {
    return null;
  }
  const anchorMs = Date.parse(input.first_seen_at);
  if (!Number.isFinite(anchorMs)) {
    return null;
  }
  const daysBySeverity: Record<Severity, number> = {
    critical: input.policy.critical_days,
    high: input.policy.high_days,
    medium: input.policy.medium_days,
    low: input.policy.low_days,
    info: input.policy.info_days,
  };
  const days = daysBySeverity[input.severity];
  let dueMs = anchorMs + days * 86_400_000;

  if (input.is_kev && input.kev_due_date && input.policy.kev_sla_override) {
    const kevMs = Date.parse(`${input.kev_due_date}T23:59:59Z`);
    if (Number.isFinite(kevMs)) {
      dueMs = Math.min(dueMs, kevMs);
    }
  }
  return new Date(dueMs).toISOString();
}

export function evaluateSlaStateClient(input: {
  sla_due: string | null;
  status: FindingStatus;
  approaching_threshold_hours?: number;
  nowMs?: number;
}): { sla_status: SlaStatus; is_overdue: boolean; hours_remaining: number | null } {
  if (CLOSED_REMEDIATION_STATUSES.has(input.status)) {
    return { sla_status: 'closed', is_overdue: false, hours_remaining: null };
  }
  if (!input.sla_due) {
    return { sla_status: 'none', is_overdue: false, hours_remaining: null };
  }
  const dueMs = Date.parse(input.sla_due);
  if (!Number.isFinite(dueMs)) {
    return { sla_status: 'none', is_overdue: false, hours_remaining: null };
  }
  const nowMs = input.nowMs ?? Date.now();
  const hoursRemaining = Math.round(((dueMs - nowMs) / 3_600_000) * 100) / 100;
  if (dueMs <= nowMs) {
    return { sla_status: 'overdue', is_overdue: true, hours_remaining: hoursRemaining };
  }
  const threshold = Math.max(1, input.approaching_threshold_hours ?? 48);
  if (hoursRemaining <= threshold) {
    return { sla_status: 'approaching', is_overdue: false, hours_remaining: hoursRemaining };
  }
  return { sla_status: 'ok', is_overdue: false, hours_remaining: hoursRemaining };
}

export function filterFindingsClient(
  items: readonly FindingListItem[],
  criteria: FindingFilterCriteria,
): FindingListItem[] {
  const search = (criteria.search ?? '').trim().toLowerCase();
  const statusSet =
    criteria.statuses && criteria.statuses.length > 0 ? new Set(criteria.statuses) : null;
  const sevSet =
    criteria.severities && criteria.severities.length > 0 ? new Set(criteria.severities) : null;

  return items.filter((item) => {
    if (statusSet && !statusSet.has(item.status)) return false;
    if (sevSet && !sevSet.has(item.severity)) return false;
    if (criteria.assigned_to_user_id && item.assigned_to_user_id !== criteria.assigned_to_user_id) {
      return false;
    }
    if (
      criteria.assigned_to_group_id &&
      item.assigned_to_group_id !== criteria.assigned_to_group_id
    ) {
      return false;
    }
    if (criteria.unassigned_only && (item.assigned_to_user_id || item.assigned_to_group_id)) {
      return false;
    }
    if (criteria.overdue_only && !item.is_overdue) return false;
    if (criteria.is_kev === true && !item.is_kev) return false;
    if (criteria.is_kev === false && item.is_kev) return false;
    if (criteria.scanner && !item.scanner.toLowerCase().includes(criteria.scanner.toLowerCase())) {
      return false;
    }
    if (search) {
      const hay =
        `${item.title} ${item.cve_id ?? ''} ${item.external_id} ${item.asset_name} ${item.location ?? ''}`.toLowerCase();
      if (!hay.includes(search)) return false;
    }
    return true;
  });
}

export function validateSlackWebhookClient(rawUrl: string): string | null {
  const cleaned = rawUrl.trim();
  if (!cleaned) return 'Slack webhook URL cannot be empty.';
  let parsed: URL;
  try {
    parsed = new URL(cleaned);
  } catch {
    return 'Enter a valid https://hooks.slack.com/services/... URL.';
  }
  if (parsed.protocol !== 'https:') {
    return 'Slack webhook URL must use HTTPS.';
  }
  const host = parsed.hostname.toLowerCase();
  if (host !== 'hooks.slack.com' && host !== 'hooks.slack-gov.com') {
    return 'Only hooks.slack.com and hooks.slack-gov.com hosts are allowlisted.';
  }
  if (!parsed.pathname.startsWith('/services/') || parsed.pathname.length <= '/services/'.length) {
    return 'Slack webhook path must start with /services/.';
  }
  if (parsed.search || parsed.hash) {
    return 'Slack webhook URL must not include query parameters or fragments.';
  }
  return null;
}

export interface ClientVerificationPlan {
  method: VerificationMethod;
  status: VerificationStatus;
  agent_id: string | null;
  target_summary: string;
  requires_collector_job: boolean;
}

export function selectVerificationPlanClient(input: {
  asset_id: string;
  asset_name?: string;
  asset_ip?: string | null;
  asset_hostname?: string | null;
  agents: readonly Pick<AgentSummary, 'id' | 'asset_id' | 'status' | 'hostname'>[];
  has_approved_collector_scope?: boolean;
}): ClientVerificationPlan {
  const matchingAgents = input.agents.filter(
    (a) => a.asset_id === input.asset_id && (a.status === 'active' || a.status === 'offline'),
  );
  const preferredAgent =
    matchingAgents.find((a) => a.status === 'active') ?? matchingAgents[0] ?? null;
  if (preferredAgent) {
    return {
      method: 'agent_inventory',
      status: 'scheduled',
      agent_id: preferredAgent.id,
      target_summary: `agent:${preferredAgent.hostname}`,
      requires_collector_job: false,
    };
  }
  const target = input.asset_ip || input.asset_hostname || input.asset_name || input.asset_id;
  if (input.has_approved_collector_scope) {
    return {
      method: 'agentless_rescan',
      status: 'scheduled',
      agent_id: null,
      target_summary: target,
      requires_collector_job: true,
    };
  }
  return {
    method: 'next_scan',
    status: 'scheduled',
    agent_id: null,
    target_summary: target,
    requires_collector_job: false,
  };
}

export function computeReopenMetricsClient(
  findings: readonly Pick<FindingListItem, 'status' | 'reopened_count'>[],
  nowIso = new Date().toISOString(),
): ReopenRateResponse {
  let everResolvedCount = 0;
  let reopenedFindingsCount = 0;
  let totalReopenedEvents = 0;
  for (const f of findings) {
    const reopenedCount = f.reopened_count ?? 0;
    const isResolvedNow = f.status === 'fixed' || f.status === 'verified';
    if (isResolvedNow || reopenedCount > 0) {
      everResolvedCount += 1;
    }
    if (reopenedCount > 0) {
      reopenedFindingsCount += 1;
      totalReopenedEvents += reopenedCount;
    }
  }
  const reopenRatePct =
    everResolvedCount > 0
      ? Math.round((reopenedFindingsCount / everResolvedCount) * 10000) / 100
      : 0;
  return {
    ever_resolved_count: everResolvedCount,
    reopened_findings_count: reopenedFindingsCount,
    total_reopened_events: totalReopenedEvents,
    reopen_rate_pct: reopenRatePct,
    cache_hit: false,
    generated_at: nowIso,
  };
}

export function computeAgentCoverageClient(input: {
  assets: readonly Pick<AssetRecord, 'id' | 'deleted_at'>[];
  agents: readonly Pick<AgentSummary, 'id' | 'asset_id' | 'status'>[];
  nowIso?: string;
}): AgentCoverageResponse {
  const activeAssets = input.assets.filter((a) => !a.deleted_at);
  const assetIds = new Set(activeAssets.map((a) => a.id));
  const coveredAssetIds = new Set<string>();
  let activeAgents = 0;
  let offlineAgents = 0;
  for (const agent of input.agents) {
    if (!assetIds.has(agent.asset_id)) continue;
    if (agent.status === 'active') {
      activeAgents += 1;
      coveredAssetIds.add(agent.asset_id);
    } else if (agent.status === 'offline') {
      offlineAgents += 1;
      coveredAssetIds.add(agent.asset_id);
    }
  }
  const totalAssets = activeAssets.length;
  const assetsWithAgent = coveredAssetIds.size;
  const assetsWithoutAgent = Math.max(0, totalAssets - assetsWithAgent);
  const coveragePct =
    totalAssets > 0 ? Math.round((assetsWithAgent / totalAssets) * 10000) / 100 : 0;
  return {
    total_assets: totalAssets,
    assets_with_agent: assetsWithAgent,
    assets_without_agent: assetsWithoutAgent,
    active_agents: activeAgents,
    offline_agents: offlineAgents,
    coverage_pct: coveragePct,
    cache_hit: false,
    generated_at: input.nowIso ?? new Date().toISOString(),
  };
}


export function validateSlaPolicyUpdateClient(policy: TenantSlaPolicyUpdate): string | null {
  const fields: Array<[string, number]> = [
    ['Critical SLA days', policy.critical_days],
    ['High SLA days', policy.high_days],
    ['Medium SLA days', policy.medium_days],
    ['Low SLA days', policy.low_days],
    ['Info SLA days', policy.info_days],
    ['Approaching threshold hours', policy.approaching_threshold_hours],
  ];
  for (const [label, val] of fields) {
    if (!Number.isFinite(val) || val < 1) {
      return `${label} must be at least 1.`;
    }
  }
  return null;
}
