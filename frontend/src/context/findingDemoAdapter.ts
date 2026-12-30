import {
  allowedTransitionsForRole,
  canAssignFindings,
  canCommentOrAttach,
  canDecideException,
  canRequestException,
  computeSeveritySlaDueClient,
  evaluateSlaStateClient,
} from '../lib/findingDomain';
import { computeRiskScoreClient } from '../lib/riskScoringDomain';
import type {
  AssetRecord,
  DeduplicatedFindingRecord,
  DemoFindingWorkflowStateSeed,
  DemoVulnerabilitySeed,
  FindingActivity,
  FindingAttachment,
  FindingBulkActionInput,
  FindingBulkActionItemResult,
  FindingBulkActionResponse,
  FindingComment,
  FindingDetail,
  FindingException,
  FindingListItem,
  FindingStatus,
  FindingVerification,
  TeamRecord,
  TenantRiskScoringConfig,
  TenantSlaPolicy,
  UserSummary,
} from '../types/api';

export interface DemoFindingsComputationArgs {
  user: UserSummary;
  assets: AssetRecord[];
  users: UserSummary[];
  teams: TeamRecord[];
  deduplicatedFindings: DeduplicatedFindingRecord[];
  demoVulnerabilitySeeds: DemoVulnerabilitySeed[];
  demoWorkflowOverrides: Record<string, DemoFindingWorkflowStateSeed>;
  riskScoringConfig: TenantRiskScoringConfig;
  slaPolicy: TenantSlaPolicy;
  demoFindingComments: FindingComment[];
  demoFindingAttachments: FindingAttachment[];
  demoFindingExceptions: FindingException[];
  demoFindingVerifications?: FindingVerification[];
}

export function computeDemoFindingsList(args: DemoFindingsComputationArgs): {
  items: FindingListItem[];
  total: number;
  overdue_count: number;
  approaching_count: number;
  by_status: Record<string, number>;
} {
  const {
    user,
    assets,
    users,
    teams,
    deduplicatedFindings,
    demoVulnerabilitySeeds,
    demoWorkflowOverrides,
    riskScoringConfig,
    slaPolicy,
    demoFindingComments,
    demoFindingAttachments,
    demoFindingExceptions,
  } = args;

  const assetsById = new Map(assets.map((a) => [a.id, a]));
  const usersById = new Map(users.map((u) => [u.id, u]));
  const teamsById = new Map(teams.map((t) => [t.id, t]));
  const dedupById = new Map(deduplicatedFindings.map((d) => [d.id, d]));
  const canSeeAll = user.role === 'admin' || user.role === 'auditor';
  const userTeams = new Set(user.team_ids);

  const items: FindingListItem[] = [];
  const byStatus: Record<string, number> = {};
  let overdueCount = 0;
  let approachingCount = 0;

  for (const seed of demoVulnerabilitySeeds) {
    for (const f of seed.findings) {
      const asset = assetsById.get(f.asset_id);
      if (!asset || asset.deleted_at) continue;
      if (!canSeeAll && !userTeams.has(asset.owner_team_id)) continue;

      const override = demoWorkflowOverrides[f.finding_id];
      const status: FindingStatus = override?.status ?? f.status;
      const assignedUserId = override?.assigned_to_user_id ?? null;
      const assignedGroupId = override?.assigned_to_group_id ?? null;

      const breakdown = computeRiskScoreClient(
        {
          cvss_score: seed.cvss_score,
          epss_score: seed.epss_score,
          epss_percentile: seed.epss_percentile,
          is_kev: seed.is_kev,
          kev_due_date: seed.kev_due_date,
          vendor_scores: f.vendor_scores,
          asset_criticality: asset.criticality,
          internet_exposed: asset.internet_exposed,
        },
        riskScoringConfig,
      );
      const slaAnchor =
        status === 'reopened' && override?.reopened_at ? override.reopened_at : f.first_seen_at;
      const slaDue = computeSeveritySlaDueClient({
        severity: f.severity,
        first_seen_at: slaAnchor,
        status,
        policy: slaPolicy,
        is_kev: seed.is_kev,
        kev_due_date: seed.kev_due_date,
      });
      const slaEval = evaluateSlaStateClient({
        sla_due: slaDue,
        status,
        approaching_threshold_hours: slaPolicy.approaching_threshold_hours,
      });
      if (slaEval.sla_status === 'overdue') overdueCount += 1;
      if (slaEval.sla_status === 'approaching') approachingCount += 1;
      byStatus[status] = (byStatus[status] ?? 0) + 1;

      const dedup = dedupById.get(f.finding_id);
      items.push({
        id: f.finding_id,
        tenant_id: user.organization_id,
        asset_id: asset.id,
        asset_name: asset.name,
        asset_environment: asset.environment,
        asset_criticality: asset.criticality,
        internet_exposed: asset.internet_exposed,
        owner_group_id: asset.owner_team_id,
        vulnerability_id: seed.id,
        external_id: seed.external_id,
        cve_id: seed.cve_id,
        title: seed.title,
        severity: f.severity,
        status,
        scanner: f.seen_sources[0] ?? 'tenable',
        seen_sources: dedup?.seen_sources ?? f.seen_sources,
        seen_by_label: dedup?.seen_by_label ?? f.seen_by_label,
        has_source_conflict: dedup?.has_source_conflict ?? f.has_source_conflict,
        conflict_summary: dedup?.conflict_summary ?? f.conflict_summary,
        risk_score: breakdown.score,
        risk_tier: breakdown.tier,
        sla_due: slaDue,
        sla_status: slaEval.sla_status,
        is_overdue: slaEval.is_overdue,
        hours_remaining: slaEval.hours_remaining,
        assigned_to_user_id: assignedUserId,
        assigned_to_email: assignedUserId ? (usersById.get(assignedUserId)?.email ?? null) : null,
        assigned_to_group_id: assignedGroupId,
        assigned_to_group_name: assignedGroupId
          ? (teamsById.get(assignedGroupId)?.name ?? null)
          : null,
        assigned_at: override?.assigned_at ?? null,
        fixed_at: override?.fixed_at ?? null,
        verified_at: override?.verified_at ?? null,
        first_seen_at: f.first_seen_at,
        last_seen_at: f.last_seen_at,
        reopened_count: override?.reopened_count ?? 0,
        verification_status:
          override?.verification_status ?? (status === 'verified' ? 'verified' : 'none'),
        verification_method: override?.verification_method ?? null,
        verification_scheduled_at: override?.verification_scheduled_at ?? null,
        verification_completed_at: override?.verification_completed_at ?? null,
        verification_scan_job_id: override?.verification_scan_job_id ?? null,
        verification_evidence: override?.verification_evidence ?? null,
        port: null,
        protocol: null,
        location: asset.hostname ?? asset.ip,
        is_kev: seed.is_kev,
        epss_score: seed.epss_score,
        cvss_score: seed.cvss_score,
        match_confidence: null,
        vex_suppression_id: null,
        comments_count: demoFindingComments.filter((c) => c.finding_id === f.finding_id).length,
        attachments_count: demoFindingAttachments.filter((a) => a.finding_id === f.finding_id)
          .length,
        pending_exceptions_count: demoFindingExceptions.filter(
          (e) => e.finding_id === f.finding_id && e.status === 'pending',
        ).length,
        allowed_transitions: allowedTransitionsForRole(user.role, status),
        created_at: f.first_seen_at,
        updated_at:
          override?.verified_at ?? override?.fixed_at ?? override?.assigned_at ?? f.last_seen_at,
      });
    }
  }
  items.sort((a, b) => Number(b.is_overdue) - Number(a.is_overdue) || b.risk_score - a.risk_score);
  return {
    items,
    total: items.length,
    overdue_count: overdueCount,
    approaching_count: approachingCount,
    by_status: byStatus,
  };
}

export function buildDemoFindingDetailRecord(args: {
  findingId: string;
  user: UserSummary;
  demoItems: FindingListItem[];
  demoVulnerabilitySeeds: DemoVulnerabilitySeed[];
  deduplicatedFindings: DeduplicatedFindingRecord[];
  demoFindingComments: FindingComment[];
  demoFindingAttachments: FindingAttachment[];
  demoFindingExceptions: FindingException[];
  demoFindingActivities: FindingActivity[];
  demoFindingVerifications?: FindingVerification[];
}): FindingDetail {
  const {
    findingId,
    user,
    demoItems,
    demoVulnerabilitySeeds,
    deduplicatedFindings,
    demoFindingComments,
    demoFindingAttachments,
    demoFindingExceptions,
    demoFindingActivities,
    demoFindingVerifications = [],
  } = args;

  const base = demoItems.find((f) => f.id === findingId);
  if (!base) throw new Error('Finding not found or outside your team scope.');
  const seed = demoVulnerabilitySeeds.find((s) => s.id === base.vulnerability_id);
  const dedup = deduplicatedFindings.find((d) => d.id === findingId);
  return {
    ...base,
    vulnerability_description: seed?.description ?? null,
    cvss_vector: seed?.cvss_vector ?? null,
    cwe: seed?.cwe ?? null,
    references: seed?.references ?? [],
    kev_due_date: seed?.kev_due_date ?? null,
    evidence: seed?.remediation ?? null,
    match_explanation: null,
    match_evidence: null,
    risk_breakdown: null,
    sources: (dedup?.sources ?? []).map((src) => ({
      id: src.id,
      source: src.source,
      source_finding_id: src.source_finding_id,
      state: src.state,
      severity: src.source_severity,
      scanner_status: null,
      source_score: src.source_score,
      first_seen_at: src.first_seen,
      last_seen_at: src.last_seen,
      verified_fix_at: src.verified_fix_at,
    })),
    comments: demoFindingComments.filter((c) => c.finding_id === findingId),
    attachments: demoFindingAttachments.filter((a) => a.finding_id === findingId),
    exceptions: demoFindingExceptions.filter((e) => e.finding_id === findingId),
    activities: [...demoFindingActivities]
      .filter((a) => a.finding_id === findingId)
      .sort((a, b) => b.created_at.localeCompare(a.created_at)),
    verifications: [...demoFindingVerifications]
      .filter((v) => v.finding_id === findingId)
      .sort((a, b) => b.scheduled_at.localeCompare(a.scheduled_at)),
    can_comment: canCommentOrAttach(user.role),
    can_assign: canAssignFindings(user.role),
    can_request_exception: canRequestException(user.role),
    can_decide_exception:
      canDecideException(user.role, user.id, '__other__').allowed ||
      user.role === 'admin' ||
      user.role === 'analyst',
  };
}

export async function runDemoBulkFindingAction(args: {
  payload: FindingBulkActionInput;
  transitionFinding: (
    findingId: string,
    status: FindingStatus,
    note?: string | null,
  ) => Promise<FindingDetail>;
  assignFinding: (
    findingId: string,
    payload: {
      assigned_to_user_id?: string | null;
      assigned_to_group_id?: string | null;
      note?: string | null;
    },
  ) => Promise<FindingDetail>;
}): Promise<FindingBulkActionResponse> {
  const { payload, transitionFinding, assignFinding } = args;
  const results: FindingBulkActionItemResult[] = [];
  for (const fid of payload.finding_ids) {
    try {
      const detail =
        payload.action === 'transition' && payload.status
          ? await transitionFinding(fid, payload.status, payload.note)
          : await assignFinding(fid, {
              assigned_to_user_id: payload.assigned_to_user_id,
              assigned_to_group_id: payload.assigned_to_group_id,
              note: payload.note,
            });
      results.push({ finding_id: fid, success: true, status: detail.status, error: null });
    } catch (err) {
      results.push({
        finding_id: fid,
        success: false,
        status: null,
        error: err instanceof Error ? err.message : 'Action failed.',
      });
    }
  }
  const succeeded = results.filter((r) => r.success).length;
  return {
    action: payload.action,
    requested_count: payload.finding_ids.length,
    succeeded_count: succeeded,
    failed_count: results.length - succeeded,
    results,
  };
}
