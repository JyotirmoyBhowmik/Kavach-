import { useCallback, useMemo, type Dispatch, type SetStateAction } from 'react';
import type { KavachApiClient } from '../api/client';
import {
  allowedTransitionsForRole,
  canAssignFindings,
  canRolePerformTransition,
  CLOSED_REMEDIATION_STATUSES,
  computeSeveritySlaDueClient,
  evaluateSlaStateClient,
  selectVerificationPlanClient,
} from '../lib/findingDomain';
import type {
  AgentSummary,
  AssetRecord,
  AuditLogEntry,
  DeduplicatedFindingRecord,
  DemoFindingWorkflowStateSeed,
  DemoVulnerabilitySeed,
  FindingActivity,
  FindingAttachment,
  FindingBulkActionInput,
  FindingBulkActionResponse,
  FindingComment,
  FindingDetail,
  FindingException,
  FindingListItem,
  FindingSavedFilter,
  FindingStatus,
  FindingVerification,
  TeamRecord,
  TenantRiskScoringConfig,
  TenantSlaPolicy,
  UserSummary,
} from '../types/api';
import {
  buildDemoFindingDetailRecord,
  computeDemoFindingsList,
  runDemoBulkFindingAction,
} from './findingDemoAdapter';
import { useFindingSlaAndFilters } from './useFindingSlaAndFilters';

export interface FindingWorkflowHookArgs {
  apiClient: KavachApiClient;
  apiBase: string;
  user: UserSummary | null;
  users: UserSummary[];
  teams: TeamRecord[];
  assets: AssetRecord[];
  deduplicatedFindings: DeduplicatedFindingRecord[];
  demoVulnerabilitySeeds: DemoVulnerabilitySeed[];
  riskScoringConfig: TenantRiskScoringConfig;
  slaPolicy: TenantSlaPolicy;
  liveFindingsList: FindingListItem[];
  liveFindingsMeta: {
    total: number;
    overdue_count: number;
    approaching_count: number;
    by_status: Record<string, number>;
  };
  demoWorkflowOverrides: Record<string, DemoFindingWorkflowStateSeed>;
  demoFindingComments: FindingComment[];
  demoFindingAttachments: FindingAttachment[];
  demoFindingExceptions: FindingException[];
  demoFindingActivities: FindingActivity[];
  demoFindingVerifications: FindingVerification[];
  agents: AgentSummary[];
  savedFilters: FindingSavedFilter[];
  setLiveFindingsList: Dispatch<SetStateAction<FindingListItem[]>>;
  setLiveFindingsMeta: Dispatch<
    SetStateAction<{
      total: number;
      overdue_count: number;
      approaching_count: number;
      by_status: Record<string, number>;
    }>
  >;
  setSlaPolicy: Dispatch<SetStateAction<TenantSlaPolicy>>;
  setDemoWorkflowOverrides: Dispatch<SetStateAction<Record<string, DemoFindingWorkflowStateSeed>>>;
  setDemoFindingActivities: Dispatch<SetStateAction<FindingActivity[]>>;
  setDemoFindingVerifications: Dispatch<SetStateAction<FindingVerification[]>>;
  setSavedFilters: Dispatch<SetStateAction<FindingSavedFilter[]>>;
  appendAudit: (entry: Omit<AuditLogEntry, 'id' | 'created_at' | 'request_id'>) => void;
}

export function useFindingWorkflowActions(args: FindingWorkflowHookArgs) {
  const {
    apiClient,
    apiBase,
    user,
    users,
    teams,
    assets,
    deduplicatedFindings,
    demoVulnerabilitySeeds,
    riskScoringConfig,
    slaPolicy,
    liveFindingsList,
    liveFindingsMeta,
    demoWorkflowOverrides,
    demoFindingComments,
    demoFindingAttachments,
    demoFindingExceptions,
    demoFindingActivities,
    demoFindingVerifications,
    agents,
    savedFilters,
    setLiveFindingsList,
    setLiveFindingsMeta,
    setSlaPolicy,
    setDemoWorkflowOverrides,
    setDemoFindingActivities,
    setDemoFindingVerifications,
    setSavedFilters,
    appendAudit,
  } = args;

  const isDemoMode = import.meta.env.VITE_DEMO_MODE === 'true';

  const { refreshFindings, updateSlaPolicy, createSavedFilter, deleteSavedFilter } =
    useFindingSlaAndFilters({
      apiClient,
      apiBase,
      isDemoMode,
      user,
      savedFilters,
      setLiveFindingsList,
      setLiveFindingsMeta,
      setSlaPolicy,
      setSavedFilters,
    });

  const demoFindingsComputed = useMemo(() => {
    if (!isDemoMode || !user) {
      return {
        items: [] as FindingListItem[],
        total: 0,
        overdue_count: 0,
        approaching_count: 0,
        by_status: {} as Record<string, number>,
      };
    }
    return computeDemoFindingsList({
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
      demoFindingVerifications,
    });
  }, [
    assets,
    deduplicatedFindings,
    demoFindingAttachments,
    demoFindingComments,
    demoFindingExceptions,
    demoFindingVerifications,
    demoVulnerabilitySeeds,
    demoWorkflowOverrides,
    isDemoMode,
    riskScoringConfig,
    slaPolicy,
    teams,
    user,
    users,
  ]);

  const findingsList = isDemoMode ? demoFindingsComputed.items : liveFindingsList;
  const findingsTotal = isDemoMode ? demoFindingsComputed.total : liveFindingsMeta.total;
  const findingsOverdueCount = isDemoMode
    ? demoFindingsComputed.overdue_count
    : liveFindingsMeta.overdue_count;
  const findingsApproachingCount = isDemoMode
    ? demoFindingsComputed.approaching_count
    : liveFindingsMeta.approaching_count;
  const findingsByStatus = isDemoMode ? demoFindingsComputed.by_status : liveFindingsMeta.by_status;

  const visibleSavedFilters = useMemo(() => {
    if (!user) return [];
    if (!isDemoMode) return savedFilters;
    return savedFilters.filter((f) => f.is_shared || f.owner_user_id === user.id);
  }, [isDemoMode, savedFilters, user]);

  const buildDemoFindingDetail = useCallback(
    (findingId: string): FindingDetail => {
      if (!user) throw new Error('Authentication required.');
      return buildDemoFindingDetailRecord({
        findingId,
        user,
        demoItems: demoFindingsComputed.items,
        demoVulnerabilitySeeds,
        deduplicatedFindings,
        demoFindingComments,
        demoFindingAttachments,
        demoFindingExceptions,
        demoFindingActivities,
        demoFindingVerifications,
      });
    },
    [
      deduplicatedFindings,
      demoFindingActivities,
      demoFindingAttachments,
      demoFindingComments,
      demoFindingExceptions,
      demoFindingVerifications,
      demoFindingsComputed.items,
      demoVulnerabilitySeeds,
      user,
    ],
  );

  const loadFindingDetail = useCallback(
    async (findingId: string): Promise<FindingDetail> => {
      if (!isDemoMode && apiBase) {
        return apiClient.requestJson<FindingDetail>(
          `/api/v1/findings/${encodeURIComponent(findingId)}`,
        );
      }
      return buildDemoFindingDetail(findingId);
    },
    [apiBase, apiClient, buildDemoFindingDetail, isDemoMode],
  );

  const transitionFinding = useCallback(
    async (
      findingId: string,
      status: FindingStatus,
      note?: string | null,
    ): Promise<FindingDetail> => {
      if (!user) throw new Error('Authentication required.');
      if (!isDemoMode && apiBase) {
        const res = await apiClient.requestJson<FindingDetail>(
          `/api/v1/findings/${encodeURIComponent(findingId)}/transition`,
          { method: 'POST', json: { status, note: note ?? null } },
        );
        await refreshFindings().catch(() => undefined);
        return res;
      }
      const item = demoFindingsComputed.items.find((f) => f.id === findingId);
      if (!item) throw new Error('Finding not found.');
      const check = canRolePerformTransition(user.role, item.status, status);
      if (!check.allowed) throw new Error(check.reason ?? 'Transition denied.');
      const now = new Date().toISOString();
      const prevStatus = item.status;
      const isReopening =
        status === 'reopened' || (CLOSED_REMEDIATION_STATUSES.has(prevStatus) && status === 'open');
      const asset = assets.find((a) => a.id === item.asset_id);
      const plan =
        status === 'fixed'
          ? selectVerificationPlanClient({
              asset_id: item.asset_id,
              asset_name: item.asset_name,
              asset_ip: asset?.ip ?? null,
              asset_hostname: asset?.hostname ?? null,
              agents,
            })
          : null;

      const nextVerificationStatus =
        status === 'fixed'
          ? 'scheduled'
          : status === 'verified'
            ? 'verified'
            : isReopening
              ? 'regressed'
              : (item.verification_status ?? 'none');

      const nextVerificationEvidence: Record<string, unknown> | null =
        status === 'fixed' && plan
          ? {
              trigger: 'status_fixed',
              verification_method: plan.method,
              target_summary: plan.target_summary,
              agent_id: plan.agent_id,
            }
          : status === 'verified'
            ? {
                evidence_cleared: true,
                verified_by: user.email,
                note: note ?? null,
              }
            : isReopening
              ? {
                  regression_detected: true,
                  previous_status: prevStatus,
                  note: note ?? null,
                }
              : (item.verification_evidence ?? null);

      const nextFixedAt = status === 'fixed' ? now : isReopening ? null : item.fixed_at;
      const nextVerifiedAt = status === 'verified' ? now : isReopening ? null : item.verified_at;
      const nextReopenedCount = isReopening ? item.reopened_count + 1 : item.reopened_count;
      const nextVerificationScheduledAt =
        status === 'fixed' ? now : (item.verification_scheduled_at ?? null);
      const nextVerificationCompletedAt =
        status === 'verified' || isReopening ? now : (item.verification_completed_at ?? null);

      setDemoWorkflowOverrides((prev) => ({
        ...prev,
        [findingId]: {
          finding_id: findingId,
          status,
          assigned_to_user_id: item.assigned_to_user_id,
          assigned_to_group_id: item.assigned_to_group_id,
          assigned_at: item.assigned_at,
          fixed_at: nextFixedAt,
          verified_at: nextVerifiedAt,
          reopened_count: nextReopenedCount,
          reopened_at: isReopening ? now : null,
          verification_status: nextVerificationStatus,
          verification_method:
            status === 'fixed' && plan ? plan.method : (item.verification_method ?? null),
          verification_scheduled_at: nextVerificationScheduledAt,
          verification_completed_at: nextVerificationCompletedAt,
          verification_scan_job_id: item.verification_scan_job_id ?? null,
          verification_evidence: nextVerificationEvidence,
        },
      }));

      let createdVerRecord: FindingVerification | null = null;
      if (status === 'fixed' && plan) {
        createdVerRecord = {
          id: `fv-${Date.now().toString(36)}`,
          tenant_id: user.organization_id,
          finding_id: findingId,
          asset_id: item.asset_id,
          method: plan.method,
          status: 'scheduled',
          target_summary: plan.target_summary,
          scan_job_id: null,
          agent_id: plan.agent_id,
          triggered_by_user_id: user.id,
          triggered_by_email: user.email,
          scheduled_at: now,
          completed_at: null,
          evidence: {
            trigger: 'status_fixed',
            awaiting_verification: true,
          },
          created_at: now,
          updated_at: now,
        };
        setDemoFindingVerifications((prev) => [createdVerRecord as FindingVerification, ...prev]);
      } else if (status === 'verified' || isReopening) {
        setDemoFindingVerifications((prev) =>
          prev.map((v) =>
            v.finding_id === findingId && (v.status === 'scheduled' || v.status === 'verifying')
              ? {
                  ...v,
                  status: status === 'verified' ? 'verified' : 'regressed',
                  completed_at: now,
                  updated_at: now,
                  evidence: nextVerificationEvidence ?? v.evidence,
                }
              : v,
          ),
        );
      }

      const eventType =
        status === 'fixed'
          ? 'verification_scheduled'
          : isReopening
            ? 'regression_reopened'
            : 'status_changed';
      const summary =
        status === 'fixed' && plan
          ? `Marked fixed and scheduled ${plan.method} verification (${plan.target_summary})`
          : note?.trim()
            ? `Changed status ${prevStatus} -> ${status}: ${note.trim()}`
            : `Changed status ${prevStatus} -> ${status}`;

      const act: FindingActivity = {
        id: `act-${Date.now().toString(36)}`,
        tenant_id: user.organization_id,
        finding_id: findingId,
        actor_user_id: user.id,
        actor_email: user.email,
        event_type: eventType,
        from_status: prevStatus,
        to_status: status,
        summary,
        details: {
          note: note ?? null,
          evidence: nextVerificationEvidence ?? { from_status: prevStatus, to_status: status },
        },
        created_at: now,
      };
      setDemoFindingActivities((prev) => [act, ...prev]);
      appendAudit({
        organization_id: user.organization_id,
        actor_user_id: user.id,
        actor_email: user.email,
        action:
          status === 'fixed'
            ? 'finding.verification_scheduled'
            : isReopening
              ? 'finding.reopened'
              : 'finding.status_changed',
        target_type: 'finding',
        target_id: findingId,
        ip_address: '127.0.0.1',
        outcome: 'success',
        details: {
          from_status: prevStatus,
          to_status: status,
          evidence: nextVerificationEvidence,
        },
      });
      const detail = buildDemoFindingDetail(findingId);
      const nextSlaDue = computeSeveritySlaDueClient({
        severity: detail.severity,
        first_seen_at: isReopening ? now : detail.first_seen_at,
        status,
        policy: slaPolicy,
        is_kev: detail.is_kev,
        kev_due_date: detail.kev_due_date,
      });
      const nextSlaEval = evaluateSlaStateClient({
        sla_due: nextSlaDue,
        status,
        approaching_threshold_hours: slaPolicy.approaching_threshold_hours,
      });
      const nextVerifications: FindingVerification[] = createdVerRecord
        ? [createdVerRecord, ...(detail.verifications ?? [])]
        : status === 'verified' || isReopening
          ? (detail.verifications ?? []).map(
              (v): FindingVerification =>
                v.status === 'scheduled' || v.status === 'verifying'
                  ? {
                      ...v,
                      status: status === 'verified' ? 'verified' : 'regressed',
                      completed_at: now,
                      updated_at: now,
                      evidence: nextVerificationEvidence ?? v.evidence,
                    }
                  : v,
            )
          : (detail.verifications ?? []);
      return {
        ...detail,
        status,
        fixed_at: nextFixedAt,
        verified_at: nextVerifiedAt,
        reopened_count: nextReopenedCount,
        sla_due: nextSlaDue,
        sla_status: nextSlaEval.sla_status,
        is_overdue: nextSlaEval.is_overdue,
        hours_remaining: nextSlaEval.hours_remaining,
        verification_status: nextVerificationStatus,
        verification_method:
          status === 'fixed' && plan ? plan.method : (detail.verification_method ?? null),
        verification_scheduled_at: nextVerificationScheduledAt,
        verification_completed_at: nextVerificationCompletedAt,
        verification_evidence: nextVerificationEvidence,
        verifications: nextVerifications,
        allowed_transitions: allowedTransitionsForRole(user.role, status),
        activities: [act, ...detail.activities],
        updated_at: now,
      };
    },
    [
      agents,
      apiBase,
      apiClient,
      appendAudit,
      assets,
      buildDemoFindingDetail,
      demoFindingsComputed.items,
      isDemoMode,
      refreshFindings,
      setDemoFindingActivities,
      setDemoFindingVerifications,
      setDemoWorkflowOverrides,
      slaPolicy,
      user,
    ],
  );

  const triggerFindingVerification = useCallback(
    async (findingId: string): Promise<FindingDetail> => {
      if (!user) throw new Error('Authentication required.');
      if (!isDemoMode && apiBase) {
        const res = await apiClient.requestJson<FindingDetail>(
          `/api/v1/findings/${encodeURIComponent(findingId)}/verify-check`,
          { method: 'POST' },
        );
        await refreshFindings().catch(() => undefined);
        return res;
      }
      const item = demoFindingsComputed.items.find((f) => f.id === findingId);
      if (!item) throw new Error('Finding not found.');
      if (item.status !== 'fixed') {
        throw new Error('Targeted verification checks can only be scheduled for fixed findings.');
      }
      const now = new Date().toISOString();
      const asset = assets.find((a) => a.id === item.asset_id);
      const plan = selectVerificationPlanClient({
        asset_id: item.asset_id,
        asset_name: item.asset_name,
        asset_ip: asset?.ip ?? null,
        asset_hostname: asset?.hostname ?? null,
        agents,
      });
      const verRecord: FindingVerification = {
        id: `fv-${Date.now().toString(36)}`,
        tenant_id: user.organization_id,
        finding_id: findingId,
        asset_id: item.asset_id,
        method: plan.method,
        status: 'scheduled',
        target_summary: plan.target_summary,
        scan_job_id: null,
        agent_id: plan.agent_id,
        triggered_by_user_id: user.id,
        triggered_by_email: user.email,
        scheduled_at: now,
        completed_at: null,
        evidence: { trigger: 'manual_verify_check', target_summary: plan.target_summary },
        created_at: now,
        updated_at: now,
      };
      setDemoFindingVerifications((prev) => [verRecord, ...prev]);
      setDemoWorkflowOverrides((prev) => ({
        ...prev,
        [findingId]: {
          finding_id: findingId,
          status: item.status,
          assigned_to_user_id: item.assigned_to_user_id,
          assigned_to_group_id: item.assigned_to_group_id,
          assigned_at: item.assigned_at,
          fixed_at: item.fixed_at,
          verified_at: item.verified_at,
          reopened_count: item.reopened_count,
          verification_status: 'scheduled',
          verification_method: plan.method,
          verification_scheduled_at: now,
          verification_completed_at: null,
          verification_scan_job_id: null,
          verification_evidence: verRecord.evidence,
        },
      }));
      const act: FindingActivity = {
        id: `act-${Date.now().toString(36)}`,
        tenant_id: user.organization_id,
        finding_id: findingId,
        actor_user_id: user.id,
        actor_email: user.email,
        event_type: 'verification_scheduled',
        from_status: item.status,
        to_status: item.status,
        summary: `Scheduled ${plan.method} verification check (${plan.target_summary})`,
        details: { evidence: verRecord.evidence },
        created_at: now,
      };
      setDemoFindingActivities((prev) => [act, ...prev]);
      appendAudit({
        organization_id: user.organization_id,
        actor_user_id: user.id,
        actor_email: user.email,
        action: 'finding.verification_scheduled',
        target_type: 'finding',
        target_id: findingId,
        ip_address: '127.0.0.1',
        outcome: 'success',
        details: { method: plan.method, target_summary: plan.target_summary },
      });
      const detail = buildDemoFindingDetail(findingId);
      return {
        ...detail,
        verification_status: 'scheduled',
        verification_method: plan.method,
        verification_scheduled_at: now,
        verification_evidence: verRecord.evidence,
        verifications: [verRecord, ...(detail.verifications ?? [])],
        activities: [act, ...detail.activities],
      };
    },
    [
      agents,
      apiBase,
      apiClient,
      appendAudit,
      assets,
      buildDemoFindingDetail,
      demoFindingsComputed.items,
      isDemoMode,
      refreshFindings,
      setDemoFindingActivities,
      setDemoFindingVerifications,
      setDemoWorkflowOverrides,
      user,
    ],
  );

  const simulateFindingVerificationOutcome = useCallback(
    (findingId: string, outcome: 'verified' | 'regressed'): Promise<FindingDetail> =>
      Promise.resolve().then(() => {
        if (!user) throw new Error('Authentication required.');
        if (!isDemoMode) {
          throw new Error('Verification simulation is only available in interactive demo mode.');
        }
        const item = demoFindingsComputed.items.find((f) => f.id === findingId);
        if (!item) throw new Error('Finding not found.');
        if (outcome === 'verified' && item.status !== 'fixed') {
          throw new Error('Clean verification requires the finding to be in Fixed status.');
        }
        if (outcome === 'regressed' && item.status !== 'fixed' && item.status !== 'verified') {
          throw new Error('Regression simulation applies to Fixed or Verified findings.');
        }
        const now = new Date().toISOString();
        const method = item.verification_method ?? 'agent_inventory';
        const nextStatus: FindingStatus = outcome === 'verified' ? 'verified' : 'reopened';
        const nextEvidence: Record<string, unknown> =
          outcome === 'verified'
            ? {
                evidence_cleared: true,
                verification_method: method,
                asset_name: item.asset_name,
                verified_automatically: true,
              }
            : {
                regression_detected: true,
                previous_status: item.status,
                verification_method: method,
                asset_name: item.asset_name,
                sla_clock_recomputed: true,
              };

        const nextReopenedCount =
          outcome === 'regressed' ? item.reopened_count + 1 : item.reopened_count;
        const nextVerifiedAt = outcome === 'verified' ? now : null;
        const nextScheduledAt = item.verification_scheduled_at ?? now;

        setDemoWorkflowOverrides((prev) => ({
          ...prev,
          [findingId]: {
            finding_id: findingId,
            status: nextStatus,
            assigned_to_user_id: item.assigned_to_user_id,
            assigned_to_group_id: item.assigned_to_group_id,
            assigned_at: item.assigned_at,
            fixed_at: outcome === 'regressed' ? null : item.fixed_at,
            verified_at: nextVerifiedAt,
            reopened_count: nextReopenedCount,
            reopened_at: outcome === 'regressed' ? now : null,
            verification_status: outcome === 'verified' ? 'verified' : 'regressed',
            verification_method: method,
            verification_scheduled_at: nextScheduledAt,
            verification_completed_at: now,
            verification_scan_job_id: item.verification_scan_job_id ?? null,
            verification_evidence: nextEvidence,
          },
        }));

        const fallbackVer: FindingVerification = {
          id: `fv-${Date.now().toString(36)}`,
          tenant_id: user.organization_id,
          finding_id: findingId,
          asset_id: item.asset_id,
          method,
          status: outcome,
          target_summary: item.asset_name,
          scan_job_id: null,
          agent_id: null,
          triggered_by_user_id: user.id,
          triggered_by_email: 'system@kavach.local',
          scheduled_at: nextScheduledAt,
          completed_at: now,
          evidence: nextEvidence,
          created_at: now,
          updated_at: now,
        };

        setDemoFindingVerifications((prev) => {
          const hasOpen = prev.some(
            (v) =>
              v.finding_id === findingId && (v.status === 'scheduled' || v.status === 'verifying'),
          );
          if (hasOpen) {
            return prev.map((v) =>
              v.finding_id === findingId && (v.status === 'scheduled' || v.status === 'verifying')
                ? {
                    ...v,
                    status: outcome,
                    completed_at: now,
                    updated_at: now,
                    evidence: nextEvidence,
                  }
                : v,
            );
          }
          return [fallbackVer, ...prev];
        });

        const act: FindingActivity = {
          id: `act-${Date.now().toString(36)}`,
          tenant_id: user.organization_id,
          finding_id: findingId,
          actor_user_id: null,
          actor_email: 'system@kavach.local',
          event_type: outcome === 'verified' ? 'verification_passed' : 'regression_reopened',
          from_status: item.status,
          to_status: nextStatus,
          summary:
            outcome === 'verified'
              ? `Auto-verified (${method}): vulnerability evidence disappeared on ${item.asset_name}`
              : `Regression detected (${method}): automatically reopened from ${item.status} on ${item.asset_name}`,
          details: { evidence: nextEvidence },
          created_at: now,
        };
        setDemoFindingActivities((prev) => [act, ...prev]);
        appendAudit({
          organization_id: user.organization_id,
          actor_user_id: user.id,
          actor_email: user.email,
          action: outcome === 'verified' ? 'finding.auto_verified' : 'finding.regression_reopened',
          target_type: 'finding',
          target_id: findingId,
          ip_address: '127.0.0.1',
          outcome: 'success',
          details: nextEvidence,
        });

        const detail = buildDemoFindingDetail(findingId);
        const nextSlaDue = computeSeveritySlaDueClient({
          severity: detail.severity,
          first_seen_at: outcome === 'regressed' ? now : detail.first_seen_at,
          status: nextStatus,
          policy: slaPolicy,
          is_kev: detail.is_kev,
          kev_due_date: detail.kev_due_date,
        });
        const nextSlaEval = evaluateSlaStateClient({
          sla_due: nextSlaDue,
          status: nextStatus,
          approaching_threshold_hours: slaPolicy.approaching_threshold_hours,
        });
        const existingVerifications = detail.verifications ?? [];
        const hadOpenVer = existingVerifications.some(
          (v) => v.status === 'scheduled' || v.status === 'verifying',
        );
        const nextVerifications = hadOpenVer
          ? existingVerifications.map((v) =>
              v.status === 'scheduled' || v.status === 'verifying'
                ? {
                    ...v,
                    status: outcome,
                    completed_at: now,
                    updated_at: now,
                    evidence: nextEvidence,
                  }
                : v,
            )
          : [fallbackVer, ...existingVerifications];
        return {
          ...detail,
          status: nextStatus,
          fixed_at: outcome === 'regressed' ? null : detail.fixed_at,
          verified_at: nextVerifiedAt,
          reopened_count: nextReopenedCount,
          sla_due: nextSlaDue,
          sla_status: nextSlaEval.sla_status,
          is_overdue: nextSlaEval.is_overdue,
          hours_remaining: nextSlaEval.hours_remaining,
          verification_status: outcome === 'verified' ? 'verified' : 'regressed',
          verification_method: method,
          verification_scheduled_at: nextScheduledAt,
          verification_completed_at: now,
          verification_evidence: nextEvidence,
          verifications: nextVerifications,
          allowed_transitions: allowedTransitionsForRole(user.role, nextStatus),
          activities: [act, ...detail.activities],
          updated_at: now,
        };
      }),
    [
      appendAudit,
      buildDemoFindingDetail,
      demoFindingsComputed.items,
      isDemoMode,
      setDemoFindingActivities,
      setDemoFindingVerifications,
      setDemoWorkflowOverrides,
      slaPolicy,
      user,
    ],
  );

  const assignFinding = useCallback(
    async (
      findingId: string,
      payload: {
        assigned_to_user_id?: string | null;
        assigned_to_group_id?: string | null;
        note?: string | null;
      },
    ): Promise<FindingDetail> => {
      if (!user) throw new Error('Authentication required.');
      if (!isDemoMode && apiBase) {
        const res = await apiClient.requestJson<FindingDetail>(
          `/api/v1/findings/${encodeURIComponent(findingId)}/assign`,
          { method: 'POST', json: payload },
        );
        await refreshFindings().catch(() => undefined);
        return res;
      }
      if (!canAssignFindings(user.role))
        throw new Error(`Role '${user.role}' cannot assign findings.`);
      const item = demoFindingsComputed.items.find((f) => f.id === findingId);
      if (!item) throw new Error('Finding not found.');
      const now = new Date().toISOString();
      const targetUserId = payload.assigned_to_user_id ?? null;
      const targetGroupId = payload.assigned_to_group_id ?? null;
      const hasAssignee = Boolean(targetUserId || targetGroupId);
      const nextStatus: FindingStatus =
        hasAssignee && item.status === 'open'
          ? 'assigned'
          : !hasAssignee && item.status === 'assigned'
            ? 'open'
            : item.status;
      setDemoWorkflowOverrides((prev) => ({
        ...prev,
        [findingId]: {
          finding_id: findingId,
          status: nextStatus,
          assigned_to_user_id: targetUserId,
          assigned_to_group_id: targetGroupId,
          assigned_at: hasAssignee ? now : null,
          fixed_at: item.fixed_at,
          verified_at: item.verified_at,
          reopened_count: item.reopened_count,
        },
      }));
      return {
        ...buildDemoFindingDetail(findingId),
        status: nextStatus,
        assigned_to_user_id: targetUserId,
        assigned_to_group_id: targetGroupId,
      };
    },
    [
      apiBase,
      apiClient,
      buildDemoFindingDetail,
      demoFindingsComputed.items,
      isDemoMode,
      refreshFindings,
      setDemoWorkflowOverrides,
      user,
    ],
  );

  const bulkFindingAction = useCallback(
    async (payload: FindingBulkActionInput): Promise<FindingBulkActionResponse> => {
      if (!user) throw new Error('Authentication required.');
      if (!isDemoMode && apiBase) {
        const res = await apiClient.requestJson<FindingBulkActionResponse>(
          '/api/v1/findings/bulk',
          { method: 'POST', json: payload },
        );
        await refreshFindings().catch(() => undefined);
        return res;
      }
      return runDemoBulkFindingAction({ payload, transitionFinding, assignFinding });
    },
    [apiBase, apiClient, assignFinding, isDemoMode, refreshFindings, transitionFinding, user],
  );

  return {
    demoFindingsComputed,
    findingsList,
    findingsTotal,
    findingsOverdueCount,
    findingsApproachingCount,
    findingsByStatus,
    visibleSavedFilters,
    refreshFindings,
    loadFindingDetail,
    transitionFinding,
    triggerFindingVerification,
    simulateFindingVerificationOutcome,
    assignFinding,
    bulkFindingAction,
    updateSlaPolicy,
    createSavedFilter,
    deleteSavedFilter,
  };
}
