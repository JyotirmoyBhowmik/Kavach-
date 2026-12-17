import { useCallback, useMemo, type Dispatch, type SetStateAction } from 'react';
import type { KavachApiClient } from '../api/client';
import {
  allowedTransitionsForRole,
  canAssignFindings,
  canRolePerformTransition,
  CLOSED_REMEDIATION_STATUSES,
} from '../lib/findingDomain';
import type {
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
    savedFilters,
    setLiveFindingsList,
    setLiveFindingsMeta,
    setSlaPolicy,
    setDemoWorkflowOverrides,
    setDemoFindingActivities,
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
    });
  }, [
    assets,
    deduplicatedFindings,
    demoFindingAttachments,
    demoFindingComments,
    demoFindingExceptions,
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
      });
    },
    [
      deduplicatedFindings,
      demoFindingActivities,
      demoFindingAttachments,
      demoFindingComments,
      demoFindingExceptions,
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
      setDemoWorkflowOverrides((prev) => ({
        ...prev,
        [findingId]: {
          finding_id: findingId,
          status,
          assigned_to_user_id: item.assigned_to_user_id,
          assigned_to_group_id: item.assigned_to_group_id,
          assigned_at: item.assigned_at,
          fixed_at: status === 'fixed' ? now : item.fixed_at,
          verified_at: status === 'verified' ? now : item.verified_at,
          reopened_count:
            status === 'reopened' ||
            (CLOSED_REMEDIATION_STATUSES.has(prevStatus) && status === 'open')
              ? item.reopened_count + 1
              : item.reopened_count,
        },
      }));
      const act: FindingActivity = {
        id: `act-${Date.now().toString(36)}`,
        tenant_id: user.organization_id,
        finding_id: findingId,
        actor_user_id: user.id,
        actor_email: user.email,
        event_type: 'status_changed',
        from_status: prevStatus,
        to_status: status,
        summary: note?.trim()
          ? `Changed status ${prevStatus} -> ${status}: ${note.trim()}`
          : `Changed status ${prevStatus} -> ${status}`,
        details: { note: note ?? null },
        created_at: now,
      };
      setDemoFindingActivities((prev) => [act, ...prev]);
      appendAudit({
        organization_id: user.organization_id,
        actor_user_id: user.id,
        actor_email: user.email,
        action: 'finding.status_changed',
        target_type: 'finding',
        target_id: findingId,
        ip_address: '127.0.0.1',
        outcome: 'success',
        details: { from_status: prevStatus, to_status: status },
      });
      const detail = buildDemoFindingDetail(findingId);
      return {
        ...detail,
        status,
        allowed_transitions: allowedTransitionsForRole(user.role, status),
        activities: [act, ...detail.activities],
      };
    },
    [
      apiBase,
      apiClient,
      appendAudit,
      buildDemoFindingDetail,
      demoFindingsComputed.items,
      isDemoMode,
      refreshFindings,
      setDemoFindingActivities,
      setDemoWorkflowOverrides,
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
    assignFinding,
    bulkFindingAction,
    updateSlaPolicy,
    createSavedFilter,
    deleteSavedFilter,
  };
}
