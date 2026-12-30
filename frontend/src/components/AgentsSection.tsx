import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { AlertTriangle, Download, KeyRound, RefreshCw, ShieldAlert } from 'lucide-react';
import {
  getAgentOperationsCoverageApi,
  listAgentSchedulesApi,
  triggerAgentScanNowApi,
  updateAgentScheduleApi,
} from '../api/agentOperationsApi';
import {
  bulkAgentActionApi,
  createEnrollmentTokenApi,
  decommissionAgentApi,
  deleteEnrollmentTokenApi,
  listAgentOfflineAlertsApi,
  listAgentsApi,
  listEnrollmentTokensApi,
  revokeAgentApi,
  revokeEnrollmentTokenApi,
  updateAgentApi,
  updateEnrollmentTokenApi,
} from '../api/agentsApi';
import { useAuth } from '../context/AuthContext';
import {
  formatAgentLastSeen,
  resolveAgentApiOrigin,
  summarizeAgentCounts,
} from '../lib/agentDomain';
import {
  computeAgentOperationsCoverageClient,
  DEFAULT_GROUP_SCHEDULE_UPDATE,
} from '../lib/agentOperations';
import { extractApiErrorMessage } from '../lib/kavachDomain';
import type {
  AgentGroupSchedule,
  AgentGroupScheduleUpdate,
  AgentOperationsCoverageResponse,
  AgentScanNowResponse,
  BulkOfflineAlertItem,
} from '../types/agentOperations';
import type {
  AgentBulkActionType,
  AgentOfflineAlert,
  AgentStatus,
  AgentSummary,
  AgentUpdateInput,
  EnrollmentToken,
  EnrollmentTokenCreateRequest,
  EnrollmentTokenCreateResponse,
  EnrollmentTokenUpdateInput,
} from '../types/api';
import { AgentCoveragePanel } from './AgentCoveragePanel';
import { AgentDownloadPanel } from './AgentDownloadPanel';
import { AgentFleetTable } from './AgentFleetTable';
import { BulkMoveGroupModal, ManageAgentModal } from './AgentLifecycleModals';
import { AgentSchedulesPanel } from './AgentSchedulesPanel';
import { EnrollmentTokensTable, RevokeAgentDialog } from './AgentsSecondaryPanels';
import { ConfirmActionModal } from './ConfirmActionModal';
import { EnrollmentTokenModal } from './EnrollmentTokenModal';
import {
  EnrollmentTokenDetailModal,
  EnrollmentTokenEditModal,
} from './EnrollmentTokenManageModals';

type SectionView = 'fleet' | 'download' | 'coverage' | 'schedules';

const STATUS_TABS: readonly { value: 'all' | AgentStatus; label: string }[] = [
  { value: 'all', label: 'All' },
  { value: 'active', label: 'Active' },
  { value: 'offline', label: 'Offline' },
  { value: 'decommissioned', label: 'Decommissioned' },
  { value: 'revoked', label: 'Revoked' },
];

export function AgentsSection() {
  const {
    authMode,
    agents: contextAgents,
    assets: contextAssets,
    user,
    teams,
    apiClient,
    refreshTeams,
  } = useAuth();
  const isAdmin = user?.role === 'admin';
  const canScanNow = isAdmin || user?.role === 'analyst';
  const isDemoMode = authMode === 'demo';

  const [sectionView, setSectionView] = useState<SectionView>('fleet');
  const [agents, setAgents] = useState<AgentSummary[]>(() => (isDemoMode ? contextAgents : []));
  const [alerts, setAlerts] = useState<AgentOfflineAlert[]>([]);
  const [bulkAlerts, setBulkAlerts] = useState<BulkOfflineAlertItem[]>([]);
  const [tokens, setTokens] = useState<EnrollmentToken[]>([]);
  const [coverage, setCoverage] = useState<AgentOperationsCoverageResponse | null>(null);
  const [schedules, setSchedules] = useState<AgentGroupSchedule[]>([]);
  const [scanNowByAgent, setScanNowByAgent] = useState<Record<string, AgentScanNowResponse>>({});
  const [scanNowBusyId, setScanNowBusyId] = useState<string | null>(null);
  const [statusFilter, setStatusFilter] = useState<'all' | AgentStatus>('all');
  const [loading, setLoading] = useState(true);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [noticeMessage, setNoticeMessage] = useState<string | null>(null);
  const [showTokenModal, setShowTokenModal] = useState(false);
  const [replaceTokenDefaults, setReplaceTokenDefaults] = useState<{
    ownerGroupId?: string;
    label?: string;
  } | null>(null);
  const [viewTokenTarget, setViewTokenTarget] = useState<EnrollmentToken | null>(null);
  const [editTokenTarget, setEditTokenTarget] = useState<EnrollmentToken | null>(null);
  const [inlineEnrollmentToken, setInlineEnrollmentToken] = useState<string>('');
  const [revokeTarget, setRevokeTarget] = useState<AgentSummary | null>(null);
  const [decommissionTarget, setDecommissionTarget] = useState<AgentSummary | null>(null);
  const [manageTarget, setManageTarget] = useState<AgentSummary | null>(null);
  const [selectedAgentIds, setSelectedAgentIds] = useState<string[]>([]);
  const [bulkMoveOpen, setBulkMoveOpen] = useState(false);
  const [bulkConfirmAction, setBulkConfirmAction] = useState<'decommission' | 'revoke' | null>(
    null,
  );
  const [isRevoking, setIsRevoking] = useState(false);

  const teamMap = useMemo(() => new Map(teams.map((t) => [t.id, t])), [teams]);
  const groupNames = useMemo(() => new Map(teams.map((t) => [t.id, t.name])), [teams]);
  const serverOrigin = resolveAgentApiOrigin();

  const refreshTeamsRef = useRef(refreshTeams);
  refreshTeamsRef.current = refreshTeams;
  const groupNamesRef = useRef(groupNames);
  groupNamesRef.current = groupNames;
  const teamsRef = useRef(teams);
  teamsRef.current = teams;

  const loadData = useCallback(async () => {
    setLoading(true);
    setErrorMessage(null);
    if (isDemoMode) {
      setAgents(contextAgents);
      const offlineAlerts: AgentOfflineAlert[] = contextAgents
        .filter((a) => a.status === 'offline' || a.is_offline)
        .map((a) => ({
          agent_id: a.id,
          asset_id: a.asset_id,
          tenant_id: a.tenant_id,
          hostname: a.hostname,
          version: a.version,
          last_seen: a.last_seen,
          offline_seconds: a.last_seen
            ? Math.max(0, Math.round((Date.now() - Date.parse(a.last_seen)) / 1000))
            : 0,
          message: `Last heartbeat received ${formatAgentLastSeen(a.last_seen)}.`,
        }));
      const demoSchedules: AgentGroupSchedule[] = teamsRef.current.map((t) => ({
        owner_group_id: t.id,
        group_name: t.name,
        ...DEFAULT_GROUP_SCHEDULE_UPDATE,
        config_version: 1,
        is_custom: false,
        updated_at: null,
      }));
      const demoCoverage = computeAgentOperationsCoverageClient({
        assets: contextAssets,
        agents: contextAgents,
        schedules: demoSchedules,
        groupNames: groupNamesRef.current,
      });
      setAlerts(offlineAlerts);
      setBulkAlerts(demoCoverage.bulk_offline_alerts);
      setCoverage(demoCoverage);
      setSchedules((prev) => (prev.length > 0 ? prev : demoSchedules));
      setLoading(false);
      return;
    }
    try {
      const [agentRes, alertRes, tokenRes, covRes, schedRes] = await Promise.all([
        listAgentsApi(apiClient, { limit: 100 }),
        listAgentOfflineAlertsApi(apiClient),
        isAdmin || user?.role === 'auditor'
          ? listEnrollmentTokensApi(apiClient)
          : Promise.resolve({ items: [], total: 0 }),
        getAgentOperationsCoverageApi(apiClient),
        listAgentSchedulesApi(apiClient),
        refreshTeamsRef.current(),
      ]);
      setAgents(agentRes.items);
      setAlerts(alertRes.items);
      setBulkAlerts(alertRes.bulk_offline_alerts ?? covRes.bulk_offline_alerts);
      setTokens(tokenRes.items);
      setCoverage(covRes);
      setSchedules(schedRes.items);
    } catch (err) {
      setErrorMessage(extractApiErrorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [apiClient, contextAgents, contextAssets, isAdmin, isDemoMode, user?.role]);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  const counts = useMemo(() => summarizeAgentCounts(agents), [agents]);

  const filteredAgents = useMemo(() => {
    if (statusFilter === 'all') return agents;
    if (statusFilter === 'offline') {
      return agents.filter((a) => a.status === 'offline' || a.is_offline);
    }
    return agents.filter((a) => a.status === statusFilter);
  }, [agents, statusFilter]);

  const handleCreateToken = async (
    payload: EnrollmentTokenCreateRequest,
  ): Promise<EnrollmentTokenCreateResponse> => {
    const res = await createEnrollmentTokenApi(apiClient, payload);
    setTokens((prev) => [res.token, ...prev]);
    return res;
  };

  const handleRevokeToken = async (tokenId: string) => {
    setErrorMessage(null);
    try {
      const updated = await revokeEnrollmentTokenApi(apiClient, tokenId);
      setTokens((prev) => prev.map((t) => (t.id === tokenId ? updated : t)));
    } catch (err) {
      setErrorMessage(extractApiErrorMessage(err));
    }
  };

  const handleDeleteToken = async (token: EnrollmentToken) => {
    setErrorMessage(null);
    setNoticeMessage(null);
    try {
      if (!isDemoMode) {
        await deleteEnrollmentTokenApi(apiClient, token.id);
      }
      setTokens((prev) => prev.filter((t) => t.id !== token.id));
      setNoticeMessage(`Deleted enrollment token "${token.label}".`);
    } catch (err) {
      setErrorMessage(extractApiErrorMessage(err));
    }
  };

  const handleUpdateToken = async (tokenId: string, payload: EnrollmentTokenUpdateInput) => {
    setErrorMessage(null);
    setNoticeMessage(null);
    if (isDemoMode) {
      setTokens((prev) =>
        prev.map((t) => {
          if (t.id !== tokenId) return t;
          const usedCount = Math.max(0, t.max_uses - t.uses_remaining);
          const nextMax = payload.max_uses ?? t.max_uses;
          const nextRemaining = nextMax - usedCount;
          const nextExpires = payload.expires_in_minutes
            ? new Date(Date.now() + payload.expires_in_minutes * 60_000).toISOString()
            : t.expires_at;
          return {
            ...t,
            label: payload.label ?? t.label,
            owner_group_id: payload.owner_group_id ?? t.owner_group_id,
            max_uses: nextMax,
            uses_remaining: nextRemaining,
            allowed_cidr:
              'allowed_cidr' in payload ? (payload.allowed_cidr ?? null) : t.allowed_cidr,
            expires_at: nextExpires,
            is_active: !t.revoked_at && nextRemaining > 0 && Date.parse(nextExpires) > Date.now(),
          };
        }),
      );
      setNoticeMessage('Updated enrollment token.');
      return;
    }
    const updated = await updateEnrollmentTokenApi(apiClient, tokenId, payload);
    setTokens((prev) => prev.map((t) => (t.id === tokenId ? updated : t)));
    setNoticeMessage(`Updated enrollment token "${updated.label}".`);
  };

  const handleConfirmRevokeAgent = async () => {
    if (!revokeTarget) return;
    setIsRevoking(true);
    setErrorMessage(null);
    try {
      const updated = await revokeAgentApi(
        apiClient,
        revokeTarget.id,
        'Revoked via Kavach console',
      );
      setAgents((prev) => prev.map((a) => (a.id === revokeTarget.id ? updated : a)));
      setAlerts((prev) => prev.filter((al) => al.agent_id !== revokeTarget.id));
      setRevokeTarget(null);
    } catch (err) {
      setErrorMessage(extractApiErrorMessage(err));
    } finally {
      setIsRevoking(false);
    }
  };

  const handleUpdateAgent = async (agentId: string, payload: AgentUpdateInput) => {
    setErrorMessage(null);
    setNoticeMessage(null);
    if (isDemoMode) {
      setAgents((prev) =>
        prev.map((a) =>
          a.id === agentId
            ? {
                ...a,
                ...(payload.hostname ? { hostname: payload.hostname } : {}),
                ...(payload.owner_group_id ? { owner_group_id: payload.owner_group_id } : {}),
              }
            : a,
        ),
      );
      setNoticeMessage('Updated agent settings.');
      return;
    }
    const updated = await updateAgentApi(apiClient, agentId, payload);
    setAgents((prev) => prev.map((a) => (a.id === agentId ? updated : a)));
    setNoticeMessage(`Updated agent "${updated.hostname}".`);
  };

  const handleDecommissionAgent = async (agent: AgentSummary, reason?: string) => {
    setErrorMessage(null);
    setNoticeMessage(null);
    if (isDemoMode) {
      setAgents((prev) =>
        prev.map((a) => (a.id === agent.id ? { ...a, status: 'decommissioned' } : a)),
      );
      setDecommissionTarget(null);
      setNoticeMessage(`Decommissioned "${agent.hostname}".`);
      return;
    }
    const updated = await decommissionAgentApi(apiClient, agent.id, reason);
    setAgents((prev) => prev.map((a) => (a.id === agent.id ? updated : a)));
    setAlerts((prev) => prev.filter((al) => al.agent_id !== agent.id));
    setDecommissionTarget(null);
    setNoticeMessage(`Decommissioned "${updated.hostname}". Check-ins are now blocked.`);
  };

  const handleBulkAction = async (
    action: AgentBulkActionType,
    opts?: { owner_group_id?: string; reason?: string },
  ) => {
    if (selectedAgentIds.length === 0) return;
    setErrorMessage(null);
    setNoticeMessage(null);
    if (isDemoMode) {
      setAgents((prev) =>
        prev.map((a) => {
          if (!selectedAgentIds.includes(a.id)) return a;
          if (action === 'move_group' && opts?.owner_group_id) {
            return { ...a, owner_group_id: opts.owner_group_id };
          }
          if (action === 'decommission') return { ...a, status: 'decommissioned' };
          if (action === 'revoke') return { ...a, status: 'revoked' };
          return a;
        }),
      );
      setNoticeMessage(
        `Applied bulk action "${action}" to ${String(selectedAgentIds.length)} agent(s).`,
      );
      setSelectedAgentIds([]);
      return;
    }
    const res = await bulkAgentActionApi(apiClient, {
      agent_ids: selectedAgentIds,
      action,
      owner_group_id: opts?.owner_group_id,
      reason: opts?.reason,
    });
    await loadData();
    setSelectedAgentIds([]);
    if (res.failed.length > 0) {
      setErrorMessage(
        `${String(res.succeeded_ids.length)} succeeded, ${String(res.failed.length)} failed (${res.failed[0]?.message ?? ''}).`,
      );
    } else {
      setNoticeMessage(
        `Bulk "${action}" complete: ${String(res.succeeded_ids.length)} succeeded, ${String(res.skipped_ids.length)} skipped.`,
      );
    }
  };

  const handleScanNow = async (agent: AgentSummary) => {
    setErrorMessage(null);
    setScanNowBusyId(agent.id);
    try {
      if (isDemoMode) {
        const now = new Date();
        const exp = new Date(now.getTime() + 15 * 60 * 1000);
        const nonce = `demo${now.getTime().toString(16)}${Math.random().toString(16).slice(2, 10)}`;
        const mockRes: AgentScanNowResponse = {
          id: `scan-${nonce}`,
          agent_id: agent.id,
          owner_group_id: agent.owner_group_id,
          status: 'pending',
          collector_profile: 'readonly_default',
          nonce,
          issued_at: now.toISOString(),
          expires_at: exp.toISOString(),
          delivered_at: null,
          consumed_at: null,
          directive: {
            schema_version: '1.0',
            action: 'scan_now',
            collector_profile: 'readonly_default',
            agent_id: agent.id,
            tenant_id: agent.tenant_id,
            owner_group_id: agent.owner_group_id,
            nonce,
            issued_at: now.toISOString(),
            expires_at: exp.toISOString(),
            algorithm: 'ed25519',
            key_id: 'demo-preview-key',
            signature: 'demo-unsigned-preview',
          },
        };
        setScanNowByAgent((prev) => ({ ...prev, [agent.id]: mockRes }));
        return;
      }
      const res = await triggerAgentScanNowApi(apiClient, agent.id, 900);
      setScanNowByAgent((prev) => ({ ...prev, [agent.id]: res }));
    } catch (err) {
      setErrorMessage(extractApiErrorMessage(err));
    } finally {
      setScanNowBusyId(null);
    }
  };

  const handleSaveSchedule = async (
    ownerGroupId: string,
    payload: AgentGroupScheduleUpdate,
  ): Promise<void> => {
    if (isDemoMode) {
      setSchedules((prev) => {
        const next = prev.map((s) =>
          s.owner_group_id === ownerGroupId
            ? {
                ...s,
                ...payload,
                is_custom: true,
                config_version: s.config_version + 1,
                updated_at: new Date().toISOString(),
              }
            : s,
        );
        const nextCov = computeAgentOperationsCoverageClient({
          assets: contextAssets,
          agents,
          schedules: next,
          groupNames,
        });
        setCoverage(nextCov);
        setBulkAlerts(nextCov.bulk_offline_alerts);
        return next;
      });
      return;
    }
    const updated = await updateAgentScheduleApi(apiClient, ownerGroupId, payload);
    setSchedules((prev) => prev.map((s) => (s.owner_group_id === ownerGroupId ? updated : s)));
  };

  return (
    <section aria-labelledby="agents-heading" className="space-y-6">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between sm:gap-6">
        <div className="min-w-0">
          <h1 id="agents-heading" className="text-2xl font-bold tracking-tight text-slate-900">
            Endpoint Agents
          </h1>
          <p className="mt-1 text-sm text-slate-600">
            Read-only mTLS host agents with signed per-group schedules, one-time scan triggers, and
            coverage monitoring.
          </p>
        </div>
        <div className="flex shrink-0 flex-wrap items-center gap-2.5">
          <button
            type="button"
            disabled={loading}
            onClick={() => void loadData()}
            className="inline-flex min-h-10 items-center gap-2 whitespace-nowrap rounded-md border border-slate-300 bg-white px-3.5 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50"
          >
            <RefreshCw className={`h-4 w-4 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" />
            <span>{loading ? 'Refreshing...' : 'Refresh'}</span>
          </button>
          <button
            type="button"
            onClick={() => {
              setSectionView('download');
            }}
            className="inline-flex min-h-10 items-center gap-2 whitespace-nowrap rounded-md border border-slate-300 bg-white px-3.5 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50"
          >
            <Download className="h-4 w-4" aria-hidden="true" />
            <span>Download Agent</span>
          </button>
          {isAdmin && (
            <button
              type="button"
              onClick={() => {
                setShowTokenModal(true);
              }}
              className="inline-flex min-h-10 items-center gap-2 whitespace-nowrap rounded-md bg-slate-900 px-4 py-2 text-sm font-medium text-white hover:bg-slate-800"
            >
              <KeyRound className="h-4 w-4" aria-hidden="true" />
              <span>Create Enrollment Token</span>
            </button>
          )}
        </div>
      </div>

      {bulkAlerts.length > 0 && (
        <div
          role="alert"
          className="rounded-lg border border-rose-300 bg-rose-50 p-4 text-rose-950"
        >
          <div className="flex items-start gap-3">
            <ShieldAlert className="mt-0.5 h-5 w-5 shrink-0 text-rose-700" aria-hidden="true" />
            <div className="min-w-0 flex-1">
              <h2 className="text-sm font-semibold">
                {bulkAlerts.length === 1
                  ? 'Bulk-offline event detected'
                  : `${String(bulkAlerts.length)} bulk-offline events detected`}
              </h2>
              <ul className="mt-1.5 space-y-1 text-xs text-rose-900">
                {bulkAlerts.map((b, idx) => (
                  <li key={`${b.scope}-${b.group_id ?? 'tenant'}-${String(idx)}`}>
                    <span className="font-mono font-semibold uppercase">{b.severity}</span> ·{' '}
                    {b.message}
                  </li>
                ))}
              </ul>
            </div>
          </div>
        </div>
      )}

      {alerts.length > 0 && (
        <div
          role="alert"
          className="rounded-lg border border-rose-200 bg-rose-50 p-4 text-rose-900"
        >
          <div className="flex items-start gap-3">
            <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0 text-rose-600" aria-hidden="true" />
            <div className="min-w-0 flex-1">
              <h2 className="text-sm font-semibold">
                {alerts.length === 1
                  ? '1 endpoint agent missed its heartbeat SLA'
                  : `${String(alerts.length)} endpoint agents missed their heartbeat SLA`}
              </h2>
              <ul className="mt-2 space-y-1 text-xs text-rose-800">
                {alerts.map((alert) => (
                  <li key={alert.agent_id}>
                    <span className="font-semibold">{alert.hostname}</span> ({alert.version}) —{' '}
                    {alert.message}
                  </li>
                ))}
              </ul>
            </div>
          </div>
        </div>
      )}

      {errorMessage && (
        <div
          role="alert"
          className="rounded-md border border-rose-200 bg-rose-50 px-4 py-3 text-sm text-rose-800"
        >
          {errorMessage}
        </div>
      )}

      {noticeMessage && (
        <div
          role="status"
          className="rounded-md border border-emerald-200 bg-emerald-50 px-4 py-3 text-sm text-emerald-900"
        >
          {noticeMessage}
        </div>
      )}

      <div
        className="flex flex-wrap items-center gap-2 border-b border-slate-200 pb-3"
        role="tablist"
        aria-label="Agent operations views"
      >
        {(
          [
            { id: 'fleet', label: 'Fleet' },
            { id: 'download', label: 'Download Agent' },
            { id: 'coverage', label: 'Coverage' },
            { id: 'schedules', label: 'Schedules' },
          ] as const
        ).map((tab) => (
          <button
            key={tab.id}
            type="button"
            role="tab"
            aria-selected={sectionView === tab.id}
            onClick={() => {
              setSectionView(tab.id);
            }}
            className={`rounded-md px-3.5 py-1.5 text-sm font-medium transition-colors ${
              sectionView === tab.id
                ? 'bg-slate-900 text-white'
                : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900'
            }`}
          >
            {tab.label}
          </button>
        ))}
      </div>

      {sectionView === 'fleet' && (
        <>
          <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
            <div className="rounded-lg border border-slate-200 bg-white p-4">
              <p className="text-xs font-medium uppercase tracking-wider text-slate-500">
                Total Agents
              </p>
              <p className="mt-2 text-2xl font-bold tabular-nums text-slate-900">{counts.total}</p>
            </div>
            <div className="rounded-lg border border-slate-200 bg-white p-4">
              <p className="text-xs font-medium uppercase tracking-wider text-slate-500">Online</p>
              <p className="mt-2 text-2xl font-bold tabular-nums text-emerald-700">
                {counts.active}
              </p>
            </div>
            <div className="rounded-lg border border-slate-200 bg-white p-4">
              <p className="text-xs font-medium uppercase tracking-wider text-slate-500">
                Offline Alerts
              </p>
              <p className="mt-2 text-2xl font-bold tabular-nums text-rose-700">{counts.offline}</p>
            </div>
            <div className="rounded-lg border border-slate-200 bg-white p-4">
              <p className="text-xs font-medium uppercase tracking-wider text-slate-500">
                Agent Coverage
              </p>
              <p className="mt-2 text-2xl font-bold tabular-nums text-slate-900">
                {coverage ? `${coverage.coverage_pct.toFixed(1)}%` : '—'}
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3">
            <div
              role="tablist"
              aria-label="Filter agents by lifecycle status"
              className="flex flex-wrap gap-1.5"
            >
              {STATUS_TABS.map((tab) => (
                <button
                  key={tab.value}
                  type="button"
                  role="tab"
                  aria-selected={statusFilter === tab.value}
                  onClick={() => {
                    setStatusFilter(tab.value);
                  }}
                  className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors ${
                    statusFilter === tab.value
                      ? 'bg-slate-900 text-white'
                      : 'border border-slate-200 bg-white text-slate-700 hover:bg-slate-50'
                  }`}
                >
                  {tab.label}
                </button>
              ))}
            </div>

            {selectedAgentIds.length > 0 && (isAdmin || canScanNow) && (
              <div className="flex flex-wrap items-center gap-2 rounded-md border border-slate-300 bg-slate-50 px-3 py-1.5 text-xs">
                <span className="font-semibold text-slate-900">
                  {selectedAgentIds.length} selected
                </span>
                {canScanNow && (
                  <button
                    type="button"
                    onClick={() =>
                      void handleBulkAction('scan_now').catch((err: unknown) => {
                        setErrorMessage(extractApiErrorMessage(err));
                      })
                    }
                    className="rounded border border-slate-300 bg-white px-2.5 py-1 font-medium text-slate-800 hover:bg-slate-100"
                  >
                    Scan Now
                  </button>
                )}
                {isAdmin && (
                  <>
                    <button
                      type="button"
                      onClick={() => {
                        setBulkMoveOpen(true);
                      }}
                      className="rounded border border-slate-300 bg-white px-2.5 py-1 font-medium text-slate-800 hover:bg-slate-100"
                    >
                      Move Group
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        setBulkConfirmAction('decommission');
                      }}
                      className="rounded border border-amber-300 bg-white px-2.5 py-1 font-medium text-amber-900 hover:bg-amber-50"
                    >
                      Decommission
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        setBulkConfirmAction('revoke');
                      }}
                      className="rounded border border-red-200 bg-white px-2.5 py-1 font-medium text-red-700 hover:bg-red-50"
                    >
                      Revoke
                    </button>
                  </>
                )}
              </div>
            )}
          </div>

          <AgentFleetTable
            agents={filteredAgents}
            loading={loading}
            statusFilter={statusFilter}
            teamMap={teamMap}
            isAdmin={isAdmin}
            canScanNow={canScanNow}
            selectedIds={selectedAgentIds}
            onToggleSelect={(agentId) => {
              setSelectedAgentIds((prev) =>
                prev.includes(agentId) ? prev.filter((id) => id !== agentId) : [...prev, agentId],
              );
            }}
            onToggleSelectAllVisible={() => {
              const selectable = filteredAgents
                .filter((a) => a.status !== 'revoked')
                .map((a) => a.id);
              const allSel =
                selectable.length > 0 && selectable.every((id) => selectedAgentIds.includes(id));
              setSelectedAgentIds(allSel ? [] : selectable);
            }}
            scanNowByAgent={scanNowByAgent}
            scanNowBusyId={scanNowBusyId}
            onScanNow={(agent) => {
              void handleScanNow(agent);
            }}
            onManageAgent={setManageTarget}
            onDecommissionTarget={setDecommissionTarget}
            onRevokeTarget={setRevokeTarget}
          />

          <EnrollmentTokensTable
            tokens={tokens}
            groupNames={groupNames}
            isAdmin={isAdmin}
            onOpenToken={(tok) => {
              setViewTokenTarget(tok);
            }}
            onEditToken={(tok) => {
              setEditTokenTarget(tok);
            }}
            onRevokeToken={(tokenId) => {
              void handleRevokeToken(tokenId);
            }}
            onDeleteToken={(tok) => {
              void handleDeleteToken(tok);
            }}
          />
        </>
      )}

      {sectionView === 'coverage' &&
        (coverage ? (
          <AgentCoveragePanel coverage={coverage} groupNames={groupNames} />
        ) : (
          <div className="rounded-lg border border-slate-200 bg-white p-8 text-center text-sm text-slate-500">
            Loading coverage summary...
          </div>
        ))}

      {sectionView === 'schedules' && (
        <AgentSchedulesPanel
          schedules={schedules}
          isAdmin={isAdmin}
          onSaveSchedule={handleSaveSchedule}
        />
      )}

      {sectionView === 'download' && (
        <AgentDownloadPanel
          apiOrigin={serverOrigin}
          isDemoMode={isDemoMode}
          isAdmin={isAdmin}
          enrollmentToken={inlineEnrollmentToken}
          onEnrollmentTokenChange={setInlineEnrollmentToken}
          onOpenCreateTokenModal={() => {
            setShowTokenModal(true);
          }}
        />
      )}

      {showTokenModal && (
        <EnrollmentTokenModal
          teams={teams}
          serverOrigin={serverOrigin}
          initialOwnerGroupId={replaceTokenDefaults?.ownerGroupId}
          initialLabel={replaceTokenDefaults?.label}
          onCreateToken={handleCreateToken}
          onTokenCreated={(tokenValue) => {
            setInlineEnrollmentToken(tokenValue);
          }}
          onClose={() => {
            setShowTokenModal(false);
            setReplaceTokenDefaults(null);
          }}
        />
      )}

      {viewTokenTarget && (
        <EnrollmentTokenDetailModal
          token={viewTokenTarget}
          serverOrigin={serverOrigin}
          teamName={groupNames.get(viewTokenTarget.owner_group_id) ?? 'Unknown group'}
          isAdmin={isAdmin}
          onEdit={() => {
            const target = viewTokenTarget;
            setViewTokenTarget(null);
            setEditTokenTarget(target);
          }}
          onReplace={() => {
            const target = viewTokenTarget;
            setViewTokenTarget(null);
            setReplaceTokenDefaults({
              ownerGroupId: target.owner_group_id,
              label: target.label,
            });
            setShowTokenModal(true);
          }}
          onClose={() => {
            setViewTokenTarget(null);
          }}
        />
      )}

      {editTokenTarget && (
        <EnrollmentTokenEditModal
          token={editTokenTarget}
          teams={teams}
          onSave={handleUpdateToken}
          onClose={() => {
            setEditTokenTarget(null);
          }}
        />
      )}

      {revokeTarget && (
        <RevokeAgentDialog
          target={revokeTarget}
          isRevoking={isRevoking}
          onCancel={() => {
            setRevokeTarget(null);
          }}
          onConfirm={() => {
            void handleConfirmRevokeAgent();
          }}
        />
      )}

      {manageTarget && (
        <ManageAgentModal
          agent={manageTarget}
          teams={teams}
          onClose={() => {
            setManageTarget(null);
          }}
          onSave={handleUpdateAgent}
        />
      )}

      {decommissionTarget && (
        <ConfirmActionModal
          title={`Decommission agent "${decommissionTarget.hostname}"?`}
          description="Stops accepting future check-ins and allows the linked asset to be deleted, while preserving historical inventory and finding records."
          confirmLabel="Decommission Agent"
          variant="danger"
          onCancel={() => {
            setDecommissionTarget(null);
          }}
          onConfirm={async (reason) => {
            await handleDecommissionAgent(decommissionTarget, reason);
          }}
        />
      )}

      {bulkMoveOpen && (
        <BulkMoveGroupModal
          selectedCount={selectedAgentIds.length}
          teams={teams}
          onClose={() => {
            setBulkMoveOpen(false);
          }}
          onConfirm={async (ownerGroupId, reason) => {
            await handleBulkAction('move_group', { owner_group_id: ownerGroupId, reason });
          }}
        />
      )}

      {bulkConfirmAction && (
        <ConfirmActionModal
          title={
            bulkConfirmAction === 'decommission'
              ? `Decommission ${String(selectedAgentIds.length)} selected agent(s)?`
              : `Revoke credentials for ${String(selectedAgentIds.length)} selected agent(s)?`
          }
          description={
            bulkConfirmAction === 'decommission'
              ? 'Decommissioned agents stop accepting heartbeats/inventories while retaining telemetry history.'
              : 'Revoked agents cannot authenticate with mTLS or re-enroll using prior credentials.'
          }
          confirmLabel={
            bulkConfirmAction === 'decommission' ? 'Decommission Selected' : 'Revoke Selected'
          }
          variant="danger"
          onCancel={() => {
            setBulkConfirmAction(null);
          }}
          onConfirm={async (reason) => {
            const act = bulkConfirmAction;
            setBulkConfirmAction(null);
            await handleBulkAction(act, { reason });
          }}
        />
      )}
    </section>
  );
}
