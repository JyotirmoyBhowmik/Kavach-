import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { AlertTriangle, KeyRound, Laptop, RefreshCw, ShieldOff } from 'lucide-react';
import {
  createEnrollmentTokenApi,
  listAgentOfflineAlertsApi,
  listAgentsApi,
  listEnrollmentTokensApi,
  revokeAgentApi,
  revokeEnrollmentTokenApi,
} from '../api/agentsApi';
import { getConfiguredApiBaseUrl } from '../api/client';
import { useAuth } from '../context/AuthContext';
import { formatAgentLastSeen, summarizeAgentCounts } from '../lib/agentDomain';
import { extractApiErrorMessage } from '../lib/kavachDomain';
import type {
  AgentOfflineAlert,
  AgentStatus,
  AgentSummary,
  EnrollmentToken,
  EnrollmentTokenCreateRequest,
  EnrollmentTokenCreateResponse,
} from '../types/api';
import { EnrollmentTokensTable, RevokeAgentDialog } from './AgentsSecondaryPanels';
import { EnrollmentTokenModal } from './EnrollmentTokenModal';

const STATUS_TABS: readonly { value: 'all' | AgentStatus; label: string }[] = [
  { value: 'all', label: 'All' },
  { value: 'active', label: 'Active' },
  { value: 'offline', label: 'Offline' },
  { value: 'decommissioned', label: 'Decommissioned' },
  { value: 'revoked', label: 'Revoked' },
];

export function AgentsSection() {
  const { authMode, agents: contextAgents, user, teams, apiClient, refreshTeams } = useAuth();
  const isAdmin = user?.role === 'admin';
  const isDemoMode = authMode === 'demo';

  const [agents, setAgents] = useState<AgentSummary[]>(() => (isDemoMode ? contextAgents : []));
  const [alerts, setAlerts] = useState<AgentOfflineAlert[]>([]);
  const [tokens, setTokens] = useState<EnrollmentToken[]>([]);
  const [statusFilter, setStatusFilter] = useState<'all' | AgentStatus>('all');
  const [loading, setLoading] = useState(true);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [showTokenModal, setShowTokenModal] = useState(false);
  const [revokeTarget, setRevokeTarget] = useState<AgentSummary | null>(null);
  const [isRevoking, setIsRevoking] = useState(false);

  const teamMap = useMemo(() => new Map(teams.map((t) => [t.id, t])), [teams]);
  const serverOrigin =
    getConfiguredApiBaseUrl() ||
    (typeof window !== 'undefined' && window.location.origin ? window.location.origin : '');

  const refreshTeamsRef = useRef(refreshTeams);
  refreshTeamsRef.current = refreshTeams;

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
      setAlerts(offlineAlerts);
      setLoading(false);
      return;
    }
    try {
      const [agentRes, alertRes, tokenRes] = await Promise.all([
        listAgentsApi(apiClient, { limit: 100 }),
        listAgentOfflineAlertsApi(apiClient),
        isAdmin || user?.role === 'auditor'
          ? listEnrollmentTokensApi(apiClient)
          : Promise.resolve({ items: [], total: 0 }),
        refreshTeamsRef.current(),
      ]);
      setAgents(agentRes.items);
      setAlerts(alertRes.items);
      setTokens(tokenRes.items);
    } catch (err) {
      setErrorMessage(extractApiErrorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [apiClient, contextAgents, isAdmin, isDemoMode, user?.role]);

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

  const handleConfirmRevokeAgent = async () => {
    if (!revokeTarget) return;
    setIsRevoking(true);
    setErrorMessage(null);
    try {
      const updated = await revokeAgentApi(apiClient, revokeTarget.id, 'Revoked via Kavach console');
      setAgents((prev) => prev.map((a) => (a.id === revokeTarget.id ? updated : a)));
      setAlerts((prev) => prev.filter((al) => al.agent_id !== revokeTarget.id));
      setRevokeTarget(null);
    } catch (err) {
      setErrorMessage(extractApiErrorMessage(err));
    } finally {
      setIsRevoking(false);
    }
  };

  return (
    <section aria-labelledby="agents-heading" className="space-y-6">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between sm:gap-6">
        <div className="min-w-0">
          <h1 id="agents-heading" className="text-2xl font-bold tracking-tight text-slate-900">
            Endpoint Agents
          </h1>
          <p className="mt-1 text-sm text-slate-600">
            Read-only mTLS host agents collecting OS, package, port, service, and CIS posture
            inventories over outbound HTTPS.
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

      {alerts.length > 0 && (
        <div role="alert" className="rounded-lg border border-rose-200 bg-rose-50 p-4 text-rose-900">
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

      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        <div className="rounded-lg border border-slate-200 bg-white p-4">
          <p className="text-xs font-medium uppercase tracking-wider text-slate-500">Total Agents</p>
          <p className="mt-2 text-2xl font-bold tabular-nums text-slate-900">{counts.total}</p>
        </div>
        <div className="rounded-lg border border-slate-200 bg-white p-4">
          <p className="text-xs font-medium uppercase tracking-wider text-slate-500">Online</p>
          <p className="mt-2 text-2xl font-bold tabular-nums text-emerald-700">{counts.active}</p>
        </div>
        <div className="rounded-lg border border-slate-200 bg-white p-4">
          <p className="text-xs font-medium uppercase tracking-wider text-slate-500">Offline Alerts</p>
          <p className="mt-2 text-2xl font-bold tabular-nums text-rose-700">{counts.offline}</p>
        </div>
        <div className="rounded-lg border border-slate-200 bg-white p-4">
          <p className="text-xs font-medium uppercase tracking-wider text-slate-500">
            Revoked / Inactive
          </p>
          <p className="mt-2 text-2xl font-bold tabular-nums text-slate-700">
            {counts.revokedOrInactive}
          </p>
        </div>
      </div>

      <div className="flex flex-wrap items-center justify-between gap-3">
        <div role="tablist" aria-label="Filter agents by lifecycle status" className="flex flex-wrap gap-1.5">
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
      </div>

      <div className="overflow-hidden rounded-lg border border-slate-200 bg-white">
        {loading && agents.length === 0 ? (
          <div className="p-8 text-center text-sm text-slate-500">Loading endpoint agents...</div>
        ) : filteredAgents.length === 0 ? (
          <div className="flex flex-col items-center justify-center p-10 text-center">
            <Laptop className="h-8 w-8 text-slate-400" aria-hidden="true" />
            <h2 className="mt-3 text-sm font-semibold text-slate-900">No endpoint agents found</h2>
            <p className="mt-1 max-w-md text-xs text-slate-500">
              {statusFilter === 'all'
                ? 'Generate a short-lived enrollment token above to enroll your first read-only Linux, macOS, or Windows host agent.'
                : `No agents currently match the "${statusFilter}" filter.`}
            </p>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="min-w-full divide-y divide-slate-200 text-left text-sm">
              <thead className="bg-slate-50 text-xs font-semibold uppercase tracking-wider text-slate-600">
                <tr>
                  <th scope="col" className="px-4 py-3">Host / Group</th>
                  <th scope="col" className="px-4 py-3">OS &amp; Arch</th>
                  <th scope="col" className="px-4 py-3">Version</th>
                  <th scope="col" className="px-4 py-3">Last Seen</th>
                  <th scope="col" className="px-4 py-3">Status</th>
                  {isAdmin && <th scope="col" className="px-4 py-3 text-right">Actions</th>}
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200">
                {filteredAgents.map((agent) => {
                  const group = teamMap.get(agent.owner_group_id);
                  const offlineFlag = agent.status === 'offline' || agent.is_offline;
                  return (
                    <tr key={agent.id} className="hover:bg-slate-50">
                      <td className="px-4 py-3">
                        <p className="font-medium text-slate-900">{agent.hostname}</p>
                        <p className="mt-0.5 font-mono text-xs text-slate-500">
                          {group ? group.name : agent.owner_group_id}
                        </p>
                      </td>
                      <td className="px-4 py-3 text-xs text-slate-700">
                        <p className="font-medium">
                          {agent.os_name} {agent.os_version}
                        </p>
                        <p className="font-mono text-slate-500">
                          {agent.os_family} · {agent.os_arch}
                        </p>
                      </td>
                      <td className="px-4 py-3 font-mono text-xs text-slate-700">
                        <p>{agent.version}</p>
                        {agent.kernel_release && (
                          <p className="text-slate-500">{agent.kernel_release}</p>
                        )}
                      </td>
                      <td
                        className="px-4 py-3 text-xs tabular-nums text-slate-700"
                        title={agent.last_seen ?? undefined}
                      >
                        {formatAgentLastSeen(agent.last_seen)}
                      </td>
                      <td className="px-4 py-3 text-xs font-medium">
                        {agent.status === 'revoked' ? (
                          <span className="inline-block rounded border border-slate-300 bg-slate-100 px-2 py-0.5 text-slate-700">
                            Revoked
                          </span>
                        ) : offlineFlag ? (
                          <span className="inline-block rounded border border-rose-200 bg-rose-50 px-2 py-0.5 text-rose-800">
                            Offline
                          </span>
                        ) : (
                          <span className="inline-block rounded border border-emerald-200 bg-emerald-50 px-2 py-0.5 text-emerald-800">
                            Active
                          </span>
                        )}
                      </td>
                      {isAdmin && (
                        <td className="px-4 py-3 text-right">
                          {agent.status !== 'revoked' && (
                            <button
                              type="button"
                              onClick={() => {
                                setRevokeTarget(agent);
                              }}
                              aria-label={`Revoke agent ${agent.hostname}`}
                              className="inline-flex items-center gap-1 rounded border border-rose-200 bg-white px-2.5 py-1 text-xs font-medium text-rose-700 hover:bg-rose-50"
                            >
                              <ShieldOff className="h-3.5 w-3.5" aria-hidden="true" />
                              <span>Revoke</span>
                            </button>
                          )}
                        </td>
                      )}
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <EnrollmentTokensTable
        tokens={tokens}
        isAdmin={isAdmin}
        onRevokeToken={(tokenId) => {
          void handleRevokeToken(tokenId);
        }}
      />

      {showTokenModal && (
        <EnrollmentTokenModal
          teams={teams}
          serverOrigin={serverOrigin}
          onCreateToken={handleCreateToken}
          onClose={() => {
            setShowTokenModal(false);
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
    </section>
  );
}
