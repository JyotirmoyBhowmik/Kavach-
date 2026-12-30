import { AlertTriangle, Laptop, Pencil, Play, PowerOff, ShieldOff } from 'lucide-react';
import { formatAgentLastSeen } from '../lib/agentDomain';
import {
  formatInventoryFreshness,
  freshnessTextClass,
  isScanNowExpired,
} from '../lib/agentOperations';
import type { AgentScanNowResponse } from '../types/agentOperations';
import type { AgentStatus, AgentSummary, TeamRecord } from '../types/api';

interface AgentFleetTableProps {
  agents: readonly AgentSummary[];
  loading: boolean;
  statusFilter: 'all' | AgentStatus;
  teamMap: ReadonlyMap<string, TeamRecord>;
  isAdmin: boolean;
  canScanNow: boolean;
  selectedIds?: readonly string[];
  onToggleSelect?: (agentId: string) => void;
  onToggleSelectAllVisible?: () => void;
  scanNowByAgent: Readonly<Record<string, AgentScanNowResponse>>;
  scanNowBusyId: string | null;
  onScanNow: (agent: AgentSummary) => void;
  onManageAgent?: (agent: AgentSummary) => void;
  onDecommissionTarget?: (agent: AgentSummary) => void;
  onRevokeTarget: (agent: AgentSummary) => void;
}

export function AgentFleetTable({
  agents,
  loading,
  statusFilter,
  teamMap,
  isAdmin,
  canScanNow,
  selectedIds = [],
  onToggleSelect,
  onToggleSelectAllVisible,
  scanNowByAgent,
  scanNowBusyId,
  onScanNow,
  onManageAgent,
  onDecommissionTarget,
  onRevokeTarget,
}: AgentFleetTableProps) {
  if (loading && agents.length === 0) {
    return (
      <div className="rounded-lg border border-slate-200 bg-white p-8 text-center text-sm text-slate-500">
        Loading endpoint agents...
      </div>
    );
  }

  if (agents.length === 0) {
    return (
      <div className="flex flex-col items-center justify-center rounded-lg border border-slate-200 bg-white p-10 text-center">
        <Laptop className="h-8 w-8 text-slate-400" aria-hidden="true" />
        <h2 className="mt-3 text-sm font-semibold text-slate-900">No endpoint agents found</h2>
        <p className="mt-1 max-w-md text-xs text-slate-500">
          {statusFilter === 'all'
            ? 'Generate a short-lived enrollment token above to enroll your first read-only Linux or Windows host agent.'
            : `No agents currently match the "${statusFilter}" filter.`}
        </p>
      </div>
    );
  }

  const selectableIds = agents.filter((a) => a.status !== 'revoked').map((a) => a.id);
  const allSelected =
    selectableIds.length > 0 && selectableIds.every((id) => selectedIds.includes(id));

  return (
    <div className="overflow-hidden rounded-lg border border-slate-200 bg-white">
      <div className="overflow-x-auto">
        <table className="min-w-full divide-y divide-slate-200 text-left text-sm">
          <thead className="bg-slate-50 text-xs font-semibold uppercase tracking-wider text-slate-600">
            <tr>
              {onToggleSelect && (
                <th scope="col" className="w-10 px-4 py-3">
                  <input
                    type="checkbox"
                    aria-label="Select all visible agents"
                    checked={allSelected}
                    onChange={() => onToggleSelectAllVisible?.()}
                    className="h-4 w-4 rounded border-slate-300"
                  />
                </th>
              )}
              <th scope="col" className="px-4 py-3">
                Host / Group
              </th>
              <th scope="col" className="px-4 py-3">
                OS &amp; Arch
              </th>
              <th scope="col" className="px-4 py-3">
                Version
              </th>
              <th scope="col" className="px-4 py-3">
                Last Seen
              </th>
              <th scope="col" className="px-4 py-3">
                Last Inventory
              </th>
              <th scope="col" className="px-4 py-3">
                Status
              </th>
              {(isAdmin || canScanNow) && (
                <th scope="col" className="px-4 py-3 text-right">
                  Actions
                </th>
              )}
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-200">
            {agents.map((agent) => {
              const group = teamMap.get(agent.owner_group_id);
              const offlineFlag = agent.status === 'offline' || agent.is_offline;
              const isDecommissioned = agent.status === 'decommissioned';
              const freshness = formatInventoryFreshness(agent.last_inventory_at);
              const errCount = agent.collector_errors?.length ?? 0;
              const scanState = scanNowByAgent[agent.id];
              const scanExpired = scanState ? isScanNowExpired(scanState.expires_at) : false;
              const canTrigger =
                canScanNow && agent.status !== 'revoked' && agent.status !== 'decommissioned';
              const isSelected = selectedIds.includes(agent.id);

              return (
                <tr key={agent.id} className="hover:bg-slate-50">
                  {onToggleSelect && (
                    <td className="px-4 py-3">
                      <input
                        type="checkbox"
                        aria-label={`Select agent ${agent.hostname}`}
                        disabled={agent.status === 'revoked'}
                        checked={isSelected}
                        onChange={() => {
                          onToggleSelect(agent.id);
                        }}
                        className="h-4 w-4 rounded border-slate-300 disabled:opacity-40"
                      />
                    </td>
                  )}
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
                  <td
                    className={`px-4 py-3 font-mono text-xs tabular-nums ${freshnessTextClass(freshness.level)}`}
                    title={freshness.title}
                  >
                    {freshness.label}
                  </td>
                  <td className="px-4 py-3 text-xs font-medium">
                    <div className="flex flex-wrap items-center gap-1.5">
                      {agent.status === 'revoked' ? (
                        <span className="inline-block rounded border border-slate-300 bg-slate-100 px-2 py-0.5 text-slate-700">
                          Revoked
                        </span>
                      ) : isDecommissioned ? (
                        <span className="inline-block rounded border border-amber-300 bg-amber-50 px-2 py-0.5 text-amber-900">
                          Decommissioned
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
                      {errCount > 0 && (
                        <span
                          className="inline-flex items-center gap-1 rounded border border-amber-300 bg-amber-50 px-1.5 py-0.5 font-mono text-[11px] text-amber-900"
                          title={(agent.collector_errors ?? [])
                            .map((e) => `${e.collector}: ${e.error_code}`)
                            .join(', ')}
                        >
                          <AlertTriangle className="h-3 w-3 shrink-0" aria-hidden="true" />
                          {errCount} err
                        </span>
                      )}
                    </div>
                  </td>
                  {(isAdmin || canScanNow) && (
                    <td className="px-4 py-3 text-right">
                      <div className="inline-flex flex-wrap items-center justify-end gap-1.5">
                        {scanState && (
                          <span
                            className={`rounded border px-1.5 py-0.5 font-mono text-[11px] ${
                              scanExpired
                                ? 'border-slate-300 bg-slate-100 text-slate-600'
                                : 'border-sky-200 bg-sky-50 text-sky-900'
                            }`}
                            title={`Signed nonce ${scanState.nonce.slice(0, 8)}... (${scanState.collector_profile})`}
                          >
                            {scanExpired ? 'Scan expired' : `Queued (${scanState.status})`}
                          </span>
                        )}
                        {canTrigger && (
                          <button
                            type="button"
                            disabled={scanNowBusyId === agent.id}
                            onClick={() => {
                              onScanNow(agent);
                            }}
                            aria-label={`Scan now ${agent.hostname}`}
                            className="inline-flex items-center gap-1 rounded border border-slate-300 bg-white px-2 py-1 text-xs font-medium text-slate-800 hover:bg-slate-50 disabled:opacity-50"
                          >
                            <Play className="h-3 w-3" aria-hidden="true" />
                            <span>{scanNowBusyId === agent.id ? 'Queuing...' : 'Scan Now'}</span>
                          </button>
                        )}
                        {isAdmin && onManageAgent && agent.status !== 'revoked' && (
                          <button
                            type="button"
                            onClick={() => {
                              onManageAgent(agent);
                            }}
                            aria-label={`Manage agent ${agent.hostname}`}
                            className="inline-flex items-center gap-1 rounded border border-slate-300 bg-white px-2 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
                          >
                            <Pencil className="h-3 w-3" aria-hidden="true" />
                            <span>Manage</span>
                          </button>
                        )}
                        {isAdmin &&
                          onDecommissionTarget &&
                          agent.status !== 'revoked' &&
                          agent.status !== 'decommissioned' && (
                            <button
                              type="button"
                              onClick={() => {
                                onDecommissionTarget(agent);
                              }}
                              aria-label={`Decommission agent ${agent.hostname}`}
                              className="inline-flex items-center gap-1 rounded border border-amber-300 bg-white px-2 py-1 text-xs font-medium text-amber-900 hover:bg-amber-50"
                            >
                              <PowerOff className="h-3 w-3" aria-hidden="true" />
                              <span>Decommission</span>
                            </button>
                          )}
                        {isAdmin && agent.status !== 'revoked' && (
                          <button
                            type="button"
                            onClick={() => {
                              onRevokeTarget(agent);
                            }}
                            aria-label={`Revoke agent ${agent.hostname}`}
                            className="inline-flex items-center gap-1 rounded border border-rose-200 bg-white px-2 py-1 text-xs font-medium text-rose-700 hover:bg-rose-50"
                          >
                            <ShieldOff className="h-3.5 w-3.5" aria-hidden="true" />
                            <span>Revoke</span>
                          </button>
                        )}
                      </div>
                    </td>
                  )}
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
}
