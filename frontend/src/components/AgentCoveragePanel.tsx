import { AlertTriangle, CheckCircle2, Clock, PackageX, ShieldAlert } from 'lucide-react';
import { formatInventoryFreshness, freshnessTextClass } from '../lib/agentOperations';
import type { AgentOperationsCoverageResponse } from '../types/agentOperations';

const SOURCE_LABELS: Record<string, string> = {
  connector: 'Cloud / Scanner Connector',
  import: 'CSV / File Import',
  network_discovery: 'Network Discovery / Agentless',
  manual: 'Manual Entry',
};

interface AgentCoveragePanelProps {
  coverage: AgentOperationsCoverageResponse;
  groupNames: ReadonlyMap<string, string>;
}

export function AgentCoveragePanel({ coverage, groupNames }: AgentCoveragePanelProps) {
  const sourceEntries = Object.entries(coverage.uncovered_by_source).sort((a, b) => b[1] - a[1]);

  return (
    <div className="space-y-6">
      {coverage.bulk_offline_alerts.length > 0 && (
        <div
          role="alert"
          className="rounded-lg border border-rose-300 bg-rose-50 p-4 text-rose-950"
        >
          <div className="flex items-start gap-3">
            <ShieldAlert className="mt-0.5 h-5 w-5 shrink-0 text-rose-700" aria-hidden="true" />
            <div className="min-w-0 flex-1 space-y-1">
              <h3 className="text-sm font-semibold">
                {coverage.bulk_offline_alerts.length === 1
                  ? 'Bulk-Offline Alert Active'
                  : `${String(coverage.bulk_offline_alerts.length)} Bulk-Offline Alerts Active`}
              </h3>
              <ul className="space-y-1 text-xs text-rose-900">
                {coverage.bulk_offline_alerts.map((alert, idx) => (
                  <li key={`${alert.scope}-${alert.group_id ?? 'tenant'}-${String(idx)}`}>
                    <span className="font-mono font-semibold uppercase">{alert.severity}</span> ·{' '}
                    {alert.message}
                  </li>
                ))}
              </ul>
            </div>
          </div>
        </div>
      )}

      <div className="grid grid-cols-2 gap-4 lg:grid-cols-5">
        <div className="rounded-lg border border-slate-200 bg-white p-4">
          <p className="text-xs font-medium uppercase tracking-wider text-slate-500">
            Agent Coverage
          </p>
          <p className="mt-2 text-2xl font-bold tabular-nums text-slate-900">
            {coverage.coverage_pct.toFixed(1)}%
          </p>
          <p className="mt-1 text-xs text-slate-600 tabular-nums">
            {coverage.assets_with_agent} / {coverage.total_assets} assets
          </p>
        </div>

        <div className="rounded-lg border border-slate-200 bg-white p-4">
          <p className="text-xs font-medium uppercase tracking-wider text-slate-500">
            Without Agent
          </p>
          <p className="mt-2 text-2xl font-bold tabular-nums text-amber-700">
            {coverage.assets_without_agent}
          </p>
          <p className="mt-1 text-xs text-slate-600">Connectors, imports, discovery</p>
        </div>

        <div className="rounded-lg border border-slate-200 bg-white p-4">
          <p className="text-xs font-medium uppercase tracking-wider text-slate-500">
            Offline &gt; Threshold
          </p>
          <p className="mt-2 text-2xl font-bold tabular-nums text-rose-700">
            {coverage.offline_agents_count}
          </p>
          <p className="mt-1 text-xs text-slate-600 tabular-nums">
            &gt; {String(Math.round(coverage.offline_threshold_seconds / 60))}m silent
          </p>
        </div>

        <div className="rounded-lg border border-slate-200 bg-white p-4">
          <p className="text-xs font-medium uppercase tracking-wider text-slate-500">
            Outdated Agents
          </p>
          <p className="mt-2 text-2xl font-bold tabular-nums text-slate-900">
            {coverage.outdated_agents_count}
          </p>
          <p className="mt-1 font-mono text-xs text-slate-600">
            Target: {coverage.latest_agent_version ?? 'N/A'}
          </p>
        </div>

        <div className="rounded-lg border border-slate-200 bg-white p-4">
          <p className="text-xs font-medium uppercase tracking-wider text-slate-500">
            Failed Collectors
          </p>
          <p className="mt-2 text-2xl font-bold tabular-nums text-rose-700">
            {coverage.failed_collectors_count}
          </p>
          <p className="mt-1 text-xs text-slate-600">Reported on last heartbeat</p>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <div className="rounded-lg border border-slate-200 bg-white">
          <div className="flex items-center justify-between border-b border-slate-200 px-4 py-3">
            <h3 className="flex items-center gap-2 text-sm font-semibold text-slate-900">
              <PackageX className="h-4 w-4 text-amber-700" aria-hidden="true" />
              <span>Assets Without Agent ({coverage.assets_without_agent})</span>
            </h3>
            <span className="text-xs text-slate-500">
              {sourceEntries
                .map(([src, cnt]) => `${SOURCE_LABELS[src] ?? src}: ${String(cnt)}`)
                .join(' · ') || 'Full coverage'}
            </span>
          </div>
          {coverage.uncovered_assets.length === 0 ? (
            <div className="flex items-center gap-2 px-4 py-6 text-sm text-emerald-700">
              <CheckCircle2 className="h-4 w-4 shrink-0" aria-hidden="true" />
              <span>Every active asset has an enrolled endpoint agent.</span>
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="min-w-full divide-y divide-slate-200 text-left text-xs">
                <thead className="bg-slate-50 font-semibold uppercase tracking-wider text-slate-600">
                  <tr>
                    <th className="px-4 py-2.5">Asset</th>
                    <th className="px-4 py-2.5">Source</th>
                    <th className="px-4 py-2.5">Env / Crit</th>
                    <th className="px-4 py-2.5">Last Inventory</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200">
                  {coverage.uncovered_assets.slice(0, 25).map((asset) => {
                    const fresh = formatInventoryFreshness(asset.last_inventory_at);
                    return (
                      <tr key={asset.asset_id}>
                        <td className="px-4 py-2.5">
                          <p className="font-medium text-slate-900">{asset.name}</p>
                          <p className="font-mono text-[11px] text-slate-500">
                            {groupNames.get(asset.owner_group_id) ?? asset.owner_group_id}
                          </p>
                        </td>
                        <td className="px-4 py-2.5 text-slate-700">
                          {SOURCE_LABELS[asset.source] ?? asset.source}
                        </td>
                        <td className="px-4 py-2.5 font-mono text-slate-700">
                          {asset.environment} · C{asset.criticality}
                        </td>
                        <td
                          className={`px-4 py-2.5 tabular-nums ${freshnessTextClass(fresh.level)}`}
                          title={fresh.title}
                        >
                          {fresh.label}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>

        <div className="space-y-6">
          <div className="rounded-lg border border-slate-200 bg-white">
            <div className="border-b border-slate-200 px-4 py-3">
              <h3 className="flex items-center gap-2 text-sm font-semibold text-slate-900">
                <Clock className="h-4 w-4 text-slate-700" aria-hidden="true" />
                <span>Outdated Agent Versions ({coverage.outdated_agents_count})</span>
              </h3>
            </div>
            {coverage.outdated_agents.length === 0 ? (
              <p className="px-4 py-4 text-xs text-emerald-700">
                All active and offline agents match target version{' '}
                <span className="font-mono font-semibold">
                  {coverage.latest_agent_version ?? '—'}
                </span>
                .
              </p>
            ) : (
              <div className="overflow-x-auto">
                <table className="min-w-full divide-y divide-slate-200 text-left text-xs">
                  <thead className="bg-slate-50 font-semibold uppercase tracking-wider text-slate-600">
                    <tr>
                      <th className="px-4 py-2">Host</th>
                      <th className="px-4 py-2">Running</th>
                      <th className="px-4 py-2">Target</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200">
                    {coverage.outdated_agents.map((ag) => (
                      <tr key={ag.agent_id}>
                        <td className="px-4 py-2 font-medium text-slate-900">{ag.hostname}</td>
                        <td className="px-4 py-2 font-mono text-amber-800">{ag.current_version}</td>
                        <td className="px-4 py-2 font-mono text-slate-700">{ag.latest_version}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          <div className="rounded-lg border border-slate-200 bg-white">
            <div className="border-b border-slate-200 px-4 py-3">
              <h3 className="flex items-center gap-2 text-sm font-semibold text-slate-900">
                <AlertTriangle className="h-4 w-4 text-rose-700" aria-hidden="true" />
                <span>Failed Collectors ({coverage.failed_collectors_count})</span>
              </h3>
            </div>
            {coverage.failed_collectors.length === 0 ? (
              <p className="px-4 py-4 text-xs text-emerald-700">
                Zero collector failures reported on latest agent heartbeats.
              </p>
            ) : (
              <div className="overflow-x-auto">
                <table className="min-w-full divide-y divide-slate-200 text-left text-xs">
                  <thead className="bg-slate-50 font-semibold uppercase tracking-wider text-slate-600">
                    <tr>
                      <th className="px-4 py-2">Host</th>
                      <th className="px-4 py-2">Collector</th>
                      <th className="px-4 py-2">Error Code</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200">
                    {coverage.failed_collectors.map((fc, idx) => (
                      <tr key={`${fc.agent_id}-${fc.collector}-${String(idx)}`}>
                        <td className="px-4 py-2 font-medium text-slate-900">{fc.hostname}</td>
                        <td className="px-4 py-2 font-mono text-slate-700">{fc.collector}</td>
                        <td className="px-4 py-2 font-mono text-rose-700">{fc.error_code}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
