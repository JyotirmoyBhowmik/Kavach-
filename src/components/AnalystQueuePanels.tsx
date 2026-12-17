import type { DashboardMetricsResponse } from '../types/api';

interface AnalystQueuePanelsProps {
  metrics: DashboardMetricsResponse | null;
  queueFilter: string;
  onQueueFilterChange: (value: string) => void;
}

export function AnalystQueuePanels({
  metrics,
  queueFilter,
  onQueueFilterChange,
}: AnalystQueuePanelsProps) {
  const health = metrics?.connector_health;
  const topAssets = metrics?.top_risky_assets ?? [];
  const kevItems = metrics?.open_kev_findings.items ?? [];
  const normalizedQueueFilter = queueFilter.trim().toLowerCase();

  const filteredKevItems = normalizedQueueFilter
    ? kevItems.filter(
        (item) =>
          (item.cve_id ?? '').toLowerCase().includes(normalizedQueueFilter) ||
          item.asset_name.toLowerCase().includes(normalizedQueueFilter) ||
          item.title.toLowerCase().includes(normalizedQueueFilter),
      )
    : kevItems;

  const filteredTopAssets = normalizedQueueFilter
    ? topAssets.filter(
        (asset) =>
          asset.asset_name.toLowerCase().includes(normalizedQueueFilter) ||
          asset.owner_group_name.toLowerCase().includes(normalizedQueueFilter) ||
          asset.environment.toLowerCase().includes(normalizedQueueFilter),
      )
    : topAssets;

  return (
    <div className="space-y-6">
      <section
        aria-labelledby="analyst-connector-health-heading"
        className="rounded-lg border border-slate-200 bg-white"
      >
        <div className="border-b border-slate-200 px-6 py-4">
          <h2
            id="analyst-connector-health-heading"
            className="text-base font-semibold text-slate-900"
          >
            Connector &amp; Collector Health
          </h2>
          <p className="mt-0.5 text-xs text-slate-600 tabular-nums">
            {health?.connectors_total ?? 0} connectors ({health?.open_alerts_count ?? 0} open
            alerts) · {health?.collectors_online ?? 0}/{health?.collectors_total ?? 0} collectors
            online
          </p>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="border-b border-slate-200 bg-slate-50 text-xs font-semibold uppercase text-slate-600">
              <tr>
                <th scope="col" className="px-6 py-3">
                  Connector / Collector
                </th>
                <th scope="col" className="px-6 py-3">
                  Type · Schedule
                </th>
                <th scope="col" className="px-6 py-3">
                  Status
                </th>
                <th scope="col" className="px-6 py-3 text-right">
                  Failures / Queue
                </th>
                <th scope="col" className="px-6 py-3">
                  Last Success / Heartbeat
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200">
              {(health?.connectors ?? []).map((conn) => (
                <tr key={conn.connector_id} className="hover:bg-slate-50">
                  <td className="px-6 py-3 font-medium text-slate-900">{conn.name}</td>
                  <td className="px-6 py-3 font-mono text-xs text-slate-600">
                    {conn.type} · {conn.schedule}
                  </td>
                  <td className="px-6 py-3 font-mono text-xs">
                    <span
                      className={
                        conn.status === 'error' || conn.consecutive_failures > 0
                          ? 'text-red-700 font-semibold'
                          : conn.status === 'disabled'
                            ? 'text-slate-500'
                            : 'text-emerald-700 font-semibold'
                      }
                    >
                      {conn.status}
                    </span>
                  </td>
                  <td className="px-6 py-3 text-right font-mono tabular-nums text-xs">
                    {conn.consecutive_failures} failures · {conn.open_alerts_count} alerts
                  </td>
                  <td className="px-6 py-3 font-mono text-xs text-slate-600">
                    {conn.last_success_at
                      ? new Date(conn.last_success_at).toLocaleString()
                      : 'Never'}
                  </td>
                </tr>
              ))}
              {(health?.collectors ?? []).map((coll) => (
                <tr key={coll.collector_id} className="hover:bg-slate-50">
                  <td className="px-6 py-3 font-medium text-slate-900">{coll.name}</td>
                  <td className="px-6 py-3 font-mono text-xs text-slate-600">private collector</td>
                  <td className="px-6 py-3 font-mono text-xs">
                    <span
                      className={
                        coll.status === 'active'
                          ? 'text-emerald-700 font-semibold'
                          : 'text-red-700 font-semibold'
                      }
                    >
                      {coll.status}
                    </span>
                  </td>
                  <td className="px-6 py-3 text-right font-mono tabular-nums text-xs">
                    queue depth {coll.queue_depth}
                  </td>
                  <td className="px-6 py-3 font-mono text-xs text-slate-600">
                    {coll.last_heartbeat
                      ? new Date(coll.last_heartbeat).toLocaleString()
                      : 'No heartbeat'}
                  </td>
                </tr>
              ))}
              {(health?.connectors.length ?? 0) === 0 && (health?.collectors.length ?? 0) === 0 && (
                <tr>
                  <td colSpan={5} className="px-6 py-6 text-center text-xs text-slate-500">
                    No connectors or private collectors configured in this scope.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </section>

      <div className="flex flex-wrap items-center justify-between gap-3">
        <label htmlFor="analyst-queue-filter" className="text-xs font-medium text-slate-700">
          Filter KEV &amp; Risky Assets
        </label>
        <input
          id="analyst-queue-filter"
          type="search"
          value={queueFilter}
          onChange={(e) => {
            onQueueFilterChange(e.target.value);
          }}
          placeholder="Search by CVE, asset name, environment, or group…"
          className="w-full sm:w-80 rounded-md border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 placeholder:text-slate-400"
        />
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <section
          aria-labelledby="analyst-kev-heading"
          className="rounded-lg border border-slate-200 bg-white"
        >
          <div className="border-b border-slate-200 px-6 py-4">
            <h2 id="analyst-kev-heading" className="text-base font-semibold text-slate-900">
              Open CISA KEV Findings
            </h2>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="border-b border-slate-200 bg-slate-50 text-xs font-semibold uppercase text-slate-600">
                <tr>
                  <th scope="col" className="px-4 py-2.5">
                    CVE · Asset
                  </th>
                  <th scope="col" className="px-4 py-2.5">
                    Status
                  </th>
                  <th scope="col" className="px-4 py-2.5 text-right">
                    Risk
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200">
                {filteredKevItems.length === 0 ? (
                  <tr>
                    <td colSpan={3} className="px-4 py-6 text-center text-xs text-slate-500">
                      {normalizedQueueFilter
                        ? 'No active KEV findings match your filter.'
                        : 'No active KEV findings in scope.'}
                    </td>
                  </tr>
                ) : (
                  filteredKevItems.slice(0, 10).map((item) => (
                    <tr key={item.finding_id}>
                      <td className="px-4 py-2.5">
                        <p className="font-mono text-xs font-semibold text-slate-900">
                          {item.cve_id ?? 'N/A'} · {item.asset_name}
                        </p>
                        <p className="text-xs text-slate-600 truncate max-w-xs">{item.title}</p>
                      </td>
                      <td className="px-4 py-2.5 font-mono text-xs">
                        {item.status}
                        {item.is_overdue && <span className="text-red-700"> · overdue</span>}
                      </td>
                      <td className="px-4 py-2.5 text-right font-mono font-semibold tabular-nums">
                        {item.risk_score.toFixed(1)}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </section>

        <section
          aria-labelledby="analyst-top-assets-heading"
          className="rounded-lg border border-slate-200 bg-white"
        >
          <div className="border-b border-slate-200 px-6 py-4">
            <h2 id="analyst-top-assets-heading" className="text-base font-semibold text-slate-900">
              Top 10 Risky Assets
            </h2>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="border-b border-slate-200 bg-slate-50 text-xs font-semibold uppercase text-slate-600">
                <tr>
                  <th scope="col" className="px-4 py-2.5">
                    Asset
                  </th>
                  <th scope="col" className="px-4 py-2.5 text-right">
                    Open
                  </th>
                  <th scope="col" className="px-4 py-2.5 text-right">
                    Aggregate Risk
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200">
                {filteredTopAssets.length === 0 ? (
                  <tr>
                    <td colSpan={3} className="px-4 py-6 text-center text-xs text-slate-500">
                      {normalizedQueueFilter
                        ? 'No risky assets match your filter.'
                        : 'No open findings on active assets.'}
                    </td>
                  </tr>
                ) : (
                  filteredTopAssets.map((asset) => (
                    <tr key={asset.asset_id}>
                      <td className="px-4 py-2.5">
                        <p className="font-medium text-slate-900">{asset.asset_name}</p>
                        <p className="text-xs text-slate-500">
                          {asset.environment} · {asset.owner_group_name}
                        </p>
                      </td>
                      <td className="px-4 py-2.5 text-right font-mono tabular-nums">
                        {asset.open_count}
                      </td>
                      <td className="px-4 py-2.5 text-right font-mono font-semibold tabular-nums">
                        {asset.aggregate_risk_score.toFixed(1)}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </section>
      </div>
    </div>
  );
}
