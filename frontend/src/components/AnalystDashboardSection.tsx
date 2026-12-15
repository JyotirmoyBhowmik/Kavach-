import { useEffect, useState } from 'react';
import { Download, FileSpreadsheet, FileText, RefreshCw } from 'lucide-react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Legend,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { useAuth } from '../context/AuthContext';
import { SEVERITY_COLORS } from '../lib/reportingDomain';
import { ChartPanel } from './ChartPanel';

export function AnalystDashboardSection() {
  const {
    user,
    dashboardMetrics,
    reportExports,
    refreshDashboardMetrics,
    refreshMyReports,
    generateReportExport,
    downloadReportExport,
    streamCsvReport,
  } = useAuth();

  const [isLoading, setIsLoading] = useState(false);
  const [trendWindow, setTrendWindow] = useState<30 | 90>(90);
  const [queueFilter, setQueueFilter] = useState('');
  const [statusMessage, setStatusMessage] = useState<string | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  useEffect(() => {
    void refreshDashboardMetrics(false);
    void refreshMyReports();
  }, [refreshDashboardMetrics, refreshMyReports]);

  const handleRefresh = async () => {
    setIsLoading(true);
    setErrorMessage(null);
    try {
      await refreshDashboardMetrics(true);
      await refreshMyReports();
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : 'Unable to refresh analyst dashboard.');
    } finally {
      setIsLoading(false);
    }
  };

  const handleExport = async (format: 'pdf' | 'csv') => {
    setErrorMessage(null);
    setStatusMessage(null);
    try {
      const created = await generateReportExport({
        report_type: 'analyst',
        format,
      });
      setStatusMessage(`Exported ${created.filename} (${created.size_bytes} bytes).`);
      await downloadReportExport(created.id);
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : 'Report export failed.');
    }
  };

  const handleStreamCsv = async () => {
    setErrorMessage(null);
    setStatusMessage(null);
    try {
      await streamCsvReport('analyst');
      setStatusMessage('Streamed analyst operations CSV report.');
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : 'CSV stream failed.');
    }
  };

  const severityItems = dashboardMetrics?.open_findings_by_severity.items ?? [];
  const mttrItems = dashboardMetrics?.mttr_by_severity.items ?? [];
  const mttrChartData = mttrItems.map((item) => ({
    severity: item.severity,
    avg_mttr_hours: item.avg_mttr_hours ?? 0,
    resolved_count: item.resolved_count,
  }));
  const trendItems = (dashboardMetrics?.trend_90d.items ?? []).slice(-trendWindow);
  const coverage = dashboardMetrics?.coverage_by_source;
  const groupItems = dashboardMetrics?.findings_by_group ?? [];
  const topAssets = dashboardMetrics?.top_risky_assets ?? [];
  const kevItems = dashboardMetrics?.open_kev_findings.items ?? [];
  const health = dashboardMetrics?.connector_health;
  const sla = dashboardMetrics?.sla_compliance;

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

  const coveragePct =
    coverage && coverage.total_assets > 0
      ? Math.round((coverage.covered_assets / coverage.total_assets) * 100)
      : 0;
  const scopeLabel =
    dashboardMetrics?.scope_key === 'tenant' ? 'Organization-wide' : 'Assigned groups';

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-start justify-between gap-4">
        <div className="min-w-0">
          <h1 className="text-2xl font-bold tracking-tight text-slate-900 text-balance">
            Analyst Dashboard
          </h1>
          <p className="mt-1 text-sm text-slate-600 max-w-2xl">
            Operational vulnerability metrics, remediation velocity (MTTR), scanner source
            coverage, connector health, and SLA triage queues scoped to your assigned authorization
            boundary.
          </p>
          {dashboardMetrics && (
            <p className="mt-1.5 text-xs text-slate-500 tabular-nums">
              Role: {user?.role}
              <span aria-hidden="true"> · </span>
              Scope: {scopeLabel}
              <span aria-hidden="true"> · </span>
              Updated {new Date(dashboardMetrics.generated_at).toLocaleString()}
            </p>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={() => void handleRefresh()}
            disabled={isLoading}
            className="inline-flex min-h-10 items-center gap-2 rounded-md border border-slate-300 bg-white px-3.5 py-2 text-xs font-medium text-slate-800 hover:bg-slate-50 disabled:opacity-60 whitespace-nowrap shrink-0 transition-colors duration-150 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${isLoading ? 'animate-spin' : ''}`} aria-hidden="true" />
            <span>{isLoading ? 'Refreshing…' : 'Refresh'}</span>
          </button>
          <button
            type="button"
            onClick={() => void handleStreamCsv()}
            className="inline-flex min-h-10 items-center gap-2 rounded-md border border-slate-300 bg-white px-3.5 py-2 text-xs font-medium text-slate-800 hover:bg-slate-50 whitespace-nowrap shrink-0 transition-colors duration-150 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
          >
            <FileSpreadsheet className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Stream CSV</span>
          </button>
          <button
            type="button"
            onClick={() => void handleExport('pdf')}
            className="inline-flex min-h-10 items-center gap-2 rounded-md bg-slate-900 px-3.5 py-2 text-xs font-medium text-white hover:bg-slate-800 whitespace-nowrap shrink-0 transition-colors duration-150 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
          >
            <FileText className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Export PDF</span>
          </button>
        </div>
      </header>

      {(statusMessage || errorMessage) && (
        <div
          role={errorMessage ? 'alert' : 'status'}
          className={`rounded-md border px-4 py-3 text-xs font-medium ${
            errorMessage
              ? 'border-red-200 bg-red-50 text-red-800'
              : 'border-emerald-200 bg-emerald-50 text-emerald-800'
          }`}
        >
          {errorMessage ?? statusMessage}
        </div>
      )}

      {/* Analyst Operations KPI Strip */}
      <section aria-label="Analyst KPI strip" className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <div className="rounded-lg border border-slate-200 bg-white p-5">
          <p className="text-xs font-medium text-slate-500">Overdue SLA Findings</p>
          <p className="mt-2 text-2xl font-bold tracking-tight text-red-700 tabular-nums">
            {sla?.overdue_count ?? 0}
          </p>
          <p className="mt-1 text-xs text-slate-600 tabular-nums">
            {(sla?.compliance_pct ?? 100).toFixed(1)}% compliant ({sla?.compliant_count ?? 0}/
            {sla?.total_evaluated ?? 0})
          </p>
        </div>

        <div className="rounded-lg border border-slate-200 bg-white p-5">
          <p className="text-xs font-medium text-slate-500">Open CISA KEV Queue</p>
          <p className="mt-2 text-2xl font-bold tracking-tight text-slate-900 tabular-nums">
            {dashboardMetrics?.open_kev_findings.total_open_kev ?? 0}
          </p>
          <p className="mt-1 text-xs text-slate-600 tabular-nums">
            {dashboardMetrics?.open_kev_findings.overdue_kev_count ?? 0} overdue KEV items
          </p>
        </div>

        <div className="rounded-lg border border-slate-200 bg-white p-5">
          <p className="text-xs font-medium text-slate-500">Asset Scanner Coverage</p>
          <p className="mt-2 text-2xl font-bold tracking-tight text-slate-900 tabular-nums">
            {coveragePct}%
          </p>
          <p className="mt-1 text-xs text-slate-600 tabular-nums">
            {coverage?.covered_assets ?? 0} / {coverage?.total_assets ?? 0} active assets covered
          </p>
        </div>

        <div className="rounded-lg border border-slate-200 bg-white p-5">
          <p className="text-xs font-medium text-slate-500">Connector &amp; Collector Health</p>
          <p className="mt-2 text-2xl font-bold tracking-tight text-slate-900 tabular-nums">
            {health?.healthy_count ?? 0} / {health?.connectors_total ?? 0}
          </p>
          <p className="mt-1 text-xs text-slate-600 tabular-nums">
            {health?.error_count ?? 0} failing connectors · {health?.collectors_online ?? 0}/
            {health?.collectors_total ?? 0} collectors online
          </p>
        </div>
      </section>

      {/* Severity + MTTR Row */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <ChartPanel
          id="analyst-severity-chart"
          title="Open Findings by Severity"
          subtitle={`Total active findings: ${dashboardMetrics?.open_findings_by_severity.total_open ?? 0}`}
          chart={
            <div className="h-64 w-full" role="img" aria-label="Bar chart of open findings by severity">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={severityItems} margin={{ top: 8, right: 12, left: 0, bottom: 4 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#E2E8F0" />
                  <XAxis dataKey="severity" tick={{ fontSize: 12, fill: '#475569' }} />
                  <YAxis allowDecimals={false} tick={{ fontSize: 12, fill: '#475569' }} />
                  <Tooltip />
                  <Bar dataKey="count" name="Open Findings" radius={[4, 4, 0, 0]}>
                    {severityItems.map((entry) => (
                      <Cell
                        key={entry.severity}
                        fill={SEVERITY_COLORS[entry.severity] ?? '#475569'}
                      />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
          }
          table={
            <table className="w-full text-left text-sm">
              <thead className="border-b border-slate-200 bg-slate-50 text-xs font-semibold uppercase text-slate-600">
                <tr>
                  <th scope="col" className="px-4 py-2.5">Severity</th>
                  <th scope="col" className="px-4 py-2.5 text-right">Open Count</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200">
                {severityItems.map((item) => (
                  <tr key={item.severity}>
                    <td className="px-4 py-2.5 font-medium capitalize">{item.severity}</td>
                    <td className="px-4 py-2.5 text-right font-mono tabular-nums">{item.count}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          }
        />

        <ChartPanel
          id="analyst-mttr-chart"
          title="MTTR by Severity (Hours)"
          subtitle="Mean time from first discovery to fixed/verified remediation"
          chart={
            <div className="h-64 w-full" role="img" aria-label="Bar chart of mean time to remediate in hours by severity">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={mttrChartData} margin={{ top: 8, right: 12, left: 0, bottom: 4 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#E2E8F0" />
                  <XAxis dataKey="severity" tick={{ fontSize: 12, fill: '#475569' }} />
                  <YAxis tick={{ fontSize: 12, fill: '#475569' }} />
                  <Tooltip />
                  <Bar dataKey="avg_mttr_hours" name="Avg MTTR (hrs)" fill="#0F172A" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          }
          table={
            <table className="w-full text-left text-sm">
              <thead className="border-b border-slate-200 bg-slate-50 text-xs font-semibold uppercase text-slate-600">
                <tr>
                  <th scope="col" className="px-4 py-2.5">Severity</th>
                  <th scope="col" className="px-4 py-2.5 text-right">Resolved</th>
                  <th scope="col" className="px-4 py-2.5 text-right">Avg Hours</th>
                  <th scope="col" className="px-4 py-2.5 text-right">Avg Days</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200">
                {mttrItems.map((item) => (
                  <tr key={item.severity}>
                    <td className="px-4 py-2.5 font-medium capitalize">{item.severity}</td>
                    <td className="px-4 py-2.5 text-right font-mono tabular-nums">{item.resolved_count}</td>
                    <td className="px-4 py-2.5 text-right font-mono tabular-nums">
                      {item.avg_mttr_hours !== null ? item.avg_mttr_hours.toFixed(1) : '—'}
                    </td>
                    <td className="px-4 py-2.5 text-right font-mono tabular-nums">
                      {item.avg_mttr_days !== null ? item.avg_mttr_days.toFixed(2) : '—'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          }
        />
      </div>

      {/* 90-Day Trend + Source Coverage */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <ChartPanel
          id="analyst-trend-chart"
          title="New vs Closed Trend"
          subtitle={`Window total: +${dashboardMetrics?.trend_90d.total_new ?? 0} new / -${dashboardMetrics?.trend_90d.total_closed ?? 0} closed`}
          headerRight={
            <div role="group" aria-label="Trend window" className="inline-flex rounded-md border border-slate-300 bg-white p-0.5">
              <button
                type="button"
                onClick={() => setTrendWindow(30)}
                aria-pressed={trendWindow === 30}
                className={`rounded px-2 py-1 text-xs font-medium ${
                  trendWindow === 30 ? 'bg-slate-900 text-white' : 'text-slate-700 hover:bg-slate-100'
                }`}
              >
                30d
              </button>
              <button
                type="button"
                onClick={() => setTrendWindow(90)}
                aria-pressed={trendWindow === 90}
                className={`rounded px-2 py-1 text-xs font-medium ${
                  trendWindow === 90 ? 'bg-slate-900 text-white' : 'text-slate-700 hover:bg-slate-100'
                }`}
              >
                90d
              </button>
            </div>
          }
          chart={
            <div className="h-64 w-full" role="img" aria-label="Area chart of new vs closed findings">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={trendItems} margin={{ top: 8, right: 12, left: 0, bottom: 4 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#E2E8F0" />
                  <XAxis dataKey="date" tick={{ fontSize: 11, fill: '#475569' }} minTickGap={20} />
                  <YAxis allowDecimals={false} tick={{ fontSize: 12, fill: '#475569' }} />
                  <Tooltip />
                  <Legend />
                  <Area type="monotone" dataKey="new_count" name="New" stroke="#DC2626" fill="#FEE2E2" />
                  <Area type="monotone" dataKey="closed_count" name="Closed" stroke="#0D9488" fill="#CCFBF1" />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          }
          table={
            <table className="w-full text-left text-sm">
              <thead className="border-b border-slate-200 bg-slate-50 text-xs font-semibold uppercase text-slate-600">
                <tr>
                  <th scope="col" className="px-4 py-2.5">Date</th>
                  <th scope="col" className="px-4 py-2.5 text-right">New</th>
                  <th scope="col" className="px-4 py-2.5 text-right">Closed</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200">
                {trendItems
                  .filter((p) => p.new_count > 0 || p.closed_count > 0)
                  .slice(-20)
                  .map((p) => (
                    <tr key={p.date}>
                      <td className="px-4 py-2 font-mono text-xs">{p.date}</td>
                      <td className="px-4 py-2 text-right font-mono tabular-nums text-red-700">{p.new_count}</td>
                      <td className="px-4 py-2 text-right font-mono tabular-nums text-emerald-700">{p.closed_count}</td>
                    </tr>
                  ))}
                {trendItems.every((p) => p.new_count === 0 && p.closed_count === 0) && (
                  <tr>
                    <td colSpan={3} className="px-4 py-4 text-center text-xs text-slate-500">
                      No finding activity recorded in this window.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          }
        />

        <ChartPanel
          id="analyst-coverage-chart"
          title="Coverage by Source"
          subtitle="Distinct assets and findings reported across ingestion sources"
          chart={
            <div className="h-64 w-full" role="img" aria-label="Bar chart of coverage by source">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={coverage?.items ?? []} margin={{ top: 8, right: 12, left: 0, bottom: 4 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#E2E8F0" />
                  <XAxis dataKey="source" tick={{ fontSize: 12, fill: '#475569' }} />
                  <YAxis allowDecimals={false} tick={{ fontSize: 12, fill: '#475569' }} />
                  <Tooltip />
                  <Legend />
                  <Bar dataKey="assets_count" name="Assets Covered" fill="#0D9488" radius={[4, 4, 0, 0]} />
                  <Bar dataKey="open_count" name="Open Findings" fill="#475569" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          }
          table={
            <table className="w-full text-left text-sm">
              <thead className="border-b border-slate-200 bg-slate-50 text-xs font-semibold uppercase text-slate-600">
                <tr>
                  <th scope="col" className="px-4 py-2.5">Source</th>
                  <th scope="col" className="px-4 py-2.5 text-right">Assets</th>
                  <th scope="col" className="px-4 py-2.5 text-right">Total Findings</th>
                  <th scope="col" className="px-4 py-2.5 text-right">Open</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200">
                {(coverage?.items ?? []).map((src) => (
                  <tr key={src.source}>
                    <td className="px-4 py-2.5 font-mono text-xs font-medium">{src.source}</td>
                    <td className="px-4 py-2.5 text-right font-mono tabular-nums">{src.assets_count}</td>
                    <td className="px-4 py-2.5 text-right font-mono tabular-nums">{src.findings_count}</td>
                    <td className="px-4 py-2.5 text-right font-mono tabular-nums">{src.open_count}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          }
        />
      </div>

      {/* Findings by Group */}
      <ChartPanel
        id="analyst-group-chart"
        title="Findings by Owning Group"
        subtitle="Open backlog, overdue items, and average risk score per team"
        chart={
          <div className="h-64 w-full" role="img" aria-label="Bar chart of findings by group">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={groupItems} margin={{ top: 8, right: 16, left: 0, bottom: 4 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#E2E8F0" />
                <XAxis dataKey="group_name" tick={{ fontSize: 12, fill: '#475569' }} />
                <YAxis allowDecimals={false} tick={{ fontSize: 12, fill: '#475569' }} />
                <Tooltip />
                <Legend />
                <Bar dataKey="open_count" name="Open" fill="#0F172A" radius={[4, 4, 0, 0]} />
                <Bar dataKey="critical_high_count" name="Crit/High" fill="#EA580C" radius={[4, 4, 0, 0]} />
                <Bar dataKey="overdue_count" name="Overdue" fill="#DC2626" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        }
        table={
          <table className="w-full text-left text-sm">
            <thead className="border-b border-slate-200 bg-slate-50 text-xs font-semibold uppercase text-slate-600">
              <tr>
                <th scope="col" className="px-4 py-2.5">Group</th>
                <th scope="col" className="px-4 py-2.5 text-right">Open</th>
                <th scope="col" className="px-4 py-2.5 text-right">Crit/High</th>
                <th scope="col" className="px-4 py-2.5 text-right">Overdue</th>
                <th scope="col" className="px-4 py-2.5 text-right">Avg Risk</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200">
              {groupItems.map((g) => (
                <tr key={g.group_id}>
                  <td className="px-4 py-2.5 font-medium">{g.group_name}</td>
                  <td className="px-4 py-2.5 text-right font-mono tabular-nums">{g.open_count}</td>
                  <td className="px-4 py-2.5 text-right font-mono tabular-nums">{g.critical_high_count}</td>
                  <td className="px-4 py-2.5 text-right font-mono tabular-nums text-red-700">{g.overdue_count}</td>
                  <td className="px-4 py-2.5 text-right font-mono tabular-nums">{g.avg_risk_score.toFixed(1)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        }
      />

      {/* Connector & Collector Health */}
      <section aria-labelledby="analyst-connector-health-heading" className="rounded-lg border border-slate-200 bg-white">
        <div className="border-b border-slate-200 px-6 py-4">
          <h2 id="analyst-connector-health-heading" className="text-base font-semibold text-slate-900">
            Connector &amp; Collector Health
          </h2>
          <p className="mt-0.5 text-xs text-slate-600 tabular-nums">
            {health?.connectors_total ?? 0} connectors ({health?.open_alerts_count ?? 0} open alerts) ·{' '}
            {health?.collectors_online ?? 0}/{health?.collectors_total ?? 0} collectors online
          </p>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="border-b border-slate-200 bg-slate-50 text-xs font-semibold uppercase text-slate-600">
              <tr>
                <th scope="col" className="px-6 py-3">Connector / Collector</th>
                <th scope="col" className="px-6 py-3">Type · Schedule</th>
                <th scope="col" className="px-6 py-3">Status</th>
                <th scope="col" className="px-6 py-3 text-right">Failures / Queue</th>
                <th scope="col" className="px-6 py-3">Last Success / Heartbeat</th>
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
                    {conn.last_success_at ? new Date(conn.last_success_at).toLocaleString() : 'Never'}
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
                    {coll.last_heartbeat ? new Date(coll.last_heartbeat).toLocaleString() : 'No heartbeat'}
                  </td>
                </tr>
              ))}
              {(health?.connectors?.length ?? 0) === 0 &&
                (health?.collectors?.length ?? 0) === 0 && (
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

      {/* Operational Queue Filter */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <label htmlFor="analyst-queue-filter" className="text-xs font-medium text-slate-700">
          Filter KEV &amp; Risky Assets
        </label>
        <input
          id="analyst-queue-filter"
          type="search"
          value={queueFilter}
          onChange={(e) => setQueueFilter(e.target.value)}
          placeholder="Search by CVE, asset name, environment, or group…"
          className="w-full sm:w-80 rounded-md border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 placeholder:text-slate-400 focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-slate-900"
        />
      </div>

      {/* Open KEV Queue + Top 10 Risky Assets */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <section aria-labelledby="analyst-kev-heading" className="rounded-lg border border-slate-200 bg-white">
          <div className="border-b border-slate-200 px-6 py-4">
            <h2 id="analyst-kev-heading" className="text-base font-semibold text-slate-900">
              Open CISA KEV Findings
            </h2>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="border-b border-slate-200 bg-slate-50 text-xs font-semibold uppercase text-slate-600">
                <tr>
                  <th scope="col" className="px-4 py-2.5">CVE · Asset</th>
                  <th scope="col" className="px-4 py-2.5">Status</th>
                  <th scope="col" className="px-4 py-2.5 text-right">Risk</th>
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

        <section aria-labelledby="analyst-top-assets-heading" className="rounded-lg border border-slate-200 bg-white">
          <div className="border-b border-slate-200 px-6 py-4">
            <h2 id="analyst-top-assets-heading" className="text-base font-semibold text-slate-900">
              Top 10 Risky Assets
            </h2>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="border-b border-slate-200 bg-slate-50 text-xs font-semibold uppercase text-slate-600">
                <tr>
                  <th scope="col" className="px-4 py-2.5">Asset</th>
                  <th scope="col" className="px-4 py-2.5 text-right">Open</th>
                  <th scope="col" className="px-4 py-2.5 text-right">Aggregate Risk</th>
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
                      <td className="px-4 py-2.5 text-right font-mono tabular-nums">{asset.open_count}</td>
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

      {/* Requester-Only Generated Reports */}
      <section aria-labelledby="analyst-reports-heading" className="rounded-lg border border-slate-200 bg-white">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 px-6 py-4">
          <div>
            <h2 id="analyst-reports-heading" className="text-base font-semibold text-slate-900">
              My Report Exports (Requester-Only)
            </h2>
          </div>
          <button
            type="button"
            onClick={() => void handleExport('csv')}
            className="inline-flex min-h-9 items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50"
          >
            <FileSpreadsheet className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Save CSV Snapshot</span>
          </button>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="border-b border-slate-200 bg-slate-50 text-xs font-semibold uppercase text-slate-600">
              <tr>
                <th scope="col" className="px-6 py-3">Title</th>
                <th scope="col" className="px-6 py-3">Format</th>
                <th scope="col" className="px-6 py-3 text-right">Size</th>
                <th scope="col" className="px-6 py-3 text-right">Download</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200">
              {reportExports.length === 0 ? (
                <tr>
                  <td colSpan={4} className="px-6 py-5 text-center text-xs text-slate-500">
                    No generated reports yet.
                  </td>
                </tr>
              ) : (
                reportExports.map((rep) => (
                  <tr key={rep.id}>
                    <td className="px-6 py-3 font-medium text-slate-900">{rep.title}</td>
                    <td className="px-6 py-3 font-mono text-xs text-slate-600">
                      {rep.format.toUpperCase()} · {rep.report_type}
                    </td>
                    <td className="px-6 py-3 text-right font-mono tabular-nums text-xs">
                      {(rep.size_bytes / 1024).toFixed(1)} KB
                    </td>
                    <td className="px-6 py-3 text-right">
                      <button
                        type="button"
                        onClick={() => void downloadReportExport(rep.id)}
                        className="inline-flex min-h-8 items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1 text-xs font-medium text-slate-800 hover:bg-slate-50"
                      >
                        <Download className="h-3.5 w-3.5" aria-hidden="true" />
                        <span>Download</span>
                      </button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
