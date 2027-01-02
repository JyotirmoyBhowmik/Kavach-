import { useCallback, useEffect, useMemo, useState } from 'react';
import { AlertTriangle, FileSpreadsheet, FileText, RefreshCw, Trophy } from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Legend,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { useAuth } from '../context/AuthContext';
import { extractApiErrorMessage } from '../lib/kavachDomain';
import { buildTeamLeaderboard } from '../lib/teamLeaderboard';
import { AnalystQueuePanels } from './AnalystQueuePanels';
import { ChartPanel } from './ChartPanel';
import {
  FindingsTrendPanel,
  GroupBacklogPanel,
  SeverityDistributionPanel,
} from './DashboardTrendPanels';
import { RatingTrendPanel } from './RatingTrendPanel';
import { ReportExportsPanel } from './ReportExportsPanel';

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

  const loadMetrics = useCallback(
    async (forceRefresh: boolean) => {
      setIsLoading(true);
      setErrorMessage(null);
      try {
        await Promise.all([refreshDashboardMetrics(forceRefresh), refreshMyReports()]);
      } catch (err) {
        setErrorMessage(extractApiErrorMessage(err));
      } finally {
        setIsLoading(false);
      }
    },
    [refreshDashboardMetrics, refreshMyReports],
  );

  useEffect(() => {
    void loadMetrics(false);
  }, [loadMetrics]);

  const handleExport = async (format: 'pdf' | 'csv') => {
    setErrorMessage(null);
    setStatusMessage(null);
    try {
      const created = await generateReportExport({ report_type: 'analyst', format });
      setStatusMessage(`Exported ${created.filename} (${String(created.size_bytes)} bytes).`);
      await downloadReportExport(created.id);
    } catch (err) {
      setErrorMessage(extractApiErrorMessage(err));
    }
  };

  const handleStreamCsv = async () => {
    setErrorMessage(null);
    setStatusMessage(null);
    try {
      await streamCsvReport('analyst');
      setStatusMessage('Streamed analyst operations CSV report.');
    } catch (err) {
      setErrorMessage(extractApiErrorMessage(err));
    }
  };

  const mttrItems = dashboardMetrics?.mttr_by_severity.items ?? [];
  const leaderboard = useMemo(
    () => buildTeamLeaderboard(dashboardMetrics?.findings_by_group ?? []),
    [dashboardMetrics?.findings_by_group],
  );
  const mttrChartData = mttrItems.map((item) => ({
    severity: item.severity,
    avg_mttr_hours: item.avg_mttr_hours ?? 0,
    resolved_count: item.resolved_count,
  }));
  const coverage = dashboardMetrics?.coverage_by_source;
  const health = dashboardMetrics?.connector_health;
  const sla = dashboardMetrics?.sla_compliance;
  const reopen = dashboardMetrics?.reopen_metrics;
  const agentCoverage = dashboardMetrics?.agent_coverage;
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
            Operational vulnerability metrics, remediation velocity (MTTR), scanner coverage,
            connector health, and SLA triage queues scoped to your authorization boundary.
          </p>
          {dashboardMetrics && (
            <p className="mt-1.5 text-xs text-slate-500 tabular-nums">
              Role: {user?.role} · Scope: {scopeLabel} · Updated{' '}
              {new Date(dashboardMetrics.generated_at).toLocaleString()}
            </p>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={() => void loadMetrics(true)}
            disabled={isLoading}
            className="inline-flex min-h-10 items-center gap-2 rounded-md border border-slate-300 bg-white px-3.5 py-2 text-xs font-medium text-slate-800 hover:bg-slate-50 disabled:opacity-60"
          >
            <RefreshCw
              className={`h-3.5 w-3.5 ${isLoading ? 'animate-spin' : ''}`}
              aria-hidden="true"
            />
            <span>{isLoading ? 'Refreshing…' : 'Refresh'}</span>
          </button>
          <button
            type="button"
            onClick={() => void handleStreamCsv()}
            className="inline-flex min-h-10 items-center gap-2 rounded-md border border-slate-300 bg-white px-3.5 py-2 text-xs font-medium text-slate-800 hover:bg-slate-50"
          >
            <FileSpreadsheet className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Stream CSV</span>
          </button>
          <button
            type="button"
            onClick={() => void handleExport('pdf')}
            className="inline-flex min-h-10 items-center gap-2 rounded-md bg-slate-900 px-3.5 py-2 text-xs font-medium text-white hover:bg-slate-800"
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

      {isLoading && !dashboardMetrics && (
        <div className="rounded-lg border border-slate-200 bg-white p-8 text-center text-sm text-slate-500">
          Loading analyst metrics and triage queues…
        </div>
      )}

      {sla && sla.overdue_count > 0 && (
        <div
          role="alert"
          className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-red-300 bg-red-50 px-4 py-3 text-xs text-red-950"
        >
          <div className="flex items-center gap-2.5">
            <AlertTriangle className="h-4 w-4 shrink-0 text-red-700" aria-hidden="true" />
            <p className="font-semibold">
              SLA Breach Alert: <span className="font-mono tabular-nums">{sla.overdue_count}</span>{' '}
              overdue {sla.overdue_count === 1 ? 'finding' : 'findings'} require triage
              {sla.approaching_count > 0 && (
                <>
                  {' '}
                  · <span className="font-mono tabular-nums">{sla.approaching_count}</span>{' '}
                  approaching deadline
                </>
              )}
            </p>
          </div>
          <span className="font-mono tabular-nums text-red-800">
            Compliance: {sla.compliance_pct.toFixed(1)}%
          </span>
        </div>
      )}

      <section
        aria-label="Analyst KPI strip"
        className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3"
      >
        <div className="rounded-lg border border-slate-200 bg-white p-5">
          <p className="text-xs font-medium text-slate-500">Overdue SLA Findings</p>
          <p className="mt-2 font-mono text-2xl font-bold tracking-tight text-red-700 tabular-nums">
            {sla?.overdue_count ?? 0}
          </p>
          <p className="mt-1 text-xs text-slate-600 tabular-nums">
            {(sla?.compliance_pct ?? 100).toFixed(1)}% compliant ({sla?.compliant_count ?? 0}/
            {sla?.total_evaluated ?? 0})
          </p>
        </div>
        <div className="rounded-lg border border-slate-200 bg-white p-5">
          <p className="text-xs font-medium text-slate-500">Open CISA KEV Queue</p>
          <p className="mt-2 font-mono text-2xl font-bold tracking-tight text-slate-900 tabular-nums">
            {dashboardMetrics?.open_kev_findings.total_open_kev ?? 0}
          </p>
          <p className="mt-1 text-xs text-slate-600 tabular-nums">
            {dashboardMetrics?.open_kev_findings.overdue_kev_count ?? 0} overdue KEV items
          </p>
        </div>
        <div className="rounded-lg border border-slate-200 bg-white p-5">
          <p className="text-xs font-medium text-slate-500">Reopen Rate</p>
          <p className="mt-2 font-mono text-2xl font-bold tracking-tight text-slate-900 tabular-nums">
            {(reopen?.reopen_rate_pct ?? 0).toFixed(1)}%
          </p>
          <p className="mt-1 text-xs text-slate-600 tabular-nums">
            {reopen?.reopened_findings_count ?? 0} / {reopen?.ever_resolved_count ?? 0} resolved ·{' '}
            {reopen?.total_reopened_events ?? 0} regressions
          </p>
        </div>
        <div className="rounded-lg border border-slate-200 bg-white p-5">
          <p className="text-xs font-medium text-slate-500">Endpoint Agent Coverage</p>
          <p className="mt-2 font-mono text-2xl font-bold tracking-tight text-slate-900 tabular-nums">
            {(agentCoverage?.coverage_pct ?? 0).toFixed(1)}%
          </p>
          <p className="mt-1 text-xs text-slate-600 tabular-nums">
            {agentCoverage?.assets_with_agent ?? 0} with agent ·{' '}
            {agentCoverage?.assets_without_agent ?? 0} uncovered (
            {agentCoverage?.active_agents ?? 0} active)
          </p>
        </div>
        <div className="rounded-lg border border-slate-200 bg-white p-5">
          <p className="text-xs font-medium text-slate-500">Asset Scanner Coverage</p>
          <p className="mt-2 font-mono text-2xl font-bold tracking-tight text-slate-900 tabular-nums">
            {coveragePct}%
          </p>
          <p className="mt-1 text-xs text-slate-600 tabular-nums">
            {coverage?.covered_assets ?? 0} / {coverage?.total_assets ?? 0} active assets
          </p>
        </div>
        <div className="rounded-lg border border-slate-200 bg-white p-5">
          <p className="text-xs font-medium text-slate-500">Connector &amp; Collector Health</p>
          <p className="mt-2 font-mono text-2xl font-bold tracking-tight text-slate-900 tabular-nums">
            {health?.healthy_count ?? 0} / {health?.connectors_total ?? 0}
          </p>
          <p className="mt-1 text-xs text-slate-600 tabular-nums">
            {health?.error_count ?? 0} failing · {health?.collectors_online ?? 0}/
            {health?.collectors_total ?? 0} collectors
          </p>
        </div>
      </section>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <SeverityDistributionPanel idPrefix="analyst" metrics={dashboardMetrics} />
        <ChartPanel
          id="analyst-mttr-chart"
          title="MTTR by Severity (Hours)"
          subtitle="Mean time from first discovery to fixed/verified remediation"
          exportData={mttrChartData}
          chart={
            <div className="h-64 w-full" role="img" aria-label="Bar chart of MTTR by severity">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={mttrChartData} margin={{ top: 8, right: 12, left: 0, bottom: 4 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#E2E8F0" />
                  <XAxis dataKey="severity" tick={{ fontSize: 12, fill: '#475569' }} />
                  <YAxis tick={{ fontSize: 12, fill: '#475569' }} />
                  <Tooltip />
                  <Bar
                    dataKey="avg_mttr_hours"
                    name="Avg MTTR (hrs)"
                    fill="#0F172A"
                    radius={[4, 4, 0, 0]}
                  />
                </BarChart>
              </ResponsiveContainer>
            </div>
          }
          table={
            <table className="w-full text-left text-sm">
              <thead className="border-b border-slate-200 bg-slate-50 text-xs font-semibold uppercase text-slate-600">
                <tr>
                  <th scope="col" className="px-4 py-2.5">
                    Severity
                  </th>
                  <th scope="col" className="px-4 py-2.5 text-right">
                    Resolved
                  </th>
                  <th scope="col" className="px-4 py-2.5 text-right">
                    Avg Hours
                  </th>
                  <th scope="col" className="px-4 py-2.5 text-right">
                    Avg Days
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200">
                {mttrItems.map((item) => (
                  <tr key={item.severity}>
                    <td className="px-4 py-2.5 font-medium capitalize">{item.severity}</td>
                    <td className="px-4 py-2.5 text-right font-mono tabular-nums">
                      {item.resolved_count}
                    </td>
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

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <FindingsTrendPanel
          idPrefix="analyst"
          metrics={dashboardMetrics}
          trendWindow={trendWindow}
          onTrendWindowChange={setTrendWindow}
        />
        <ChartPanel
          id="analyst-coverage-chart"
          title="Coverage by Source"
          subtitle="Distinct assets and findings reported across ingestion sources"
          exportData={coverage?.items ?? []}
          chart={
            <div className="h-64 w-full" role="img" aria-label="Bar chart of coverage by source">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart
                  data={coverage?.items ?? []}
                  margin={{ top: 8, right: 12, left: 0, bottom: 4 }}
                >
                  <CartesianGrid strokeDasharray="3 3" stroke="#E2E8F0" />
                  <XAxis dataKey="source" tick={{ fontSize: 12, fill: '#475569' }} />
                  <YAxis allowDecimals={false} tick={{ fontSize: 12, fill: '#475569' }} />
                  <Tooltip />
                  <Legend />
                  <Bar
                    dataKey="assets_count"
                    name="Assets Covered"
                    fill="#0D9488"
                    radius={[4, 4, 0, 0]}
                  />
                  <Bar
                    dataKey="open_count"
                    name="Open Findings"
                    fill="#475569"
                    radius={[4, 4, 0, 0]}
                  />
                </BarChart>
              </ResponsiveContainer>
            </div>
          }
          table={
            <table className="w-full text-left text-sm">
              <thead className="border-b border-slate-200 bg-slate-50 text-xs font-semibold uppercase text-slate-600">
                <tr>
                  <th scope="col" className="px-4 py-2.5">
                    Source
                  </th>
                  <th scope="col" className="px-4 py-2.5 text-right">
                    Assets
                  </th>
                  <th scope="col" className="px-4 py-2.5 text-right">
                    Total Findings
                  </th>
                  <th scope="col" className="px-4 py-2.5 text-right">
                    Open
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200">
                {(coverage?.items ?? []).map((src) => (
                  <tr key={src.source}>
                    <td className="px-4 py-2.5 font-mono text-xs font-medium">{src.source}</td>
                    <td className="px-4 py-2.5 text-right font-mono tabular-nums">
                      {src.assets_count}
                    </td>
                    <td className="px-4 py-2.5 text-right font-mono tabular-nums">
                      {src.findings_count}
                    </td>
                    <td className="px-4 py-2.5 text-right font-mono tabular-nums">
                      {src.open_count}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          }
        />
      </div>

      <RatingTrendPanel
        idPrefix="analyst"
        metrics={dashboardMetrics}
        trendWindow={trendWindow}
        onTrendWindowChange={setTrendWindow}
      />

      <GroupBacklogPanel idPrefix="analyst" metrics={dashboardMetrics} />

      {leaderboard.length > 0 && (
        <section
          aria-label="Team Remediation Leaderboard"
          className="overflow-hidden rounded-lg border border-slate-200 bg-white"
        >
          <div className="flex items-center justify-between border-b border-slate-200 px-5 py-3.5">
            <h2 className="flex items-center gap-2 text-sm font-semibold text-slate-900">
              <Trophy className="h-4 w-4 text-amber-600" aria-hidden="true" />
              <span>Team Remediation &amp; SLA Leaderboard</span>
            </h2>
            <span className="text-xs text-slate-500">Ranked by on-time SLA %</span>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-200 bg-slate-50 text-slate-600">
                <tr>
                  <th scope="col" className="px-4 py-2.5 font-medium">
                    #
                  </th>
                  <th scope="col" className="px-4 py-2.5 font-medium">
                    Team / Group
                  </th>
                  <th scope="col" className="px-4 py-2.5 text-right font-medium">
                    On-Time SLA
                  </th>
                  <th scope="col" className="px-4 py-2.5 text-right font-medium">
                    Open
                  </th>
                  <th scope="col" className="px-4 py-2.5 text-right font-medium">
                    Overdue
                  </th>
                  <th scope="col" className="px-4 py-2.5 text-right font-medium">
                    KEV
                  </th>
                  <th scope="col" className="px-4 py-2.5 text-right font-medium">
                    Avg Risk
                  </th>
                  <th scope="col" className="px-4 py-2.5 text-center font-medium">
                    Grade
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {leaderboard.map((team) => (
                  <tr key={team.groupId} className="hover:bg-slate-50">
                    <td className="px-4 py-2.5 font-mono tabular-nums text-slate-500">
                      {team.rank}
                    </td>
                    <td className="px-4 py-2.5 font-medium text-slate-900">{team.groupName}</td>
                    <td className="px-4 py-2.5 text-right font-mono tabular-nums">
                      <span
                        className={
                          team.onTimePct >= 90
                            ? 'font-semibold text-emerald-700'
                            : team.onTimePct >= 75
                              ? 'font-semibold text-amber-700'
                              : 'font-semibold text-red-700'
                        }
                      >
                        {team.onTimePct.toFixed(1)}%
                      </span>
                    </td>
                    <td className="px-4 py-2.5 text-right font-mono tabular-nums">
                      {team.openCount}
                    </td>
                    <td className="px-4 py-2.5 text-right font-mono tabular-nums text-slate-700">
                      {team.overdueCount}
                    </td>
                    <td className="px-4 py-2.5 text-right font-mono tabular-nums text-slate-700">
                      {team.kevCount}
                    </td>
                    <td className="px-4 py-2.5 text-right font-mono tabular-nums text-slate-700">
                      {team.avgRiskScore.toFixed(1)}
                    </td>
                    <td className="px-4 py-2.5 text-center font-mono font-semibold text-slate-800">
                      {team.ratingGrade ?? '—'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}

      <AnalystQueuePanels
        metrics={dashboardMetrics}
        queueFilter={queueFilter}
        onQueueFilterChange={setQueueFilter}
      />
      <ReportExportsPanel
        title="My Report Exports (Requester-Only)"
        reportExports={reportExports}
        onSaveCsvSnapshot={() => void handleExport('csv')}
        onDownload={(id) =>
          void downloadReportExport(id).catch((err: unknown) => {
            setErrorMessage(extractApiErrorMessage(err));
          })
        }
      />
    </div>
  );
}
