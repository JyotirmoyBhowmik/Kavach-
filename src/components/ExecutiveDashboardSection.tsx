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
import type { Role } from '../types/api';
import { ChartPanel } from './ChartPanel';

const CANONICAL_ROLES: readonly Role[] = [
  'admin',
  'analyst',
  'remediator',
  'auditor',
  'executive',
];

export function ExecutiveDashboardSection() {
  const {
    user,
    users,
    teams,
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
  const [exportStatus, setExportStatus] = useState<string | null>(null);
  const [exportError, setExportError] = useState<string | null>(null);

  useEffect(() => {
    void refreshDashboardMetrics(false);
    void refreshMyReports();
  }, [refreshDashboardMetrics, refreshMyReports]);

  const handleRefresh = async () => {
    setIsLoading(true);
    setExportError(null);
    try {
      await refreshDashboardMetrics(true);
      await refreshMyReports();
    } catch (err) {
      setExportError(err instanceof Error ? err.message : 'Unable to refresh executive metrics.');
    } finally {
      setIsLoading(false);
    }
  };

  const handleGenerateReport = async (format: 'pdf' | 'csv') => {
    setExportError(null);
    setExportStatus(null);
    try {
      const created = await generateReportExport({
        report_type: 'executive',
        format,
      });
      setExportStatus(`Generated ${created.filename} (${created.size_bytes} bytes).`);
      await downloadReportExport(created.id);
    } catch (err) {
      setExportError(err instanceof Error ? err.message : 'Unable to generate report.');
    }
  };

  const handleStreamCsv = async () => {
    setExportError(null);
    setExportStatus(null);
    try {
      await streamCsvReport('executive');
      setExportStatus('Streamed executive posture CSV report.');
    } catch (err) {
      setExportError(err instanceof Error ? err.message : 'Unable to stream CSV report.');
    }
  };

  const severityItems = dashboardMetrics?.open_findings_by_severity.items ?? [];
  const trendItems = (dashboardMetrics?.trend_90d.items ?? []).slice(-trendWindow);
  const topAssets = dashboardMetrics?.top_risky_assets ?? [];
  const groupItems = dashboardMetrics?.findings_by_group ?? [];
  const sla = dashboardMetrics?.sla_compliance;
  const kev = dashboardMetrics?.open_kev_findings;
  const mttr = dashboardMetrics?.mttr_by_severity;
  const critHighCount = severityItems
    .filter((i) => i.severity === 'critical' || i.severity === 'high')
    .reduce((acc, i) => acc + i.count, 0);

  const totalUsers = users.length;
  const mfaEnrolled = users.filter((u) => u.mfa_enabled).length;
  const mfaRate = totalUsers > 0 ? Math.round((mfaEnrolled / totalUsers) * 100) : 0;
  const roleCounts = CANONICAL_ROLES.map((r) => ({
    role: r,
    count: users.filter((u) => u.role === r).length,
    mfaCount: users.filter((u) => u.role === r && u.mfa_enabled).length,
  }));

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-start justify-between gap-4">
        <div className="min-w-0">
          <h1 className="text-2xl font-bold tracking-tight text-slate-900 text-balance">
            Executive Dashboard
          </h1>
          <p className="mt-1 text-sm text-slate-600 max-w-2xl">
            Read-only organization security posture, SLA compliance, CISA KEV exposure, and 90-day
            remediation trajectory. Reports exported here are restricted exclusively to{' '}
            <span className="font-mono text-slate-800">{user?.email ?? 'the requester'}</span>.
          </p>
          {dashboardMetrics && (
            <p className="mt-1.5 text-xs text-slate-500 tabular-nums">
              Read-only posture view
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
            onClick={() => void handleGenerateReport('pdf')}
            className="inline-flex min-h-10 items-center gap-2 rounded-md bg-slate-900 px-3.5 py-2 text-xs font-medium text-white hover:bg-slate-800 whitespace-nowrap shrink-0 transition-colors duration-150 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
          >
            <FileText className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Export PDF Report</span>
          </button>
        </div>
      </header>

      {(exportStatus || exportError) && (
        <div
          role={exportError ? 'alert' : 'status'}
          className={`rounded-md border px-4 py-3 text-xs font-medium ${
            exportError
              ? 'border-red-200 bg-red-50 text-red-800'
              : 'border-emerald-200 bg-emerald-50 text-emerald-800'
          }`}
        >
          {exportError ?? exportStatus}
        </div>
      )}

      {/* Executive KPI Strip */}
      <section aria-label="Executive security metrics" className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <div className="rounded-lg border border-slate-200 bg-white p-5">
          <p className="text-xs font-medium text-slate-500">Open Findings</p>
          <p className="mt-2 text-2xl font-bold tracking-tight text-slate-900 tabular-nums">
            {dashboardMetrics?.open_findings_by_severity.total_open ?? 0}
          </p>
          <p className="mt-1 text-xs text-slate-600 tabular-nums">
            {critHighCount} critical / high priority
          </p>
        </div>

        <div className="rounded-lg border border-slate-200 bg-white p-5">
          <p className="text-xs font-medium text-slate-500">SLA Compliance</p>
          <div className="mt-2 flex items-baseline gap-2">
            <p
              className={`text-2xl font-bold tracking-tight tabular-nums ${
                (sla?.compliance_pct ?? 100) >= 90
                  ? 'text-emerald-700'
                  : (sla?.compliance_pct ?? 100) >= 75
                    ? 'text-amber-700'
                    : 'text-red-700'
              }`}
            >
              {(sla?.compliance_pct ?? 100).toFixed(1)}%
            </p>
            <span className="text-xs font-medium text-slate-600">
              {(sla?.compliance_pct ?? 100) >= 90
                ? 'On Target'
                : (sla?.compliance_pct ?? 100) >= 75
                  ? 'At Risk'
                  : 'Below Target'}
            </span>
          </div>
          <p className="mt-1 text-xs text-slate-600 tabular-nums">
            {sla?.overdue_count ?? 0} overdue · {sla?.approaching_count ?? 0} due within 48h
          </p>
        </div>

        <div className="rounded-lg border border-slate-200 bg-white p-5">
          <p className="text-xs font-medium text-slate-500">Open CISA KEV Findings</p>
          <p className="mt-2 text-2xl font-bold tracking-tight text-red-700 tabular-nums">
            {kev?.total_open_kev ?? 0}
          </p>
          <p className="mt-1 text-xs text-slate-600 tabular-nums">
            {kev?.overdue_kev_count ?? 0} past SLA deadline
          </p>
        </div>

        <div className="rounded-lg border border-slate-200 bg-white p-5">
          <p className="text-xs font-medium text-slate-500">Mean Time to Remediate</p>
          <p className="mt-2 text-2xl font-bold tracking-tight text-slate-900 tabular-nums">
            {mttr?.overall_avg_mttr_hours !== null && mttr?.overall_avg_mttr_hours !== undefined
              ? `${mttr.overall_avg_mttr_hours.toFixed(1)}h`
              : '—'}
          </p>
          <p className="mt-1 text-xs text-slate-600 tabular-nums">
            Across {mttr?.overall_resolved_count ?? 0} resolved findings
          </p>
        </div>
      </section>

      {/* Primary Charts Grid */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <ChartPanel
          id="exec-severity-chart"
          title="Open Findings by Severity"
          subtitle="Active backlog across all monitored assets"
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
                {severityItems.map((row) => (
                  <tr key={row.severity}>
                    <td className="px-4 py-2.5 font-medium capitalize text-slate-900">{row.severity}</td>
                    <td className="px-4 py-2.5 text-right font-mono tabular-nums text-slate-800">{row.count}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          }
        />

        <ChartPanel
          id="exec-trend-chart"
          title="New vs Closed Findings Trend"
          subtitle={`${dashboardMetrics?.trend_90d.total_new ?? 0} newly discovered · ${dashboardMetrics?.trend_90d.total_closed ?? 0} closed in 90 days`}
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
            <div className="h-64 w-full" role="img" aria-label="Area chart of daily new versus closed findings">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={trendItems} margin={{ top: 8, right: 12, left: 0, bottom: 4 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#E2E8F0" />
                  <XAxis
                    dataKey="date"
                    tick={{ fontSize: 11, fill: '#475569' }}
                    minTickGap={20}
                  />
                  <YAxis allowDecimals={false} tick={{ fontSize: 12, fill: '#475569' }} />
                  <Tooltip />
                  <Legend />
                  <Area
                    type="monotone"
                    dataKey="new_count"
                    name="New Findings"
                    stroke="#DC2626"
                    fill="#FEE2E2"
                    strokeWidth={2}
                  />
                  <Area
                    type="monotone"
                    dataKey="closed_count"
                    name="Closed Findings"
                    stroke="#0D9488"
                    fill="#CCFBF1"
                    strokeWidth={2}
                  />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          }
          table={
            <table className="w-full text-left text-sm">
              <thead className="border-b border-slate-200 bg-slate-50 text-xs font-semibold uppercase text-slate-600">
                <tr>
                  <th scope="col" className="px-4 py-2.5">Date (UTC)</th>
                  <th scope="col" className="px-4 py-2.5 text-right">New</th>
                  <th scope="col" className="px-4 py-2.5 text-right">Closed</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200">
                {trendItems
                  .filter((p) => p.new_count > 0 || p.closed_count > 0)
                  .slice(-20)
                  .map((row) => (
                    <tr key={row.date}>
                      <td className="px-4 py-2 font-mono text-xs text-slate-900">{row.date}</td>
                      <td className="px-4 py-2 text-right font-mono tabular-nums text-red-700">{row.new_count}</td>
                      <td className="px-4 py-2 text-right font-mono tabular-nums text-emerald-700">{row.closed_count}</td>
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
      </div>

      {/* Findings by Group Chart */}
      <ChartPanel
        id="exec-group-chart"
        title="Risk & Backlog by Group"
        subtitle="Open findings and overdue counts segmented by owning team"
        chart={
          <div className="h-64 w-full" role="img" aria-label="Bar chart of open and overdue findings by group">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={groupItems} margin={{ top: 8, right: 16, left: 0, bottom: 4 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#E2E8F0" />
                <XAxis dataKey="group_name" tick={{ fontSize: 12, fill: '#475569' }} />
                <YAxis allowDecimals={false} tick={{ fontSize: 12, fill: '#475569' }} />
                <Tooltip />
                <Legend />
                <Bar dataKey="open_count" name="Open Findings" fill="#0F172A" radius={[4, 4, 0, 0]} />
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
                <th scope="col" className="px-4 py-2.5 text-right">KEV</th>
                <th scope="col" className="px-4 py-2.5 text-right">Avg Risk</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200">
              {groupItems.map((g) => (
                <tr key={g.group_id}>
                  <td className="px-4 py-2.5 font-medium text-slate-900">{g.group_name}</td>
                  <td className="px-4 py-2.5 text-right font-mono tabular-nums">{g.open_count}</td>
                  <td className="px-4 py-2.5 text-right font-mono tabular-nums">{g.critical_high_count}</td>
                  <td className="px-4 py-2.5 text-right font-mono tabular-nums text-red-700">{g.overdue_count}</td>
                  <td className="px-4 py-2.5 text-right font-mono tabular-nums">{g.kev_count}</td>
                  <td className="px-4 py-2.5 text-right font-mono tabular-nums">{g.avg_risk_score.toFixed(1)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        }
      />

      {/* Top 10 Risky Assets */}
      <section aria-labelledby="exec-top-assets-heading" className="rounded-lg border border-slate-200 bg-white">
        <div className="border-b border-slate-200 px-6 py-4">
          <h2 id="exec-top-assets-heading" className="text-base font-semibold text-slate-900">
            Top 10 Risky Assets
          </h2>
          <p className="mt-0.5 text-xs text-slate-600">
            Ranked by aggregate open risk score across active vulnerabilities
          </p>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="border-b border-slate-200 bg-slate-50 text-xs font-semibold uppercase tracking-wide text-slate-600">
              <tr>
                <th scope="col" className="px-6 py-3">Asset</th>
                <th scope="col" className="px-6 py-3">Environment · Group</th>
                <th scope="col" className="px-6 py-3 text-right">Open</th>
                <th scope="col" className="px-6 py-3 text-right">KEV</th>
                <th scope="col" className="px-6 py-3 text-right">Max Score</th>
                <th scope="col" className="px-6 py-3 text-right">Aggregate Risk</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200">
              {topAssets.length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-6 py-6 text-center text-xs text-slate-500">
                    No open findings on active assets.
                  </td>
                </tr>
              ) : (
                topAssets.map((asset) => (
                  <tr key={asset.asset_id} className="hover:bg-slate-50">
                    <td className="px-6 py-3 font-medium text-slate-900">
                      {asset.asset_name}
                      {asset.internet_exposed && (
                        <span className="ml-2 text-xs font-mono text-red-700">· internet-exposed</span>
                      )}
                    </td>
                    <td className="px-6 py-3 text-xs text-slate-600">
                      {asset.environment} · {asset.owner_group_name} · Crit {asset.criticality}/5
                    </td>
                    <td className="px-6 py-3 text-right font-mono tabular-nums">{asset.open_count}</td>
                    <td className="px-6 py-3 text-right font-mono tabular-nums text-red-700">{asset.kev_count}</td>
                    <td className="px-6 py-3 text-right font-mono tabular-nums">{asset.max_risk_score.toFixed(1)}</td>
                    <td className="px-6 py-3 text-right font-mono font-semibold tabular-nums text-slate-900">
                      {asset.aggregate_risk_score.toFixed(1)}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>

      {/* Requester-Only Generated Reports */}
      <section aria-labelledby="exec-reports-heading" className="rounded-lg border border-slate-200 bg-white">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 px-6 py-4">
          <div>
            <h2 id="exec-reports-heading" className="text-base font-semibold text-slate-900">
              My Generated Reports (Requester-Only Access)
            </h2>
            <p className="mt-0.5 text-xs text-slate-600">
              Download access is strictly enforced to the requesting user inside this tenant.
            </p>
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => void handleGenerateReport('csv')}
              className="inline-flex min-h-9 items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50"
            >
              <FileSpreadsheet className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Save CSV Snapshot</span>
            </button>
          </div>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="border-b border-slate-200 bg-slate-50 text-xs font-semibold uppercase tracking-wide text-slate-600">
              <tr>
                <th scope="col" className="px-6 py-3">Report Title</th>
                <th scope="col" className="px-6 py-3">Format · Type</th>
                <th scope="col" className="px-6 py-3 text-right">Size</th>
                <th scope="col" className="px-6 py-3">Created</th>
                <th scope="col" className="px-6 py-3 text-right">Download</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200">
              {reportExports.length === 0 ? (
                <tr>
                  <td colSpan={5} className="px-6 py-5 text-center text-xs text-slate-500">
                    No generated report exports yet. Use Export PDF Report or Save CSV Snapshot above.
                  </td>
                </tr>
              ) : (
                reportExports.map((rep) => (
                  <tr key={rep.id} className="hover:bg-slate-50">
                    <td className="px-6 py-3 font-medium text-slate-900">{rep.title}</td>
                    <td className="px-6 py-3 font-mono text-xs text-slate-600">
                      {rep.format.toUpperCase()} · {rep.report_type}
                    </td>
                    <td className="px-6 py-3 text-right font-mono tabular-nums text-xs text-slate-700">
                      {(rep.size_bytes / 1024).toFixed(1)} KB
                    </td>
                    <td className="px-6 py-3 font-mono text-xs text-slate-600">
                      {new Date(rep.created_at).toLocaleString()}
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

      {/* Read-Only Identity Governance Posture Summary */}
      <section aria-labelledby="role-posture-heading" className="rounded-lg border border-slate-200 bg-white">
        <div className="border-b border-slate-200 px-6 py-4">
          <h2 id="role-posture-heading" className="text-base font-semibold text-slate-900">
            Identity Governance &amp; MFA Coverage
          </h2>
          <p className="mt-0.5 text-xs text-slate-600 tabular-nums">
            MFA adoption: {mfaRate}% ({mfaEnrolled}/{totalUsers} users) · {teams.length} scoped teams
          </p>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="border-b border-slate-200 bg-slate-50 text-xs font-semibold uppercase tracking-wide text-slate-600">
              <tr>
                <th scope="col" className="px-6 py-3">Role</th>
                <th scope="col" className="px-6 py-3">Privilege Scope</th>
                <th scope="col" className="px-6 py-3 text-right">Accounts</th>
                <th scope="col" className="px-6 py-3 text-right">MFA Enrolled</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200">
              {roleCounts.map((row) => (
                <tr key={row.role} className="hover:bg-slate-50">
                  <td className="px-6 py-3 font-mono text-xs font-medium text-slate-900">{row.role}</td>
                  <td className="px-6 py-3 text-slate-700">
                    {row.role === 'admin' && 'Organization-wide administration & IAM'}
                    {row.role === 'analyst' && 'Group-scoped triage & vulnerability operations'}
                    {row.role === 'remediator' && 'Group-scoped remediation workflow'}
                    {row.role === 'auditor' && 'Organization-wide read-only compliance & audit logs'}
                    {row.role === 'executive' && 'Aggregated posture dashboards & reports only'}
                  </td>
                  <td className="px-6 py-3 text-right font-mono tabular-nums">{row.count}</td>
                  <td className="px-6 py-3 text-right font-mono tabular-nums text-slate-700">
                    {row.mfaCount} / {row.count}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
