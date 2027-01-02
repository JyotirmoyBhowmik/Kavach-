import { useCallback, useEffect, useState } from 'react';
import { FileSpreadsheet, FileText, Printer, RefreshCw } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { extractApiErrorMessage } from '../lib/kavachDomain';
import { getGradeStyles } from '../lib/ratingDomain';
import type { Role } from '../types/api';
import {
  FindingsTrendPanel,
  GroupBacklogPanel,
  SeverityDistributionPanel,
} from './DashboardTrendPanels';
import { RatingConfigPanel } from './RatingConfigPanel';
import { RatingTrendPanel } from './RatingTrendPanel';
import { ReportExportsPanel } from './ReportExportsPanel';

const CANONICAL_ROLES: readonly Role[] = ['admin', 'analyst', 'remediator', 'auditor', 'executive'];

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
  const [showRatingConfig, setShowRatingConfig] = useState(false);
  const [exportStatus, setExportStatus] = useState<string | null>(null);
  const [exportError, setExportError] = useState<string | null>(null);

  const loadMetrics = useCallback(
    async (forceRefresh: boolean) => {
      setIsLoading(true);
      setExportError(null);
      try {
        await Promise.all([refreshDashboardMetrics(forceRefresh), refreshMyReports()]);
      } catch (err) {
        setExportError(extractApiErrorMessage(err));
      } finally {
        setIsLoading(false);
      }
    },
    [refreshDashboardMetrics, refreshMyReports],
  );

  useEffect(() => {
    void loadMetrics(false);
  }, [loadMetrics]);

  const handleGenerateReport = async (format: 'pdf' | 'csv') => {
    setExportError(null);
    setExportStatus(null);
    try {
      const created = await generateReportExport({ report_type: 'executive', format });
      setExportStatus(`Generated ${created.filename} (${String(created.size_bytes)} bytes).`);
      await downloadReportExport(created.id);
    } catch (err) {
      setExportError(extractApiErrorMessage(err));
    }
  };

  const handleStreamCsv = async () => {
    setExportError(null);
    setExportStatus(null);
    try {
      await streamCsvReport('executive');
      setExportStatus('Streamed executive posture CSV report.');
    } catch (err) {
      setExportError(extractApiErrorMessage(err));
    }
  };

  const severityItems = dashboardMetrics?.open_findings_by_severity.items ?? [];
  const topAssets = dashboardMetrics?.top_risky_assets ?? [];
  const sla = dashboardMetrics?.sla_compliance;
  const kev = dashboardMetrics?.open_kev_findings;
  const mttr = dashboardMetrics?.mttr_by_severity;
  const reopen = dashboardMetrics?.reopen_metrics;
  const agentCoverage = dashboardMetrics?.agent_coverage;
  const securityRating = dashboardMetrics?.security_rating;
  const ratingStyles = getGradeStyles(securityRating?.grade);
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
              Read-only posture view · Updated{' '}
              {new Date(dashboardMetrics.generated_at).toLocaleString()}
            </p>
          )}
        </div>

        <div className="print-hidden flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={() => {
              window.print();
            }}
            className="inline-flex min-h-10 items-center gap-2 rounded-md border border-slate-300 bg-white px-3.5 py-2 text-xs font-medium text-slate-800 hover:bg-slate-50"
          >
            <Printer className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Print Brief</span>
          </button>
          <button
            type="button"
            onClick={() => {
              setShowRatingConfig((prev) => !prev);
            }}
            className="inline-flex min-h-10 items-center gap-2 rounded-md border border-slate-300 bg-white px-3.5 py-2 text-xs font-medium text-slate-800 hover:bg-slate-50"
          >
            <span>{user?.role === 'admin' ? 'Rating Settings' : 'Rating Rules'}</span>
          </button>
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
            onClick={() => void handleGenerateReport('pdf')}
            className="inline-flex min-h-10 items-center gap-2 rounded-md bg-slate-900 px-3.5 py-2 text-xs font-medium text-white hover:bg-slate-800"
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

      {isLoading && !dashboardMetrics && (
        <div className="rounded-lg border border-slate-200 bg-white p-8 text-center text-sm text-slate-500">
          Loading organization security metrics…
        </div>
      )}

      {showRatingConfig && (
        <RatingConfigPanel
          onClose={() => {
            setShowRatingConfig(false);
          }}
          onSaved={() => void loadMetrics(true)}
        />
      )}

      <section
        aria-label="Executive security metrics"
        className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4"
      >
        <div className="rounded-lg border border-slate-200 bg-white p-5">
          <p className="text-xs font-medium text-slate-500">Security Rating</p>
          <div className="mt-2 flex items-center gap-2.5">
            <span
              className={`inline-flex h-9 w-9 items-center justify-center rounded-md border text-lg font-bold tabular-nums ${ratingStyles.bg} ${ratingStyles.border} ${ratingStyles.text}`}
            >
              {securityRating?.grade ?? 'A'}
            </span>
            <p className="text-2xl font-bold tracking-tight text-slate-900 tabular-nums">
              {(securityRating?.score ?? 100).toFixed(1)}
            </p>
          </div>
          <p className="mt-1 text-xs text-slate-600 tabular-nums">
            {securityRating?.asset_count ?? 0} active asset(s) · worst{' '}
            {securityRating?.worst_asset_score !== null &&
            securityRating?.worst_asset_score !== undefined
              ? securityRating.worst_asset_score.toFixed(1)
              : '—'}
          </p>
        </div>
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
              className={`text-2xl font-bold tracking-tight tabular-nums ${(sla?.compliance_pct ?? 100) >= 90 ? 'text-emerald-700' : (sla?.compliance_pct ?? 100) >= 75 ? 'text-amber-700' : 'text-red-700'}`}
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

        <div className="rounded-lg border border-slate-200 bg-white p-5">
          <p className="text-xs font-medium text-slate-500">Reopen Rate</p>
          <p className="mt-2 font-mono text-2xl font-bold tracking-tight text-slate-900 tabular-nums">
            {(reopen?.reopen_rate_pct ?? 0).toFixed(1)}%
          </p>
          <p className="mt-1 text-xs text-slate-600 tabular-nums">
            {reopen?.reopened_findings_count ?? 0} / {reopen?.ever_resolved_count ?? 0} resolved ·{' '}
            {reopen?.total_reopened_events ?? 0} regression events
          </p>
        </div>

        <div className="rounded-lg border border-slate-200 bg-white p-5">
          <p className="text-xs font-medium text-slate-500">Endpoint Agent Coverage</p>
          <p className="mt-2 font-mono text-2xl font-bold tracking-tight text-slate-900 tabular-nums">
            {(agentCoverage?.coverage_pct ?? 0).toFixed(1)}%
          </p>
          <p className="mt-1 text-xs text-slate-600 tabular-nums">
            {agentCoverage?.assets_with_agent ?? 0} with agent ·{' '}
            {agentCoverage?.assets_without_agent ?? 0} without agent (
            {agentCoverage?.active_agents ?? 0} active, {agentCoverage?.offline_agents ?? 0}{' '}
            offline)
          </p>
        </div>
      </section>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <RatingTrendPanel
          idPrefix="exec"
          metrics={dashboardMetrics}
          trendWindow={trendWindow}
          onTrendWindowChange={setTrendWindow}
        />
        <FindingsTrendPanel
          idPrefix="exec"
          metrics={dashboardMetrics}
          trendWindow={trendWindow}
          onTrendWindowChange={setTrendWindow}
        />
      </div>

      <SeverityDistributionPanel idPrefix="exec" metrics={dashboardMetrics} />

      <GroupBacklogPanel idPrefix="exec" metrics={dashboardMetrics} />

      <section
        aria-labelledby="exec-top-assets-heading"
        className="rounded-lg border border-slate-200 bg-white"
      >
        <div className="border-b border-slate-200 px-6 py-4">
          <h2 id="exec-top-assets-heading" className="text-base font-semibold text-slate-900">
            Top 10 Risky Assets
          </h2>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="border-b border-slate-200 bg-slate-50 text-xs font-semibold uppercase tracking-wide text-slate-600">
              <tr>
                <th scope="col" className="px-6 py-3">
                  Asset
                </th>
                <th scope="col" className="px-6 py-3">
                  Environment · Group
                </th>
                <th scope="col" className="px-6 py-3 text-right">
                  Open
                </th>
                <th scope="col" className="px-6 py-3 text-right">
                  KEV
                </th>
                <th scope="col" className="px-6 py-3 text-right">
                  Rating
                </th>
                <th scope="col" className="px-6 py-3 text-right">
                  Max Score
                </th>
                <th scope="col" className="px-6 py-3 text-right">
                  Aggregate Risk
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200">
              {topAssets.length === 0 ? (
                <tr>
                  <td colSpan={7} className="px-6 py-6 text-center text-xs text-slate-500">
                    No open findings on active assets.
                  </td>
                </tr>
              ) : (
                topAssets.map((asset) => {
                  const aStyles = getGradeStyles(asset.rating_grade);
                  return (
                    <tr key={asset.asset_id} className="hover:bg-slate-50">
                      <td className="px-6 py-3 font-medium text-slate-900">
                        {asset.asset_name}
                        {asset.internet_exposed && (
                          <span className="ml-2 text-xs font-mono text-red-700">
                            · internet-exposed
                          </span>
                        )}
                      </td>
                      <td className="px-6 py-3 text-xs text-slate-600">
                        {asset.environment} · {asset.owner_group_name} · Crit {asset.criticality}/5
                      </td>
                      <td className="px-6 py-3 text-right font-mono tabular-nums">
                        {asset.open_count}
                      </td>
                      <td className="px-6 py-3 text-right font-mono tabular-nums text-red-700">
                        {asset.kev_count}
                      </td>
                      <td className="px-6 py-3 text-right whitespace-nowrap">
                        {asset.rating_score !== null &&
                        asset.rating_score !== undefined &&
                        asset.rating_grade ? (
                          <span
                            className={`inline-flex items-center rounded border px-1.5 py-0.5 font-mono text-xs font-semibold tabular-nums ${aStyles.bg} ${aStyles.border} ${aStyles.text}`}
                          >
                            {asset.rating_grade} · {asset.rating_score.toFixed(1)}
                          </span>
                        ) : (
                          <span className="text-xs text-slate-400">—</span>
                        )}
                      </td>
                      <td className="px-6 py-3 text-right font-mono tabular-nums">
                        {asset.max_risk_score.toFixed(1)}
                      </td>
                      <td className="px-6 py-3 text-right font-mono font-semibold tabular-nums text-slate-900">
                        {asset.aggregate_risk_score.toFixed(1)}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </section>

      <ReportExportsPanel
        title="My Generated Reports (Requester-Only Access)"
        subtitle="Download access is strictly enforced to the requesting user inside this tenant."
        reportExports={reportExports}
        onSaveCsvSnapshot={() => void handleGenerateReport('csv')}
        onDownload={(id) =>
          void downloadReportExport(id).catch((err: unknown) => {
            setExportError(extractApiErrorMessage(err));
          })
        }
      />

      <section
        aria-labelledby="role-posture-heading"
        className="rounded-lg border border-slate-200 bg-white"
      >
        <div className="border-b border-slate-200 px-6 py-4">
          <h2 id="role-posture-heading" className="text-base font-semibold text-slate-900">
            Identity Governance &amp; MFA Coverage
          </h2>
          <p className="mt-0.5 text-xs text-slate-600 tabular-nums">
            MFA adoption: {mfaRate}% ({mfaEnrolled}/{totalUsers} users) · {teams.length} scoped
            teams
          </p>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="border-b border-slate-200 bg-slate-50 text-xs font-semibold uppercase tracking-wide text-slate-600">
              <tr>
                <th scope="col" className="px-6 py-3">
                  Role
                </th>
                <th scope="col" className="px-6 py-3 text-right">
                  Accounts
                </th>
                <th scope="col" className="px-6 py-3 text-right">
                  MFA Enrolled
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200">
              {roleCounts.map((row) => (
                <tr key={row.role}>
                  <td className="px-6 py-3 font-mono text-xs font-medium text-slate-900">
                    {row.role}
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
