import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Legend,
  Rectangle,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
  type BarShapeProps,
} from 'recharts';
import { SEVERITY_COLORS } from '../lib/reportingDomain';
import { getGradeStyles } from '../lib/ratingDomain';
import type { DashboardMetricsResponse } from '../types/api';
import { ChartPanel } from './ChartPanel';

interface DashboardTrendPanelsProps {
  idPrefix: string;
  metrics: DashboardMetricsResponse | null;
  trendWindow: 30 | 90;
  onTrendWindowChange: (window: 30 | 90) => void;
  showMttrInsteadOfTrend?: boolean;
}

export function SeverityDistributionPanel({
  idPrefix,
  metrics,
}: {
  idPrefix: string;
  metrics: DashboardMetricsResponse | null;
}) {
  const severityItems = metrics?.open_findings_by_severity.items ?? [];
  return (
    <ChartPanel
      id={`${idPrefix}-severity-chart`}
      title="Open Findings by Severity"
      subtitle={`Total active findings: ${String(metrics?.open_findings_by_severity.total_open ?? 0)}`}
      exportData={severityItems}
      chart={
        <div className="h-64 w-full" role="img" aria-label="Bar chart of open findings by severity">
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={severityItems} margin={{ top: 8, right: 12, left: 0, bottom: 4 }}>
              <CartesianGrid strokeDasharray="3 3" stroke="#E2E8F0" />
              <XAxis dataKey="severity" tick={{ fontSize: 12, fill: '#475569' }} />
              <YAxis allowDecimals={false} tick={{ fontSize: 12, fill: '#475569' }} />
              <Tooltip />
              <Bar
                dataKey="count"
                name="Open Findings"
                radius={[4, 4, 0, 0]}
                shape={(props: BarShapeProps) => {
                  const item = severityItems[props.index];
                  const fill = item ? (SEVERITY_COLORS[item.severity] ?? '#475569') : '#475569';
                  return (
                    <Rectangle
                      x={props.x}
                      y={props.y}
                      width={props.width}
                      height={props.height}
                      radius={props.radius}
                      fill={fill}
                    />
                  );
                }}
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
                Open Count
              </th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-200">
            {severityItems.map((row) => (
              <tr key={row.severity}>
                <td className="px-4 py-2.5 font-medium capitalize text-slate-900">
                  {row.severity}
                </td>
                <td className="px-4 py-2.5 text-right font-mono tabular-nums text-slate-800">
                  {row.count}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      }
    />
  );
}

export function FindingsTrendPanel({
  idPrefix,
  metrics,
  trendWindow,
  onTrendWindowChange,
}: DashboardTrendPanelsProps) {
  const trendItems = (metrics?.trend_90d.items ?? []).slice(-trendWindow);
  return (
    <ChartPanel
      id={`${idPrefix}-trend-chart`}
      title="New vs Closed Findings Trend"
      subtitle={`${String(metrics?.trend_90d.total_new ?? 0)} newly discovered · ${String(metrics?.trend_90d.total_closed ?? 0)} closed in 90 days`}
      exportData={trendItems}
      headerRight={
        <div
          role="group"
          aria-label="Trend window"
          className="inline-flex rounded-md border border-slate-300 bg-white p-0.5"
        >
          {([30, 90] as const).map((w) => (
            <button
              key={w}
              type="button"
              onClick={() => {
                onTrendWindowChange(w);
              }}
              aria-pressed={trendWindow === w}
              className={`rounded px-2 py-1 text-xs font-medium ${
                trendWindow === w ? 'bg-slate-900 text-white' : 'text-slate-700 hover:bg-slate-100'
              }`}
            >
              {w}d
            </button>
          ))}
        </div>
      }
      chart={
        <div
          className="h-64 w-full"
          role="img"
          aria-label="Area chart of daily new versus closed findings"
        >
          <ResponsiveContainer width="100%" height="100%">
            <AreaChart data={trendItems} margin={{ top: 8, right: 12, left: 0, bottom: 4 }}>
              <CartesianGrid strokeDasharray="3 3" stroke="#E2E8F0" />
              <XAxis dataKey="date" tick={{ fontSize: 11, fill: '#475569' }} minTickGap={20} />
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
              <th scope="col" className="px-4 py-2.5">
                Date (UTC)
              </th>
              <th scope="col" className="px-4 py-2.5 text-right">
                New
              </th>
              <th scope="col" className="px-4 py-2.5 text-right">
                Closed
              </th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-200">
            {trendItems
              .filter((p) => p.new_count > 0 || p.closed_count > 0)
              .slice(-20)
              .map((row) => (
                <tr key={row.date}>
                  <td className="px-4 py-2 font-mono text-xs text-slate-900">{row.date}</td>
                  <td className="px-4 py-2 text-right font-mono tabular-nums text-red-700">
                    {row.new_count}
                  </td>
                  <td className="px-4 py-2 text-right font-mono tabular-nums text-emerald-700">
                    {row.closed_count}
                  </td>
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
  );
}

export function GroupBacklogPanel({
  idPrefix,
  metrics,
}: {
  idPrefix: string;
  metrics: DashboardMetricsResponse | null;
}) {
  const groupItems = metrics?.findings_by_group ?? [];
  return (
    <ChartPanel
      id={`${idPrefix}-group-chart`}
      title="Risk & Backlog by Group"
      subtitle="Open findings and overdue counts segmented by owning team"
      exportData={groupItems}
      chart={
        <div
          className="h-64 w-full"
          role="img"
          aria-label="Bar chart of open and overdue findings by group"
        >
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
              <th scope="col" className="px-4 py-2.5">
                Group
              </th>
              <th scope="col" className="px-4 py-2.5 text-right">
                Open
              </th>
              <th scope="col" className="px-4 py-2.5 text-right">
                Crit/High
              </th>
              <th scope="col" className="px-4 py-2.5 text-right">
                Overdue
              </th>
              <th scope="col" className="px-4 py-2.5 text-right">
                KEV
              </th>
              <th scope="col" className="px-4 py-2.5 text-right">
                Avg Risk
              </th>
              <th scope="col" className="px-4 py-2.5 text-right">
                Rating
              </th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-200">
            {groupItems.map((g) => {
              const gStyles = getGradeStyles(g.rating_grade);
              return (
                <tr key={g.group_id}>
                  <td className="px-4 py-2.5 font-medium text-slate-900">{g.group_name}</td>
                  <td className="px-4 py-2.5 text-right font-mono tabular-nums">{g.open_count}</td>
                  <td className="px-4 py-2.5 text-right font-mono tabular-nums">
                    {g.critical_high_count}
                  </td>
                  <td className="px-4 py-2.5 text-right font-mono tabular-nums text-red-700">
                    {g.overdue_count}
                  </td>
                  <td className="px-4 py-2.5 text-right font-mono tabular-nums">{g.kev_count}</td>
                  <td className="px-4 py-2.5 text-right font-mono tabular-nums">
                    {g.avg_risk_score.toFixed(1)}
                  </td>
                  <td className="px-4 py-2.5 text-right whitespace-nowrap">
                    {g.rating_score !== null && g.rating_score !== undefined && g.rating_grade ? (
                      <span
                        className={`inline-flex items-center rounded border px-1.5 py-0.5 font-mono text-xs font-semibold tabular-nums ${gStyles.bg} ${gStyles.border} ${gStyles.text}`}
                      >
                        {g.rating_grade} · {g.rating_score.toFixed(1)}
                      </span>
                    ) : (
                      <span className="text-xs text-slate-400">—</span>
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      }
    />
  );
}
