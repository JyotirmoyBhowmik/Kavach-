import {
  Area,
  AreaChart,
  CartesianGrid,
  ReferenceLine,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { getGradeStyles } from '../lib/ratingDomain';
import type { DashboardMetricsResponse } from '../types/api';
import { ChartPanel } from './ChartPanel';

interface RatingTrendPanelProps {
  idPrefix: string;
  metrics: DashboardMetricsResponse | null;
  trendWindow: 30 | 90;
  onTrendWindowChange: (window: 30 | 90) => void;
}

export function RatingTrendPanel({
  idPrefix,
  metrics,
  trendWindow,
  onTrendWindowChange,
}: RatingTrendPanelProps) {
  const allPoints = metrics?.rating_trend_90d ?? [];
  const points = allPoints.slice(-trendWindow);
  const currentRating = metrics?.security_rating;
  const styles = getGradeStyles(currentRating?.grade);

  return (
    <ChartPanel
      id={`${idPrefix}-rating-trend-chart`}
      title="Security Rating Trend (0–100)"
      exportData={points}
      subtitle={
        currentRating
          ? `Current posture: ${currentRating.score.toFixed(1)} (${currentRating.grade}) across ${String(currentRating.asset_count)} active asset(s)`
          : 'Daily snapshot trajectory over 90 days'
      }
      headerRight={
        <div className="flex items-center gap-2">
          {currentRating && (
            <span
              className={`rounded border px-2 py-0.5 font-mono text-xs font-semibold tabular-nums ${styles.bg} ${styles.border} ${styles.text}`}
            >
              {currentRating.grade} · {currentRating.score.toFixed(1)}
            </span>
          )}
          <div
            role="group"
            aria-label="Rating trend window"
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
                  trendWindow === w
                    ? 'bg-slate-900 text-white'
                    : 'text-slate-700 hover:bg-slate-100'
                }`}
              >
                {w}d
              </button>
            ))}
          </div>
        </div>
      }
      chart={
        <div
          className="h-64 w-full"
          role="img"
          aria-label="Area chart showing daily 0 to 100 security posture rating trend"
        >
          <ResponsiveContainer width="100%" height="100%">
            <AreaChart data={points} margin={{ top: 8, right: 12, left: 0, bottom: 4 }}>
              <CartesianGrid strokeDasharray="3 3" stroke="#E2E8F0" />
              <XAxis dataKey="date" tick={{ fontSize: 11, fill: '#475569' }} minTickGap={20} />
              <YAxis domain={[0, 100]} tick={{ fontSize: 12, fill: '#475569' }} />
              <Tooltip />
              <ReferenceLine y={90} stroke="#059669" strokeDasharray="3 3" />
              <ReferenceLine y={60} stroke="#DC2626" strokeDasharray="3 3" />
              <Area
                type="monotone"
                dataKey="score"
                name="Posture Rating"
                stroke="#0F172A"
                fill="#E2E8F0"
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
                Score
              </th>
              <th scope="col" className="px-4 py-2.5 text-center">
                Grade
              </th>
              <th scope="col" className="px-4 py-2.5 text-right">
                Open
              </th>
              <th scope="col" className="px-4 py-2.5 text-right">
                KEV
              </th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-200">
            {points.slice(-14).map((row) => (
              <tr key={row.date}>
                <td className="px-4 py-2 font-mono text-xs text-slate-900">{row.date}</td>
                <td className="px-4 py-2 text-right font-mono tabular-nums text-slate-900">
                  {row.score.toFixed(1)}
                </td>
                <td className="px-4 py-2 text-center font-mono text-xs font-semibold">
                  {row.grade}
                </td>
                <td className="px-4 py-2 text-right font-mono tabular-nums text-slate-700">
                  {row.open_findings_count}
                </td>
                <td className="px-4 py-2 text-right font-mono tabular-nums text-red-700">
                  {row.kev_count}
                </td>
              </tr>
            ))}
            {points.length === 0 && (
              <tr>
                <td colSpan={5} className="px-4 py-4 text-center text-xs text-slate-500">
                  No daily rating snapshots recorded yet.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      }
    />
  );
}
