import { AlertTriangle, HardDrive, RefreshCw, Trash2 } from 'lucide-react';
import {
  dbGuardBadgeClass,
  dbGuardBarClass,
  dbGuardStatusLabel,
  formatLagHours,
  formatStorageBytes,
  freshnessStatusClass,
  freshnessStatusLabel,
} from '../lib/kbFreshnessDomain';
import type { KbFreshnessResponse } from '../types/kb';

interface KbFreshnessViewProps {
  freshness: KbFreshnessResponse | null;
  isAdmin: boolean;
  isLoading: boolean;
  isPruning: boolean;
  onRefresh: () => void;
  onPrune: () => void;
}

export function KbFreshnessView({
  freshness,
  isAdmin,
  isLoading,
  isPruning,
  onRefresh,
  onPrune,
}: KbFreshnessViewProps) {
  if (isLoading && !freshness) {
    return <p className="text-xs text-slate-600">Loading KB freshness and storage usage...</p>;
  }

  if (!freshness) {
    return (
      <p className="rounded-md border border-slate-200 bg-slate-50 p-4 text-xs text-slate-600">
        Freshness and storage telemetry is not yet available.
      </p>
    );
  }

  const { db_guard: guard } = freshness;
  const staleFeeds = freshness.feeds.filter((f) => f.is_stale);
  const barWidthPct = Math.min(100, Math.max(2, guard.usage_pct));

  return (
    <div className="space-y-4">
      <div className="rounded-md border border-slate-200 bg-slate-50 p-4 space-y-3">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="flex items-start gap-2.5">
            <HardDrive className="mt-0.5 h-4 w-4 shrink-0 text-slate-700" aria-hidden="true" />
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <h3 className="text-xs font-semibold text-slate-900">
                  Database Storage Guard (Neon Free 1 GB Budget)
                </h3>
                <span
                  className={`rounded border px-2 py-0.5 text-[11px] font-medium ${dbGuardBadgeClass(guard.status)}`}
                >
                  {dbGuardStatusLabel(guard.status)}
                </span>
              </div>
              <p className="mt-0.5 text-xs text-slate-600">
                <span className="font-mono tabular-nums">
                  {guard.used_mb.toFixed(1)} / {guard.limit_mb.toFixed(0)} MB (
                  {guard.usage_pct.toFixed(1)}%)
                </span>
                {' · '}Warns at {guard.warn_pct.toFixed(0)}%, blocks ingestion at{' '}
                {guard.block_pct.toFixed(0)}%.
                {' · '}Raw payload compaction: {freshness.drop_raw_payloads ? 'on' : 'off'}.
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={onRefresh}
              disabled={isLoading}
              className="inline-flex min-h-8 items-center gap-1.5 rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50"
            >
              <RefreshCw
                className={`h-3.5 w-3.5 ${isLoading ? 'animate-spin' : ''}`}
                aria-hidden="true"
              />
              <span>Refresh</span>
            </button>
            {isAdmin && (
              <button
                type="button"
                onClick={onPrune}
                disabled={isPruning}
                className="inline-flex min-h-8 items-center gap-1.5 rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-800 hover:bg-slate-50 disabled:opacity-50"
              >
                <Trash2 className="h-3.5 w-3.5 text-slate-600" aria-hidden="true" />
                <span>{isPruning ? 'Pruning...' : 'Prune Unused & Rejected'}</span>
              </button>
            )}
          </div>
        </div>

        <div
          className="relative h-2.5 w-full overflow-hidden rounded bg-slate-200"
          role="progressbar"
          aria-valuenow={Math.round(guard.usage_pct)}
          aria-valuemin={0}
          aria-valuemax={100}
          aria-label="Database storage utilization"
        >
          <div
            className={`h-full ${dbGuardBarClass(guard.status)}`}
            style={{ width: `${String(barWidthPct)}%` }}
          />
          <div
            className="absolute inset-y-0 w-0.5 bg-amber-800/70"
            style={{ left: `${String(guard.warn_pct)}%` }}
            title={`Warning threshold (${String(guard.warn_pct)}%)`}
          />
          <div
            className="absolute inset-y-0 w-0.5 bg-rose-900/80"
            style={{ left: `${String(guard.block_pct)}%` }}
            title={`Block threshold (${String(guard.block_pct)}%)`}
          />
        </div>

        {guard.warning_message && (
          <div
            role="alert"
            className="flex items-start gap-2 rounded border border-amber-300 bg-amber-50 px-3 py-2 text-xs text-amber-950"
          >
            <AlertTriangle
              className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-700"
              aria-hidden="true"
            />
            <span>{guard.warning_message}</span>
          </div>
        )}

        <div className="grid grid-cols-2 gap-3 text-xs sm:grid-cols-4">
          <div className="rounded border border-slate-200 bg-white p-2.5">
            <p className="text-slate-500">Stored Advisories</p>
            <p className="mt-0.5 font-mono text-sm font-semibold tabular-nums text-slate-900">
              {freshness.total_advisories.toLocaleString()}
            </p>
          </div>
          <div className="rounded border border-slate-200 bg-white p-2.5">
            <p className="text-slate-500">Package Ranges</p>
            <p className="mt-0.5 font-mono text-sm font-semibold tabular-nums text-slate-900">
              {freshness.total_package_ranges.toLocaleString()}
            </p>
          </div>
          <div className="rounded border border-slate-200 bg-white p-2.5">
            <p className="text-slate-500">KB Table Footprint</p>
            <p className="mt-0.5 font-mono text-sm font-semibold tabular-nums text-slate-900">
              {formatStorageBytes(freshness.total_kb_bytes)}
            </p>
          </div>
          <div className="rounded border border-slate-200 bg-white p-2.5">
            <p className="text-slate-500">Stale / Overdue Feeds</p>
            <p
              className={`mt-0.5 font-mono text-sm font-semibold tabular-nums ${freshness.stale_feed_count > 0 ? 'text-amber-800' : 'text-emerald-700'}`}
            >
              {freshness.stale_feed_count}
            </p>
          </div>
        </div>
      </div>

      {staleFeeds.length > 0 && (
        <div
          role="alert"
          className="space-y-1.5 rounded-md border border-amber-300 bg-amber-50 p-3 text-xs text-amber-950"
        >
          <p className="flex items-center gap-1.5 font-semibold">
            <AlertTriangle className="h-4 w-4 text-amber-700" aria-hidden="true" />
            <span>Feed Freshness Alerts ({staleFeeds.length})</span>
          </p>
          <ul className="list-disc space-y-0.5 pl-5 text-amber-900">
            {staleFeeds.map((f) => (
              <li key={f.feed_key}>{f.alert_message ?? `${f.feed_key} is overdue.`}</li>
            ))}
          </ul>
        </div>
      )}

      <div className="overflow-x-auto rounded-md border border-slate-200">
        <table className="min-w-full divide-y divide-slate-200 text-xs">
          <thead className="bg-slate-50 text-slate-600">
            <tr>
              <th className="px-3 py-2 text-left font-medium">Feed</th>
              <th className="px-3 py-2 text-left font-medium">Status</th>
              <th className="px-3 py-2 text-left font-medium">Last Successful Sync</th>
              <th className="px-3 py-2 text-right font-medium">Lag / Cadence</th>
              <th className="px-3 py-2 text-right font-medium">Records</th>
              <th className="px-3 py-2 text-right font-medium">Stored Size</th>
              <th className="px-3 py-2 text-right font-medium">Failures</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100 bg-white">
            {freshness.feeds.length === 0 ? (
              <tr>
                <td colSpan={7} className="px-3 py-6 text-center text-slate-500">
                  No KB feeds have synced yet. Configure scope and run a sync to populate freshness
                  telemetry.
                </td>
              </tr>
            ) : (
              freshness.feeds.map((feed) => (
                <tr key={feed.feed_key}>
                  <td className="px-3 py-2">
                    <span className="font-mono font-medium text-slate-900">{feed.feed_key}</span>
                    <span className="ml-1.5 text-[11px] text-slate-500">({feed.scope})</span>
                  </td>
                  <td className="px-3 py-2">
                    <span
                      className={`rounded border px-1.5 py-0.5 text-[11px] font-medium ${freshnessStatusClass(feed.freshness_status)}`}
                    >
                      {freshnessStatusLabel(feed.freshness_status)}
                    </span>
                  </td>
                  <td className="px-3 py-2 font-mono text-slate-700">
                    {feed.last_success_at ? new Date(feed.last_success_at).toLocaleString() : '—'}
                  </td>
                  <td className="px-3 py-2 text-right font-mono tabular-nums text-slate-700">
                    {formatLagHours(feed.lag_hours)} / {feed.expected_interval_hours}h
                  </td>
                  <td className="px-3 py-2 text-right font-mono tabular-nums text-slate-700">
                    {feed.record_count.toLocaleString()}
                  </td>
                  <td className="px-3 py-2 text-right font-mono tabular-nums text-slate-700">
                    {formatStorageBytes(feed.stored_bytes)}
                  </td>
                  <td className="px-3 py-2 text-right font-mono tabular-nums text-slate-700">
                    {feed.consecutive_failures}
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
