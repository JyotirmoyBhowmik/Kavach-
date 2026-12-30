import { useEffect, useMemo, useState } from 'react';
import { ShieldCheck } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { computeAssetRating, getGradeStyles } from '../lib/ratingDomain';
import type { AssetRatingDetail, AssetRecord } from '../types/api';

interface AssetRatingCardProps {
  asset: AssetRecord;
}

export function AssetRatingCard({ asset }: AssetRatingCardProps) {
  const { authMode, apiClient, findingsList } = useAuth();
  const isLiveMode = authMode === 'live';

  const [liveRating, setLiveRating] = useState<AssetRatingDetail | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);

  useEffect(() => {
    if (!isLiveMode) return;
    let active = true;
    setLoadError(null);
    void apiClient
      .requestJson<AssetRatingDetail>(`/api/v1/ratings/assets/${encodeURIComponent(asset.id)}`)
      .then((res) => {
        if (active) setLiveRating(res);
      })
      .catch((err: unknown) => {
        if (active) {
          setLoadError(
            err instanceof Error ? err.message : 'Unable to load asset security rating.',
          );
        }
      });
    return () => {
      active = false;
    };
  }, [apiClient, asset.id, isLiveMode]);

  const localRating = useMemo(() => {
    const assetFindings = findingsList.filter((f) => f.asset_id === asset.id);
    return computeAssetRating(
      assetFindings.map((f) => ({
        risk_score: Number(f.risk_score),
        status: f.status,
        is_kev: f.is_kev,
        internet_exposed: asset.internet_exposed,
      })),
      { internetExposed: asset.internet_exposed },
    );
  }, [asset.id, asset.internet_exposed, findingsList]);

  const rating = isLiveMode && liveRating ? liveRating : localRating;
  const styles = getGradeStyles(rating.grade);

  return (
    <section
      aria-labelledby="asset-rating-heading"
      className="rounded-lg border border-slate-200 bg-white p-6"
    >
      <div className="flex flex-wrap items-start justify-between gap-4 border-b border-slate-200 pb-4">
        <div className="flex items-start gap-3">
          <div
            className={`flex h-14 w-14 shrink-0 items-center justify-center rounded-lg border text-2xl font-bold tabular-nums ${styles.bg} ${styles.border} ${styles.text}`}
            aria-label={`Security grade ${rating.grade}`}
          >
            {rating.grade}
          </div>
          <div>
            <h2
              id="asset-rating-heading"
              className="flex items-center gap-2 text-base font-semibold text-slate-900"
            >
              <ShieldCheck className="h-4 w-4 text-slate-700 shrink-0" aria-hidden="true" />
              <span>Security Posture Rating</span>
            </h2>
            <p className="mt-0.5 text-sm font-semibold tabular-nums text-slate-900">
              {rating.score.toFixed(1)} / 100
              <span className="ml-2 text-xs font-normal text-slate-600">
                (−{rating.total_penalty.toFixed(1)} pts penalty from open findings)
              </span>
            </p>
            <div className="mt-2 h-2 w-56 max-w-full overflow-hidden rounded-full bg-slate-100">
              <div
                className={`h-full transition-all ${styles.bar}`}
                style={{ width: `${String(Math.max(0, Math.min(100, rating.score)))}%` }}
              />
            </div>
          </div>
        </div>

        <dl className="flex flex-wrap gap-6 text-xs">
          <div>
            <dt className="font-medium text-slate-500">Open Findings</dt>
            <dd className="mt-0.5 font-mono text-sm font-semibold tabular-nums text-slate-900">
              {rating.open_findings_count}
            </dd>
          </div>
          <div>
            <dt className="font-medium text-slate-500">Open KEV</dt>
            <dd className="mt-0.5 font-mono text-sm font-semibold tabular-nums text-red-700">
              {rating.kev_count}
            </dd>
          </div>
          <div>
            <dt className="font-medium text-slate-500">Internet-Exposed</dt>
            <dd className="mt-0.5 font-mono text-sm font-semibold tabular-nums text-amber-800">
              {rating.internet_exposed_count}
            </dd>
          </div>
        </dl>
      </div>

      {loadError && (
        <p
          role="alert"
          className="mt-3 rounded-md border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-800"
        >
          {loadError}
        </p>
      )}

      <div className="mt-4 overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead className="border-b border-slate-200 bg-slate-50 text-[11px] font-semibold uppercase tracking-wide text-slate-600">
            <tr>
              <th scope="col" className="px-3 py-2">
                Contribution Component
              </th>
              <th scope="col" className="px-3 py-2 text-right">
                Findings
              </th>
              <th scope="col" className="px-3 py-2 text-right">
                Cap (pts)
              </th>
              <th scope="col" className="px-3 py-2 text-right">
                Penalty
              </th>
              <th scope="col" className="px-3 py-2">
                Explanation
              </th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {rating.contributions.map((item) => (
              <tr key={item.component}>
                <td className="px-3 py-2.5 font-medium text-slate-900 whitespace-nowrap">
                  {item.label}
                </td>
                <td className="px-3 py-2.5 text-right font-mono tabular-nums text-slate-800">
                  {item.finding_count}
                </td>
                <td className="px-3 py-2.5 text-right font-mono tabular-nums text-slate-500">
                  {item.cap.toFixed(1)}
                </td>
                <td
                  className={`px-3 py-2.5 text-right font-mono font-semibold tabular-nums ${
                    item.penalty_points > 0 ? 'text-red-700' : 'text-slate-400'
                  }`}
                >
                  {item.penalty_points > 0 ? `−${item.penalty_points.toFixed(1)}` : '0.0'}
                </td>
                <td className="px-3 py-2.5 text-slate-600">{item.explanation}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}
