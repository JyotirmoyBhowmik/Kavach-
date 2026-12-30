import { useCallback, useEffect, useState } from 'react';
import { AlertTriangle, CheckCircle2, Copy, RefreshCw, Target } from 'lucide-react';
import {
  getAccuracyScorecardApi,
  listAccuracyFeedbackApi,
  reviewAccuracyFeedbackApi,
} from '../api/matchingApi';
import { useAuth } from '../context/AuthContext';
import { formatAccuracyPercent, formatFeedbackStatusLabel } from '../lib/accuracyDomain';
import { extractApiErrorMessage } from '../lib/kavachDomain';
import type {
  AccuracyFeedbackItem,
  AccuracyFeedbackStatus,
  AccuracyScorecard,
} from '../types/findings';

export function AccuracyScorecardSection() {
  const { apiClient, user } = useAuth();
  const canReview =
    user?.role === 'admin' || user?.role === 'analyst' || Boolean(user?.is_platform_admin);

  const [tab, setTab] = useState<'scorecard' | 'queue'>('scorecard');
  const [scorecard, setScorecard] = useState<AccuracyScorecard | null>(null);
  const [feedbackItems, setFeedbackItems] = useState<AccuracyFeedbackItem[]>([]);
  const [statusFilter, setStatusFilter] = useState<AccuracyFeedbackStatus | 'all'>(
    'pending_review',
  );
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [reviewingId, setReviewingId] = useState<string | null>(null);
  const [reviewNotes, setReviewNotes] = useState<Record<string, string>>({});

  const loadData = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [sc, fb] = await Promise.all([
        getAccuracyScorecardApi(apiClient),
        listAccuracyFeedbackApi(apiClient, statusFilter === 'all' ? null : statusFilter),
      ]);
      setScorecard(sc);
      setFeedbackItems(fb.items);
    } catch (err) {
      setError(extractApiErrorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [apiClient, statusFilter]);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  const handleReview = async (feedbackId: string, decision: 'confirmed_error' | 'rejected') => {
    setReviewingId(feedbackId);
    setError(null);
    setNotice(null);
    try {
      await reviewAccuracyFeedbackApi(apiClient, feedbackId, {
        decision,
        review_note: reviewNotes[feedbackId]?.trim() || null,
      });
      setNotice(
        decision === 'confirmed_error'
          ? 'Marked as confirmed error and generated corpus case JSON.'
          : 'Feedback item rejected.',
      );
      await loadData();
    } catch (err) {
      setError(extractApiErrorMessage(err));
    } finally {
      setReviewingId(null);
    }
  };

  const handleCopyCorpusCase = async (corpusCase: Record<string, unknown>) => {
    try {
      await navigator.clipboard.writeText(JSON.stringify(corpusCase, null, 2));
      setNotice('Corpus case JSON copied to clipboard.');
    } catch {
      setError('Unable to copy to clipboard.');
    }
  };

  const overall = scorecard?.overall;
  const ovTh = scorecard?.thresholds.overall;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="flex items-center gap-2 text-xl font-semibold text-slate-900">
            <Target className="h-5 w-5 text-slate-700" aria-hidden="true" />
            <span>Vulnerability-Matching Accuracy Lab</span>
          </h1>
          <p className="mt-1 text-sm text-slate-600">
            Ground-truth precision, recall, and false-positive tracking across vendor advisories,
            plus the false-positive review queue.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void loadData()}
          disabled={loading}
          className="inline-flex min-h-9 items-center gap-2 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50 disabled:opacity-60"
        >
          <RefreshCw
            className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`}
            aria-hidden="true"
          />
          <span>Refresh</span>
        </button>
      </div>

      <div className="flex gap-2 border-b border-slate-200">
        <button
          type="button"
          onClick={() => {
            setTab('scorecard');
          }}
          className={`border-b-2 px-4 py-2 text-sm font-medium ${
            tab === 'scorecard'
              ? 'border-slate-900 text-slate-900'
              : 'border-transparent text-slate-500 hover:text-slate-700'
          }`}
        >
          Accuracy Scorecard
        </button>
        <button
          type="button"
          onClick={() => {
            setTab('queue');
          }}
          className={`border-b-2 px-4 py-2 text-sm font-medium ${
            tab === 'queue'
              ? 'border-slate-900 text-slate-900'
              : 'border-transparent text-slate-500 hover:text-slate-700'
          }`}
        >
          False-Positive Review Queue ({feedbackItems.length})
        </button>
      </div>

      {error && (
        <div className="rounded-md border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-800">
          {error}
        </div>
      )}
      {notice && (
        <div className="rounded-md border border-emerald-200 bg-emerald-50 px-4 py-3 text-sm text-emerald-800">
          {notice}
        </div>
      )}

      {tab === 'scorecard' && (
        <div className="space-y-6">
          <div className="flex flex-wrap items-center gap-3 rounded-lg border border-slate-200 bg-white px-4 py-3 text-xs text-slate-700">
            <span className="inline-flex items-center gap-1.5 font-semibold">
              {scorecard?.gate_passed === true ? (
                <CheckCircle2 className="h-4 w-4 text-emerald-600" aria-hidden="true" />
              ) : (
                <AlertTriangle className="h-4 w-4 text-amber-600" aria-hidden="true" />
              )}
              Status: {scorecard?.status ?? 'loading'}
            </span>
            <span>· Corpus Date: {scorecard?.corpus_date ?? '—'}</span>
            <span>· Generated: {scorecard?.generated_at ?? 'awaiting CI run'}</span>
          </div>

          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
            <div className="rounded-lg border border-slate-200 bg-white p-4">
              <p className="text-xs text-slate-500">Precision</p>
              <p className="mt-1 font-mono text-2xl font-semibold tabular-nums text-slate-900">
                {formatAccuracyPercent(overall?.precision)}
              </p>
              <p className="mt-1 text-xs text-slate-500">
                Gate ≥ {formatAccuracyPercent(ovTh?.min_precision ?? 0.95)}
              </p>
            </div>
            <div className="rounded-lg border border-slate-200 bg-white p-4">
              <p className="text-xs text-slate-500">Recall</p>
              <p className="mt-1 font-mono text-2xl font-semibold tabular-nums text-slate-900">
                {formatAccuracyPercent(overall?.recall)}
              </p>
              <p className="mt-1 text-xs text-slate-500">
                Gate ≥ {formatAccuracyPercent(ovTh?.min_recall ?? 0.95)}
              </p>
            </div>
            <div className="rounded-lg border border-slate-200 bg-white p-4">
              <p className="text-xs text-slate-500">False-Positive Rate</p>
              <p className="mt-1 font-mono text-2xl font-semibold tabular-nums text-slate-900">
                {formatAccuracyPercent(overall?.false_positive_rate)}
              </p>
              <p className="mt-1 text-xs text-slate-500">
                Gate ≤ {formatAccuracyPercent(ovTh?.max_false_positive_rate ?? 0.05)}
              </p>
            </div>
            <div className="rounded-lg border border-slate-200 bg-white p-4">
              <p className="text-xs text-slate-500">Corpus Cases</p>
              <p className="mt-1 font-mono text-2xl font-semibold tabular-nums text-slate-900">
                {overall?.cases ?? 0}
              </p>
              <p className="mt-1 font-mono text-xs text-slate-500">
                TP {overall?.true_positives ?? 0} · FP {overall?.false_positives ?? 0} · FN{' '}
                {overall?.false_negatives ?? 0}
              </p>
            </div>
          </div>

          <section className="rounded-lg border border-slate-200 bg-white p-5">
            <h2 className="text-sm font-semibold text-slate-900">Feed Versions</h2>
            <dl className="mt-3 grid grid-cols-1 gap-3 text-xs sm:grid-cols-2 lg:grid-cols-3">
              {Object.entries(scorecard?.feed_versions ?? {}).map(([feed, version]) => (
                <div key={feed} className="rounded border border-slate-100 bg-slate-50 p-3">
                  <dt className="font-mono font-semibold text-slate-800">{feed}</dt>
                  <dd className="mt-0.5 text-slate-600">{version}</dd>
                </div>
              ))}
            </dl>
          </section>

          <section className="rounded-lg border border-slate-200 bg-white p-5">
            <h2 className="text-sm font-semibold text-slate-900">Per-Distro Accuracy</h2>
            <div className="mt-3 overflow-x-auto">
              <table className="min-w-full divide-y divide-slate-200 text-xs">
                <thead>
                  <tr className="text-left text-slate-500">
                    <th className="py-2 pr-4 font-medium">Distro</th>
                    <th className="px-3 py-2 text-right font-medium">Cases</th>
                    <th className="px-3 py-2 text-right font-medium">TP / FP / FN / TN</th>
                    <th className="px-3 py-2 text-right font-medium">Precision</th>
                    <th className="px-3 py-2 text-right font-medium">Recall</th>
                    <th className="pl-3 py-2 text-right font-medium">FPR</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 font-mono tabular-nums">
                  {Object.entries(scorecard?.per_distro ?? {}).length === 0 ? (
                    <tr>
                      <td colSpan={6} className="py-4 text-center font-sans text-slate-500">
                        Per-distro metrics populate after the first CI Accuracy Lab run.
                      </td>
                    </tr>
                  ) : (
                    Object.entries(scorecard?.per_distro ?? {}).map(([distro, m]) => (
                      <tr key={distro}>
                        <td className="py-2 pr-4 text-slate-900">{distro}</td>
                        <td className="px-3 py-2 text-right">{m.cases}</td>
                        <td className="px-3 py-2 text-right">
                          {m.true_positives}/{m.false_positives}/{m.false_negatives}/
                          {m.true_negatives}
                        </td>
                        <td className="px-3 py-2 text-right">
                          {formatAccuracyPercent(m.precision)}
                        </td>
                        <td className="px-3 py-2 text-right">{formatAccuracyPercent(m.recall)}</td>
                        <td className="pl-3 py-2 text-right">
                          {formatAccuracyPercent(m.false_positive_rate)}
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </section>

          <section className="rounded-lg border border-slate-200 bg-white p-5">
            <h2 className="text-sm font-semibold text-slate-900">
              Mismatch Diff ({scorecard?.mismatches.length ?? 0})
            </h2>
            {(scorecard?.mismatches ?? []).length === 0 ? (
              <p className="mt-2 text-xs text-slate-500">
                No mismatches recorded in the current report.
              </p>
            ) : (
              <div className="mt-3 overflow-x-auto">
                <table className="min-w-full divide-y divide-slate-200 text-xs">
                  <thead>
                    <tr className="text-left text-slate-500">
                      <th className="py-2 pr-4 font-medium">Case ID</th>
                      <th className="px-3 py-2 font-medium">Distro</th>
                      <th className="px-3 py-2 font-medium">Class</th>
                      <th className="px-3 py-2 font-medium">Kind</th>
                      <th className="px-3 py-2 font-medium">CVE</th>
                      <th className="pl-3 py-2 font-medium">Accepted Reason</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {(scorecard?.mismatches ?? []).map((mm, idx) => (
                      <tr key={`${mm.case_id}-${mm.cve_id}-${String(idx)}`}>
                        <td className="py-2 pr-4 font-mono text-slate-900">{mm.case_id}</td>
                        <td className="px-3 py-2 font-mono">{mm.distro}</td>
                        <td className="px-3 py-2">{mm.package_class}</td>
                        <td className="px-3 py-2 font-mono">{mm.kind}</td>
                        <td className="px-3 py-2 font-mono">{mm.cve_id}</td>
                        <td className="pl-3 py-2 text-slate-600">
                          {mm.accepted_reason ?? 'Unaccepted'}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </div>
      )}

      {tab === 'queue' && (
        <section className="space-y-4 rounded-lg border border-slate-200 bg-white p-5">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <h2 className="text-sm font-semibold text-slate-900">
              False-Positive Reports &amp; Corpus Promotion
            </h2>
            <select
              value={statusFilter}
              onChange={(e) => {
                setStatusFilter(e.target.value as AccuracyFeedbackStatus | 'all');
              }}
              className="rounded-md border border-slate-300 px-2.5 py-1.5 text-xs text-slate-800"
              aria-label="Filter feedback status"
            >
              <option value="pending_review">Pending review</option>
              <option value="confirmed_error">Confirmed error</option>
              <option value="rejected">Rejected</option>
              <option value="all">All statuses</option>
            </select>
          </div>

          {feedbackItems.length === 0 ? (
            <p className="py-6 text-center text-xs text-slate-500">
              No false-positive feedback items match this filter.
            </p>
          ) : (
            <div className="space-y-3">
              {feedbackItems.map((item) => (
                <article key={item.id} className="space-y-2 rounded-md border border-slate-200 p-4">
                  <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                    <div className="font-mono font-semibold text-slate-900">
                      {item.cve_or_advisory_id}
                      {item.package_name ? ` · ${item.package_name}` : ''}
                      {item.installed_version ? ` @ ${item.installed_version}` : ''}
                    </div>
                    <span className="rounded-xs border border-slate-200 bg-slate-50 px-2 py-0.5 font-medium text-slate-700">
                      {formatFeedbackStatusLabel(item.status)}
                    </span>
                  </div>
                  <p className="text-sm text-slate-700">{item.reason}</p>
                  <p className="text-xs text-slate-500">
                    Reported by {item.reported_by_email ?? 'unknown'} · Distro: {item.distro ?? '—'}{' '}
                    · Fixed: {item.fixed_version ?? '—'}
                  </p>

                  {canReview && item.status === 'pending_review' && (
                    <div className="flex flex-wrap items-center gap-2 pt-2">
                      <input
                        type="text"
                        value={reviewNotes[item.id] ?? ''}
                        onChange={(e) => {
                          setReviewNotes((prev) => ({ ...prev, [item.id]: e.target.value }));
                        }}
                        placeholder="Optional review note"
                        className="min-w-48 flex-1 rounded-md border border-slate-300 px-2.5 py-1.5 text-xs"
                      />
                      <button
                        type="button"
                        disabled={reviewingId === item.id}
                        onClick={() => void handleReview(item.id, 'confirmed_error')}
                        className="rounded-md bg-slate-900 px-3 py-1.5 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-60"
                      >
                        Confirm Error
                      </button>
                      <button
                        type="button"
                        disabled={reviewingId === item.id}
                        onClick={() => void handleReview(item.id, 'rejected')}
                        className="rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50 disabled:opacity-60"
                      >
                        Reject
                      </button>
                    </div>
                  )}

                  {item.corpus_case && (
                    <div className="mt-2 rounded border border-slate-200 bg-slate-50 p-3">
                      <div className="mb-1 flex items-center justify-between text-xs">
                        <span className="font-semibold text-slate-700">
                          Generated Corpus Case JSON
                        </span>
                        <button
                          type="button"
                          onClick={() => {
                            const cc = item.corpus_case;
                            if (cc) void handleCopyCorpusCase(cc);
                          }}
                          className="inline-flex items-center gap-1 text-slate-700 hover:text-slate-900"
                        >
                          <Copy className="h-3 w-3" aria-hidden="true" />
                          <span>Copy JSON</span>
                        </button>
                      </div>
                      <pre className="max-h-40 overflow-auto text-[11px] text-slate-800">
                        {JSON.stringify(item.corpus_case, null, 2)}
                      </pre>
                    </div>
                  )}
                </article>
              ))}
            </div>
          )}
        </section>
      )}
    </div>
  );
}
