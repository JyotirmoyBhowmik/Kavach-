import { useState, type FormEvent } from 'react';
import { FileText } from 'lucide-react';
import { canDecideException } from '../lib/findingDomain';
import type { ExceptionType, FindingDetail, UserSummary } from '../types/api';

function formatDateTime(iso: string | null): string {
  if (!iso) return '—';
  const parsed = Date.parse(iso);
  if (!Number.isFinite(parsed)) return iso;
  return new Date(parsed).toLocaleString(undefined, {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

function formatShortDate(iso: string | null): string {
  if (!iso) return '—';
  const parsed = Date.parse(iso);
  if (!Number.isFinite(parsed)) return iso;
  return new Date(parsed).toLocaleDateString(undefined, {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
  });
}

function defaultExpiryDateInput(): string {
  return new Date(Date.now() + 14 * 86_400_000).toISOString().slice(0, 10);
}

interface FindingExceptionsAndTimelineProps {
  detail: FindingDetail;
  user: UserSummary | null;
  isDetailBusy: boolean;
  onRequestException: (payload: {
    exception_type: ExceptionType;
    reason: string;
    expires_at: string;
  }) => Promise<void>;
  onDecideException: (exceptionId: string, approve: boolean, note: string | null) => Promise<void>;
}

export function FindingExceptionsAndTimeline({
  detail,
  user,
  isDetailBusy,
  onRequestException,
  onDecideException,
}: FindingExceptionsAndTimelineProps) {
  const [exceptionType, setExceptionType] = useState<ExceptionType>('risk_accepted');
  const [exceptionReason, setExceptionReason] = useState('');
  const [exceptionExpiresDate, setExceptionExpiresDate] = useState<string>(defaultExpiryDateInput);
  const [decisionNotes, setDecisionNotes] = useState<Record<string, string>>({});

  const submitException = async (event: FormEvent) => {
    event.preventDefault();
    await onRequestException({
      exception_type: exceptionType,
      reason: exceptionReason,
      expires_at: `${exceptionExpiresDate}T23:59:59Z`,
    });
    setExceptionReason('');
  };

  return (
    <>
      <section className="space-y-5 rounded-lg border border-slate-200 bg-white p-6">
        <div>
          <h3 className="text-sm font-semibold text-slate-900">
            Risk Acceptance &amp; False Positive Exceptions ({detail.exceptions.length})
          </h3>
          <p className="text-xs text-slate-600">
            Requires peer approval (approver must differ from requester). Findings auto-reopen upon
            expiry.
          </p>
        </div>

        {detail.exceptions.length > 0 && (
          <div className="divide-y divide-slate-200 border-t border-slate-200">
            {detail.exceptions.map((ex) => {
              const decisionCheck = user
                ? canDecideException(user.role, user.id, ex.requested_by_user_id)
                : { allowed: false, reason: 'Authentication required.' };
              return (
                <div key={ex.id} className="space-y-2 py-4">
                  <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-semibold text-slate-900">
                        {ex.exception_type === 'risk_accepted'
                          ? 'Risk Acceptance'
                          : 'False Positive'}
                      </span>
                      <span aria-hidden="true">·</span>
                      <span
                        className={`font-semibold ${
                          ex.status === 'approved'
                            ? 'text-emerald-700'
                            : ex.status === 'pending'
                              ? 'text-amber-700'
                              : 'text-red-700'
                        }`}
                      >
                        {ex.status.toUpperCase()}
                      </span>
                      <span aria-hidden="true">·</span>
                      <span className="text-slate-600">Requested by {ex.requested_by_email}</span>
                      <span aria-hidden="true">·</span>
                      <span className="font-mono tabular-nums text-slate-600">
                        Expires {formatShortDate(ex.expires_at)}
                      </span>
                    </div>
                    {ex.approved_by_email && (
                      <span className="text-slate-500">Decided by {ex.approved_by_email}</span>
                    )}
                  </div>
                  <p className="text-sm text-slate-800">{ex.reason}</p>
                  {ex.expired_reopened_at && (
                    <p className="font-mono text-xs tabular-nums text-red-700">
                      Expired &amp; auto-reopened {formatDateTime(ex.expired_reopened_at)}
                    </p>
                  )}
                  {ex.decision_note && (
                    <p className="text-xs text-slate-600">Decision note: {ex.decision_note}</p>
                  )}
                  {ex.status === 'pending' && (
                    <div className="flex flex-wrap items-center gap-2 pt-2">
                      {decisionCheck.allowed ? (
                        <>
                          <input
                            type="text"
                            value={decisionNotes[ex.id] ?? ''}
                            onChange={(e) => {
                              setDecisionNotes((prev) => ({ ...prev, [ex.id]: e.target.value }));
                            }}
                            placeholder="Optional approval/rejection note"
                            aria-label="Exception decision note"
                            className="min-w-56 flex-1 rounded-md border border-slate-300 px-3 py-1.5 text-xs text-slate-900"
                          />
                          <button
                            type="button"
                            disabled={isDetailBusy}
                            onClick={() =>
                              void onDecideException(ex.id, true, decisionNotes[ex.id] ?? null)
                            }
                            className="inline-flex min-h-9 shrink-0 items-center whitespace-nowrap rounded-md bg-emerald-700 px-3 py-1.5 text-xs font-medium text-white hover:bg-emerald-800"
                          >
                            Approve Exception
                          </button>
                          <button
                            type="button"
                            disabled={isDetailBusy}
                            onClick={() =>
                              void onDecideException(ex.id, false, decisionNotes[ex.id] ?? null)
                            }
                            className="inline-flex min-h-9 shrink-0 items-center whitespace-nowrap rounded-md border border-red-300 bg-white px-3 py-1.5 text-xs font-medium text-red-700 hover:bg-red-50"
                          >
                            Reject
                          </button>
                        </>
                      ) : (
                        <p className="text-xs text-slate-500">{decisionCheck.reason}</p>
                      )}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}

        {detail.can_request_exception && (
          <form
            onSubmit={(e) => void submitException(e)}
            className="space-y-3 border-t border-slate-200 pt-4"
          >
            <p className="text-xs font-semibold text-slate-800">Request New Exception</p>
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
              <div>
                <label htmlFor="ex-type" className="block text-xs font-medium text-slate-700">
                  Exception type
                </label>
                <select
                  id="ex-type"
                  value={exceptionType}
                  onChange={(e) => {
                    setExceptionType(e.target.value as ExceptionType);
                  }}
                  className="mt-1 block w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900"
                >
                  <option value="risk_accepted">Risk Acceptance</option>
                  <option value="false_positive">False Positive</option>
                </select>
              </div>
              <div>
                <label htmlFor="ex-expiry" className="block text-xs font-medium text-slate-700">
                  Expiry date (auto-reopens)
                </label>
                <input
                  id="ex-expiry"
                  type="date"
                  value={exceptionExpiresDate}
                  onChange={(e) => {
                    setExceptionExpiresDate(e.target.value);
                  }}
                  required
                  className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 text-sm text-slate-900"
                />
              </div>
              <div className="sm:col-span-3">
                <label htmlFor="ex-reason" className="block text-xs font-medium text-slate-700">
                  Compensating control / justification
                </label>
                <input
                  id="ex-reason"
                  type="text"
                  value={exceptionReason}
                  onChange={(e) => {
                    setExceptionReason(e.target.value);
                  }}
                  placeholder="Describe WAF rules, network segmentation, or scanner false-positive evidence..."
                  required
                  className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 text-sm text-slate-900"
                />
              </div>
            </div>
            <div className="flex justify-end">
              <button
                type="submit"
                disabled={isDetailBusy}
                className="inline-flex min-h-10 shrink-0 items-center whitespace-nowrap rounded-md bg-slate-900 px-4 py-2 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-60"
              >
                Submit Exception Request
              </button>
            </div>
          </form>
        )}
      </section>

      <section className="space-y-4 rounded-lg border border-slate-200 bg-white p-6">
        <div className="flex items-center gap-2">
          <FileText className="h-4 w-4 text-slate-600" aria-hidden="true" />
          <h3 className="text-sm font-semibold text-slate-900">
            Activity Timeline ({detail.activities.length})
          </h3>
        </div>
        {detail.activities.length === 0 ? (
          <p className="text-xs text-slate-500">No remediation events recorded yet.</p>
        ) : (
          <div className="divide-y divide-slate-200">
            {detail.activities.map((act) => {
              const rawEvidence =
                act.details && typeof act.details.evidence === 'object' && act.details.evidence !== null
                  ? (act.details.evidence as Record<string, unknown>)
                  : act.details;
              const evidenceEntries = Object.entries(rawEvidence ?? {}).filter(
                ([, val]) => val !== null && val !== undefined && val !== '',
              );
              return (
                <div
                  key={act.id}
                  className="flex flex-wrap items-start justify-between gap-2 py-3 text-xs"
                >
                  <div className="min-w-0 flex-1 space-y-1">
                    <p className="text-sm text-slate-900">{act.summary}</p>
                    <p className="text-slate-500">
                      {act.actor_email ?? 'system'} ·{' '}
                      <span className="font-mono">{act.event_type}</span>
                      {act.from_status && act.to_status && act.from_status !== act.to_status && (
                        <>
                          {' · '}
                          <span className="font-mono">
                            {act.from_status} → {act.to_status}
                          </span>
                        </>
                      )}
                    </p>
                    {evidenceEntries.length > 0 && (
                      <div className="mt-1 rounded-xs border border-slate-200 bg-slate-50 px-2.5 py-1.5 font-mono text-[11px] text-slate-700">
                        {evidenceEntries
                          .map(([k, v]) => `${k}=${typeof v === 'string' ? v : JSON.stringify(v)}`)
                          .join(' · ')}
                      </div>
                    )}
                  </div>
                  <span className="shrink-0 font-mono tabular-nums text-slate-500">
                    {formatDateTime(act.created_at)}
                  </span>
                </div>
              );
            })}
          </div>
        )}
      </section>
    </>
  );
}
