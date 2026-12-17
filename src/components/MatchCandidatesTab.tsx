import { GitMerge } from 'lucide-react';
import { CONFIDENCE_TIER_META } from '../lib/identityDomain';
import type { AssetMatchCandidateRecord } from '../types/api';

function formatDateTime(iso: string | null | undefined): string {
  if (!iso) return '—';
  const parsed = new Date(iso);
  if (Number.isNaN(parsed.getTime())) return iso;
  return parsed.toISOString().replace('T', ' ').slice(0, 16) + ' UTC';
}

interface MatchCandidatesTabProps {
  loading: boolean;
  pendingCandidates: readonly AssetMatchCandidateRecord[];
  canMergeSplit: boolean;
  busy: boolean;
  candidateNotes: Record<string, string>;
  onNoteChange: (candidateId: string, note: string) => void;
  onResolve: (candidateId: string, action: 'merge' | 'dismiss') => void;
}

export function MatchCandidatesTab({
  loading,
  pendingCandidates,
  canMergeSplit,
  busy,
  candidateNotes,
  onNoteChange,
  onResolve,
}: MatchCandidatesTabProps) {
  return (
    <div className="space-y-6">
      <div className="rounded-lg border border-slate-200 bg-white p-4">
        <h2 className="text-sm font-semibold text-slate-900">Asset Identity Matching Order</h2>
        <p className="mt-1 text-xs text-slate-600">
          Assets auto-merge only at confidence ≥ 70 with no conflicting cloud or agent IDs. Shared
          IPs across distinct cloud instance IDs are never merged automatically.
        </p>
        <div className="mt-3 grid grid-cols-1 gap-2 text-xs sm:grid-cols-2 lg:grid-cols-5">
          {(['cloud_id', 'agent_id', 'fqdn', 'hostname_ip', 'ip_only'] as const).map(
            (tier, idx) => {
              const meta = CONFIDENCE_TIER_META[tier];
              return (
                <div
                  key={tier}
                  className="rounded-md border border-slate-200 bg-slate-50 px-3 py-2"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-medium text-slate-900">
                      {idx + 1}. {meta.label}
                    </span>
                    <span className="font-mono tabular-nums text-slate-600">{meta.score}</span>
                  </div>
                  <p className="mt-1 text-[11px] text-slate-500">
                    {meta.autoMerge ? 'Auto-merge' : 'Manual review'}
                  </p>
                </div>
              );
            },
          )}
        </div>
      </div>

      <div className="rounded-lg border border-slate-200 bg-white">
        <div className="border-b border-slate-200 px-5 py-4">
          <h2 className="text-base font-semibold text-slate-900">
            Low-Confidence Match Review Queue
          </h2>
          <p className="mt-0.5 text-xs text-slate-600">
            Inspect IP-only or conflicting-IP overlaps before merging so cloud IP reuse does not
            combine unrelated hosts.
          </p>
        </div>

        {loading && pendingCandidates.length === 0 ? (
          <div className="px-5 py-8 text-center text-sm text-slate-500">
            Loading match review candidates…
          </div>
        ) : pendingCandidates.length === 0 ? (
          <div className="px-5 py-8 text-center text-sm text-slate-500">
            No pending low-confidence asset matches awaiting review.
          </div>
        ) : (
          <div className="divide-y divide-slate-200">
            {pendingCandidates.map((cand) => {
              const tierMeta = CONFIDENCE_TIER_META[cand.confidence_tier];
              return (
                <div key={cand.id} className="space-y-4 p-5">
                  <div>
                    <p className="text-sm font-semibold text-slate-900">
                      {cand.source_asset.name} <span className="font-normal text-slate-400">→</span>{' '}
                      {cand.target_asset.name}
                    </p>
                    <p className="mt-0.5 text-xs text-slate-600">
                      {tierMeta.label} · Score{' '}
                      <span className="font-mono tabular-nums">{cand.confidence_score}</span> ·
                      Flagged {formatDateTime(cand.created_at)}
                    </p>
                  </div>

                  <p className="text-xs text-slate-700">{cand.match_reason}</p>

                  <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
                    {[
                      { label: 'Incoming / Source Asset', asset: cand.source_asset },
                      { label: 'Existing / Target Asset', asset: cand.target_asset },
                    ].map(({ label, asset }) => (
                      <div
                        key={asset.id}
                        className="rounded-md border border-slate-200 bg-slate-50 p-3.5 text-xs"
                      >
                        <p className="font-medium text-slate-500">{label}</p>
                        <p className="mt-1 font-semibold text-slate-900">{asset.name}</p>
                        <p className="mt-0.5 font-mono text-slate-600">
                          {asset.hostname ?? 'No hostname'} · {asset.ip ?? 'No IP'} ·{' '}
                          {asset.environment}
                        </p>
                        <div className="mt-2 space-y-1 border-t border-slate-200 pt-2">
                          {asset.identifiers.length === 0 ? (
                            <p className="text-slate-500">No recorded identifiers</p>
                          ) : (
                            asset.identifiers.map((ident) => (
                              <div
                                key={ident.id}
                                className="flex items-center justify-between gap-2 font-mono text-[11px]"
                              >
                                <span className="text-slate-500">{ident.kind}</span>
                                <span className="truncate text-slate-900" title={ident.value}>
                                  {ident.value}
                                </span>
                              </div>
                            ))
                          )}
                        </div>
                      </div>
                    ))}
                  </div>

                  {canMergeSplit && (
                    <div className="flex flex-wrap items-center gap-3 pt-1">
                      <input
                        type="text"
                        value={candidateNotes[cand.id] ?? ''}
                        onChange={(e) => {
                          onNoteChange(cand.id, e.target.value);
                        }}
                        placeholder="Optional audit note (e.g. confirmed same host or NAT IP reuse)..."
                        className="min-h-9 flex-1 min-w-[220px] rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs text-slate-900"
                      />
                      <button
                        type="button"
                        disabled={busy}
                        onClick={() => {
                          onResolve(cand.id, 'merge');
                        }}
                        className="inline-flex min-h-9 items-center gap-1.5 rounded-md bg-slate-900 px-3.5 py-1.5 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-50"
                      >
                        <GitMerge className="h-3.5 w-3.5" aria-hidden="true" />
                        Approve Merge
                      </button>
                      <button
                        type="button"
                        disabled={busy}
                        onClick={() => {
                          onResolve(cand.id, 'dismiss');
                        }}
                        className="inline-flex min-h-9 items-center rounded-md border border-slate-300 bg-white px-3.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50"
                      >
                        Keep Separate
                      </button>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
}
