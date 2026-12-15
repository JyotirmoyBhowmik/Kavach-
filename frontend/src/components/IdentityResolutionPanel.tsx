import { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  ArrowDown,
  ArrowUp,
  ChevronDown,
  ChevronRight,
  GitMerge,
  RefreshCw,
  Scissors,
  SlidersHorizontal,
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { canMutateAssets } from '../lib/assetDomain';
import {
  CONFIDENCE_TIER_META,
  formatSourceDisplayName,
  moveSourcePriority,
} from '../lib/identityDomain';
import type { AssetIdentifierItem, FindingStatus, Severity } from '../types/api';

type IdentityTab = 'review' | 'findings' | 'priority';

const SEVERITY_TEXT_STYLES: Record<Severity, string> = {
  critical: 'text-rose-700 font-semibold',
  high: 'text-orange-700 font-semibold',
  medium: 'text-amber-700 font-medium',
  low: 'text-sky-700 font-medium',
  info: 'text-slate-600 font-medium',
};

const STATUS_TEXT_STYLES: Record<FindingStatus, string> = {
  open: 'text-rose-700',
  assigned: 'text-indigo-700',
  reopened: 'text-rose-700',
  in_progress: 'text-amber-700',
  fixed: 'text-emerald-700',
  verified: 'text-emerald-800',
  possibly_fixed: 'text-amber-700',
  stale: 'text-slate-600',
  risk_accepted: 'text-slate-600',
  accepted_risk: 'text-slate-600',
  false_positive: 'text-slate-500',
};

function formatDateTime(iso: string | null | undefined): string {
  if (!iso) return '—';
  const parsed = new Date(iso);
  if (Number.isNaN(parsed.getTime())) return iso;
  return parsed.toISOString().replace('T', ' ').slice(0, 16) + ' UTC';
}

export function IdentityResolutionPanel() {
  const {
    user,
    assets,
    assetIdentifiers,
    matchCandidates,
    mergeEvents,
    deduplicatedFindings,
    sourcePriority,
    refreshIdentityData,
    loadAssetIdentifiers,
    resolveMatchCandidate,
    mergeAssets,
    splitAsset,
    updateSourcePriority,
  } = useAuth();

  const [activeTab, setActiveTab] = useState<IdentityTab>('review');
  const [statusMessage, setStatusMessage] = useState<string | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  // Candidate review note map
  const [candidateNotes, setCandidateNotes] = useState<Record<string, string>>({});

  // Manual merge form state
  const [mergeSourceIds, setMergeSourceIds] = useState<string[]>([]);
  const [mergeTargetId, setMergeTargetId] = useState<string>('');
  const [mergeReason, setMergeReason] = useState('');

  // Manual split form state
  const [splitAssetId, setSplitAssetId] = useState<string>('');
  const [splitLoadedIdentifiers, setSplitLoadedIdentifiers] = useState<AssetIdentifierItem[]>([]);
  const [splitSelectedIdentIds, setSplitSelectedIdentIds] = useState<string[]>([]);
  const [splitSelectedSources, setSplitSelectedSources] = useState<string[]>([]);
  const [splitNewName, setSplitNewName] = useState('');
  const [splitReason, setSplitReason] = useState('');

  // Deduplicated findings filter & expand state
  const [conflictsOnly, setConflictsOnly] = useState(false);
  const [findingStatusFilter, setFindingStatusFilter] = useState<string>('all');
  const [findingSourceFilter, setFindingSourceFilter] = useState<string>('all');
  const [expandedFindingIds, setExpandedFindingIds] = useState<Record<string, boolean>>({});

  // Source priority draft state
  const [priorityDraft, setPriorityDraft] = useState<string[]>(sourcePriority.source_order);

  useEffect(() => {
    setPriorityDraft(sourcePriority.source_order);
  }, [sourcePriority.source_order]);

  useEffect(() => {
    void refreshIdentityData();
  }, [refreshIdentityData]);

  const activeAssets = useMemo(
    () => assets.filter((a) => !a.deleted_at),
    [assets],
  );

  useEffect(() => {
    if (!splitAssetId) {
      setSplitLoadedIdentifiers([]);
      setSplitSelectedIdentIds([]);
      setSplitSelectedSources([]);
      return;
    }
    let cancelled = false;
    void loadAssetIdentifiers(splitAssetId)
      .then((items) => {
        if (!cancelled) {
          setSplitLoadedIdentifiers(items);
          setSplitSelectedIdentIds([]);
          setSplitSelectedSources([]);
        }
      })
      .catch(() => {
        if (!cancelled) {
          setSplitLoadedIdentifiers(
            assetIdentifiers.filter((item) => item.asset_id === splitAssetId),
          );
        }
      });
    return () => {
      cancelled = true;
    };
  }, [assetIdentifiers, loadAssetIdentifiers, splitAssetId]);

  const splitAvailableSources = useMemo(() => {
    if (!splitAssetId) return [];
    const seen = new Set<string>();
    for (const ident of splitLoadedIdentifiers) {
      if (ident.source) seen.add(ident.source);
    }
    for (const finding of deduplicatedFindings) {
      if (finding.asset_id === splitAssetId) {
        for (const src of finding.seen_sources) {
          seen.add(src);
        }
      }
    }
    return Array.from(seen);
  }, [deduplicatedFindings, splitAssetId, splitLoadedIdentifiers]);

  const pendingCandidates = useMemo(
    () => matchCandidates.filter((c) => c.status === 'pending'),
    [matchCandidates],
  );

  const conflictCount = useMemo(
    () => deduplicatedFindings.filter((f) => f.has_source_conflict).length,
    [deduplicatedFindings],
  );

  const allFindingSources = useMemo(() => {
    const set = new Set<string>();
    for (const f of deduplicatedFindings) {
      for (const s of f.seen_sources) set.add(s);
    }
    return Array.from(set);
  }, [deduplicatedFindings]);

  const filteredFindings = useMemo(
    () =>
      deduplicatedFindings.filter((finding) => {
        if (conflictsOnly && !finding.has_source_conflict) return false;
        if (findingStatusFilter !== 'all' && finding.status !== findingStatusFilter) return false;
        if (findingSourceFilter !== 'all' && !finding.seen_sources.includes(findingSourceFilter)) {
          return false;
        }
        return true;
      }),
    [conflictsOnly, deduplicatedFindings, findingSourceFilter, findingStatusFilter],
  );

  if (!user) return null;

  const canMergeSplit = canMutateAssets(user.role);
  const canEditPriority = user.role === 'admin';

  const handleResolveCandidate = async (candidateId: string, action: 'merge' | 'dismiss') => {
    setBusy(true);
    setErrorMessage(null);
    setStatusMessage(null);
    try {
      await resolveMatchCandidate(candidateId, action, candidateNotes[candidateId] || undefined);
      setStatusMessage(
        action === 'merge'
          ? 'Match candidate approved — assets merged and logged to the audit trail.'
          : 'Match candidate dismissed — assets kept separate.',
      );
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : 'Unable to resolve candidate.');
    } finally {
      setBusy(false);
    }
  };

  const handleManualMerge = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!mergeTargetId || mergeSourceIds.length === 0) {
      setErrorMessage('Select a target asset and at least one source asset to merge.');
      return;
    }
    setBusy(true);
    setErrorMessage(null);
    setStatusMessage(null);
    try {
      const result = await mergeAssets({
        source_asset_ids: mergeSourceIds,
        target_asset_id: mergeTargetId,
        reason: mergeReason.trim() || undefined,
      });
      setMergeSourceIds([]);
      setMergeReason('');
      setStatusMessage(
        `Merged ${mergeSourceIds.length} asset(s): moved ${result.identifiers_moved} identifier(s) and consolidated ${result.findings_merged} overlapping finding(s).`,
      );
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : 'Manual merge failed.');
    } finally {
      setBusy(false);
    }
  };

  const handleManualSplit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!splitAssetId || !splitNewName.trim()) {
      setErrorMessage('Choose an asset and provide a name for the split asset.');
      return;
    }
    if (splitSelectedIdentIds.length === 0 && splitSelectedSources.length === 0) {
      setErrorMessage('Select at least one identifier or source to move to the new asset.');
      return;
    }
    setBusy(true);
    setErrorMessage(null);
    setStatusMessage(null);
    try {
      const result = await splitAsset(splitAssetId, {
        new_asset_name: splitNewName.trim(),
        identifier_ids: splitSelectedIdentIds,
        sources_to_move: splitSelectedSources,
        reason: splitReason.trim() || undefined,
      });
      setSplitNewName('');
      setSplitReason('');
      setSplitSelectedIdentIds([]);
      setSplitSelectedSources([]);
      setStatusMessage(
        `Split asset created ("${splitNewName.trim()}") with ${result.identifiers_moved} moved identifier(s). Audit trail updated.`,
      );
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : 'Asset split failed.');
    } finally {
      setBusy(false);
    }
  };

  const handleSavePriority = async () => {
    setBusy(true);
    setErrorMessage(null);
    setStatusMessage(null);
    try {
      await updateSourcePriority(priorityDraft);
      setStatusMessage(
        'Tenant source priority updated and canonical findings re-reconciled.',
      );
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : 'Failed to save source priority.');
    } finally {
      setBusy(false);
    }
  };

  const toggleMergeSource = (id: string) => {
    setMergeSourceIds((prev) =>
      prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id],
    );
  };

  const toggleFindingExpanded = (id: string) => {
    setExpandedFindingIds((prev) => ({ ...prev, [id]: !prev[id] }));
  };

  const priorityChanged =
    priorityDraft.length !== sourcePriority.source_order.length ||
    priorityDraft.some((item, idx) => item !== sourcePriority.source_order[idx]);

  return (
    <div className="space-y-6">
      {/* Compact KPI summary strip */}
      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        <div className="rounded-lg border border-slate-200 bg-white px-4 py-3.5">
          <p className="text-xs font-medium text-slate-500">Pending Match Reviews</p>
          <p className="mt-1 text-2xl font-semibold tabular-nums text-slate-900">
            {pendingCandidates.length}
          </p>
          <p className="mt-0.5 text-xs text-slate-500">Low-confidence IP/hostname overlaps</p>
        </div>
        <div className="rounded-lg border border-slate-200 bg-white px-4 py-3.5">
          <p className="text-xs font-medium text-slate-500">Source State Conflicts</p>
          <p className="mt-1 text-2xl font-semibold tabular-nums text-slate-900">{conflictCount}</p>
          <p className="mt-0.5 text-xs text-slate-500">Open vs. fixed disagreement across tools</p>
        </div>
        <div className="rounded-lg border border-slate-200 bg-white px-4 py-3.5">
          <p className="text-xs font-medium text-slate-500">Deduplicated Findings</p>
          <p className="mt-1 text-2xl font-semibold tabular-nums text-slate-900">
            {deduplicatedFindings.length}
          </p>
          <p className="mt-0.5 text-xs text-slate-500">One canonical record per asset + vuln</p>
        </div>
        <div className="rounded-lg border border-slate-200 bg-white px-4 py-3.5">
          <p className="text-xs font-medium text-slate-500">Merge &amp; Split Audit Events</p>
          <p className="mt-1 text-2xl font-semibold tabular-nums text-slate-900">
            {mergeEvents.length}
          </p>
          <p className="mt-0.5 text-xs text-slate-500">Immutable tenant identity lineage</p>
        </div>
      </div>

      {/* Sub-navigation bar */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 pb-3">
        <div className="flex flex-wrap items-center gap-2" role="tablist" aria-label="Identity resolution views">
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === 'review'}
            onClick={() => setActiveTab('review')}
            className={`inline-flex min-h-9 items-center gap-2 rounded-md px-3.5 py-1.5 text-sm font-medium transition-colors ${
              activeTab === 'review'
                ? 'bg-slate-900 text-white'
                : 'border border-slate-200 bg-white text-slate-700 hover:bg-slate-50'
            }`}
          >
            <GitMerge className="h-4 w-4 shrink-0" aria-hidden="true" />
            Match Queue &amp; Merge/Split
            {pendingCandidates.length > 0 && (
              <span className="font-mono text-xs tabular-nums opacity-80">
                ({pendingCandidates.length})
              </span>
            )}
          </button>

          <button
            type="button"
            role="tab"
            aria-selected={activeTab === 'findings'}
            onClick={() => setActiveTab('findings')}
            className={`inline-flex min-h-9 items-center gap-2 rounded-md px-3.5 py-1.5 text-sm font-medium transition-colors ${
              activeTab === 'findings'
                ? 'bg-slate-900 text-white'
                : 'border border-slate-200 bg-white text-slate-700 hover:bg-slate-50'
            }`}
          >
            <AlertTriangle className="h-4 w-4 shrink-0" aria-hidden="true" />
            Deduplicated Findings
            {conflictCount > 0 && (
              <span className="font-mono text-xs tabular-nums opacity-80">
                ({conflictCount} conflict{conflictCount === 1 ? '' : 's'})
              </span>
            )}
          </button>

          <button
            type="button"
            role="tab"
            aria-selected={activeTab === 'priority'}
            onClick={() => setActiveTab('priority')}
            className={`inline-flex min-h-9 items-center gap-2 rounded-md px-3.5 py-1.5 text-sm font-medium transition-colors ${
              activeTab === 'priority'
                ? 'bg-slate-900 text-white'
                : 'border border-slate-200 bg-white text-slate-700 hover:bg-slate-50'
            }`}
          >
            <SlidersHorizontal className="h-4 w-4 shrink-0" aria-hidden="true" />
            Source Priority
          </button>
        </div>

        <button
          type="button"
          onClick={() => void refreshIdentityData()}
          className="inline-flex min-h-9 items-center gap-1.5 rounded-md border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
        >
          <RefreshCw className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
          Refresh
        </button>
      </div>

      {statusMessage && (
        <div
          role="status"
          className="flex items-center justify-between gap-3 rounded-md border border-emerald-200 bg-emerald-50 px-4 py-3 text-sm text-emerald-900"
        >
          <span>{statusMessage}</span>
          <button
            type="button"
            onClick={() => setStatusMessage(null)}
            className="text-xs font-medium underline hover:text-emerald-950"
          >
            Dismiss
          </button>
        </div>
      )}

      {errorMessage && (
        <div
          role="alert"
          className="flex items-center justify-between gap-3 rounded-md border border-rose-200 bg-rose-50 px-4 py-3 text-sm text-rose-900"
        >
          <span>{errorMessage}</span>
          <button
            type="button"
            onClick={() => setErrorMessage(null)}
            className="text-xs font-medium underline hover:text-rose-950"
          >
            Dismiss
          </button>
        </div>
      )}

      {/* TAB 1: Review Queue & Manual Merge/Split */}
      {activeTab === 'review' && (
        <div className="space-y-6">
          {/* Confidence Order Reference Strip */}
          <div className="rounded-lg border border-slate-200 bg-white p-4">
            <h2 className="text-sm font-semibold text-slate-900">
              Asset Identity Matching Order
            </h2>
            <p className="mt-1 text-xs text-slate-600">
              Assets auto-merge only at confidence ≥ 70 with no conflicting cloud or agent IDs.
              Shared IPs across distinct cloud instance IDs are never merged automatically.
            </p>
            <div className="mt-3 grid grid-cols-1 gap-2 text-xs sm:grid-cols-2 lg:grid-cols-5">
              {(
                ['cloud_id', 'agent_id', 'fqdn', 'hostname_ip', 'ip_only'] as const
              ).map((tier, idx) => {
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
              })}
            </div>
          </div>

          {/* Low-Confidence Match Queue */}
          <div className="rounded-lg border border-slate-200 bg-white">
            <div className="border-b border-slate-200 px-5 py-4">
              <h2 className="text-base font-semibold text-slate-900">
                Low-Confidence Match Review Queue
              </h2>
              <p className="mt-0.5 text-xs text-slate-600">
                Inspect IP-only or conflicting-IP overlaps before merging so cloud IP reuse does
                not combine unrelated hosts.
              </p>
            </div>

            {pendingCandidates.length === 0 ? (
              <div className="px-5 py-8 text-center text-sm text-slate-500">
                No pending low-confidence asset matches awaiting review.
              </div>
            ) : (
              <div className="divide-y divide-slate-200">
                {pendingCandidates.map((cand) => {
                  const tierMeta = CONFIDENCE_TIER_META[cand.confidence_tier];
                  return (
                    <div key={cand.id} className="space-y-4 p-5">
                      <div className="flex flex-wrap items-start justify-between gap-3">
                        <div>
                          <p className="text-sm font-semibold text-slate-900">
                            {cand.source_asset.name}{' '}
                            <span className="font-normal text-slate-400">→</span>{' '}
                            {cand.target_asset.name}
                          </p>
                          <p className="mt-0.5 text-xs text-slate-600">
                            {tierMeta.label} · Score{' '}
                            <span className="font-mono tabular-nums">{cand.confidence_score}</span>{' '}
                            · Flagged {formatDateTime(cand.created_at)}
                          </p>
                        </div>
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
                            onChange={(e) =>
                              setCandidateNotes((prev) => ({ ...prev, [cand.id]: e.target.value }))
                            }
                            placeholder="Optional audit note (e.g. confirmed same host or NAT IP reuse)..."
                            className="min-h-9 flex-1 min-w-[220px] rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs text-slate-900"
                          />
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() => void handleResolveCandidate(cand.id, 'merge')}
                            className="inline-flex min-h-9 items-center gap-1.5 rounded-md bg-slate-900 px-3.5 py-1.5 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-50"
                          >
                            <GitMerge className="h-3.5 w-3.5" aria-hidden="true" />
                            Approve Merge
                          </button>
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() => void handleResolveCandidate(cand.id, 'dismiss')}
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

          {/* Manual Merge & Manual Split side-by-side */}
          {canMergeSplit && (
            <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
              {/* Manual Merge */}
              <form
                onSubmit={(e) => void handleManualMerge(e)}
                className="space-y-4 rounded-lg border border-slate-200 bg-white p-5"
              >
                <div className="flex items-center gap-2">
                  <GitMerge className="h-4 w-4 text-slate-700" aria-hidden="true" />
                  <h3 className="text-sm font-semibold text-slate-900">Manual Asset Merge</h3>
                </div>
                <p className="text-xs text-slate-600">
                  Combine duplicate assets into one surviving canonical asset. Identifiers and
                  findings consolidate automatically and source assets are soft-deleted.
                </p>

                <div>
                  <label
                    htmlFor="merge-target-asset"
                    className="block text-xs font-medium text-slate-700"
                  >
                    Surviving Target Asset
                  </label>
                  <select
                    id="merge-target-asset"
                    value={mergeTargetId}
                    onChange={(e) => {
                      setMergeTargetId(e.target.value);
                      setMergeSourceIds((prev) => prev.filter((id) => id !== e.target.value));
                    }}
                    className="mt-1 block w-full min-h-9 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-sm text-slate-900"
                  >
                    <option value="">Select surviving asset...</option>
                    {activeAssets.map((a) => (
                      <option key={a.id} value={a.id}>
                        {a.name} ({a.ip ?? a.hostname ?? a.environment})
                      </option>
                    ))}
                  </select>
                </div>

                <div>
                  <p className="text-xs font-medium text-slate-700">
                    Source Asset(s) to Fold Into Target
                  </p>
                  <div className="mt-1.5 max-h-44 space-y-1.5 overflow-y-auto rounded-md border border-slate-200 p-2.5">
                    {activeAssets
                      .filter((a) => a.id !== mergeTargetId)
                      .map((a) => (
                        <label
                          key={a.id}
                          className="flex cursor-pointer items-center gap-2 text-xs text-slate-800"
                        >
                          <input
                            type="checkbox"
                            checked={mergeSourceIds.includes(a.id)}
                            onChange={() => toggleMergeSource(a.id)}
                            className="h-4 w-4 rounded border-slate-300 text-slate-900"
                          />
                          <span className="font-medium">{a.name}</span>
                          <span className="font-mono text-slate-500">
                            {a.ip ?? a.hostname ?? '—'}
                          </span>
                        </label>
                      ))}
                  </div>
                </div>

                <div>
                  <label
                    htmlFor="merge-reason"
                    className="block text-xs font-medium text-slate-700"
                  >
                    Audit Reason
                  </label>
                  <input
                    id="merge-reason"
                    type="text"
                    value={mergeReason}
                    onChange={(e) => setMergeReason(e.target.value)}
                    placeholder="e.g. Same EC2 host reported by Tenable and CrowdStrike"
                    className="mt-1 block w-full min-h-9 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs text-slate-900"
                  />
                </div>

                <button
                  type="submit"
                  disabled={busy || !mergeTargetId || mergeSourceIds.length === 0}
                  className="inline-flex min-h-9 items-center gap-2 rounded-md bg-slate-900 px-4 py-1.5 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-50"
                >
                  <GitMerge className="h-3.5 w-3.5" aria-hidden="true" />
                  Merge Selected Assets
                </button>
              </form>

              {/* Manual Split */}
              <form
                onSubmit={(e) => void handleManualSplit(e)}
                className="space-y-4 rounded-lg border border-slate-200 bg-white p-5"
              >
                <div className="flex items-center gap-2">
                  <Scissors className="h-4 w-4 text-slate-700" aria-hidden="true" />
                  <h3 className="text-sm font-semibold text-slate-900">Manual Asset Split</h3>
                </div>
                <p className="text-xs text-slate-600">
                  Separate an over-merged asset by moving selected identifiers and/or finding
                  sources onto a new canonical asset record.
                </p>

                <div>
                  <label
                    htmlFor="split-source-asset"
                    className="block text-xs font-medium text-slate-700"
                  >
                    Asset to Split
                  </label>
                  <select
                    id="split-source-asset"
                    value={splitAssetId}
                    onChange={(e) => setSplitAssetId(e.target.value)}
                    className="mt-1 block w-full min-h-9 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-sm text-slate-900"
                  >
                    <option value="">Select asset...</option>
                    {activeAssets.map((a) => (
                      <option key={a.id} value={a.id}>
                        {a.name} ({a.ip ?? a.hostname ?? a.environment})
                      </option>
                    ))}
                  </select>
                </div>

                <div>
                  <label
                    htmlFor="split-new-name"
                    className="block text-xs font-medium text-slate-700"
                  >
                    New Asset Name
                  </label>
                  <input
                    id="split-new-name"
                    type="text"
                    value={splitNewName}
                    onChange={(e) => setSplitNewName(e.target.value)}
                    placeholder="e.g. edge-api-gateway-02"
                    className="mt-1 block w-full min-h-9 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs text-slate-900"
                  />
                </div>

                {splitAssetId && (
                  <div className="space-y-3">
                    <div>
                      <p className="text-xs font-medium text-slate-700">Identifiers to Move</p>
                      <div className="mt-1 max-h-32 space-y-1.5 overflow-y-auto rounded-md border border-slate-200 p-2.5 text-xs">
                        {splitLoadedIdentifiers.length === 0 ? (
                          <p className="text-slate-500">No identifiers recorded for this asset.</p>
                        ) : (
                          splitLoadedIdentifiers.map((ident) => (
                            <label
                              key={ident.id}
                              className="flex cursor-pointer items-center gap-2 text-slate-800"
                            >
                              <input
                                type="checkbox"
                                checked={splitSelectedIdentIds.includes(ident.id)}
                                onChange={() =>
                                  setSplitSelectedIdentIds((prev) =>
                                    prev.includes(ident.id)
                                      ? prev.filter((item) => item !== ident.id)
                                      : [...prev, ident.id],
                                  )
                                }
                                className="h-4 w-4 rounded border-slate-300 text-slate-900"
                              />
                              <span className="font-mono text-slate-500">{ident.kind}</span>
                              <span className="truncate font-mono">{ident.value}</span>
                            </label>
                          ))
                        )}
                      </div>
                    </div>

                    {splitAvailableSources.length > 0 && (
                      <div>
                        <p className="text-xs font-medium text-slate-700">
                          Finding Sources to Move
                        </p>
                        <div className="mt-1 flex flex-wrap gap-3 rounded-md border border-slate-200 p-2.5 text-xs">
                          {splitAvailableSources.map((src) => (
                            <label
                              key={src}
                              className="flex cursor-pointer items-center gap-1.5 text-slate-800"
                            >
                              <input
                                type="checkbox"
                                checked={splitSelectedSources.includes(src)}
                                onChange={() =>
                                  setSplitSelectedSources((prev) =>
                                    prev.includes(src)
                                      ? prev.filter((item) => item !== src)
                                      : [...prev, src],
                                  )
                                }
                                className="h-4 w-4 rounded border-slate-300 text-slate-900"
                              />
                              <span>{formatSourceDisplayName(src)}</span>
                            </label>
                          ))}
                        </div>
                      </div>
                    )}
                  </div>
                )}

                <div>
                  <label
                    htmlFor="split-reason"
                    className="block text-xs font-medium text-slate-700"
                  >
                    Audit Reason
                  </label>
                  <input
                    id="split-reason"
                    type="text"
                    value={splitReason}
                    onChange={(e) => setSplitReason(e.target.value)}
                    placeholder="e.g. IP reassigned after autoscaling replacement"
                    className="mt-1 block w-full min-h-9 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs text-slate-900"
                  />
                </div>

                <button
                  type="submit"
                  disabled={
                    busy ||
                    !splitAssetId ||
                    !splitNewName.trim() ||
                    (splitSelectedIdentIds.length === 0 && splitSelectedSources.length === 0)
                  }
                  className="inline-flex min-h-9 items-center gap-2 rounded-md border border-slate-900 bg-white px-4 py-1.5 text-xs font-medium text-slate-900 hover:bg-slate-50 disabled:opacity-50"
                >
                  <Scissors className="h-3.5 w-3.5" aria-hidden="true" />
                  Split Into New Asset
                </button>
              </form>
            </div>
          )}

          {/* Merge & Split Audit History */}
          <div className="rounded-lg border border-slate-200 bg-white">
            <div className="border-b border-slate-200 px-5 py-3.5">
              <h3 className="text-sm font-semibold text-slate-900">
                Asset Merge &amp; Split Lineage
              </h3>
            </div>
            {mergeEvents.length === 0 ? (
              <p className="px-5 py-6 text-sm text-slate-500">No merge or split events yet.</p>
            ) : (
              <div className="overflow-x-auto">
                <table className="min-w-full divide-y divide-slate-200 text-left text-xs">
                  <thead className="bg-slate-50 text-slate-600">
                    <tr>
                      <th scope="col" className="px-4 py-2.5 font-semibold">Action</th>
                      <th scope="col" className="px-4 py-2.5 font-semibold">Assets</th>
                      <th scope="col" className="px-4 py-2.5 font-semibold">Performed By</th>
                      <th scope="col" className="px-4 py-2.5 font-semibold">Reason</th>
                      <th scope="col" className="px-4 py-2.5 font-semibold">Timestamp</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200 bg-white">
                    {mergeEvents.map((ev) => {
                      const srcName = String(ev.details.source_asset_name ?? ev.source_asset_id);
                      const tgtName = String(
                        ev.details.target_asset_name ??
                          ev.details.new_asset_name ??
                          ev.target_asset_id,
                      );
                      return (
                        <tr key={ev.id}>
                          <td className="px-4 py-2.5 font-mono uppercase text-slate-900">
                            {ev.action}
                          </td>
                          <td className="px-4 py-2.5 text-slate-800">
                            {srcName} → {tgtName}
                          </td>
                          <td className="px-4 py-2.5 text-slate-600">
                            {ev.performed_by_email ?? 'system'}
                          </td>
                          <td className="px-4 py-2.5 text-slate-600">{ev.reason ?? '—'}</td>
                          <td className="px-4 py-2.5 font-mono tabular-nums text-slate-500 whitespace-nowrap">
                            {formatDateTime(ev.created_at)}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      )}

      {/* TAB 2: Deduplicated Findings & Source Conflicts */}
      {activeTab === 'findings' && (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center gap-3 rounded-lg border border-slate-200 bg-white p-4">
            <label className="inline-flex cursor-pointer items-center gap-2 text-xs font-medium text-slate-800">
              <input
                type="checkbox"
                checked={conflictsOnly}
                onChange={(e) => setConflictsOnly(e.target.checked)}
                className="h-4 w-4 rounded border-slate-300 text-slate-900"
              />
              Conflicts only ({conflictCount})
            </label>

            <select
              aria-label="Filter by finding status"
              value={findingStatusFilter}
              onChange={(e) => setFindingStatusFilter(e.target.value)}
              className="min-h-9 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs text-slate-900"
            >
              <option value="all">All statuses</option>
              <option value="open">Open</option>
              <option value="reopened">Reopened</option>
              <option value="fixed">Fixed</option>
              <option value="stale">Stale (never auto-closed)</option>
              <option value="accepted_risk">Accepted Risk</option>
            </select>

            <select
              aria-label="Filter by reporting source"
              value={findingSourceFilter}
              onChange={(e) => setFindingSourceFilter(e.target.value)}
              className="min-h-9 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs text-slate-900"
            >
              <option value="all">All sources</option>
              {allFindingSources.map((src) => (
                <option key={src} value={src}>
                  {formatSourceDisplayName(src)}
                </option>
              ))}
            </select>
          </div>

          <div className="rounded-lg border border-slate-200 bg-white">
            {filteredFindings.length === 0 ? (
              <div className="px-5 py-8 text-center text-sm text-slate-500">
                No deduplicated findings match the selected filters.
              </div>
            ) : (
              <div className="divide-y divide-slate-200">
                {filteredFindings.map((finding) => {
                  const isExpanded = Boolean(expandedFindingIds[finding.id]);
                  return (
                    <div key={finding.id} className="p-4">
                      <div className="flex flex-wrap items-start justify-between gap-3">
                        <div className="min-w-0 flex-1">
                          <div className="flex flex-wrap items-center gap-2">
                            <button
                              type="button"
                              onClick={() => toggleFindingExpanded(finding.id)}
                              aria-expanded={isExpanded}
                              className="inline-flex items-center gap-1.5 text-left text-sm font-semibold text-slate-900 hover:underline"
                            >
                              {isExpanded ? (
                                <ChevronDown className="h-4 w-4 text-slate-500" aria-hidden="true" />
                              ) : (
                                <ChevronRight className="h-4 w-4 text-slate-500" aria-hidden="true" />
                              )}
                              <span className="font-mono">{finding.vulnerability_external_id}</span>
                            </button>
                            <span className="text-sm text-slate-800">{finding.title}</span>
                          </div>

                          <p className="mt-1 text-xs text-slate-600">
                            <span className="font-medium text-slate-800">{finding.asset_name}</span>{' '}
                            · <span>{finding.seen_by_label}</span> · Winning source:{' '}
                            <span className="font-medium text-slate-800">
                              {formatSourceDisplayName(finding.winning_source ?? '')}
                            </span>{' '}
                            · Last seen{' '}
                            <span className="font-mono tabular-nums">
                              {formatDateTime(finding.last_seen_at)}
                            </span>
                          </p>

                          {finding.has_source_conflict && finding.conflict_summary && (
                            <p className="mt-2 inline-flex items-center gap-1.5 rounded-md border border-amber-200 bg-amber-50 px-2.5 py-1 text-xs font-medium text-amber-900">
                              <AlertTriangle className="h-3.5 w-3.5 shrink-0 text-amber-700" aria-hidden="true" />
                              {finding.conflict_summary}
                            </p>
                          )}
                        </div>

                        <div className="flex items-center gap-4 text-xs whitespace-nowrap">
                          <span className={`uppercase ${SEVERITY_TEXT_STYLES[finding.severity]}`}>
                            {finding.severity}
                          </span>
                          <span className={`font-mono uppercase ${STATUS_TEXT_STYLES[finding.status]}`}>
                            {finding.status}
                          </span>
                        </div>
                      </div>

                      {isExpanded && (
                        <div className="mt-3 overflow-x-auto rounded-md border border-slate-200 bg-slate-50">
                          <table className="min-w-full divide-y divide-slate-200 text-left text-xs">
                            <thead className="text-slate-600">
                              <tr>
                                <th scope="col" className="px-3 py-2 font-semibold">Source</th>
                                <th scope="col" className="px-3 py-2 font-semibold">Reported State</th>
                                <th scope="col" className="px-3 py-2 font-semibold">Severity / Score</th>
                                <th scope="col" className="px-3 py-2 font-semibold">Source Finding ID</th>
                                <th scope="col" className="px-3 py-2 font-semibold">Last Seen</th>
                                <th scope="col" className="px-3 py-2 font-semibold">Verified Fix At</th>
                              </tr>
                            </thead>
                            <tbody className="divide-y divide-slate-200 bg-white">
                              {finding.sources.map((src) => (
                                <tr key={src.id}>
                                  <td className="px-3 py-2 font-medium text-slate-900">
                                    {src.source_display_name}
                                  </td>
                                  <td className="px-3 py-2 font-mono uppercase text-slate-800">
                                    {src.state}
                                  </td>
                                  <td className="px-3 py-2 font-mono tabular-nums text-slate-700">
                                    {src.source_severity}
                                    {src.source_score !== null ? ` (${src.source_score.toFixed(1)})` : ''}
                                  </td>
                                  <td className="px-3 py-2 font-mono text-slate-600">
                                    {src.source_finding_id}
                                  </td>
                                  <td className="px-3 py-2 font-mono tabular-nums text-slate-600 whitespace-nowrap">
                                    {formatDateTime(src.last_seen)}
                                  </td>
                                  <td className="px-3 py-2 font-mono tabular-nums text-slate-600 whitespace-nowrap">
                                    {formatDateTime(src.verified_fix_at)}
                                  </td>
                                </tr>
                              ))}
                            </tbody>
                          </table>
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        </div>
      )}

      {/* TAB 3: Tenant Source Priority */}
      {activeTab === 'priority' && (
        <div className="rounded-lg border border-slate-200 bg-white p-5 space-y-4">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <h2 className="text-base font-semibold text-slate-900">
                Tenant Source Priority Order
              </h2>
              <p className="mt-1 text-xs text-slate-600">
                Higher-ranked sources determine canonical severity, display attribution order, and
                exact-timestamp conflict tie-breaks. Findings remain open if any source reports open
                without a strictly newer verified fix, and stale sources (such as CrowdStrike
                expired) never close a finding on their own.
              </p>
            </div>
            {canEditPriority && (
              <button
                type="button"
                disabled={busy || !priorityChanged}
                onClick={() => void handleSavePriority()}
                className="inline-flex min-h-9 items-center rounded-md bg-slate-900 px-4 py-1.5 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-50"
              >
                Save Priority &amp; Reconcile
              </button>
            )}
          </div>

          {!canEditPriority && (
            <p className="text-xs text-slate-500">
              Read-only view. Only tenant administrators can modify source priority order.
            </p>
          )}

          <ol className="divide-y divide-slate-200 rounded-md border border-slate-200">
            {priorityDraft.map((srcKey, idx) => (
              <li
                key={srcKey}
                className="flex items-center justify-between gap-3 px-4 py-2.5 text-sm"
              >
                <div className="flex items-center gap-3">
                  <span className="w-6 font-mono text-xs tabular-nums text-slate-500">
                    #{idx + 1}
                  </span>
                  <span className="font-medium text-slate-900">
                    {formatSourceDisplayName(srcKey)}
                  </span>
                  <span className="font-mono text-xs text-slate-500">{srcKey}</span>
                </div>

                {canEditPriority && (
                  <div className="flex items-center gap-1">
                    <button
                      type="button"
                      disabled={idx === 0}
                      onClick={() => setPriorityDraft((prev) => moveSourcePriority(prev, idx, 'up'))}
                      aria-label={`Move ${formatSourceDisplayName(srcKey)} up`}
                      className="inline-flex h-8 w-8 items-center justify-center rounded border border-slate-200 text-slate-700 hover:bg-slate-50 disabled:opacity-30"
                    >
                      <ArrowUp className="h-3.5 w-3.5" aria-hidden="true" />
                    </button>
                    <button
                      type="button"
                      disabled={idx === priorityDraft.length - 1}
                      onClick={() =>
                        setPriorityDraft((prev) => moveSourcePriority(prev, idx, 'down'))
                      }
                      aria-label={`Move ${formatSourceDisplayName(srcKey)} down`}
                      className="inline-flex h-8 w-8 items-center justify-center rounded border border-slate-200 text-slate-700 hover:bg-slate-50 disabled:opacity-30"
                    >
                      <ArrowDown className="h-3.5 w-3.5" aria-hidden="true" />
                    </button>
                  </div>
                )}
              </li>
            ))}
          </ol>
        </div>
      )}
    </div>
  );
}
