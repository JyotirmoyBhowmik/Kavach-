import { useMemo, useState } from 'react';
import { AlertTriangle, GitMerge, RefreshCw, SlidersHorizontal } from 'lucide-react';
import { canMutateAssets } from '../lib/assetDomain';
import { moveSourcePriority } from '../lib/identityDomain';
import { DeduplicatedFindingsTab } from './DeduplicatedFindingsTab';
import { IdentitySummaryCards } from './IdentitySummaryCards';
import { MatchCandidatesTab } from './MatchCandidatesTab';
import { MergeSplitControls } from './MergeSplitControls';
import { SourcePriorityTab } from './SourcePriorityTab';
import { useIdentityResolutionState } from './useIdentityResolutionState';

type IdentityTab = 'review' | 'findings' | 'priority';

export function IdentityResolutionPanel() {
  const state = useIdentityResolutionState();
  const [activeTab, setActiveTab] = useState<IdentityTab>('review');
  const [conflictsOnly, setConflictsOnly] = useState(false);
  const [findingStatusFilter, setFindingStatusFilter] = useState<string>('all');
  const [findingSourceFilter, setFindingSourceFilter] = useState<string>('all');
  const [expandedFindingIds, setExpandedFindingIds] = useState<Record<string, boolean>>({});

  const activeAssets = useMemo(() => state.assets.filter((a) => !a.deleted_at), [state.assets]);

  const splitAvailableSources = useMemo(() => {
    if (!state.splitAssetId) return [];
    const seen = new Set<string>();
    for (const ident of state.splitLoadedIdentifiers) if (ident.source) seen.add(ident.source);
    for (const finding of state.deduplicatedFindings) {
      if (finding.asset_id === state.splitAssetId) {
        for (const src of finding.seen_sources) seen.add(src);
      }
    }
    return Array.from(seen);
  }, [state.deduplicatedFindings, state.splitAssetId, state.splitLoadedIdentifiers]);

  const pendingCandidates = useMemo(
    () => state.matchCandidates.filter((c) => c.status === 'pending'),
    [state.matchCandidates],
  );

  const conflictCount = useMemo(
    () => state.deduplicatedFindings.filter((f) => f.has_source_conflict).length,
    [state.deduplicatedFindings],
  );

  const allFindingSources = useMemo(() => {
    const set = new Set<string>();
    for (const f of state.deduplicatedFindings) for (const s of f.seen_sources) set.add(s);
    return Array.from(set);
  }, [state.deduplicatedFindings]);

  const filteredFindings = useMemo(
    () =>
      state.deduplicatedFindings.filter((finding) => {
        if (conflictsOnly && !finding.has_source_conflict) return false;
        if (findingStatusFilter !== 'all' && finding.status !== findingStatusFilter) return false;
        if (findingSourceFilter !== 'all' && !finding.seen_sources.includes(findingSourceFilter)) {
          return false;
        }
        return true;
      }),
    [conflictsOnly, findingSourceFilter, findingStatusFilter, state.deduplicatedFindings],
  );

  if (!state.user) return null;

  const canMergeSplit = canMutateAssets(state.user.role);
  const canEditPriority = state.user.role === 'admin';
  const priorityChanged =
    state.priorityDraft.length !== state.sourcePriority.source_order.length ||
    state.priorityDraft.some((item, idx) => item !== state.sourcePriority.source_order[idx]);

  return (
    <div className="space-y-6">
      <IdentitySummaryCards
        pendingCandidatesCount={pendingCandidates.length}
        conflictCount={conflictCount}
        deduplicatedFindingsCount={state.deduplicatedFindings.length}
        mergeEventsCount={state.mergeEvents.length}
      />

      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 pb-3">
        <div
          className="flex flex-wrap items-center gap-2"
          role="tablist"
          aria-label="Identity resolution views"
        >
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === 'review'}
            onClick={() => {
              setActiveTab('review');
            }}
            className={`inline-flex min-h-9 items-center gap-2 rounded-md px-3.5 py-1.5 text-sm font-medium ${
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
            onClick={() => {
              setActiveTab('findings');
            }}
            className={`inline-flex min-h-9 items-center gap-2 rounded-md px-3.5 py-1.5 text-sm font-medium ${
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
            onClick={() => {
              setActiveTab('priority');
            }}
            className={`inline-flex min-h-9 items-center gap-2 rounded-md px-3.5 py-1.5 text-sm font-medium ${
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
          disabled={state.loading}
          onClick={() => void state.loadData()}
          className="inline-flex min-h-9 items-center gap-1.5 rounded-md border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50"
        >
          <RefreshCw
            className={`h-3.5 w-3.5 shrink-0 ${state.loading ? 'animate-spin' : ''}`}
            aria-hidden="true"
          />
          {state.loading ? 'Refreshing…' : 'Refresh'}
        </button>
      </div>

      {state.statusMessage && (
        <div
          role="status"
          className="flex items-center justify-between gap-3 rounded-md border border-emerald-200 bg-emerald-50 px-4 py-3 text-sm text-emerald-900"
        >
          <span>{state.statusMessage}</span>
          <button
            type="button"
            onClick={() => {
              state.setStatusMessage(null);
            }}
            className="text-xs font-medium underline"
          >
            Dismiss
          </button>
        </div>
      )}

      {state.errorMessage && (
        <div
          role="alert"
          className="flex items-center justify-between gap-3 rounded-md border border-rose-200 bg-rose-50 px-4 py-3 text-sm text-rose-900"
        >
          <span>{state.errorMessage}</span>
          <button
            type="button"
            onClick={() => {
              state.setErrorMessage(null);
            }}
            className="text-xs font-medium underline"
          >
            Dismiss
          </button>
        </div>
      )}

      {activeTab === 'review' && (
        <div className="space-y-6">
          <MatchCandidatesTab
            loading={state.loading}
            pendingCandidates={pendingCandidates}
            canMergeSplit={canMergeSplit}
            busy={state.busy}
            candidateNotes={state.candidateNotes}
            onNoteChange={(id, note) => {
              state.setCandidateNotes((prev) => ({ ...prev, [id]: note }));
            }}
            onResolve={(id, action) => void state.handleResolveCandidate(id, action)}
          />
          <MergeSplitControls
            canMergeSplit={canMergeSplit}
            busy={state.busy}
            activeAssets={activeAssets}
            mergeEvents={state.mergeEvents}
            mergeTargetId={state.mergeTargetId}
            mergeSourceIds={state.mergeSourceIds}
            mergeReason={state.mergeReason}
            onMergeTargetChange={(id) => {
              state.setMergeTargetId(id);
              state.setMergeSourceIds((prev) => prev.filter((item) => item !== id));
            }}
            onToggleMergeSource={(id) => {
              state.setMergeSourceIds((prev) =>
                prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id],
              );
            }}
            onMergeReasonChange={state.setMergeReason}
            onSubmitMerge={(e) => void state.handleManualMerge(e)}
            splitAssetId={state.splitAssetId}
            splitNewName={state.splitNewName}
            splitReason={state.splitReason}
            splitLoadedIdentifiers={state.splitLoadedIdentifiers}
            splitSelectedIdentIds={state.splitSelectedIdentIds}
            splitAvailableSources={splitAvailableSources}
            splitSelectedSources={state.splitSelectedSources}
            onSplitAssetChange={state.setSplitAssetId}
            onSplitNewNameChange={state.setSplitNewName}
            onSplitReasonChange={state.setSplitReason}
            onToggleSplitIdent={(id) => {
              state.setSplitSelectedIdentIds((prev) =>
                prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id],
              );
            }}
            onToggleSplitSource={(src) => {
              state.setSplitSelectedSources((prev) =>
                prev.includes(src) ? prev.filter((item) => item !== src) : [...prev, src],
              );
            }}
            onSubmitSplit={(e) => void state.handleManualSplit(e)}
          />
        </div>
      )}

      {activeTab === 'findings' && (
        <DeduplicatedFindingsTab
          loading={state.loading}
          conflictCount={conflictCount}
          conflictsOnly={conflictsOnly}
          findingStatusFilter={findingStatusFilter}
          findingSourceFilter={findingSourceFilter}
          allFindingSources={allFindingSources}
          filteredFindings={filteredFindings}
          expandedFindingIds={expandedFindingIds}
          onConflictsOnlyChange={setConflictsOnly}
          onStatusFilterChange={setFindingStatusFilter}
          onSourceFilterChange={setFindingSourceFilter}
          onToggleExpand={(id) => {
            setExpandedFindingIds((prev) => ({ ...prev, [id]: !prev[id] }));
          }}
        />
      )}

      {activeTab === 'priority' && (
        <SourcePriorityTab
          priorityDraft={state.priorityDraft}
          canEditPriority={canEditPriority}
          priorityChanged={priorityChanged}
          busy={state.busy}
          onMove={(idx, dir) => {
            state.setPriorityDraft((prev) => moveSourcePriority(prev, idx, dir));
          }}
          onSave={() => void state.handleSavePriority()}
        />
      )}
    </div>
  );
}
