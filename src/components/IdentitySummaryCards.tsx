interface IdentitySummaryCardsProps {
  pendingCandidatesCount: number;
  conflictCount: number;
  deduplicatedFindingsCount: number;
  mergeEventsCount: number;
}

export function IdentitySummaryCards({
  pendingCandidatesCount,
  conflictCount,
  deduplicatedFindingsCount,
  mergeEventsCount,
}: IdentitySummaryCardsProps) {
  return (
    <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
      <div className="rounded-lg border border-slate-200 bg-white px-4 py-3.5">
        <p className="text-xs font-medium text-slate-500">Pending Match Reviews</p>
        <p className="mt-1 text-2xl font-semibold tabular-nums text-slate-900">
          {pendingCandidatesCount}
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
          {deduplicatedFindingsCount}
        </p>
        <p className="mt-0.5 text-xs text-slate-500">One canonical record per asset + vuln</p>
      </div>
      <div className="rounded-lg border border-slate-200 bg-white px-4 py-3.5">
        <p className="text-xs font-medium text-slate-500">Merge &amp; Split Audit Events</p>
        <p className="mt-1 text-2xl font-semibold tabular-nums text-slate-900">
          {mergeEventsCount}
        </p>
        <p className="mt-0.5 text-xs text-slate-500">Immutable tenant identity lineage</p>
      </div>
    </div>
  );
}
