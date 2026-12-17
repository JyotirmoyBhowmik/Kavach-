interface AssetsSummaryCardsProps {
  visibleCount: number;
  prodCount: number;
  exposedCount: number;
  highCritCount: number;
}

export function AssetsSummaryCards({
  visibleCount,
  prodCount,
  exposedCount,
  highCritCount,
}: AssetsSummaryCardsProps) {
  return (
    <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
      <div className="rounded-lg border border-slate-200 bg-white p-4">
        <p className="text-xs font-medium uppercase tracking-wider text-slate-500">
          Visible Assets
        </p>
        <p className="mt-1.5 text-2xl font-bold text-slate-900 tabular-nums">{visibleCount}</p>
      </div>
      <div className="rounded-lg border border-slate-200 bg-white p-4">
        <p className="text-xs font-medium uppercase tracking-wider text-slate-500">Production</p>
        <p className="mt-1.5 text-2xl font-bold text-slate-900 tabular-nums">{prodCount}</p>
      </div>
      <div className="rounded-lg border border-slate-200 bg-white p-4">
        <p className="text-xs font-medium uppercase tracking-wider text-slate-500">
          Internet Exposed
        </p>
        <p className="mt-1.5 text-2xl font-bold text-amber-800 tabular-nums">{exposedCount}</p>
      </div>
      <div className="rounded-lg border border-slate-200 bg-white p-4">
        <p className="text-xs font-medium uppercase tracking-wider text-slate-500">
          Criticality 4–5
        </p>
        <p className="mt-1.5 text-2xl font-bold text-red-700 tabular-nums">{highCritCount}</p>
      </div>
    </div>
  );
}
