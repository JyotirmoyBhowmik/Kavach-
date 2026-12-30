import { useCallback, useEffect, useMemo, useState } from 'react';
import { Download, Flame, RefreshCw } from 'lucide-react';
import { getFleetPatchPlanApi } from '../api/patchPlanApi';
import { useAuth } from '../context/AuthContext';
import { buildFixFirstRows, fixFirstRowsToCsv } from '../lib/fixFirstDomain';
import { extractApiErrorMessage } from '../lib/kavachDomain';
import type { FleetPatchPlanResponse } from '../types/patchPlan';

export function FixFirstSection() {
  const { apiClient } = useAuth();
  const [plan, setPlan] = useState<FleetPatchPlanResponse | null>(null);
  const [topN, setTopN] = useState(25);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadPlan = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await getFleetPatchPlanApi(apiClient, 'risk_reduction');
      setPlan(data);
    } catch (err) {
      setError(extractApiErrorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [apiClient]);

  useEffect(() => {
    void loadPlan();
  }, [loadPlan]);

  const rows = useMemo(() => buildFixFirstRows(plan?.actions ?? [], topN), [plan?.actions, topN]);

  const handleExportCsv = () => {
    const csv = fixFirstRowsToCsv(rows);
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `kavach-fix-first-top-${String(topN)}.csv`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="flex items-center gap-2 text-xl font-semibold text-slate-900">
            <Flame className="h-5 w-5 text-amber-600" aria-hidden="true" />
            <span>Fix First — Top Remediation Actions</span>
          </h1>
          <p className="mt-1 text-sm text-slate-600">
            Patch-plan actions ranked by risk reduction per unit of effort, with exploit/context
            reasons, owner, and SLA.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <select
            value={topN}
            onChange={(e) => {
              setTopN(Number(e.target.value));
            }}
            aria-label="Top N actions"
            className="min-h-9 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-800"
          >
            <option value={10}>Top 10</option>
            <option value={25}>Top 25</option>
            <option value={50}>Top 50</option>
            <option value={100}>Top 100</option>
          </select>
          <button
            type="button"
            onClick={() => void loadPlan()}
            disabled={loading}
            className="inline-flex min-h-9 items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50 disabled:opacity-60"
          >
            <RefreshCw
              className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`}
              aria-hidden="true"
            />
            <span>Refresh</span>
          </button>
          <button
            type="button"
            onClick={handleExportCsv}
            disabled={rows.length === 0}
            className="inline-flex min-h-9 items-center gap-1.5 rounded-md bg-slate-900 px-3 py-1.5 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-50"
          >
            <Download className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Export CSV</span>
          </button>
        </div>
      </div>

      {error && (
        <div className="rounded-md border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-800">
          {error}
        </div>
      )}

      <div className="overflow-x-auto rounded-lg border border-slate-200 bg-white">
        <table className="min-w-full divide-y divide-slate-200 text-xs">
          <thead className="bg-slate-50 text-left text-slate-600">
            <tr>
              <th className="px-4 py-3 font-medium">#</th>
              <th className="px-4 py-3 font-medium">Action / Package</th>
              <th className="px-4 py-3 text-right font-medium">Risk Δ / Effort</th>
              <th className="px-4 py-3 font-medium">Reasons</th>
              <th className="px-4 py-3 font-medium">Owner</th>
              <th className="px-4 py-3 font-medium">SLA</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {rows.length === 0 ? (
              <tr>
                <td colSpan={6} className="px-4 py-8 text-center text-slate-500">
                  {loading
                    ? 'Loading prioritized remediation plan...'
                    : 'No open patch-plan actions available.'}
                </td>
              </tr>
            ) : (
              rows.map((row) => (
                <tr key={`${row.ecosystem}:${row.packageName}`} className="hover:bg-slate-50">
                  <td className="px-4 py-3 font-mono tabular-nums text-slate-500">{row.rank}</td>
                  <td className="px-4 py-3">
                    <p className="font-mono font-semibold text-slate-900">
                      {row.packageName}{' '}
                      <span className="font-normal text-slate-500">({row.ecosystem})</span>
                    </p>
                    <p className="mt-0.5 max-w-md truncate font-mono text-[11px] text-slate-500">
                      {row.suggestedCommand}
                    </p>
                  </td>
                  <td className="px-4 py-3 text-right font-mono tabular-nums">
                    <p className="font-semibold text-slate-900">
                      {row.riskReductionPerEffort.toFixed(2)}
                    </p>
                    <p className="text-[11px] text-slate-500">
                      Δ{row.riskReduction.toFixed(1)} / eff {row.effortScore.toFixed(2)}
                    </p>
                  </td>
                  <td className="px-4 py-3 text-slate-700">{row.reasons}</td>
                  <td className="px-4 py-3 text-slate-700">{row.owner}</td>
                  <td className="whitespace-nowrap px-4 py-3 font-mono font-medium text-slate-900">
                    {row.sla}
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
