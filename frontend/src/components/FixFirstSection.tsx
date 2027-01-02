import { useCallback, useEffect, useMemo, useState } from 'react';
import { Check, CheckSquare, Copy, Download, Flame, RefreshCw, SlidersHorizontal } from 'lucide-react';
import { getFleetPatchPlanApi } from '../api/patchPlanApi';
import { useAuth } from '../context/AuthContext';
import {
  buildFixFirstRows,
  buildRunbookMarkdown,
  computeWhatIfSummary,
  fixFirstRowKey,
  fixFirstRowsToCsv,
} from '../lib/fixFirstDomain';
import { extractApiErrorMessage } from '../lib/kavachDomain';
import type { FleetPatchPlanResponse } from '../types/patchPlan';

export function FixFirstSection() {
  const { apiClient } = useAuth();
  const [plan, setPlan] = useState<FleetPatchPlanResponse | null>(null);
  const [topN, setTopN] = useState(25);
  const [selectedKeys, setSelectedKeys] = useState<Set<string>>(() => new Set());
  const [runbookCopied, setRunbookCopied] = useState(false);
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
  const whatIf = useMemo(() => computeWhatIfSummary(rows, selectedKeys), [rows, selectedKeys]);

  const toggleRow = (key: string) => {
    setSelectedKeys((prev) => {
      const next = new Set(prev);
      if (next.has(key)) {
        next.delete(key);
      } else {
        next.add(key);
      }
      return next;
    });
  };

  const selectTop5 = () => {
    setSelectedKeys(new Set(rows.slice(0, 5).map(fixFirstRowKey)));
  };

  const selectAllKevs = () => {
    setSelectedKeys(new Set(rows.filter((r) => r.hasKev).map(fixFirstRowKey)));
  };

  const clearSelection = () => {
    setSelectedKeys(new Set());
  };

  const handleCopyRunbook = async () => {
    const md = buildRunbookMarkdown(rows, selectedKeys);
    try {
      await navigator.clipboard.writeText(md);
      setRunbookCopied(true);
      window.setTimeout(() => {
        setRunbookCopied(false);
      }, 2000);
    } catch {
      setError('Unable to copy runbook to clipboard.');
    }
  };

  const handleDownloadRunbook = () => {
    const md = buildRunbookMarkdown(rows, selectedKeys);
    const blob = new Blob([md], { type: 'text/markdown;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `kavach-remediation-runbook-${String(whatIf.selectedCount)}-actions.md`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  };

  const allSelected = rows.length > 0 && whatIf.selectedCount === rows.length;

  const toggleSelectAll = () => {
    if (allSelected) {
      clearSelection();
    } else {
      setSelectedKeys(new Set(rows.map(fixFirstRowKey)));
    }
  };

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

      {rows.length > 0 && (
        <section
          aria-label="What-If Remediation Simulator"
          className="rounded-lg border border-slate-200 bg-white p-4"
        >
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2">
              <SlidersHorizontal className="h-4 w-4 text-slate-600" aria-hidden="true" />
              <h2 className="text-sm font-semibold text-slate-900">What-If Simulator</h2>
              <span className="text-xs text-slate-500">
                Toggle actions below to preview projected risk reduction before scheduling a patch
                window.
              </span>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={selectTop5}
                className="rounded border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
              >
                Simulate Top 5
              </button>
              <button
                type="button"
                onClick={selectAllKevs}
                className="rounded border border-amber-300 bg-amber-50 px-2.5 py-1 text-xs font-medium text-amber-800 hover:bg-amber-100"
              >
                Simulate All KEVs ({whatIf.totalKev})
              </button>
              {whatIf.selectedCount > 0 && (
                <>
                  <button
                    type="button"
                    onClick={() => void handleCopyRunbook()}
                    className="inline-flex items-center gap-1 rounded border border-emerald-300 bg-emerald-50 px-2.5 py-1 text-xs font-medium text-emerald-800 hover:bg-emerald-100"
                  >
                    {runbookCopied ? (
                      <Check className="h-3.5 w-3.5" aria-hidden="true" />
                    ) : (
                      <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                    )}
                    <span>{runbookCopied ? 'Copied!' : 'Copy Runbook'}</span>
                  </button>
                  <button
                    type="button"
                    onClick={handleDownloadRunbook}
                    className="inline-flex items-center gap-1 rounded border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
                  >
                    <Download className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>Runbook .md</span>
                  </button>
                  <button
                    type="button"
                    onClick={clearSelection}
                    className="rounded border border-slate-200 bg-slate-50 px-2.5 py-1 text-xs font-medium text-slate-600 hover:bg-slate-100"
                  >
                    Clear
                  </button>
                </>
              )}
            </div>
          </div>

          <div className="mt-4 grid grid-cols-2 gap-3 sm:grid-cols-5">
            <div className="rounded-md border border-slate-100 bg-slate-50 p-3">
              <p className="text-[11px] font-medium text-slate-500">Selected Actions</p>
              <p className="mt-1 font-mono text-lg font-semibold tabular-nums text-slate-900">
                {whatIf.selectedCount}
                <span className="ml-1 text-xs font-normal text-slate-500">/ {rows.length}</span>
              </p>
            </div>
            <div className="rounded-md border border-slate-100 bg-slate-50 p-3">
              <p className="text-[11px] font-medium text-slate-500">Risk Points Removed</p>
              <p className="mt-1 font-mono text-lg font-semibold tabular-nums text-emerald-700">
                {whatIf.riskReduced.toFixed(1)}
                <span className="ml-1 text-xs font-normal text-slate-500">
                  ({whatIf.reductionPct.toFixed(1)}%)
                </span>
              </p>
            </div>
            <div className="rounded-md border border-slate-100 bg-slate-50 p-3">
              <p className="text-[11px] font-medium text-slate-500">KEV Actions Cleared</p>
              <p className="mt-1 font-mono text-lg font-semibold tabular-nums text-slate-900">
                {whatIf.kevResolved}
                <span className="ml-1 text-xs font-normal text-slate-500">/ {whatIf.totalKev}</span>
              </p>
            </div>
            <div className="rounded-md border border-slate-100 bg-slate-50 p-3">
              <p className="text-[11px] font-medium text-slate-500">CVEs Resolved</p>
              <p className="mt-1 font-mono text-lg font-semibold tabular-nums text-slate-900">
                {whatIf.cvesResolved}
              </p>
            </div>
            <div className="rounded-md border border-slate-100 bg-slate-50 p-3">
              <p className="text-[11px] font-medium text-slate-500">Reboots Required</p>
              <p className="mt-1 font-mono text-lg font-semibold tabular-nums text-slate-900">
                {whatIf.rebootCount}
              </p>
            </div>
          </div>

          <div className="mt-3">
            <div className="mb-1 flex items-center justify-between text-[11px] text-slate-500">
              <span>Projected Top-{topN} Risk Reduction</span>
              <span className="font-mono font-medium text-slate-700">
                {whatIf.reductionPct.toFixed(1)}%
              </span>
            </div>
            <div className="h-2 w-full overflow-hidden rounded-full bg-slate-100">
              <div
                className="h-full rounded-full bg-emerald-600 transition-all duration-200"
                style={{ width: `${String(Math.min(100, whatIf.reductionPct))}%` }}
              />
            </div>
          </div>
        </section>
      )}

      <div className="overflow-x-auto rounded-lg border border-slate-200 bg-white">
        <table className="min-w-full divide-y divide-slate-200 text-xs">
          <thead className="bg-slate-50 text-left text-slate-600">
            <tr>
              <th className="w-10 px-3 py-3 text-center">
                <input
                  type="checkbox"
                  checked={allSelected}
                  onChange={toggleSelectAll}
                  aria-label="Simulate all actions"
                  className="h-4 w-4 rounded border-slate-300 text-slate-900 focus:ring-slate-500"
                />
              </th>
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
                <td colSpan={7} className="px-4 py-8 text-center text-slate-500">
                  {loading
                    ? 'Loading prioritized remediation plan...'
                    : 'No open patch-plan actions available.'}
                </td>
              </tr>
            ) : (
              rows.map((row) => {
                const key = fixFirstRowKey(row);
                const checked = selectedKeys.has(key);
                return (
                  <tr
                    key={key}
                    className={checked ? 'bg-emerald-50/50 hover:bg-emerald-50' : 'hover:bg-slate-50'}
                  >
                    <td className="px-3 py-3 text-center">
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={() => {
                          toggleRow(key);
                        }}
                        aria-label={`Simulate remediating ${row.packageName}`}
                        className="h-4 w-4 rounded border-slate-300 text-emerald-700 focus:ring-emerald-600"
                      />
                    </td>
                    <td className="px-4 py-3 font-mono tabular-nums text-slate-500">{row.rank}</td>
                    <td className="px-4 py-3">
                      <p className="flex items-center gap-1.5 font-mono font-semibold text-slate-900">
                        <span>{row.packageName}</span>
                        <span className="font-normal text-slate-500">({row.ecosystem})</span>
                        {checked && (
                          <CheckSquare
                            className="h-3.5 w-3.5 text-emerald-600"
                            aria-hidden="true"
                          />
                        )}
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
                );
              })
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
