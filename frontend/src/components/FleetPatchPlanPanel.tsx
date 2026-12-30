import { useCallback, useEffect, useMemo, useState } from 'react';
import { AlertTriangle, Check, Copy, RefreshCw, RotateCw, ShieldAlert, Wrench } from 'lucide-react';
import { getFleetPatchPlanApi } from '../api/patchPlanApi';
import { extractApiErrorMessage } from '../lib/kavachDomain';
import { buildFleetPatchPlanClient, formatFixStatusLabel } from '../lib/patchPlanDomain';
import type { KavachApiClient } from '../api/client';
import type { FindingListItem } from '../types/api';
import type { FixStatus, FleetPatchPlanResponse, FleetPatchSortKey } from '../types/patchPlan';

interface FleetPatchPlanPanelProps {
  apiClient: KavachApiClient;
  isLiveBackend: boolean;
  findingsList: readonly FindingListItem[];
  onSelectFinding: (findingId: string) => void;
}

export function FleetPatchPlanPanel({
  apiClient,
  isLiveBackend,
  findingsList,
  onSelectFinding,
}: FleetPatchPlanPanelProps) {
  const [sortBy, setSortBy] = useState<FleetPatchSortKey>('risk_reduction');
  const [fixFilter, setFixFilter] = useState<'all' | FixStatus>('all');
  const [plan, setPlan] = useState<FleetPatchPlanResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const loadFleetPlan = useCallback(async () => {
    setLoading(true);
    setError(null);
    if (!isLiveBackend) {
      setPlan(buildFleetPatchPlanClient(findingsList, sortBy));
      setLoading(false);
      return;
    }
    try {
      const res = await getFleetPatchPlanApi(apiClient, sortBy);
      setPlan(res);
    } catch (err) {
      setError(extractApiErrorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [apiClient, findingsList, isLiveBackend, sortBy]);

  useEffect(() => {
    void loadFleetPlan();
  }, [loadFleetPlan]);

  const filteredUnfixable = useMemo(() => {
    if (!plan) return [];
    if (fixFilter === 'all') return plan.unfixable_items;
    if (fixFilter === 'fix_available') return [];
    return plan.unfixable_items.filter((u) => u.fix_status === fixFilter);
  }, [fixFilter, plan]);

  const handleCopy = async (key: string, command: string) => {
    try {
      await navigator.clipboard.writeText(command);
      setCopiedKey(key);
      window.setTimeout(() => {
        setCopiedKey((curr) => (curr === key ? null : curr));
      }, 2000);
    } catch {
      setCopiedKey(null);
    }
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-200 bg-white p-4">
        <div className="flex items-start gap-2.5">
          <Wrench className="mt-0.5 h-4 w-4 shrink-0 text-slate-700" aria-hidden="true" />
          <div className="space-y-0.5">
            <h2 className="text-sm font-semibold text-slate-900">
              Fleet-Level Suggested Patch Plan
            </h2>
            <p className="text-xs text-slate-600">
              Aggregated package upgrades across scoped hosts. All commands are suggestions — test
              in staging before production rollout.
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <label htmlFor="fleet-plan-sort" className="text-xs font-medium text-slate-600">
            Sort by
          </label>
          <select
            id="fleet-plan-sort"
            value={sortBy}
            onChange={(e) => {
              setSortBy(e.target.value as FleetPatchSortKey);
            }}
            className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900"
          >
            <option value="risk_reduction">Risk Reduction</option>
            <option value="cves_resolved">CVEs Resolved</option>
            <option value="hosts_affected">Hosts Affected</option>
            <option value="highest_cvss">Highest CVSS</option>
          </select>

          <select
            aria-label="Filter patch plan by fix status"
            value={fixFilter}
            onChange={(e) => {
              setFixFilter(e.target.value as 'all' | FixStatus);
            }}
            className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900"
          >
            <option value="all">All items</option>
            <option value="fix_available">Fix available</option>
            <option value="no_fix_available">No fix available</option>
            <option value="wont_fix">Won&apos;t fix</option>
          </select>

          <button
            type="button"
            disabled={loading}
            onClick={() => void loadFleetPlan()}
            className="inline-flex min-h-8 items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50"
          >
            <RefreshCw
              className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`}
              aria-hidden="true"
            />
            <span>Refresh</span>
          </button>
        </div>
      </div>

      {error && (
        <div
          role="alert"
          className="rounded-md border border-rose-200 bg-rose-50 px-4 py-3 text-sm text-rose-800"
        >
          {error}
        </div>
      )}

      {plan && (
        <>
          <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
            <div className="rounded-lg border border-slate-200 bg-white p-4">
              <p className="text-xs text-slate-500">Hosts With Patch Actions</p>
              <p className="mt-1 font-mono text-2xl font-bold tabular-nums text-slate-900">
                {plan.total_hosts_with_actions}
              </p>
            </div>
            <div className="rounded-lg border border-slate-200 bg-white p-4">
              <p className="text-xs text-slate-500">Unique Fixable CVEs</p>
              <p className="mt-1 font-mono text-2xl font-bold tabular-nums text-slate-900">
                {plan.total_unique_cves_fixable}
              </p>
            </div>
            <div className="rounded-lg border border-slate-200 bg-white p-4">
              <p className="text-xs text-slate-500">Potential Risk Reduction</p>
              <p className="mt-1 font-mono text-2xl font-bold tabular-nums text-emerald-700">
                -{plan.total_risk_reduction.toFixed(1)}
              </p>
            </div>
            <div className="rounded-lg border border-slate-200 bg-white p-4">
              <p className="text-xs text-slate-500">No Fix · Won&apos;t Fix</p>
              <p className="mt-1 font-mono text-2xl font-bold tabular-nums text-amber-800">
                {plan.total_no_fix_available} · {plan.total_wont_fix}
              </p>
            </div>
          </div>

          {fixFilter !== 'no_fix_available' && fixFilter !== 'wont_fix' && (
            <section className="overflow-hidden rounded-lg border border-slate-200 bg-white">
              <div className="border-b border-slate-200 px-4 py-3">
                <h3 className="text-sm font-semibold text-slate-900">
                  Prioritized Upgrade Actions ({plan.actions.length})
                </h3>
              </div>
              {plan.actions.length === 0 ? (
                <p className="p-6 text-center text-xs text-slate-500">
                  No package-level fixable actions found across the current findings.
                </p>
              ) : (
                <div className="divide-y divide-slate-200">
                  {plan.actions.map((action) => {
                    const key = `${action.package_name}:${action.ecosystem}`;
                    return (
                      <div key={key} className="space-y-2 p-4">
                        <div className="flex flex-wrap items-start justify-between gap-3">
                          <div className="min-w-0">
                            <p className="text-sm font-semibold text-slate-900">{action.summary}</p>
                            <p className="mt-0.5 text-xs text-slate-600">
                              <span className="font-mono">{action.ecosystem}</span>
                              {action.target_versions.length > 0
                                ? ` · Target: ${action.target_versions.join(', ')}`
                                : ''}
                              {action.highest_cvss !== null
                                ? ` · Max CVSS ${action.highest_cvss.toFixed(1)}`
                                : ''}
                              {' · '}Hosts: {action.asset_names.slice(0, 4).join(', ')}
                              {action.asset_names.length > 4
                                ? ` +${String(action.asset_names.length - 4)}`
                                : ''}
                            </p>
                          </div>

                          <div className="flex shrink-0 flex-wrap items-center gap-2 text-xs">
                            <span className="rounded border border-emerald-200 bg-emerald-50 px-2 py-0.5 font-mono font-semibold tabular-nums text-emerald-800">
                              -{action.total_risk_reduction.toFixed(1)} risk
                            </span>
                            {action.has_kev && (
                              <span className="rounded border border-rose-200 bg-rose-50 px-2 py-0.5 font-semibold text-rose-800">
                                KEV
                              </span>
                            )}
                            {action.reboot_required && (
                              <span className="inline-flex items-center gap-1 rounded border border-amber-300 bg-amber-50 px-2 py-0.5 font-medium text-amber-900">
                                <RotateCw className="h-3 w-3" aria-hidden="true" />
                                Reboot
                              </span>
                            )}
                          </div>
                        </div>

                        <div className="flex flex-wrap items-center justify-between gap-2 rounded-md bg-slate-900 px-3 py-2 text-xs text-slate-100">
                          <code className="break-all font-mono">{action.suggested_command}</code>
                          <button
                            type="button"
                            onClick={() => void handleCopy(key, action.suggested_command)}
                            className="inline-flex shrink-0 items-center gap-1 rounded border border-slate-600 bg-slate-800 px-2 py-1 text-[11px] font-medium text-slate-100 hover:bg-slate-700"
                          >
                            {copiedKey === key ? (
                              <>
                                <Check className="h-3 w-3 text-emerald-400" aria-hidden="true" />
                                <span>Copied</span>
                              </>
                            ) : (
                              <>
                                <Copy className="h-3 w-3" aria-hidden="true" />
                                <span>Copy</span>
                              </>
                            )}
                          </button>
                        </div>

                        <p className="inline-flex items-center gap-1 text-[11px] text-amber-800">
                          <AlertTriangle className="h-3 w-3" aria-hidden="true" />
                          <span>{action.command_disclaimer}</span>
                        </p>
                      </div>
                    );
                  })}
                </div>
              )}
            </section>
          )}

          {fixFilter !== 'fix_available' && filteredUnfixable.length > 0 && (
            <section className="overflow-hidden rounded-lg border border-amber-200 bg-amber-50">
              <div className="flex items-center gap-2 border-b border-amber-200 px-4 py-3">
                <ShieldAlert className="h-4 w-4 text-amber-700" aria-hidden="true" />
                <h3 className="text-sm font-semibold text-amber-950">
                  No Fix Available / Won&apos;t Fix Mitigations ({filteredUnfixable.length})
                </h3>
              </div>
              <div className="divide-y divide-amber-200/80">
                {filteredUnfixable.map((u) => (
                  <div key={u.finding_id} className="space-y-1.5 p-4 text-xs">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <p className="text-amber-950">
                        <span className="font-mono font-semibold">{u.cve_or_id}</span>
                        {' · '}
                        <span className="font-medium">{u.asset_name}</span>
                        {u.package_name ? ` · ${u.package_name}` : ''}
                        {' · '}
                        <span className="rounded border border-amber-300 bg-white px-1.5 py-0.5 text-[11px] font-medium text-amber-900">
                          {formatFixStatusLabel(u.fix_status)}
                        </span>
                      </p>
                      <button
                        type="button"
                        onClick={() => {
                          onSelectFinding(u.finding_id);
                        }}
                        className="rounded border border-amber-300 bg-white px-2.5 py-1 text-[11px] font-medium text-amber-950 hover:bg-amber-100"
                      >
                        Exception / VEX →
                      </button>
                    </div>
                    <p className="text-amber-900">{u.mitigation_guidance}</p>
                  </div>
                ))}
              </div>
            </section>
          )}
        </>
      )}
    </div>
  );
}
