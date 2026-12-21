import { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle,
  Check,
  Copy,
  RefreshCw,
  RotateCw,
  ShieldAlert,
  Wrench,
} from 'lucide-react';
import { getAssetPatchPlanApi } from '../api/patchPlanApi';
import { useAuth } from '../context/AuthContext';
import { extractApiErrorMessage } from '../lib/kavachDomain';
import { buildAssetPatchPlanClient, formatFixStatusLabel } from '../lib/patchPlanDomain';
import type { AssetRecord } from '../types/api';
import type { AssetPatchPlanResponse } from '../types/patchPlan';

interface AssetPatchPlanCardProps {
  asset: AssetRecord;
}

export function AssetPatchPlanCard({ asset }: AssetPatchPlanCardProps) {
  const { apiClient, authMode, findingsList } = useAuth();
  const isLive = authMode === 'live';

  const [plan, setPlan] = useState<AssetPatchPlanResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [copiedPkg, setCopiedPkg] = useState<string | null>(null);

  const loadPlan = useCallback(async () => {
    setLoading(true);
    setError(null);
    if (!isLive) {
      setPlan(buildAssetPatchPlanClient(asset.id, asset.name, findingsList));
      setLoading(false);
      return;
    }
    try {
      const res = await getAssetPatchPlanApi(apiClient, asset.id);
      setPlan(res);
    } catch (err) {
      setError(extractApiErrorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [apiClient, asset.id, asset.name, findingsList, isLive]);

  useEffect(() => {
    void loadPlan();
  }, [loadPlan]);

  const handleCopy = async (pkgKey: string, cmd: string) => {
    try {
      await navigator.clipboard.writeText(cmd);
      setCopiedPkg(pkgKey);
      window.setTimeout(() => {
        setCopiedPkg((curr) => (curr === pkgKey ? null : curr));
      }, 2000);
    } catch {
      setCopiedPkg(null);
    }
  };

  return (
    <section
      aria-labelledby="asset-patch-plan-heading"
      className="space-y-4 rounded-lg border border-slate-200 bg-white p-6"
    >
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="space-y-1">
          <div className="flex items-center gap-2">
            <Wrench className="h-4 w-4 text-slate-700" aria-hidden="true" />
            <h2 id="asset-patch-plan-heading" className="text-base font-semibold text-slate-900">
              Suggested Patch Plan
            </h2>
          </div>
          <p className="text-xs text-slate-600">
            Single target version per package that resolves the most CVEs. Commands are suggestions
            only — test in staging first.
          </p>
        </div>

        <button
          type="button"
          disabled={loading}
          onClick={() => void loadPlan()}
          className="inline-flex min-h-9 items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" />
          <span>{loading ? 'Refreshing...' : 'Refresh Plan'}</span>
        </button>
      </div>

      {error && (
        <div
          role="alert"
          className="rounded-md border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-800"
        >
          {error}
        </div>
      )}

      {plan && (
        <>
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
            <div className="rounded-md border border-slate-200 bg-slate-50 p-3">
              <p className="text-xs text-slate-500">Fixable CVEs</p>
              <p className="mt-1 font-mono text-lg font-bold tabular-nums text-slate-900">
                {plan.total_fixable_cves}
              </p>
            </div>
            <div className="rounded-md border border-slate-200 bg-slate-50 p-3">
              <p className="text-xs text-slate-500">Risk Reduction</p>
              <p className="mt-1 font-mono text-lg font-bold tabular-nums text-emerald-700">
                -{plan.total_risk_reduction.toFixed(1)}
              </p>
            </div>
            <div className="rounded-md border border-slate-200 bg-slate-50 p-3">
              <p className="text-xs text-slate-500">No Fix / Won&apos;t Fix</p>
              <p className="mt-1 font-mono text-lg font-bold tabular-nums text-amber-800">
                {plan.total_unfixable_findings}
              </p>
            </div>
            <div className="rounded-md border border-slate-200 bg-slate-50 p-3">
              <p className="text-xs text-slate-500">Reboot Required</p>
              <p
                className={`mt-1 inline-flex items-center gap-1 text-sm font-semibold ${
                  plan.reboot_required ? 'text-amber-800' : 'text-emerald-700'
                }`}
              >
                {plan.reboot_required && <RotateCw className="h-3.5 w-3.5" aria-hidden="true" />}
                <span>{plan.reboot_required ? 'Yes' : 'No'}</span>
              </p>
            </div>
          </div>

          {plan.items.length === 0 && plan.unfixable_items.length === 0 ? (
            <p className="rounded-md border border-slate-200 bg-slate-50 p-4 text-xs text-slate-600">
              No open findings require patching on this asset.
            </p>
          ) : null}

          {plan.items.length > 0 && (
            <div className="divide-y divide-slate-200 rounded-md border border-slate-200">
              {plan.items.map((item) => {
                const pkgKey = `${item.package_name}:${item.ecosystem}`;
                return (
                  <div key={pkgKey} className="space-y-2.5 p-4">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="min-w-0">
                        <p className="text-sm font-semibold text-slate-900">
                          <span className="font-mono">{item.package_name}</span>
                          {item.target_version && (
                            <span className="ml-2 font-mono text-xs font-medium text-emerald-700">
                              → {item.target_version}
                            </span>
                          )}
                        </p>
                        <p className="mt-0.5 text-xs text-slate-600">
                          {item.ecosystem}
                          {item.installed_versions.length > 0
                            ? ` · Installed: ${item.installed_versions.join(', ')}`
                            : ''}
                          {' · '}Resolves{' '}
                          <span className="font-mono font-medium tabular-nums">
                            {item.cves_resolved.length}
                          </span>{' '}
                          {item.cves_resolved.length === 1 ? 'CVE' : 'CVEs'}
                          {item.highest_cvss !== null
                            ? ` · Max CVSS ${item.highest_cvss.toFixed(1)}`
                            : ''}
                          {' · '}Risk -{item.total_risk_reduction.toFixed(1)}
                        </p>
                      </div>

                      <div className="flex flex-wrap items-center gap-2 text-xs">
                        {item.has_kev && (
                          <span className="rounded border border-rose-200 bg-rose-50 px-2 py-0.5 font-semibold text-rose-800">
                            KEV
                          </span>
                        )}
                        {item.reboot_required && (
                          <span
                            className="inline-flex items-center gap-1 rounded border border-amber-300 bg-amber-50 px-2 py-0.5 font-medium text-amber-900"
                            title={item.reboot_reason ?? undefined}
                          >
                            <RotateCw className="h-3 w-3" aria-hidden="true" />
                            Reboot needed
                          </span>
                        )}
                      </div>
                    </div>

                    <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-slate-200 bg-slate-900 px-3 py-2 text-xs text-slate-100">
                      <code className="break-all font-mono">{item.suggested_command}</code>
                      <button
                        type="button"
                        onClick={() => void handleCopy(pkgKey, item.suggested_command)}
                        aria-label={`Copy suggested command for ${item.package_name}`}
                        className="inline-flex shrink-0 items-center gap-1 rounded border border-slate-600 bg-slate-800 px-2 py-1 text-[11px] font-medium text-slate-100 hover:bg-slate-700"
                      >
                        {copiedPkg === pkgKey ? (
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

                    <p className="flex flex-wrap items-center gap-x-2 gap-y-1 text-[11px] text-slate-500">
                      <span className="inline-flex items-center gap-1 font-medium text-amber-800">
                        <AlertTriangle className="h-3 w-3" aria-hidden="true" />
                        Suggestion — test first
                      </span>
                      <span>·</span>
                      <span className="font-mono">{item.cves_resolved.join(', ')}</span>
                    </p>
                  </div>
                );
              })}
            </div>
          )}

          {plan.unfixable_items.length > 0 && (
            <div className="space-y-2 rounded-md border border-amber-200 bg-amber-50 p-4">
              <div className="flex items-center gap-2 text-sm font-semibold text-amber-950">
                <ShieldAlert className="h-4 w-4 text-amber-700" aria-hidden="true" />
                <span>
                  No Fix Available / Won&apos;t Fix ({plan.unfixable_items.length})
                </span>
              </div>
              <ul className="divide-y divide-amber-200/80 text-xs">
                {plan.unfixable_items.map((u) => (
                  <li key={u.finding_id} className="space-y-1 py-2.5">
                    <p className="font-medium text-amber-950">
                      <span className="font-mono font-semibold">{u.cve_or_id}</span>
                      {u.package_name ? ` (${u.package_name})` : ''}
                      {' · '}
                      <span className="rounded border border-amber-300 bg-white px-1.5 py-0.5 text-[11px] font-medium text-amber-900">
                        {formatFixStatusLabel(u.fix_status)}
                      </span>
                      {' · '}Risk {u.risk_score.toFixed(1)}
                    </p>
                    <p className="text-amber-900">{u.mitigation_guidance}</p>
                    <p className="text-[11px] text-amber-800">
                      Open this finding in Findings to request a peer-approved exception or record a
                      CSAF/OpenVEX statement.
                    </p>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </>
      )}
    </section>
  );
}
