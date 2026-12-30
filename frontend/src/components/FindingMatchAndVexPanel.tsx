import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { FileCheck2, GitCompare, Plus, ShieldOff, X } from 'lucide-react';
import {
  createVexSuppressionApi,
  listVexSuppressionsApi,
  reportFindingFalsePositiveApi,
  revokeVexSuppressionApi,
} from '../api/matchingApi';
import { validateFalsePositiveReason } from '../lib/accuracyDomain';
import type { KavachApiClient } from '../api/client';
import { extractApiErrorMessage } from '../lib/kavachDomain';
import {
  extractPackageRowsFromEvidence,
  formatConfidenceLabel,
  formatMatchedOnLabel,
  formatVexJustificationLabel,
  formatVexStateLabel,
  isDormantKernelMatch,
  isUpstreamFallbackMatch,
  validateVexForm,
  VEX_JUSTIFICATION_OPTIONS,
} from '../lib/matchingDomain';
import type { FindingDetail, VexJustification, VexState, VexSuppression } from '../types/api';

function formatShortDateTime(iso: string | null): string {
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

interface FindingMatchAndVexPanelProps {
  detail: FindingDetail;
  apiClient: KavachApiClient;
  canManageVex: boolean;
  isLiveBackend: boolean;
  onVexChanged: () => Promise<void>;
}

export function FindingMatchAndVexPanel({
  detail,
  apiClient,
  canManageVex,
  isLiveBackend,
  onVexChanged,
}: FindingMatchAndVexPanelProps) {
  const advisoryKey = detail.cve_id ?? detail.external_id;
  const evidence = detail.match_evidence ?? null;
  const subPackages = extractPackageRowsFromEvidence(evidence);
  const dormantKernel = isDormantKernelMatch(evidence);
  const upstreamFallback = isUpstreamFallbackMatch(evidence, detail.match_confidence ?? null);

  const [vexItems, setVexItems] = useState<VexSuppression[]>([]);
  const [loadingVex, setLoadingVex] = useState(false);
  const [showVexForm, setShowVexForm] = useState(false);
  const [isSubmittingVex, setIsSubmittingVex] = useState(false);
  const [revokingId, setRevokingId] = useState<string | null>(null);
  const [vexFeedback, setVexFeedback] = useState<string | null>(null);
  const [vexError, setVexError] = useState<string | null>(null);

  const [cveOrAdvId, setCveOrAdvId] = useState(advisoryKey);
  const [vexState, setVexState] = useState<VexState>('not_affected');
  const [justification, setJustification] = useState<VexJustification>(
    'vulnerable_code_not_in_execute_path',
  );
  const [scopeAssetOnly, setScopeAssetOnly] = useState(true);
  const [packageName, setPackageName] = useState(evidence?.package_name ?? '');
  const [expiresAt, setExpiresAt] = useState('');
  const [impactStatement, setImpactStatement] = useState('');
  const [showFpForm, setShowFpForm] = useState(false);
  const [fpReason, setFpReason] = useState('');
  const [fpJustification, setFpJustification] = useState<VexJustification>(
    'vulnerable_code_not_present',
  );
  const [fpScopeAssetOnly, setFpScopeAssetOnly] = useState(true);
  const [isSubmittingFp, setIsSubmittingFp] = useState(false);

  useEffect(() => {
    setCveOrAdvId(detail.cve_id ?? detail.external_id);
    setPackageName(detail.match_evidence?.package_name ?? '');
  }, [detail.cve_id, detail.external_id, detail.match_evidence?.package_name]);

  const loadVexStatements = useCallback(async () => {
    if (!isLiveBackend) {
      setVexItems([]);
      return;
    }
    setLoadingVex(true);
    try {
      const res = await listVexSuppressionsApi(apiClient, {
        cve_or_advisory_id: advisoryKey,
        active_only: false,
      });
      setVexItems(res.items);
    } catch (err) {
      setVexError(extractApiErrorMessage(err));
    } finally {
      setLoadingVex(false);
    }
  }, [advisoryKey, apiClient, isLiveBackend]);

  useEffect(() => {
    void loadVexStatements();
  }, [loadVexStatements]);

  const handleCreateVex = async (event: FormEvent) => {
    event.preventDefault();
    setVexError(null);
    setVexFeedback(null);

    const validationError = validateVexForm({
      cveOrAdvisoryId: cveOrAdvId,
      state: vexState,
      justification: vexState === 'not_affected' ? justification : '',
      impactStatement,
      expiresAt,
    });
    if (validationError) {
      setVexError(validationError);
      return;
    }

    setIsSubmittingVex(true);
    try {
      const isoExpires = expiresAt.trim() ? new Date(expiresAt.trim()).toISOString() : null;
      await createVexSuppressionApi(apiClient, {
        cve_or_advisory_id: cveOrAdvId.trim().toUpperCase(),
        state: vexState,
        justification: vexState === 'not_affected' ? justification : null,
        impact_statement: impactStatement.trim() || null,
        asset_id: scopeAssetOnly ? detail.asset_id : null,
        package_name: packageName.trim() || null,
        ecosystem: evidence?.ecosystem ?? null,
        expires_at: isoExpires,
      });
      setShowVexForm(false);
      setImpactStatement('');
      setExpiresAt('');
      setVexFeedback(`VEX statement recorded for ${cveOrAdvId.trim().toUpperCase()}.`);
      await Promise.all([loadVexStatements(), onVexChanged()]);
    } catch (err) {
      setVexError(extractApiErrorMessage(err));
    } finally {
      setIsSubmittingVex(false);
    }
  };

  const handleRevokeVex = async (vexId: string) => {
    setVexError(null);
    setVexFeedback(null);
    setRevokingId(vexId);
    try {
      await revokeVexSuppressionApi(apiClient, vexId);
      setVexFeedback('VEX statement revoked and finding re-evaluated.');
      await Promise.all([loadVexStatements(), onVexChanged()]);
    } catch (err) {
      setVexError(extractApiErrorMessage(err));
    } finally {
      setRevokingId(null);
    }
  };

  const handleReportFalsePositive = async (event: FormEvent) => {
    event.preventDefault();
    setVexError(null);
    setVexFeedback(null);
    const errMsg = validateFalsePositiveReason(fpReason);
    if (errMsg) {
      setVexError(errMsg);
      return;
    }
    setIsSubmittingFp(true);
    try {
      await reportFindingFalsePositiveApi(apiClient, detail.id, {
        reason: fpReason.trim(),
        justification: fpJustification,
        scope_asset_only: fpScopeAssetOnly,
      });
      setShowFpForm(false);
      setFpReason('');
      setVexFeedback(
        'Marked as false positive, VEX statement created, and queued for Accuracy Lab review.',
      );
      await Promise.all([loadVexStatements(), onVexChanged()]);
    } catch (err) {
      setVexError(extractApiErrorMessage(err));
    } finally {
      setIsSubmittingFp(false);
    }
  };

  const confidenceStyle =
    detail.match_confidence === 'high'
      ? 'text-emerald-700 font-semibold'
      : detail.match_confidence === 'medium'
        ? 'text-amber-700 font-semibold'
        : detail.match_confidence === 'low'
          ? 'text-red-700 font-semibold'
          : 'text-slate-600';

  return (
    <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
      <section className="space-y-4 rounded-lg border border-slate-200 bg-white p-6">
        <div className="flex flex-wrap items-start justify-between gap-2">
          <div className="flex items-center gap-2">
            <GitCompare className="h-4 w-4 text-slate-600" aria-hidden="true" />
            <h3 className="text-sm font-semibold text-slate-900">
              Package &amp; Advisory Match Evidence
            </h3>
          </div>
          <div className="text-xs text-slate-600">
            <span className={confidenceStyle}>
              {formatConfidenceLabel(detail.match_confidence ?? null)}
            </span>
            {evidence?.wont_fix && (
              <>
                {' · '}
                <span className="font-semibold text-amber-700">Won&apos;t fix</span>
              </>
            )}
            {dormantKernel && (
              <>
                {' · '}
                <span className="font-medium text-amber-700">Dormant kernel</span>
              </>
            )}
            {detail.vex_suppression_id && (
              <>
                {' · '}
                <span className="font-semibold text-slate-800">VEX suppressed</span>
              </>
            )}
          </div>
        </div>

        {detail.match_explanation || evidence ? (
          <>
            {detail.match_explanation && (
              <p className="text-sm leading-relaxed text-slate-700">{detail.match_explanation}</p>
            )}

            {evidence && (
              <dl className="grid grid-cols-1 gap-x-6 gap-y-3 border-t border-slate-200 pt-4 text-xs sm:grid-cols-2">
                <div>
                  <dt className="text-slate-500">Installed Package &amp; Version</dt>
                  <dd className="mt-0.5 font-mono tabular-nums text-slate-900">
                    {evidence.package_name ?? '—'}
                    {evidence.installed_version ? ` @ ${evidence.installed_version}` : ''}
                  </dd>
                  {evidence.source_package && evidence.source_package !== evidence.package_name && (
                    <dd className="font-mono text-slate-500">
                      Source pkg: {evidence.source_package}
                    </dd>
                  )}
                </div>

                <div>
                  <dt className="text-slate-500">Fixed Version</dt>
                  <dd className="mt-0.5 font-mono tabular-nums text-slate-900">
                    {evidence.fixed_version ??
                      (evidence.wont_fix ? "None (vendor won't fix)" : 'No fix released')}
                  </dd>
                  {evidence.last_affected_version && (
                    <dd className="font-mono tabular-nums text-slate-500">
                      Last affected: {evidence.last_affected_version}
                    </dd>
                  )}
                </div>

                <div>
                  <dt className="text-slate-500">Advisory &amp; Authoritative Source</dt>
                  <dd className="mt-0.5 font-mono text-slate-900">
                    {evidence.advisory_id ?? advisoryKey}
                    {evidence.data_source ? ` · ${evidence.data_source}` : ''}
                  </dd>
                  <dd className="text-slate-500">
                    {upstreamFallback
                      ? 'Upstream range fallback (no distro security entry found)'
                      : 'Distro security tracker / vendor backport aware'}
                  </dd>
                </div>

                <div>
                  <dt className="text-slate-500">Target Context &amp; Signal</dt>
                  <dd className="mt-0.5 text-slate-900">
                    {formatMatchedOnLabel(evidence.matched_on)}
                    {evidence.distro ? ` · ${evidence.distro}` : ''}
                  </dd>
                  {evidence.running_kernel && (
                    <dd className="font-mono text-slate-500">
                      Running kernel: {evidence.running_kernel}
                    </dd>
                  )}
                </div>

                {evidence.comparison_result && (
                  <div className="sm:col-span-2">
                    <dt className="text-slate-500">Version Comparison Result</dt>
                    <dd className="mt-0.5 rounded border border-slate-200 bg-slate-50 px-2.5 py-1.5 font-mono text-[11px] text-slate-900">
                      {evidence.comparison_result}
                    </dd>
                  </div>
                )}

                {((evidence.kb_article_ids && evidence.kb_article_ids.length > 0) ||
                  (evidence.missing_kbs && evidence.missing_kbs.length > 0)) && (
                  <div className="sm:col-span-2">
                    <dt className="text-slate-500">Windows Update KBs</dt>
                    <dd className="mt-0.5 font-mono tabular-nums text-slate-900">
                      Required: {(evidence.kb_article_ids ?? []).join(', ') || '—'}
                      {evidence.missing_kbs && evidence.missing_kbs.length > 0
                        ? ` · Missing: ${evidence.missing_kbs.join(', ')}`
                        : ''}
                    </dd>
                  </div>
                )}
              </dl>
            )}

            {subPackages.length > 1 && (
              <div className="overflow-x-auto border-t border-slate-200 pt-3">
                <table className="min-w-full divide-y divide-slate-200 text-left text-xs">
                  <thead className="text-slate-500">
                    <tr>
                      <th className="py-1.5 pr-3 font-medium">Package</th>
                      <th className="py-1.5 pr-3 font-medium">Installed</th>
                      <th className="py-1.5 pr-3 font-medium">Fixed</th>
                      <th className="py-1.5 font-medium">Signal</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100 font-mono tabular-nums">
                    {subPackages.map((row) => (
                      <tr key={`${row.advisory_id}:${row.package_name}:${row.installed_version}`}>
                        <td className="py-1.5 pr-3 text-slate-900">{row.package_name}</td>
                        <td className="py-1.5 pr-3 text-slate-700">{row.installed_version}</td>
                        <td className="py-1.5 pr-3 text-slate-700">
                          {row.fixed_version ?? row.status_from_source}
                        </td>
                        <td className="py-1.5 text-slate-500">{row.advisory_source}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </>
        ) : (
          <p className="text-xs leading-relaxed text-slate-500">
            This finding originated from an external scanner or manual import (
            {detail.seen_by_label}) rather than package-version KB matching.
          </p>
        )}

        {isLiveBackend && (
          <div className="border-t border-slate-200 pt-4">
            {!showFpForm ? (
              <button
                type="button"
                onClick={() => {
                  setShowFpForm(true);
                  setVexError(null);
                  setVexFeedback(null);
                }}
                className="inline-flex min-h-9 items-center gap-1.5 rounded-md border border-amber-300 bg-amber-50 px-3 py-1.5 text-xs font-medium text-amber-900 hover:bg-amber-100"
              >
                <ShieldOff className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Mark as False Positive</span>
              </button>
            ) : (
              <form
                onSubmit={(e) => void handleReportFalsePositive(e)}
                className="space-y-3 rounded-md border border-amber-200 bg-amber-50/50 p-3"
              >
                <div className="flex items-center justify-between">
                  <p className="text-xs font-semibold text-amber-900">
                    Report False Positive &amp; Create VEX Statement
                  </p>
                  <button
                    type="button"
                    onClick={() => {
                      setShowFpForm(false);
                    }}
                    className="text-slate-500 hover:text-slate-800"
                    aria-label="Cancel false positive form"
                  >
                    <X className="h-4 w-4" aria-hidden="true" />
                  </button>
                </div>
                <textarea
                  value={fpReason}
                  onChange={(e) => {
                    setFpReason(e.target.value);
                  }}
                  rows={2}
                  placeholder="Explain why this match is a false positive (e.g. backported fix, unreachable code)..."
                  className="w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900"
                  required
                />
                <div className="flex flex-wrap items-center gap-3 text-xs">
                  <select
                    value={fpJustification}
                    onChange={(e) => {
                      setFpJustification(e.target.value as VexJustification);
                    }}
                    className="rounded-md border border-slate-300 bg-white px-2 py-1 text-xs"
                    aria-label="VEX justification"
                  >
                    {VEX_JUSTIFICATION_OPTIONS.map((opt) => (
                      <option key={opt.value} value={opt.value}>
                        {opt.label}
                      </option>
                    ))}
                  </select>
                  <label className="inline-flex items-center gap-1.5 text-slate-700">
                    <input
                      type="checkbox"
                      checked={fpScopeAssetOnly}
                      onChange={(e) => {
                        setFpScopeAssetOnly(e.target.checked);
                      }}
                    />
                    <span>This asset only</span>
                  </label>
                  <button
                    type="submit"
                    disabled={isSubmittingFp}
                    className="rounded-md bg-slate-900 px-3 py-1.5 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-60"
                  >
                    {isSubmittingFp ? 'Submitting...' : 'Submit False Positive'}
                  </button>
                </div>
              </form>
            )}
          </div>
        )}
      </section>

      <section className="space-y-4 rounded-lg border border-slate-200 bg-white p-6">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="flex min-w-0 flex-1 items-start gap-2">
            <FileCheck2 className="mt-0.5 h-4 w-4 shrink-0 text-slate-600" aria-hidden="true" />
            <div className="min-w-0">
              <h3 className="text-sm font-semibold text-slate-900">
                VEX Exploitability Statements ({vexItems.length})
              </h3>
              <p className="text-xs text-slate-500">
                CSAF / OpenVEX suppressions mark matching findings non-actionable.
              </p>
            </div>
          </div>

          {canManageVex && isLiveBackend && (
            <button
              type="button"
              onClick={() => {
                setVexError(null);
                setShowVexForm((prev) => !prev);
              }}
              className="inline-flex min-h-9 shrink-0 items-center gap-1.5 whitespace-nowrap rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50"
            >
              {showVexForm ? (
                <X className="h-3.5 w-3.5" aria-hidden="true" />
              ) : (
                <Plus className="h-3.5 w-3.5" aria-hidden="true" />
              )}
              <span>{showVexForm ? 'Cancel' : 'Add VEX Statement'}</span>
            </button>
          )}
        </div>

        {vexFeedback && (
          <div
            role="status"
            className="rounded-md border border-emerald-200 bg-emerald-50 px-3 py-2 text-xs text-emerald-900"
          >
            {vexFeedback}
          </div>
        )}
        {vexError && (
          <div
            role="alert"
            className="rounded-md border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-900"
          >
            {vexError}
          </div>
        )}

        {showVexForm && canManageVex && isLiveBackend && (
          <form
            onSubmit={(e) => void handleCreateVex(e)}
            className="space-y-3 border-t border-slate-200 pt-4 text-xs"
          >
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div>
                <label htmlFor="vex-advisory-id" className="block font-medium text-slate-700">
                  CVE or Advisory ID
                </label>
                <input
                  id="vex-advisory-id"
                  type="text"
                  value={cveOrAdvId}
                  onChange={(e) => {
                    setCveOrAdvId(e.target.value);
                  }}
                  className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-1.5 font-mono text-xs text-slate-900"
                  required
                />
              </div>

              <div>
                <label htmlFor="vex-state" className="block font-medium text-slate-700">
                  VEX Status
                </label>
                <select
                  id="vex-state"
                  value={vexState}
                  onChange={(e) => {
                    setVexState(e.target.value as VexState);
                  }}
                  className="mt-1 block w-full rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs text-slate-900"
                >
                  <option value="not_affected">Not Affected (Suppresses Finding)</option>
                  <option value="fixed">Fixed (Suppresses Finding)</option>
                  <option value="under_investigation">Under Investigation</option>
                  <option value="affected">Affected (Confirmed)</option>
                </select>
              </div>

              {vexState === 'not_affected' && (
                <div className="sm:col-span-2">
                  <label htmlFor="vex-justification" className="block font-medium text-slate-700">
                    CSAF / OpenVEX Justification
                  </label>
                  <select
                    id="vex-justification"
                    value={justification}
                    onChange={(e) => {
                      setJustification(e.target.value as VexJustification);
                    }}
                    className="mt-1 block w-full rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs text-slate-900"
                  >
                    {VEX_JUSTIFICATION_OPTIONS.map((opt) => (
                      <option key={opt.value} value={opt.value}>
                        {opt.label}
                      </option>
                    ))}
                  </select>
                </div>
              )}

              <div>
                <label htmlFor="vex-package" className="block font-medium text-slate-700">
                  Package filter (optional)
                </label>
                <input
                  id="vex-package"
                  type="text"
                  value={packageName}
                  onChange={(e) => {
                    setPackageName(e.target.value);
                  }}
                  placeholder="All packages if blank"
                  className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-1.5 font-mono text-xs text-slate-900"
                />
              </div>

              <div>
                <label htmlFor="vex-expires" className="block font-medium text-slate-700">
                  Expires at (optional ISO/local)
                </label>
                <input
                  id="vex-expires"
                  type="datetime-local"
                  value={expiresAt}
                  onChange={(e) => {
                    setExpiresAt(e.target.value);
                  }}
                  className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-1.5 font-mono text-xs text-slate-900"
                />
              </div>
            </div>

            <label className="flex items-center gap-2 text-slate-700">
              <input
                type="checkbox"
                checked={scopeAssetOnly}
                onChange={(e) => {
                  setScopeAssetOnly(e.target.checked);
                }}
              />
              <span>Scope statement to this asset ({detail.asset_name}) only</span>
            </label>

            <div>
              <label htmlFor="vex-impact" className="block font-medium text-slate-700">
                Impact statement / engineering rationale
              </label>
              <textarea
                id="vex-impact"
                rows={2}
                value={impactStatement}
                onChange={(e) => {
                  setImpactStatement(e.target.value);
                }}
                placeholder="Explain why vulnerable code path is unreachable or compensated..."
                className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 text-xs text-slate-900"
              />
            </div>

            <div className="flex justify-end">
              <button
                type="submit"
                disabled={isSubmittingVex}
                className="inline-flex min-h-9 shrink-0 items-center whitespace-nowrap rounded-md bg-slate-900 px-4 py-1.5 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-60"
              >
                {isSubmittingVex ? 'Saving...' : 'Save VEX Statement'}
              </button>
            </div>
          </form>
        )}

        {!isLiveBackend ? (
          <p className="text-xs text-slate-500">
            Connect to the Kavach API server to create and manage live tenant VEX statements.
          </p>
        ) : loadingVex && vexItems.length === 0 ? (
          <p className="text-xs text-slate-500">Loading VEX statements...</p>
        ) : vexItems.length === 0 ? (
          <p className="text-xs text-slate-500">No VEX statements recorded for {advisoryKey}.</p>
        ) : (
          <div className="divide-y divide-slate-200 border-t border-slate-200">
            {vexItems.map((vex) => (
              <div
                key={vex.id}
                className="flex flex-wrap items-start justify-between gap-3 py-3 text-xs"
              >
                <div className="min-w-0 flex-1 space-y-1">
                  <p className="text-slate-700">
                    <span className="font-mono font-semibold text-slate-900">
                      {vex.cve_or_advisory_id}
                    </span>
                    {' · '}
                    <span className="font-semibold text-slate-900">
                      {formatVexStateLabel(vex.state)}
                    </span>
                    {vex.justification && (
                      <>
                        {' · '}
                        <span>{formatVexJustificationLabel(vex.justification)}</span>
                      </>
                    )}
                    {' · '}
                    <span
                      className={vex.active ? 'text-emerald-700 font-medium' : 'text-slate-400'}
                    >
                      {vex.active ? 'Active' : 'Revoked'}
                    </span>
                  </p>
                  {vex.impact_statement && <p className="text-slate-700">{vex.impact_statement}</p>}
                  <p className="font-mono tabular-nums text-slate-500">
                    Scope: {vex.asset_id ? 'Asset-scoped' : 'All tenant assets'}
                    {vex.package_name ? ` · pkg:${vex.package_name}` : ''}
                    {vex.created_by_email ? ` · ${vex.created_by_email}` : ''}
                    {vex.expires_at ? ` · Expires ${formatShortDateTime(vex.expires_at)}` : ''}
                  </p>
                </div>

                {vex.active && canManageVex && (
                  <button
                    type="button"
                    disabled={revokingId === vex.id}
                    onClick={() => void handleRevokeVex(vex.id)}
                    className="inline-flex min-h-8 shrink-0 items-center gap-1 whitespace-nowrap rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-60"
                  >
                    <ShieldOff className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>{revokingId === vex.id ? 'Revoking...' : 'Revoke'}</span>
                  </button>
                )}
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}
