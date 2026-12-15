import { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  ArrowLeft,
  CheckCircle2,
  ExternalLink,
  RefreshCw,
  Search,
  ShieldAlert,
  SlidersHorizontal,
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import {
  computeRiskScoreClient,
  computeSlaDueClient,
  DEFAULT_RISK_WEIGHTS,
  DEFAULT_SLA_POLICY,
  formatEpssPercent,
  isSafeHttpUrl,
  validateRiskScoringConfig,
} from '../lib/riskScoringDomain';
import type {
  EnrichmentFeed,
  TenantRiskScoringConfigUpdate,
  VulnerabilityAffectedFinding,
  VulnerabilityCatalogItem,
  VulnerabilityDetail,
} from '../types/api';

type CatalogFilter = 'all' | 'kev' | 'high_epss';

const FEED_LABELS: Record<EnrichmentFeed, string> = {
  cisa_kev: 'CISA KEV',
  epss: 'FIRST EPSS',
  nvd: 'NVD CVE 2.0',
};

const TIER_TEXT_STYLES: Record<string, string> = {
  critical: 'text-red-700',
  high: 'text-orange-700',
  medium: 'text-amber-700',
  low: 'text-slate-600',
};

const TIER_BAR_STYLES: Record<string, string> = {
  critical: 'bg-red-600',
  high: 'bg-orange-500',
  medium: 'bg-amber-500',
  low: 'bg-slate-400',
};

const FACTOR_BAR_STYLES: Record<string, string> = {
  cvss: 'bg-slate-900',
  epss: 'bg-orange-600',
  kev: 'bg-red-600',
  vendor_score: 'bg-indigo-600',
  asset_criticality: 'bg-teal-600',
  internet_exposure: 'bg-amber-600',
};

function formatDateTime(iso: string | null): string {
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

function formatShortDate(iso: string | null): string {
  if (!iso) return '—';
  const parsed = Date.parse(iso);
  if (!Number.isFinite(parsed)) return iso;
  return new Date(parsed).toLocaleDateString(undefined, {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
  });
}

export function VulnerabilitiesSection() {
  const {
    user,
    vulnerabilities,
    riskScoringConfig,
    enrichmentStatuses,
    refreshVulnerabilities,
    loadVulnerabilityDetail,
    updateRiskScoringConfig,
    triggerEnrichmentSync,
  } = useAuth();

  const isAdmin = user?.role === 'admin';

  const [searchQuery, setSearchQuery] = useState('');
  const [filter, setFilter] = useState<CatalogFilter>('all');
  const [selectedVulnId, setSelectedVulnId] = useState<string | null>(null);
  const [detail, setDetail] = useState<VulnerabilityDetail | null>(null);
  const [selectedFindingId, setSelectedFindingId] = useState<string | null>(null);
  const [isLoadingDetail, setIsLoadingDetail] = useState(false);

  const [showWeightsPanel, setShowWeightsPanel] = useState(false);
  const [weightDraft, setWeightDraft] = useState<TenantRiskScoringConfigUpdate>({
    cvss_weight: riskScoringConfig.cvss_weight,
    epss_weight: riskScoringConfig.epss_weight,
    kev_weight: riskScoringConfig.kev_weight,
    vendor_score_weight: riskScoringConfig.vendor_score_weight,
    asset_criticality_weight: riskScoringConfig.asset_criticality_weight,
    internet_exposure_weight: riskScoringConfig.internet_exposure_weight,
    sla_critical_days: riskScoringConfig.sla_critical_days,
    sla_high_days: riskScoringConfig.sla_high_days,
    sla_medium_days: riskScoringConfig.sla_medium_days,
    sla_low_days: riskScoringConfig.sla_low_days,
    kev_sla_override: riskScoringConfig.kev_sla_override,
  });

  const [isSavingWeights, setIsSavingWeights] = useState(false);
  const [isSyncingFeeds, setIsSyncingFeeds] = useState(false);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  useEffect(() => {
    void refreshVulnerabilities().catch(() => undefined);
  }, [refreshVulnerabilities]);

  useEffect(() => {
    setWeightDraft({
      cvss_weight: riskScoringConfig.cvss_weight,
      epss_weight: riskScoringConfig.epss_weight,
      kev_weight: riskScoringConfig.kev_weight,
      vendor_score_weight: riskScoringConfig.vendor_score_weight,
      asset_criticality_weight: riskScoringConfig.asset_criticality_weight,
      internet_exposure_weight: riskScoringConfig.internet_exposure_weight,
      sla_critical_days: riskScoringConfig.sla_critical_days,
      sla_high_days: riskScoringConfig.sla_high_days,
      sla_medium_days: riskScoringConfig.sla_medium_days,
      sla_low_days: riskScoringConfig.sla_low_days,
      kev_sla_override: riskScoringConfig.kev_sla_override,
    });
  }, [riskScoringConfig]);

  useEffect(() => {
    if (!selectedVulnId) {
      setDetail(null);
      setSelectedFindingId(null);
      return;
    }
    let cancelled = false;
    setIsLoadingDetail(true);
    setErrorMessage(null);
    void loadVulnerabilityDetail(selectedVulnId)
      .then((loaded) => {
        if (cancelled) return;
        setDetail(loaded);
        setSelectedFindingId((prev) =>
          prev && loaded.affected_findings.some((f) => f.finding_id === prev)
            ? prev
            : (loaded.affected_findings[0]?.finding_id ?? null),
        );
      })
      .catch((err: unknown) => {
        if (cancelled) return;
        setErrorMessage(err instanceof Error ? err.message : 'Unable to load vulnerability detail.');
      })
      .finally(() => {
        if (!cancelled) setIsLoadingDetail(false);
      });
    return () => {
      cancelled = true;
    };
  }, [loadVulnerabilityDetail, selectedVulnId]);

  const filteredCatalog = useMemo<VulnerabilityCatalogItem[]>(() => {
    const q = searchQuery.trim().toLowerCase();
    return vulnerabilities.filter((item) => {
      if (filter === 'kev' && !item.is_kev) return false;
      if (filter === 'high_epss' && (item.epss_score === null || item.epss_score < 0.5)) {
        return false;
      }
      if (!q) return true;
      return (
        item.external_id.toLowerCase().includes(q) ||
        (item.cve_id?.toLowerCase().includes(q) ?? false) ||
        item.title.toLowerCase().includes(q) ||
        (item.cwe?.toLowerCase().includes(q) ?? false)
      );
    });
  }, [filter, searchQuery, vulnerabilities]);

  const summaryMetrics = useMemo(() => {
    const total = vulnerabilities.length;
    const kevCount = vulnerabilities.filter((v) => v.is_kev).length;
    const criticalRiskCount = vulnerabilities.filter((v) => v.max_risk_score >= 80).length;
    const highEpssCount = vulnerabilities.filter((v) => (v.epss_score ?? 0) >= 0.5).length;
    return { total, kevCount, criticalRiskCount, highEpssCount };
  }, [vulnerabilities]);

  const activeFinding: VulnerabilityAffectedFinding | null = useMemo(() => {
    if (!detail || detail.affected_findings.length === 0) return null;
    return (
      detail.affected_findings.find((f) => f.finding_id === selectedFindingId) ??
      detail.affected_findings[0] ??
      null
    );
  }, [detail, selectedFindingId]);

  const draftWeightTotal = useMemo(
    () =>
      weightDraft.cvss_weight +
      weightDraft.epss_weight +
      weightDraft.kev_weight +
      weightDraft.vendor_score_weight +
      weightDraft.asset_criticality_weight +
      weightDraft.internet_exposure_weight,
    [weightDraft],
  );

  const livePreviewResult = useMemo(() => {
    if (!detail || !activeFinding || !showWeightsPanel) return null;
    if (draftWeightTotal <= 0) return null;
    const vendorInputs = activeFinding.risk_breakdown.vendor_scores.map((v) => ({
      source: v.source,
      label: v.label,
      raw_value: v.raw_value,
    }));
    const previewBreakdown = computeRiskScoreClient(
      {
        cvss_score: detail.cvss_score,
        epss_score: detail.epss_score,
        epss_percentile: detail.epss_percentile,
        is_kev: detail.is_kev,
        kev_due_date: detail.kev_due_date,
        vendor_scores: vendorInputs,
        asset_criticality: activeFinding.asset_criticality,
        internet_exposed: activeFinding.internet_exposed,
      },
      weightDraft,
    );
    const previewSla = computeSlaDueClient({
      risk_score: previewBreakdown.score,
      first_seen_at: activeFinding.first_seen_at,
      status: activeFinding.status,
      is_kev: detail.is_kev,
      kev_due_date: detail.kev_due_date,
      policy: weightDraft,
    });
    return { breakdown: previewBreakdown, sla_due: previewSla };
  }, [activeFinding, detail, draftWeightTotal, showWeightsPanel, weightDraft]);

  const handleSaveWeights = async () => {
    setErrorMessage(null);
    setStatusMessage(null);
    const validationErr = validateRiskScoringConfig(weightDraft);
    if (validationErr) {
      setErrorMessage(validationErr);
      return;
    }
    setIsSavingWeights(true);
    try {
      const updated = await updateRiskScoringConfig(weightDraft);
      setStatusMessage(
        `Saved risk scoring weights and recomputed ${updated.recomputed_findings_count} findings.`,
      );
      if (selectedVulnId) {
        const refreshed = await loadVulnerabilityDetail(selectedVulnId);
        setDetail(refreshed);
      }
    } catch (err: unknown) {
      setErrorMessage(err instanceof Error ? err.message : 'Failed to update risk scoring weights.');
    } finally {
      setIsSavingWeights(false);
    }
  };

  const handleResetDefaults = () => {
    setWeightDraft({
      ...DEFAULT_RISK_WEIGHTS,
      ...DEFAULT_SLA_POLICY,
    });
  };

  const handleTriggerSync = async (feeds?: EnrichmentFeed[]) => {
    setErrorMessage(null);
    setStatusMessage(null);
    setIsSyncingFeeds(true);
    try {
      const results = await triggerEnrichmentSync(feeds);
      const totalRecomputed = results.reduce((acc, r) => acc + r.findings_recomputed, 0);
      const syncedNames = results.map((r) => FEED_LABELS[r.feed_name]).join(', ');
      setStatusMessage(
        `Synced ${syncedNames}. Recomputed ${totalRecomputed} finding risk scores and SLAs.`,
      );
      if (selectedVulnId) {
        const refreshed = await loadVulnerabilityDetail(selectedVulnId);
        setDetail(refreshed);
      }
    } catch (err: unknown) {
      setErrorMessage(err instanceof Error ? err.message : 'Threat intelligence sync failed.');
    } finally {
      setIsSyncingFeeds(false);
    }
  };

  const renderWeightsPanel = () => (
    <section
      aria-label="Tenant risk scoring weights and SLA thresholds"
      className="rounded-lg border border-slate-200 bg-white p-5"
    >
      <div className="flex flex-wrap items-start justify-between gap-4 border-b border-slate-200 pb-4">
        <div>
          <h2 className="text-base font-semibold text-slate-900">
            Risk Scoring Weights &amp; Remediation SLA Policy
          </h2>
          <p className="mt-1 text-xs text-slate-600">
            Weights are normalized proportionally so all six factors sum to a transparent 0–100
            risk score. Updating weights immediately recomputes every finding&apos;s score and SLA
            deadline for this tenant.
          </p>
        </div>
        <button
          type="button"
          onClick={() => setShowWeightsPanel(false)}
          className="rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
        >
          Close
        </button>
      </div>

      <div className="mt-4 grid grid-cols-1 gap-6 lg:grid-cols-12">
        <div className="lg:col-span-7 space-y-3">
          <div className="flex items-center justify-between text-xs text-slate-600">
            <span className="font-semibold uppercase tracking-wide text-slate-700">
              Factor Weights
            </span>
            <span className="font-mono tabular-nums">
              Total raw weight: {draftWeightTotal.toFixed(0)} (normalized to 100%)
            </span>
          </div>
          {(
            [
              { key: 'cvss_weight', label: 'CVSS Base Score', help: 'Technical severity (0–10)' },
              {
                key: 'epss_weight',
                label: 'EPSS Exploit Probability',
                help: '30-day exploitation likelihood',
              },
              {
                key: 'kev_weight',
                label: 'CISA KEV Exploitation',
                help: 'Known actively exploited in the wild',
              },
              {
                key: 'vendor_score_weight',
                label: 'Vendor Threat Score',
                help: 'Tenable VPR, AWS Inspector, CrowdStrike ExPRT',
              },
              {
                key: 'asset_criticality_weight',
                label: 'Asset Criticality',
                help: 'Business tier 1–5',
              },
              {
                key: 'internet_exposure_weight',
                label: 'Internet Exposure',
                help: 'Directly reachable from public internet',
              },
            ] as const
          ).map((row) => {
            const val = weightDraft[row.key];
            const pct = draftWeightTotal > 0 ? (val / draftWeightTotal) * 100 : 0;
            return (
              <div
                key={row.key}
                className="grid grid-cols-12 items-center gap-3 border-b border-slate-100 pb-2.5 last:border-b-0"
              >
                <div className="col-span-5">
                  <label htmlFor={`weight-${row.key}`} className="block text-xs font-medium text-slate-900">
                    {row.label}
                  </label>
                  <p className="text-[11px] text-slate-500">{row.help}</p>
                </div>
                <div className="col-span-4">
                  <input
                    id={`weight-${row.key}`}
                    type="range"
                    min={0}
                    max={50}
                    step={1}
                    disabled={!isAdmin}
                    value={val}
                    onChange={(e) =>
                      setWeightDraft((prev) => ({
                        ...prev,
                        [row.key]: Number(e.target.value),
                      }))
                    }
                    className="w-full accent-slate-900 disabled:opacity-50"
                  />
                </div>
                <div className="col-span-3 flex items-center justify-end gap-2">
                  <input
                    aria-label={`${row.label} numeric weight`}
                    type="number"
                    min={0}
                    max={100}
                    disabled={!isAdmin}
                    value={val}
                    onChange={(e) =>
                      setWeightDraft((prev) => ({
                        ...prev,
                        [row.key]: Math.max(0, Math.min(100, Number(e.target.value) || 0)),
                      }))
                    }
                    className="w-16 rounded-md border border-slate-300 px-2 py-1 text-right font-mono text-xs tabular-nums text-slate-900 disabled:bg-slate-50"
                  />
                  <span className="w-12 text-right font-mono text-xs tabular-nums text-slate-500">
                    {pct.toFixed(0)}%
                  </span>
                </div>
              </div>
            );
          })}
        </div>

        <div className="lg:col-span-5 space-y-4">
          <div className="text-xs font-semibold uppercase tracking-wide text-slate-700">
            SLA Deadlines (Days from First Seen)
          </div>
          <div className="grid grid-cols-2 gap-3">
            {(
              [
                { key: 'sla_critical_days', label: 'Critical (80–100)' },
                { key: 'sla_high_days', label: 'High (60–79)' },
                { key: 'sla_medium_days', label: 'Medium (40–59)' },
                { key: 'sla_low_days', label: 'Low (0–39)' },
              ] as const
            ).map((sla) => (
              <label key={sla.key} className="block text-xs text-slate-700">
                <span className="font-medium text-slate-900">{sla.label}</span>
                <input
                  type="number"
                  min={1}
                  max={sla.key === 'sla_low_days' ? 730 : 365}
                  disabled={!isAdmin}
                  value={weightDraft[sla.key]}
                  onChange={(e) =>
                    setWeightDraft((prev) => ({
                      ...prev,
                      [sla.key]: Math.max(1, Math.round(Number(e.target.value) || 1)),
                    }))
                  }
                  className="mt-1 w-full rounded-md border border-slate-300 px-2.5 py-1.5 font-mono text-xs tabular-nums text-slate-900 disabled:bg-slate-50"
                />
              </label>
            ))}
          </div>

          <label className="flex items-start gap-2.5 text-xs text-slate-700">
            <input
              type="checkbox"
              disabled={!isAdmin}
              checked={weightDraft.kev_sla_override}
              onChange={(e) =>
                setWeightDraft((prev) => ({ ...prev, kev_sla_override: e.target.checked }))
              }
              className="mt-0.5 h-4 w-4 rounded border-slate-300 accent-slate-900"
            />
            <span>
              Enforce CISA KEV due date override (caps SLA deadline at the CISA remediation date
              when earlier than tier SLA)
            </span>
          </label>

          {livePreviewResult && activeFinding && (
            <div className="rounded-md border border-slate-200 bg-slate-50 p-3 text-xs">
              <div className="font-medium text-slate-900">
                Live Preview on {activeFinding.asset_name}
              </div>
              <div className="mt-1 flex items-baseline gap-3 font-mono tabular-nums">
                <span className="text-slate-600">
                  Current: <strong>{activeFinding.risk_score.toFixed(1)}</strong>
                </span>
                <span aria-hidden="true" className="text-slate-400">
                  -&gt;
                </span>
                <span className={TIER_TEXT_STYLES[livePreviewResult.breakdown.tier] ?? 'text-slate-900'}>
                  Preview: <strong>{livePreviewResult.breakdown.score.toFixed(1)}</strong> (
                  {livePreviewResult.breakdown.tier})
                </span>
              </div>
              <div className="mt-1 text-slate-600">
                Preview SLA due: {formatShortDate(livePreviewResult.sla_due)}
              </div>
            </div>
          )}

          {isAdmin ? (
            <div className="flex flex-wrap items-center gap-2 pt-2">
              <button
                type="button"
                disabled={isSavingWeights}
                onClick={() => void handleSaveWeights()}
                className="inline-flex min-h-9 items-center gap-2 rounded-md bg-slate-900 px-3.5 py-2 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-50"
              >
                {isSavingWeights ? 'Recomputing...' : 'Save Weights & Recompute'}
              </button>
              <button
                type="button"
                disabled={isSavingWeights}
                onClick={handleResetDefaults}
                className="inline-flex min-h-9 items-center rounded-md border border-slate-300 bg-white px-3 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50"
              >
                Reset Defaults
              </button>
            </div>
          ) : (
            <p className="text-xs text-slate-500">
              Read-only view. Only tenant administrators can modify risk scoring weights and SLA
              policies.
            </p>
          )}
        </div>
      </div>
    </section>
  );

  // Vulnerability Detail View
  if (selectedVulnId) {
    const safeReferences = (detail?.references ?? []).filter((url) => isSafeHttpUrl(url));
    const displayBreakdown = activeFinding?.risk_breakdown ?? null;

    return (
      <div className="space-y-6">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <button
            type="button"
            onClick={() => setSelectedVulnId(null)}
            className="inline-flex min-h-9 items-center gap-2 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50"
          >
            <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Back to Vulnerabilities</span>
          </button>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => setShowWeightsPanel((prev) => !prev)}
              className="inline-flex min-h-9 items-center gap-2 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50"
            >
              <SlidersHorizontal className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Scoring Weights</span>
            </button>
          </div>
        </div>

        {statusMessage && (
          <div
            role="status"
            className="flex items-center gap-2 rounded-md border border-emerald-200 bg-emerald-50 px-4 py-2.5 text-xs text-emerald-900"
          >
            <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-700" aria-hidden="true" />
            <span>{statusMessage}</span>
          </div>
        )}

        {errorMessage && (
          <div
            role="alert"
            className="flex items-center gap-2 rounded-md border border-red-200 bg-red-50 px-4 py-2.5 text-xs text-red-900"
          >
            <AlertTriangle className="h-4 w-4 shrink-0 text-red-700" aria-hidden="true" />
            <span>{errorMessage}</span>
          </div>
        )}

        {showWeightsPanel && renderWeightsPanel()}

        {isLoadingDetail || !detail ? (
          <div className="rounded-lg border border-slate-200 bg-white p-8 text-center text-sm text-slate-600">
            Loading vulnerability enrichment and risk score breakdown...
          </div>
        ) : (
          <>
            {/* Vulnerability Header */}
            <header className="rounded-lg border border-slate-200 bg-white p-6">
              <div className="flex flex-wrap items-start justify-between gap-4">
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 font-mono text-xs text-slate-600">
                    <span className="font-semibold text-slate-900">
                      {detail.cve_id ?? detail.external_id}
                    </span>
                    <span aria-hidden="true">·</span>
                    <span>
                      CVSS {detail.cvss_score !== null ? detail.cvss_score.toFixed(1) : 'Unscored'}
                    </span>
                    <span aria-hidden="true">·</span>
                    <span>
                      EPSS {formatEpssPercent(detail.epss_score)}
                      {detail.epss_percentile !== null
                        ? ` (${(detail.epss_percentile * 100).toFixed(1)}th pct)`
                        : ''}
                    </span>
                    {detail.cwe && (
                      <>
                        <span aria-hidden="true">·</span>
                        <span>{detail.cwe}</span>
                      </>
                    )}
                    {detail.is_kev && (
                      <>
                        <span aria-hidden="true">·</span>
                        <span className="font-semibold text-red-700">
                          CISA KEV{detail.kev_due_date ? ` due ${detail.kev_due_date}` : ''}
                        </span>
                      </>
                    )}
                  </div>
                  <h1 className="mt-2 text-xl font-bold tracking-tight text-slate-900">
                    {detail.title}
                  </h1>
                  {detail.cvss_vector && (
                    <p className="mt-1.5 font-mono text-xs text-slate-500 break-all">
                      {detail.cvss_vector}
                    </p>
                  )}
                </div>

                <div className="shrink-0 text-right">
                  <div className="text-xs font-medium uppercase tracking-wide text-slate-500">
                    Peak Risk Score
                  </div>
                  <div
                    className={`mt-0.5 font-mono text-3xl font-bold tabular-nums ${
                      TIER_TEXT_STYLES[detail.max_risk_tier] ?? 'text-slate-900'
                    }`}
                  >
                    {detail.max_risk_score.toFixed(1)}
                    <span className="text-sm font-normal text-slate-400"> / 100</span>
                  </div>
                  <div className="mt-0.5 font-mono text-xs uppercase text-slate-600">
                    {detail.max_risk_tier} priority
                  </div>
                </div>
              </div>
            </header>

            {/* Risk Score Breakdown Section */}
            <section
              aria-label="Composite risk score breakdown"
              className="rounded-lg border border-slate-200 bg-white p-6"
            >
              <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-200 pb-4">
                <div>
                  <h2 className="text-base font-semibold text-slate-900">
                    Risk Score Breakdown
                  </h2>
                  <p className="mt-0.5 text-xs text-slate-600">
                    Deterministic 0–100 composite score combining CVSS, EPSS, CISA KEV, vendor
                    threat ratings, asset business criticality, and internet exposure.
                  </p>
                </div>

                {detail.affected_findings.length > 0 && (
                  <label className="flex items-center gap-2 text-xs text-slate-700">
                    <span className="font-medium">Inspect Asset:</span>
                    <select
                      value={activeFinding?.finding_id ?? ''}
                      onChange={(e) => setSelectedFindingId(e.target.value)}
                      className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-900"
                    >
                      {detail.affected_findings.map((finding) => (
                        <option key={finding.finding_id} value={finding.finding_id}>
                          {finding.asset_name} ({finding.risk_score.toFixed(1)}/100 ·{' '}
                          {finding.asset_environment})
                        </option>
                      ))}
                    </select>
                  </label>
                )}
              </div>

              {activeFinding && displayBreakdown ? (
                <div className="mt-5 space-y-6">
                  {/* Selected Finding Score Summary */}
                  <div className="grid grid-cols-1 gap-4 rounded-md border border-slate-200 bg-slate-50 p-4 sm:grid-cols-4">
                    <div>
                      <div className="text-[11px] font-medium uppercase tracking-wide text-slate-500">
                        Finding Risk Score
                      </div>
                      <div
                        className={`mt-1 font-mono text-2xl font-bold tabular-nums ${
                          TIER_TEXT_STYLES[activeFinding.risk_tier] ?? 'text-slate-900'
                        }`}
                      >
                        {activeFinding.risk_score.toFixed(1)}
                        <span className="text-xs font-normal text-slate-500"> / 100</span>
                      </div>
                      <div className="mt-0.5 font-mono text-xs text-slate-600">
                        Tier: {activeFinding.risk_tier.toUpperCase()}
                      </div>
                    </div>

                    <div>
                      <div className="text-[11px] font-medium uppercase tracking-wide text-slate-500">
                        Remediation SLA Due
                      </div>
                      <div
                        className={`mt-1 font-mono text-sm font-semibold tabular-nums ${
                          activeFinding.sla_overdue ? 'text-red-700' : 'text-slate-900'
                        }`}
                      >
                        {activeFinding.sla_due
                          ? formatShortDate(activeFinding.sla_due)
                          : 'Closed / No SLA'}
                      </div>
                      <div className="mt-0.5 text-xs text-slate-600">
                        {activeFinding.sla_overdue
                          ? 'SLA overdue'
                          : activeFinding.sla_due
                            ? detail.is_kev && detail.scoring_config.kev_sla_override
                              ? 'Capped by CISA KEV deadline'
                              : 'Active remediation window'
                            : `Status: ${activeFinding.status}`}
                      </div>
                    </div>

                    <div>
                      <div className="text-[11px] font-medium uppercase tracking-wide text-slate-500">
                        Asset Context
                      </div>
                      <div className="mt-1 text-sm font-semibold text-slate-900 truncate">
                        {activeFinding.asset_name}
                      </div>
                      <div className="mt-0.5 font-mono text-xs text-slate-600">
                        {activeFinding.asset_environment} · Tier {activeFinding.asset_criticality}/5
                        {' · '}
                        {activeFinding.internet_exposed ? 'Internet-exposed' : 'Internal'}
                      </div>
                    </div>

                    <div>
                      <div className="text-[11px] font-medium uppercase tracking-wide text-slate-500">
                        Scanner Provenance
                      </div>
                      <div className="mt-1 text-xs font-medium text-slate-900">
                        {activeFinding.seen_by_label}
                      </div>
                      {displayBreakdown.vendor_scores.length > 0 ? (
                        <div className="mt-0.5 font-mono text-[11px] text-slate-600">
                          {displayBreakdown.vendor_scores
                            .map((v) => `${v.label}: ${v.raw_value}`)
                            .join(' · ')}
                        </div>
                      ) : (
                        <div className="mt-0.5 text-xs text-slate-500">
                          No vendor threat score reported
                        </div>
                      )}
                    </div>
                  </div>

                  {/* Visual Factor Contribution Bars */}
                  <div className="space-y-3">
                    <div className="flex items-center justify-between text-xs text-slate-600">
                      <span className="font-semibold text-slate-800">
                        Factor-by-Factor Contribution
                      </span>
                      <span className="font-mono tabular-nums">
                        Sum of contributions = {displayBreakdown.score.toFixed(1)} / 100
                      </span>
                    </div>

                    <div className="space-y-3">
                      {displayBreakdown.factors.map((factor) => {
                        const maxPoints = factor.effective_weight_pct;
                        const fillPct =
                          maxPoints > 0
                            ? Math.min(100, Math.max(0, (factor.contribution / maxPoints) * 100))
                            : 0;
                        return (
                          <div key={factor.factor} className="space-y-1">
                            <div className="flex flex-wrap items-baseline justify-between gap-2 text-xs">
                              <div className="flex items-baseline gap-2">
                                <span className="font-medium text-slate-900">{factor.label}</span>
                                <span className="font-mono text-[11px] text-slate-600">
                                  {factor.raw_value}
                                </span>
                              </div>
                              <div className="font-mono text-xs tabular-nums text-slate-900">
                                <strong>+{factor.contribution.toFixed(1)}</strong>
                                <span className="text-slate-500">
                                  {' '}
                                  / {factor.effective_weight_pct.toFixed(1)} pts
                                </span>
                              </div>
                            </div>
                            <div className="h-2 w-full overflow-hidden rounded-sm bg-slate-100">
                              <div
                                className={`h-full transition-all ${
                                  FACTOR_BAR_STYLES[factor.factor] ?? 'bg-slate-800'
                                }`}
                                style={{ width: `${fillPct}%` }}
                              />
                            </div>
                          </div>
                        );
                      })}
                    </div>
                  </div>

                  {/* Detailed Breakdown Table */}
                  <div className="overflow-x-auto rounded-md border border-slate-200">
                    <table className="min-w-full divide-y divide-slate-200 text-left text-xs">
                      <thead className="bg-slate-50 text-[11px] font-semibold uppercase tracking-wide text-slate-600">
                        <tr>
                          <th className="px-3.5 py-2.5">Factor</th>
                          <th className="px-3.5 py-2.5">Observed Value</th>
                          <th className="px-3.5 py-2.5 text-right">Normalized</th>
                          <th className="px-3.5 py-2.5 text-right">Weight</th>
                          <th className="px-3.5 py-2.5 text-right">Contribution</th>
                          <th className="px-3.5 py-2.5">Explanation</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-200 bg-white">
                        {displayBreakdown.factors.map((factor) => (
                          <tr key={factor.factor}>
                            <td className="px-3.5 py-2.5 font-medium text-slate-900 whitespace-nowrap">
                              {factor.label}
                            </td>
                            <td className="px-3.5 py-2.5 font-mono text-slate-700 whitespace-nowrap">
                              {factor.raw_value}
                            </td>
                            <td className="px-3.5 py-2.5 text-right font-mono tabular-nums text-slate-700 whitespace-nowrap">
                              {factor.normalized_score.toFixed(0)}/100
                            </td>
                            <td className="px-3.5 py-2.5 text-right font-mono tabular-nums text-slate-700 whitespace-nowrap">
                              {factor.effective_weight_pct.toFixed(1)}%
                            </td>
                            <td className="px-3.5 py-2.5 text-right font-mono font-semibold tabular-nums text-slate-900 whitespace-nowrap">
                              +{factor.contribution.toFixed(2)}
                            </td>
                            <td className="px-3.5 py-2.5 text-slate-600">{factor.explanation}</td>
                          </tr>
                        ))}
                      </tbody>
                      <tfoot className="bg-slate-50 font-semibold text-slate-900">
                        <tr>
                          <td className="px-3.5 py-2.5" colSpan={3}>
                            Composite Risk Score
                          </td>
                          <td className="px-3.5 py-2.5 text-right font-mono tabular-nums">100.0%</td>
                          <td className="px-3.5 py-2.5 text-right font-mono tabular-nums">
                            {displayBreakdown.score.toFixed(1)} / 100
                          </td>
                          <td className="px-3.5 py-2.5 font-normal text-slate-600">
                            Priority tier: {displayBreakdown.tier.toUpperCase()}
                          </td>
                        </tr>
                      </tfoot>
                    </table>
                  </div>
                </div>
              ) : (
                <p className="mt-4 text-xs text-slate-600">
                  No affected assets within your group scope are linked to this vulnerability yet.
                </p>
              )}
            </section>

            {/* Technical Intelligence & References */}
            <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
              <section className="rounded-lg border border-slate-200 bg-white p-6 lg:col-span-7 space-y-4">
                <h2 className="text-base font-semibold text-slate-900">
                  Enriched Advisory &amp; Remediation
                </h2>
                <div>
                  <h3 className="text-xs font-semibold uppercase tracking-wide text-slate-500">
                    Description
                  </h3>
                  <p className="mt-1.5 text-sm leading-relaxed text-slate-700">
                    {detail.description || 'No NVD description enriched yet.'}
                  </p>
                </div>
                <div className="border-t border-slate-100 pt-4">
                  <h3 className="text-xs font-semibold uppercase tracking-wide text-slate-500">
                    Remediation Guidance
                  </h3>
                  <p className="mt-1.5 text-sm leading-relaxed text-slate-700">
                    {detail.remediation || 'Apply vendor security updates and verify via rescan.'}
                  </p>
                </div>
              </section>

              <section className="rounded-lg border border-slate-200 bg-white p-6 lg:col-span-5 space-y-4">
                <h2 className="text-base font-semibold text-slate-900">
                  Threat Intelligence Metadata
                </h2>
                <dl className="divide-y divide-slate-100 text-xs">
                  <div className="flex justify-between gap-4 py-2">
                    <dt className="text-slate-500">NVD Published</dt>
                    <dd className="font-mono text-slate-900">
                      {formatShortDate(detail.nvd_published_at)}
                    </dd>
                  </div>
                  <div className="flex justify-between gap-4 py-2">
                    <dt className="text-slate-500">NVD Last Modified</dt>
                    <dd className="font-mono text-slate-900">
                      {formatShortDate(detail.nvd_last_modified_at)}
                    </dd>
                  </div>
                  <div className="flex justify-between gap-4 py-2">
                    <dt className="text-slate-500">CISA KEV Status</dt>
                    <dd className="font-mono text-slate-900">
                      {detail.is_kev
                        ? `Active (added ${detail.kev_date_added ?? '—'})`
                        : 'Not listed'}
                    </dd>
                  </div>
                  {detail.is_kev && (
                    <div className="flex justify-between gap-4 py-2">
                      <dt className="text-slate-500">Known Ransomware Use</dt>
                      <dd className="font-mono text-slate-900">
                        {detail.kev_ransomware_use ?? 'Unknown'}
                      </dd>
                    </div>
                  )}
                  <div className="flex justify-between gap-4 py-2">
                    <dt className="text-slate-500">Last Enriched</dt>
                    <dd className="font-mono text-slate-900">
                      {formatDateTime(detail.enriched_at)}
                    </dd>
                  </div>
                </dl>

                {safeReferences.length > 0 && (
                  <div className="border-t border-slate-100 pt-3">
                    <h3 className="text-xs font-semibold uppercase tracking-wide text-slate-500">
                      Verified References
                    </h3>
                    <ul className="mt-2 space-y-1.5">
                      {safeReferences.map((url) => (
                        <li key={url}>
                          <a
                            href={url}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="inline-flex items-center gap-1.5 text-xs text-slate-700 underline decoration-slate-300 underline-offset-2 hover:text-slate-950 break-all"
                          >
                            <ExternalLink className="h-3 w-3 shrink-0" aria-hidden="true" />
                            <span>{url}</span>
                          </a>
                        </li>
                      ))}
                    </ul>
                  </div>
                )}
              </section>
            </div>

            {/* Affected Assets Table */}
            <section className="rounded-lg border border-slate-200 bg-white">
              <div className="border-b border-slate-200 px-6 py-4">
                <h2 className="text-base font-semibold text-slate-900">
                  Affected Assets ({detail.affected_findings.length})
                </h2>
                <p className="mt-0.5 text-xs text-slate-600">
                  Select any asset row to inspect its specific risk score breakdown above.
                </p>
              </div>
              <div className="overflow-x-auto">
                <table className="min-w-full divide-y divide-slate-200 text-left text-xs">
                  <thead className="bg-slate-50 text-[11px] font-semibold uppercase tracking-wide text-slate-600">
                    <tr>
                      <th className="px-4 py-3">Asset</th>
                      <th className="px-4 py-3">Criticality &amp; Exposure</th>
                      <th className="px-4 py-3">Status</th>
                      <th className="px-4 py-3">Seen By</th>
                      <th className="px-4 py-3 text-right">Risk Score</th>
                      <th className="px-4 py-3">SLA Due</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200 bg-white">
                    {detail.affected_findings.map((finding) => {
                      const isSelected = finding.finding_id === activeFinding?.finding_id;
                      return (
                        <tr
                          key={finding.finding_id}
                          onClick={() => setSelectedFindingId(finding.finding_id)}
                          className={`cursor-pointer transition-colors ${
                            isSelected ? 'bg-slate-100' : 'hover:bg-slate-50'
                          }`}
                        >
                          <td className="px-4 py-3">
                            <div className="font-medium text-slate-900">{finding.asset_name}</div>
                            <div className="font-mono text-[11px] text-slate-500">
                              {finding.asset_environment}
                            </div>
                          </td>
                          <td className="px-4 py-3 font-mono text-slate-700 whitespace-nowrap">
                            Tier {finding.asset_criticality}/5 ·{' '}
                            {finding.internet_exposed ? 'Internet-exposed' : 'Internal'}
                          </td>
                          <td className="px-4 py-3 font-mono text-slate-800 whitespace-nowrap">
                            {finding.status}
                          </td>
                          <td className="px-4 py-3 text-slate-700">
                            <div>{finding.seen_by_label}</div>
                            {finding.has_source_conflict && finding.conflict_summary && (
                              <div className="mt-0.5 text-[11px] text-amber-800">
                                {finding.conflict_summary}
                              </div>
                            )}
                          </td>
                          <td className="px-4 py-3 text-right font-mono font-semibold tabular-nums whitespace-nowrap">
                            <span
                              className={TIER_TEXT_STYLES[finding.risk_tier] ?? 'text-slate-900'}
                            >
                              {finding.risk_score.toFixed(1)}
                            </span>
                            <span className="text-slate-400"> / 100</span>
                          </td>
                          <td className="px-4 py-3 font-mono tabular-nums whitespace-nowrap">
                            <span
                              className={
                                finding.sla_overdue
                                  ? 'font-semibold text-red-700'
                                  : 'text-slate-700'
                              }
                            >
                              {finding.sla_due ? formatShortDate(finding.sla_due) : '—'}
                            </span>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </section>
          </>
        )}
      </div>
    );
  }

  // Vulnerability Catalog View
  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900">
            Vulnerabilities &amp; Risk Scoring
          </h1>
          <p className="mt-1 text-sm text-slate-600">
            Enriched with NVD CVE 2.0, CISA KEV, and FIRST EPSS intelligence. Select any
            vulnerability to inspect its 0–100 risk score breakdown and SLA deadlines.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => setShowWeightsPanel((prev) => !prev)}
            className="inline-flex min-h-10 items-center gap-2 rounded-md border border-slate-300 bg-white px-3.5 py-2 text-xs font-medium text-slate-800 hover:bg-slate-50"
          >
            <SlidersHorizontal className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Scoring Weights &amp; SLA</span>
          </button>

          {isAdmin && (
            <button
              type="button"
              disabled={isSyncingFeeds}
              onClick={() => void handleTriggerSync()}
              className="inline-flex min-h-10 items-center gap-2 rounded-md bg-slate-900 px-3.5 py-2 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-50"
            >
              <RefreshCw
                className={`h-3.5 w-3.5 ${isSyncingFeeds ? 'animate-spin' : ''}`}
                aria-hidden="true"
              />
              <span>{isSyncingFeeds ? 'Syncing Feeds...' : 'Sync Threat Feeds'}</span>
            </button>
          )}
        </div>
      </div>

      {statusMessage && (
        <div
          role="status"
          className="flex items-center gap-2 rounded-md border border-emerald-200 bg-emerald-50 px-4 py-2.5 text-xs text-emerald-900"
        >
          <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-700" aria-hidden="true" />
          <span>{statusMessage}</span>
        </div>
      )}

      {errorMessage && (
        <div
          role="alert"
          className="flex items-center gap-2 rounded-md border border-red-200 bg-red-50 px-4 py-2.5 text-xs text-red-900"
        >
          <AlertTriangle className="h-4 w-4 shrink-0 text-red-700" aria-hidden="true" />
          <span>{errorMessage}</span>
        </div>
      )}

      {showWeightsPanel && renderWeightsPanel()}

      {/* KPI Strip */}
      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        <div className="rounded-lg border border-slate-200 bg-white p-4">
          <div className="text-xs font-medium text-slate-500">Tracked Vulnerabilities</div>
          <div className="mt-1 font-mono text-2xl font-bold tabular-nums text-slate-900">
            {summaryMetrics.total}
          </div>
        </div>
        <div className="rounded-lg border border-slate-200 bg-white p-4">
          <div className="text-xs font-medium text-slate-500">CISA KEV Active</div>
          <div className="mt-1 font-mono text-2xl font-bold tabular-nums text-red-700">
            {summaryMetrics.kevCount}
          </div>
        </div>
        <div className="rounded-lg border border-slate-200 bg-white p-4">
          <div className="text-xs font-medium text-slate-500">Critical Risk (80–100)</div>
          <div className="mt-1 font-mono text-2xl font-bold tabular-nums text-slate-900">
            {summaryMetrics.criticalRiskCount}
          </div>
        </div>
        <div className="rounded-lg border border-slate-200 bg-white p-4">
          <div className="text-xs font-medium text-slate-500">High EPSS (≥ 50%)</div>
          <div className="mt-1 font-mono text-2xl font-bold tabular-nums text-slate-900">
            {summaryMetrics.highEpssCount}
          </div>
        </div>
      </div>

      {/* Threat Intelligence Feed Sync State */}
      {enrichmentStatuses.length > 0 && (
        <section
          aria-label="Threat intelligence enrichment feeds"
          className="grid grid-cols-1 gap-3 md:grid-cols-3"
        >
          {enrichmentStatuses.map((feed) => (
            <div
              key={feed.feed_name}
              className="rounded-lg border border-slate-200 bg-white px-4 py-3 text-xs"
            >
              <div className="flex items-center justify-between gap-2">
                <span className="font-semibold text-slate-900">
                  {FEED_LABELS[feed.feed_name] ?? feed.feed_name}
                </span>
                <span className="font-mono text-[11px] uppercase text-slate-600">
                  {feed.status}
                </span>
              </div>
              <div className="mt-1 font-mono text-[11px] text-slate-500">
                Last sync: {formatDateTime(feed.last_success_at ?? feed.last_sync_at)}
              </div>
              <div className="mt-0.5 font-mono text-[11px] text-slate-600 tabular-nums">
                {feed.items_synced.toLocaleString()} items · {feed.findings_recomputed} findings
                scored
              </div>
              {feed.last_error && (
                <div className="mt-1 text-[11px] text-red-700 truncate" title={feed.last_error}>
                  {feed.last_error}
                </div>
              )}
            </div>
          ))}
        </section>
      )}

      {/* Search & Segmented Filters */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="relative min-w-[240px] flex-1 max-w-md">
          <Search
            className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400"
            aria-hidden="true"
          />
          <input
            type="search"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Search CVE ID, title, or CWE..."
            aria-label="Search vulnerabilities"
            className="w-full rounded-md border border-slate-300 bg-white py-2 pl-9 pr-3 text-xs text-slate-900 placeholder:text-slate-400 focus:border-slate-900 focus:outline-none"
          />
        </div>

        <div className="inline-flex rounded-md border border-slate-300 bg-white p-0.5 text-xs">
          {(
            [
              { id: 'all', label: 'All' },
              { id: 'kev', label: 'CISA KEV' },
              { id: 'high_epss', label: 'High EPSS ≥ 50%' },
            ] as const
          ).map((tab) => (
            <button
              key={tab.id}
              type="button"
              onClick={() => setFilter(tab.id)}
              className={`rounded px-3 py-1.5 font-medium transition-colors ${
                filter === tab.id
                  ? 'bg-slate-900 text-white'
                  : 'text-slate-700 hover:bg-slate-100'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>
      </div>

      {/* Catalog Table */}
      <div className="overflow-hidden rounded-lg border border-slate-200 bg-white">
        {filteredCatalog.length === 0 ? (
          <div className="p-8 text-center text-sm text-slate-600">
            <ShieldAlert className="mx-auto h-6 w-6 text-slate-400" aria-hidden="true" />
            <p className="mt-2 font-medium text-slate-900">No matching vulnerabilities</p>
            <p className="mt-1 text-xs text-slate-500">
              Adjust your search or filter, or run a connector sync to populate enriched findings.
            </p>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="min-w-full divide-y divide-slate-200 text-left text-xs">
              <thead className="bg-slate-50 text-[11px] font-semibold uppercase tracking-wide text-slate-600">
                <tr>
                  <th className="px-4 py-3">Vulnerability</th>
                  <th className="px-4 py-3 text-right">CVSS</th>
                  <th className="px-4 py-3 text-right">EPSS</th>
                  <th className="px-4 py-3">CISA KEV</th>
                  <th className="px-4 py-3">Peak Risk Score</th>
                  <th className="px-4 py-3">Earliest SLA</th>
                  <th className="px-4 py-3 text-right">Assets</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 bg-white">
                {filteredCatalog.map((item) => (
                  <tr
                    key={item.id}
                    onClick={() => setSelectedVulnId(item.id)}
                    className="cursor-pointer transition-colors hover:bg-slate-50"
                  >
                    <td className="px-4 py-3">
                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          setSelectedVulnId(item.id);
                        }}
                        className="text-left"
                      >
                        <div className="font-mono font-semibold text-slate-900 hover:underline">
                          {item.cve_id ?? item.external_id}
                        </div>
                        <div className="mt-0.5 text-slate-700 line-clamp-1">{item.title}</div>
                        {item.cwe && (
                          <div className="mt-0.5 font-mono text-[11px] text-slate-500">
                            {item.cwe}
                          </div>
                        )}
                      </button>
                    </td>
                    <td className="px-4 py-3 text-right font-mono tabular-nums text-slate-800 whitespace-nowrap">
                      {item.cvss_score !== null ? item.cvss_score.toFixed(1) : '—'}
                    </td>
                    <td className="px-4 py-3 text-right font-mono tabular-nums text-slate-800 whitespace-nowrap">
                      {formatEpssPercent(item.epss_score)}
                    </td>
                    <td className="px-4 py-3 font-mono whitespace-nowrap">
                      {item.is_kev ? (
                        <span className="font-semibold text-red-700">
                          KEV{item.kev_due_date ? ` · ${item.kev_due_date}` : ''}
                        </span>
                      ) : (
                        <span className="text-slate-400">—</span>
                      )}
                    </td>
                    <td className="px-4 py-3 whitespace-nowrap">
                      <div className="flex items-center gap-2.5">
                        <span
                          className={`w-10 font-mono font-bold tabular-nums ${
                            TIER_TEXT_STYLES[item.max_risk_tier] ?? 'text-slate-900'
                          }`}
                        >
                          {item.max_risk_score.toFixed(1)}
                        </span>
                        <div className="h-1.5 w-20 overflow-hidden rounded-sm bg-slate-100">
                          <div
                            className={`h-full ${
                              TIER_BAR_STYLES[item.max_risk_tier] ?? 'bg-slate-600'
                            }`}
                            style={{ width: `${Math.min(100, Math.max(0, item.max_risk_score))}%` }}
                          />
                        </div>
                      </div>
                    </td>
                    <td className="px-4 py-3 font-mono tabular-nums text-slate-700 whitespace-nowrap">
                      {formatShortDate(item.earliest_sla_due)}
                    </td>
                    <td className="px-4 py-3 text-right font-mono tabular-nums text-slate-700 whitespace-nowrap">
                      {item.open_findings_count} / {item.affected_findings_count}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
