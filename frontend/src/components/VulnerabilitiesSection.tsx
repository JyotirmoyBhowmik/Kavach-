import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  ArrowLeft,
  CheckCircle2,
  Database,
  RefreshCw,
  SlidersHorizontal,
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { extractApiErrorMessage } from '../lib/kavachDomain';
import {
  computeRiskScoreClient,
  computeSlaDueClient,
  toRiskScoringUpdateDraft,
  validateRiskScoringConfig,
} from '../lib/riskScoringDomain';
import type {
  EnrichmentFeed,
  TenantRiskScoringConfigUpdate,
  VulnerabilityAffectedFinding,
  VulnerabilityCatalogItem,
  VulnerabilityDetail,
} from '../types/api';
import { KnowledgeBasePanel } from './KnowledgeBasePanel';
import { RiskScoringConfigPanel } from './RiskScoringConfigPanel';
import { VulnerabilityCatalogTable } from './VulnerabilityCatalogTable';
import { VulnerabilityDetailView } from './VulnerabilityDetailView';

type CatalogFilter = 'all' | 'kev' | 'high_epss';

const FEED_LABELS: Record<EnrichmentFeed, string> = {
  cisa_kev: 'CISA KEV',
  epss: 'FIRST EPSS',
  nvd: 'NVD CVE 2.0',
};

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
  const [isLoadingCatalog, setIsLoadingCatalog] = useState(false);
  const [isLoadingDetail, setIsLoadingDetail] = useState(false);
  const [showWeightsPanel, setShowWeightsPanel] = useState(false);
  const [showKbPanel, setShowKbPanel] = useState(false);
  const [weightDraft, setWeightDraft] = useState<TenantRiskScoringConfigUpdate>(() =>
    toRiskScoringUpdateDraft(riskScoringConfig),
  );
  const [isSavingWeights, setIsSavingWeights] = useState(false);
  const [isSyncingFeeds, setIsSyncingFeeds] = useState(false);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  const loadCatalog = useCallback(async () => {
    setIsLoadingCatalog(true);
    setErrorMessage(null);
    try {
      await refreshVulnerabilities();
    } catch (err) {
      setErrorMessage(extractApiErrorMessage(err));
    } finally {
      setIsLoadingCatalog(false);
    }
  }, [refreshVulnerabilities]);

  useEffect(() => {
    void loadCatalog();
  }, [loadCatalog]);

  useEffect(() => {
    setWeightDraft(toRiskScoringUpdateDraft(riskScoringConfig));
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
        if (!cancelled) setErrorMessage(extractApiErrorMessage(err));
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
      if (filter === 'high_epss' && (item.epss_score === null || item.epss_score < 0.5))
        return false;
      if (!q) return true;
      return (
        item.external_id.toLowerCase().includes(q) ||
        (item.cve_id?.toLowerCase().includes(q) ?? false) ||
        item.title.toLowerCase().includes(q) ||
        (item.cwe?.toLowerCase().includes(q) ?? false)
      );
    });
  }, [filter, searchQuery, vulnerabilities]);

  const summaryMetrics = useMemo(
    () => ({
      total: vulnerabilities.length,
      kevCount: vulnerabilities.filter((v) => v.is_kev).length,
      criticalRiskCount: vulnerabilities.filter((v) => v.max_risk_score >= 80).length,
      highEpssCount: vulnerabilities.filter((v) => (v.epss_score ?? 0) >= 0.5).length,
    }),
    [vulnerabilities],
  );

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
    if (!detail || !activeFinding || !showWeightsPanel || draftWeightTotal <= 0) return null;
    const previewBreakdown = computeRiskScoreClient(
      {
        cvss_score: detail.cvss_score,
        epss_score: detail.epss_score,
        epss_percentile: detail.epss_percentile,
        is_kev: detail.is_kev,
        kev_due_date: detail.kev_due_date,
        vendor_scores: activeFinding.risk_breakdown.vendor_scores.map((v) => ({
          source: v.source,
          label: v.label,
          raw_value: v.raw_value,
        })),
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
        `Saved risk scoring weights and recomputed ${String(updated.recomputed_findings_count)} findings.`,
      );
      if (selectedVulnId) setDetail(await loadVulnerabilityDetail(selectedVulnId));
    } catch (err: unknown) {
      setErrorMessage(extractApiErrorMessage(err));
    } finally {
      setIsSavingWeights(false);
    }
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
        `Synced ${syncedNames}. Recomputed ${String(totalRecomputed)} finding risk scores and SLAs.`,
      );
      if (selectedVulnId) setDetail(await loadVulnerabilityDetail(selectedVulnId));
    } catch (err: unknown) {
      setErrorMessage(extractApiErrorMessage(err));
    } finally {
      setIsSyncingFeeds(false);
    }
  };

  const banners = (
    <>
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
    </>
  );

  if (selectedVulnId) {
    return (
      <div className="space-y-6">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <button
            type="button"
            onClick={() => {
              setSelectedVulnId(null);
            }}
            className="inline-flex min-h-9 items-center gap-2 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50"
          >
            <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Back to Vulnerabilities</span>
          </button>
          <button
            type="button"
            onClick={() => {
              setShowWeightsPanel((prev) => !prev);
            }}
            className="inline-flex min-h-9 items-center gap-2 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50"
          >
            <SlidersHorizontal className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Scoring Weights</span>
          </button>
        </div>
        {banners}
        {showWeightsPanel && (
          <RiskScoringConfigPanel
            isAdmin={isAdmin}
            weightDraft={weightDraft}
            draftWeightTotal={draftWeightTotal}
            isSavingWeights={isSavingWeights}
            activeFinding={activeFinding}
            livePreviewResult={livePreviewResult}
            onChangeDraft={setWeightDraft}
            onSave={handleSaveWeights}
            onClose={() => {
              setShowWeightsPanel(false);
            }}
          />
        )}
        {isLoadingDetail || !detail ? (
          <div className="rounded-lg border border-slate-200 bg-white p-8 text-center text-sm text-slate-600">
            Loading vulnerability enrichment and risk score breakdown...
          </div>
        ) : (
          <VulnerabilityDetailView
            detail={detail}
            activeFinding={activeFinding}
            onSelectFinding={setSelectedFindingId}
          />
        )}
      </div>
    );
  }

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
            disabled={isLoadingCatalog}
            onClick={() => void loadCatalog()}
            className="inline-flex min-h-10 items-center gap-2 rounded-md border border-slate-300 bg-white px-3.5 py-2 text-xs font-medium text-slate-800 hover:bg-slate-50 disabled:opacity-50"
          >
            <RefreshCw
              className={`h-3.5 w-3.5 ${isLoadingCatalog ? 'animate-spin' : ''}`}
              aria-hidden="true"
            />
            <span>Refresh</span>
          </button>
          <button
            type="button"
            onClick={() => {
              setShowKbPanel((prev) => !prev);
            }}
            className="inline-flex min-h-10 items-center gap-2 rounded-md border border-slate-300 bg-white px-3.5 py-2 text-xs font-medium text-slate-800 hover:bg-slate-50"
          >
            <Database className="h-3.5 w-3.5" aria-hidden="true" />
            <span>KB Freshness &amp; Scope</span>
          </button>
          <button
            type="button"
            onClick={() => {
              setShowWeightsPanel((prev) => !prev);
            }}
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
      {banners}
      {showKbPanel && (
        <KnowledgeBasePanel
          isAdmin={isAdmin}
          onClose={() => {
            setShowKbPanel(false);
          }}
        />
      )}
      {showWeightsPanel && (
        <RiskScoringConfigPanel
          isAdmin={isAdmin}
          weightDraft={weightDraft}
          draftWeightTotal={draftWeightTotal}
          isSavingWeights={isSavingWeights}
          activeFinding={activeFinding}
          livePreviewResult={livePreviewResult}
          onChangeDraft={setWeightDraft}
          onSave={handleSaveWeights}
          onClose={() => {
            setShowWeightsPanel(false);
          }}
        />
      )}
      <VulnerabilityCatalogTable
        vulnerabilities={vulnerabilities}
        filteredCatalog={filteredCatalog}
        enrichmentStatuses={enrichmentStatuses}
        summaryMetrics={summaryMetrics}
        searchQuery={searchQuery}
        filter={filter}
        isLoadingCatalog={isLoadingCatalog}
        onSearchChange={setSearchQuery}
        onFilterChange={setFilter}
        onSelectVuln={setSelectedVulnId}
      />
    </div>
  );
}
