import { DEFAULT_RISK_WEIGHTS, DEFAULT_SLA_POLICY } from '../lib/riskScoringDomain';
import type {
  RiskScoreBreakdown,
  TenantRiskScoringConfigUpdate,
  VulnerabilityAffectedFinding,
} from '../types/api';

const TIER_TEXT_STYLES: Record<string, string> = {
  critical: 'text-red-700',
  high: 'text-orange-700',
  medium: 'text-amber-700',
  low: 'text-slate-600',
};

const WEIGHT_FIELDS = [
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
] as const;

const SLA_FIELDS = [
  { key: 'sla_critical_days', label: 'Critical (80–100)' },
  { key: 'sla_high_days', label: 'High (60–79)' },
  { key: 'sla_medium_days', label: 'Medium (40–59)' },
  { key: 'sla_low_days', label: 'Low (0–39)' },
] as const;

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

interface RiskScoringConfigPanelProps {
  isAdmin: boolean;
  weightDraft: TenantRiskScoringConfigUpdate;
  draftWeightTotal: number;
  isSavingWeights: boolean;
  activeFinding: VulnerabilityAffectedFinding | null;
  livePreviewResult: { breakdown: RiskScoreBreakdown; sla_due: string | null } | null;
  onChangeDraft: (
    updater: (prev: TenantRiskScoringConfigUpdate) => TenantRiskScoringConfigUpdate,
  ) => void;
  onSave: () => Promise<void>;
  onClose: () => void;
}

export function RiskScoringConfigPanel({
  isAdmin,
  weightDraft,
  draftWeightTotal,
  isSavingWeights,
  activeFinding,
  livePreviewResult,
  onChangeDraft,
  onSave,
  onClose,
}: RiskScoringConfigPanelProps) {
  const handleResetDefaults = () => {
    onChangeDraft(() => ({
      ...DEFAULT_RISK_WEIGHTS,
      ...DEFAULT_SLA_POLICY,
    }));
  };

  return (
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
            Weights are normalized proportionally so all six factors sum to a transparent 0–100 risk
            score. Updating weights immediately recomputes every finding&apos;s score and SLA
            deadline for this tenant.
          </p>
        </div>
        <button
          type="button"
          onClick={onClose}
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
          {WEIGHT_FIELDS.map((row) => {
            const val = weightDraft[row.key];
            const pct = draftWeightTotal > 0 ? (val / draftWeightTotal) * 100 : 0;
            return (
              <div
                key={row.key}
                className="grid grid-cols-12 items-center gap-3 border-b border-slate-100 pb-2.5 last:border-b-0"
              >
                <div className="col-span-5">
                  <label
                    htmlFor={`weight-${row.key}`}
                    className="block text-xs font-medium text-slate-900"
                  >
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
                    onChange={(e) => {
                      onChangeDraft((prev) => ({
                        ...prev,
                        [row.key]: Number(e.target.value),
                      }));
                    }}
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
                    onChange={(e) => {
                      onChangeDraft((prev) => ({
                        ...prev,
                        [row.key]: Math.max(0, Math.min(100, Number(e.target.value) || 0)),
                      }));
                    }}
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
            {SLA_FIELDS.map((sla) => (
              <label key={sla.key} className="block text-xs text-slate-700">
                <span className="font-medium text-slate-900">{sla.label}</span>
                <input
                  type="number"
                  min={1}
                  max={sla.key === 'sla_low_days' ? 730 : 365}
                  disabled={!isAdmin}
                  value={weightDraft[sla.key]}
                  onChange={(e) => {
                    onChangeDraft((prev) => ({
                      ...prev,
                      [sla.key]: Math.max(1, Math.round(Number(e.target.value) || 1)),
                    }));
                  }}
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
              onChange={(e) => {
                onChangeDraft((prev) => ({ ...prev, kev_sla_override: e.target.checked }));
              }}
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
                <span
                  className={TIER_TEXT_STYLES[livePreviewResult.breakdown.tier] ?? 'text-slate-900'}
                >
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
                onClick={() => void onSave()}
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
}
