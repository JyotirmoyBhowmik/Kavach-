import { useEffect, useState } from 'react';
import { useAuth } from '../context/AuthContext';
import { extractApiErrorMessage } from '../lib/kavachDomain';
import { DEFAULT_RATING_CONFIG, validateRatingConfig } from '../lib/ratingDomain';
import type { RatingConfig, TenantRatingConfigResponse } from '../types/api';

interface RatingConfigPanelProps {
  onClose: () => void;
  onSaved?: () => void;
}

const WEIGHT_FIELDS: Array<{
  key: keyof RatingConfig;
  label: string;
  min: number;
  max: number;
  step: number;
}> = [
  { key: 'risk_score_weight', label: 'Risk Score Multiplier', min: 0, max: 5, step: 0.1 },
  { key: 'kev_extra_weight', label: 'KEV Extra Penalty Weight', min: 0, max: 60, step: 1 },
  { key: 'exposure_extra_weight', label: 'Internet-Exposure Weight', min: 0, max: 40, step: 1 },
];

const CAP_FIELDS: Array<{ key: keyof RatingConfig; label: string; max: number }> = [
  { key: 'low_diminishing_cap', label: 'Low Findings Cap', max: 40 },
  { key: 'medium_diminishing_cap', label: 'Medium Findings Cap', max: 60 },
  { key: 'high_diminishing_cap', label: 'High Findings Cap', max: 80 },
  { key: 'critical_diminishing_cap', label: 'Critical Findings Cap', max: 100 },
];

const GRADE_FIELDS: Array<{ key: keyof RatingConfig; label: string; max: number }> = [
  { key: 'grade_a_min', label: 'Grade A minimum', max: 100 },
  { key: 'grade_b_min', label: 'Grade B minimum', max: 99 },
  { key: 'grade_c_min', label: 'Grade C minimum', max: 98 },
  { key: 'grade_d_min', label: 'Grade D minimum', max: 97 },
];

export function RatingConfigPanel({ onClose, onSaved }: RatingConfigPanelProps) {
  const { user, authMode, apiClient } = useAuth();
  const isAdmin = user?.role === 'admin';
  const isLiveMode = authMode === 'live';

  const [draft, setDraft] = useState<RatingConfig>({ ...DEFAULT_RATING_CONFIG });
  const [saving, setSaving] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!isLiveMode) return;
    let active = true;
    void apiClient
      .requestJson<TenantRatingConfigResponse>('/api/v1/ratings/config')
      .then((res) => {
        if (!active) return;
        setDraft({
          risk_score_weight: res.risk_score_weight,
          kev_extra_weight: res.kev_extra_weight,
          exposure_extra_weight: res.exposure_extra_weight,
          low_diminishing_cap: res.low_diminishing_cap,
          medium_diminishing_cap: res.medium_diminishing_cap,
          high_diminishing_cap: res.high_diminishing_cap,
          critical_diminishing_cap: res.critical_diminishing_cap,
          grade_a_min: res.grade_a_min,
          grade_b_min: res.grade_b_min,
          grade_c_min: res.grade_c_min,
          grade_d_min: res.grade_d_min,
        });
      })
      .catch((err: unknown) => {
        if (active) setError(extractApiErrorMessage(err));
      });
    return () => {
      active = false;
    };
  }, [apiClient, isLiveMode]);

  const validationError = validateRatingConfig(draft);

  const handleSave = async () => {
    setError(null);
    setMessage(null);
    if (validationError) {
      setError(validationError);
      return;
    }
    setSaving(true);
    try {
      if (isLiveMode) {
        const res = await apiClient.requestJson<TenantRatingConfigResponse>(
          '/api/v1/ratings/config',
          {
            method: 'PUT',
            json: draft,
          },
        );
        setMessage(
          `Saved rating policy and recomputed ${String(res.recomputed_assets_count)} active asset(s).`,
        );
      } else {
        setMessage('Validated rating policy configuration.');
      }
      onSaved?.();
    } catch (err) {
      setError(extractApiErrorMessage(err));
    } finally {
      setSaving(false);
    }
  };

  return (
    <section
      aria-label="Security rating configuration"
      className="rounded-lg border border-slate-200 bg-white p-5 space-y-4"
    >
      <div className="flex flex-wrap items-start justify-between gap-4 border-b border-slate-200 pb-3">
        <div>
          <h2 className="text-base font-semibold text-slate-900">
            Security Rating Weights &amp; Grade Thresholds
          </h2>
          <p className="mt-1 text-xs text-slate-600">
            Configure penalty weights, diminishing-return tier caps, and A–F grade thresholds.
            Saving immediately recomputes asset, group, domain, and tenant ratings.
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

      {(error || validationError || message) && (
        <div
          role={error || validationError ? 'alert' : 'status'}
          className={`rounded-md border px-3 py-2 text-xs font-medium ${
            error || validationError
              ? 'border-red-200 bg-red-50 text-red-800'
              : 'border-emerald-200 bg-emerald-50 text-emerald-800'
          }`}
        >
          {error ?? validationError ?? message}
        </div>
      )}

      <div className="grid grid-cols-1 gap-6 md:grid-cols-3">
        <div className="space-y-3">
          <h3 className="text-xs font-semibold uppercase tracking-wide text-slate-700">
            Penalty Weights
          </h3>
          {WEIGHT_FIELDS.map((f) => (
            <label key={f.key} className="block text-xs text-slate-700">
              <span className="font-medium text-slate-900">{f.label}</span>
              <input
                type="number"
                min={f.min}
                max={f.max}
                step={f.step}
                disabled={!isAdmin}
                value={draft[f.key]}
                onChange={(e) => {
                  const next = Number(e.target.value);
                  setDraft((prev) => ({ ...prev, [f.key]: Number.isFinite(next) ? next : 0 }));
                }}
                className="mt-1 w-full rounded-md border border-slate-300 px-2.5 py-1.5 font-mono text-xs tabular-nums disabled:bg-slate-50"
              />
            </label>
          ))}
        </div>

        <div className="space-y-3">
          <h3 className="text-xs font-semibold uppercase tracking-wide text-slate-700">
            Diminishing Tier Caps (pts)
          </h3>
          {CAP_FIELDS.map((f) => (
            <label key={f.key} className="block text-xs text-slate-700">
              <span className="font-medium text-slate-900">{f.label}</span>
              <input
                type="number"
                min={1}
                max={f.max}
                step={1}
                disabled={!isAdmin}
                value={draft[f.key]}
                onChange={(e) => {
                  const next = Number(e.target.value);
                  setDraft((prev) => ({ ...prev, [f.key]: Number.isFinite(next) ? next : 1 }));
                }}
                className="mt-1 w-full rounded-md border border-slate-300 px-2.5 py-1.5 font-mono text-xs tabular-nums disabled:bg-slate-50"
              />
            </label>
          ))}
        </div>

        <div className="space-y-3">
          <h3 className="text-xs font-semibold uppercase tracking-wide text-slate-700">
            Grade Thresholds (F below D)
          </h3>
          {GRADE_FIELDS.map((f) => (
            <label key={f.key} className="block text-xs text-slate-700">
              <span className="font-medium text-slate-900">{f.label}</span>
              <input
                type="number"
                min={1}
                max={f.max}
                step={1}
                disabled={!isAdmin}
                value={draft[f.key]}
                onChange={(e) => {
                  const next = Number(e.target.value);
                  setDraft((prev) => ({ ...prev, [f.key]: Number.isFinite(next) ? next : 1 }));
                }}
                className="mt-1 w-full rounded-md border border-slate-300 px-2.5 py-1.5 font-mono text-xs tabular-nums disabled:bg-slate-50"
              />
            </label>
          ))}
        </div>
      </div>

      {isAdmin ? (
        <div className="flex flex-wrap items-center gap-2 pt-2">
          <button
            type="button"
            disabled={saving || Boolean(validationError)}
            onClick={() => void handleSave()}
            className="inline-flex min-h-9 items-center rounded-md bg-slate-900 px-3.5 py-2 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-50"
          >
            {saving ? 'Recomputing…' : 'Save Rating Policy & Recompute'}
          </button>
          <button
            type="button"
            disabled={saving}
            onClick={() => {
              setDraft({ ...DEFAULT_RATING_CONFIG });
              setError(null);
              setMessage(null);
            }}
            className="inline-flex min-h-9 items-center rounded-md border border-slate-300 bg-white px-3 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50"
          >
            Reset Defaults
          </button>
        </div>
      ) : (
        <p className="text-xs text-slate-500">
          Read-only view. Only tenant administrators can modify rating weights and grade thresholds.
        </p>
      )}
    </section>
  );
}
