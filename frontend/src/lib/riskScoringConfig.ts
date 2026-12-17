import type { TenantRiskScoringConfig } from '../types/api';

export interface RiskScoringWeightsInput {
  cvss_weight: number;
  epss_weight: number;
  kev_weight: number;
  vendor_score_weight: number;
  asset_criticality_weight: number;
  internet_exposure_weight: number;
}

export interface SlaPolicyInput {
  sla_critical_days: number;
  sla_high_days: number;
  sla_medium_days: number;
  sla_low_days: number;
  kev_sla_override: boolean;
}

export interface VendorScoreRawInput {
  source: string;
  label: string;
  raw_value: number | string;
}

export interface ClientRiskScoreInputs {
  cvss_score: number | null;
  epss_score: number | null;
  epss_percentile: number | null;
  is_kev: boolean;
  kev_due_date: string | null;
  vendor_scores: VendorScoreRawInput[];
  asset_criticality: number;
  internet_exposed: boolean;
}

export const DEFAULT_RISK_WEIGHTS: RiskScoringWeightsInput = {
  cvss_weight: 25,
  epss_weight: 20,
  kev_weight: 15,
  vendor_score_weight: 15,
  asset_criticality_weight: 15,
  internet_exposure_weight: 10,
};

export const DEFAULT_SLA_POLICY: SlaPolicyInput = {
  sla_critical_days: 7,
  sla_high_days: 14,
  sla_medium_days: 30,
  sla_low_days: 90,
  kev_sla_override: true,
};

const EXPRT_SCORE_MAP: Record<string, number> = {
  CRITICAL: 95,
  HIGH: 75,
  MEDIUM: 50,
  LOW: 25,
  UNKNOWN: 0,
};

export function roundTo(value: number, decimals: number): number {
  const factor = 10 ** decimals;
  return Math.round((value + Number.EPSILON) * factor) / factor;
}

export function riskTierForScore(score: number): 'critical' | 'high' | 'medium' | 'low' {
  if (score >= 80) return 'critical';
  if (score >= 60) return 'high';
  if (score >= 40) return 'medium';
  return 'low';
}

export function isSafeHttpUrl(rawUrl: string): boolean {
  const trimmed = rawUrl.trim();
  if (!trimmed) return false;
  try {
    const parsed = new URL(trimmed);
    return parsed.protocol === 'https:' || parsed.protocol === 'http:';
  } catch {
    return false;
  }
}

export function normalizeVendorScoreClient(item: VendorScoreRawInput): {
  normalized: number;
  formatted: string;
} {
  const raw = item.raw_value;
  let numeric: number;
  if (typeof raw === 'string') {
    const cleaned = raw.trim().toUpperCase();
    const exprtMapped = EXPRT_SCORE_MAP[cleaned];
    if (exprtMapped !== undefined) {
      return {
        normalized: exprtMapped,
        formatted: `${item.label} ${cleaned}`,
      };
    }
    numeric = Number(cleaned);
    if (!Number.isFinite(numeric)) {
      return { normalized: 0, formatted: `${item.label} ${raw}` };
    }
  } else {
    numeric = Number(raw);
  }

  if (!Number.isFinite(numeric) || numeric < 0) {
    numeric = 0;
  }

  if (numeric <= 10) {
    const normalized = Math.min(100, roundTo(numeric * 10, 2));
    return { normalized, formatted: `${item.label} ${numeric.toFixed(1)}/10` };
  }
  const normalized = Math.min(100, roundTo(numeric, 2));
  return { normalized, formatted: `${item.label} ${numeric.toFixed(1)}/100` };
}

export function createDefaultScoringConfig(tenantId: string): TenantRiskScoringConfig {
  return {
    tenant_id: tenantId,
    ...DEFAULT_RISK_WEIGHTS,
    ...DEFAULT_SLA_POLICY,
    is_custom: false,
    updated_at: null,
    recomputed_findings_count: 0,
  };
}

export function formatEpssPercent(score: number | null): string {
  if (score === null || !Number.isFinite(score)) return '—';
  return `${(score * 100).toFixed(1)}%`;
}
