import type {
  RiskFactorBreakdown,
  RiskScoreBreakdown,
  TenantRiskScoringConfig,
  TenantRiskScoringConfigUpdate,
  VendorScoreBadge,
} from '../types/api';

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

const CLOSED_SLA_STATUSES = new Set([
  'fixed',
  'verified',
  'false_positive',
  'risk_accepted',
  'accepted_risk',
]);

function roundTo(value: number, decimals: number): number {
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

export function validateRiskScoringConfig(config: TenantRiskScoringConfigUpdate): string | null {
  const weightValues = [
    config.cvss_weight,
    config.epss_weight,
    config.kev_weight,
    config.vendor_score_weight,
    config.asset_criticality_weight,
    config.internet_exposure_weight,
  ];
  if (weightValues.some((w) => !Number.isFinite(w) || w < 0 || w > 100)) {
    return 'Each factor weight must be between 0 and 100.';
  }
  const total = weightValues.reduce((acc, w) => acc + w, 0);
  if (total <= 0) {
    return 'At least one risk scoring weight must be greater than zero.';
  }
  const slaFields = [
    { label: 'Critical SLA', val: config.sla_critical_days, max: 365 },
    { label: 'High SLA', val: config.sla_high_days, max: 365 },
    { label: 'Medium SLA', val: config.sla_medium_days, max: 365 },
    { label: 'Low SLA', val: config.sla_low_days, max: 730 },
  ];
  for (const field of slaFields) {
    if (!Number.isInteger(field.val) || field.val < 1 || field.val > field.max) {
      return `${field.label} must be a whole number between 1 and ${field.max} days.`;
    }
  }
  return null;
}

export function computeRiskScoreClient(
  inputs: ClientRiskScoreInputs,
  weights: RiskScoringWeightsInput = DEFAULT_RISK_WEIGHTS,
): RiskScoreBreakdown {
  const totalWeight =
    weights.cvss_weight +
    weights.epss_weight +
    weights.kev_weight +
    weights.vendor_score_weight +
    weights.asset_criticality_weight +
    weights.internet_exposure_weight;

  const activeWeights = totalWeight > 0 ? weights : DEFAULT_RISK_WEIGHTS;
  const denom =
    activeWeights.cvss_weight +
    activeWeights.epss_weight +
    activeWeights.kev_weight +
    activeWeights.vendor_score_weight +
    activeWeights.asset_criticality_weight +
    activeWeights.internet_exposure_weight;

  // 1. CVSS Base Score
  let cvssNorm = 0;
  let cvssRaw = 'Not scored';
  let cvssAvail = false;
  let cvssExpl =
    'No CVSS base score enriched yet; contributes 0 points until NVD or scanner score arrives.';
  if (inputs.cvss_score !== null && Number.isFinite(inputs.cvss_score)) {
    const clamped = Math.max(0, Math.min(10, inputs.cvss_score));
    cvssNorm = roundTo(clamped * 10, 2);
    cvssRaw = `${clamped.toFixed(1)} / 10.0`;
    cvssAvail = true;
    cvssExpl = `CVSS base score ${clamped.toFixed(1)} scales to ${Math.round(cvssNorm)}/100 technical severity.`;
  }

  // 2. EPSS Exploit Probability
  let epssNorm = 0;
  let epssRaw = 'Not available';
  let epssAvail = false;
  let epssExpl = 'No FIRST EPSS score available for this vulnerability yet.';
  if (inputs.epss_score !== null && Number.isFinite(inputs.epss_score)) {
    const clamped = Math.max(0, Math.min(1, inputs.epss_score));
    epssNorm = roundTo(clamped * 100, 2);
    const pctText =
      inputs.epss_percentile !== null && Number.isFinite(inputs.epss_percentile)
        ? ` (${(inputs.epss_percentile * 100).toFixed(1)}th pct)`
        : '';
    epssRaw = `${(clamped * 100).toFixed(1)}%${pctText}`;
    epssAvail = true;
    epssExpl = `EPSS estimates a ${(clamped * 100).toFixed(1)}% probability of exploitation in the next 30 days${pctText}.`;
  }

  // 3. CISA KEV Active Exploitation Flag
  const kevDueSuffix = inputs.kev_due_date ? ` (due ${inputs.kev_due_date})` : '';
  const kevNorm = inputs.is_kev ? 100 : 0;
  const kevRaw = inputs.is_kev ? `Yes — Active KEV${kevDueSuffix}` : 'Not in CISA KEV';
  const kevExpl = inputs.is_kev
    ? `Listed in CISA Known Exploited Vulnerabilities catalog${kevDueSuffix}; full KEV risk weight applied.`
    : 'Not listed in the CISA KEV catalog.';

  // 4. Vendor Threat Intelligence Scores
  const vendorBadges: VendorScoreBadge[] = [];
  let vendorNorm = 0;
  let vendorRaw = 'None reported';
  let vendorAvail = false;
  let vendorExpl =
    'No vendor-specific threat score (Tenable VPR, Inspector score, or CrowdStrike ExPRT) attached.';
  if (inputs.vendor_scores.length > 0) {
    let bestNorm = 0;
    let bestLabel = '';
    const displayParts: string[] = [];
    for (const item of inputs.vendor_scores) {
      const { normalized, formatted } = normalizeVendorScoreClient(item);
      vendorBadges.push({
        source: item.source,
        label: item.label,
        raw_value: String(item.raw_value),
        normalized_score: normalized,
      });
      displayParts.push(formatted);
      if (normalized >= bestNorm) {
        bestNorm = normalized;
        bestLabel = formatted;
      }
    }
    vendorNorm = roundTo(bestNorm, 2);
    vendorRaw = displayParts.join(' · ');
    vendorAvail = true;
    vendorExpl = `Highest vendor threat rating is ${bestLabel} (${Math.round(vendorNorm)}/100 normalized).`;
  }

  // 5. Asset Business Criticality (1-5 -> 20..100)
  const clampedCrit = Math.max(1, Math.min(5, Math.round(inputs.asset_criticality)));
  const critNorm = clampedCrit * 20;
  const critRaw = `Tier ${clampedCrit} / 5`;
  const critExpl = `Asset business criticality tier ${clampedCrit}/5 maps to ${critNorm}/100 impact.`;

  // 6. Internet Exposure
  const expNorm = inputs.internet_exposed ? 100 : 0;
  const expRaw = inputs.internet_exposed ? 'Internet-exposed' : 'Internal only';
  const expExpl = inputs.internet_exposed
    ? 'Asset is directly reachable from the public internet; full exposure weight applied.'
    : 'Asset is internal-only with no direct internet exposure.';

  const specs: Array<{
    factor: string;
    label: string;
    raw_value: string;
    normalized_score: number;
    weight: number;
    available: boolean;
    explanation: string;
  }> = [
    {
      factor: 'cvss',
      label: 'CVSS Base Score',
      raw_value: cvssRaw,
      normalized_score: cvssNorm,
      weight: activeWeights.cvss_weight,
      available: cvssAvail,
      explanation: cvssExpl,
    },
    {
      factor: 'epss',
      label: 'EPSS Exploit Probability',
      raw_value: epssRaw,
      normalized_score: epssNorm,
      weight: activeWeights.epss_weight,
      available: epssAvail,
      explanation: epssExpl,
    },
    {
      factor: 'kev',
      label: 'CISA KEV Exploitation',
      raw_value: kevRaw,
      normalized_score: kevNorm,
      weight: activeWeights.kev_weight,
      available: true,
      explanation: kevExpl,
    },
    {
      factor: 'vendor_score',
      label: 'Vendor Threat Score',
      raw_value: vendorRaw,
      normalized_score: vendorNorm,
      weight: activeWeights.vendor_score_weight,
      available: vendorAvail,
      explanation: vendorExpl,
    },
    {
      factor: 'asset_criticality',
      label: 'Asset Criticality',
      raw_value: critRaw,
      normalized_score: critNorm,
      weight: activeWeights.asset_criticality_weight,
      available: true,
      explanation: critExpl,
    },
    {
      factor: 'internet_exposure',
      label: 'Internet Exposure',
      raw_value: expRaw,
      normalized_score: expNorm,
      weight: activeWeights.internet_exposure_weight,
      available: true,
      explanation: expExpl,
    },
  ];

  let totalScore = 0;
  const factors: RiskFactorBreakdown[] = specs.map((spec) => {
    const ratio = spec.weight / denom;
    const contribution = roundTo(spec.normalized_score * ratio, 2);
    totalScore += contribution;
    return {
      factor: spec.factor,
      label: spec.label,
      raw_value: spec.raw_value,
      normalized_score: spec.normalized_score,
      weight: roundTo(spec.weight, 2),
      effective_weight_pct: roundTo(ratio * 100, 1),
      contribution,
      available: spec.available,
      explanation: spec.explanation,
    };
  });

  const finalScore = roundTo(Math.max(0, Math.min(100, totalScore)), 1);
  return {
    score: finalScore,
    tier: riskTierForScore(finalScore),
    factors,
    vendor_scores: vendorBadges,
  };
}

export function computeSlaDueClient(input: {
  risk_score: number;
  first_seen_at: string;
  status: string;
  is_kev?: boolean;
  kev_due_date?: string | null;
  policy?: SlaPolicyInput;
}): string | null {
  if (CLOSED_SLA_STATUSES.has((input.status || '').trim().toLowerCase())) {
    return null;
  }
  const policy = input.policy ?? DEFAULT_SLA_POLICY;
  const tier = riskTierForScore(input.risk_score);
  const daysByTier: Record<'critical' | 'high' | 'medium' | 'low', number> = {
    critical: policy.sla_critical_days,
    high: policy.sla_high_days,
    medium: policy.sla_medium_days,
    low: policy.sla_low_days,
  };
  const anchorMs = Date.parse(input.first_seen_at);
  if (!Number.isFinite(anchorMs)) {
    return null;
  }
  let dueMs = anchorMs + daysByTier[tier] * 86_400_000;

  if (input.is_kev && input.kev_due_date && policy.kev_sla_override) {
    const kevMs = Date.parse(`${input.kev_due_date}T23:59:59Z`);
    if (Number.isFinite(kevMs) && kevMs < dueMs) {
      dueMs = kevMs;
    }
  }
  return new Date(dueMs).toISOString();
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
