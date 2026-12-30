import type {
  RiskFactorBreakdown,
  RiskScoreBreakdown,
  TenantRiskScoringConfig,
  TenantRiskScoringConfigUpdate,
  VendorScoreBadge,
} from '../types/api';
import {
  DEFAULT_RISK_WEIGHTS,
  DEFAULT_SLA_POLICY,
  formatEpssPercent,
  isSafeHttpUrl,
  normalizeVendorScoreClient,
  riskTierForScore,
  roundTo,
  createDefaultScoringConfig,
  type ClientRiskScoreInputs,
  type RiskScoringWeightsInput,
  type SlaPolicyInput,
  type VendorScoreRawInput,
} from './riskScoringConfig';

export function toRiskScoringUpdateDraft(
  config: TenantRiskScoringConfig,
): TenantRiskScoringConfigUpdate {
  return {
    cvss_weight: config.cvss_weight,
    epss_weight: config.epss_weight,
    kev_weight: config.kev_weight,
    vendor_score_weight: config.vendor_score_weight,
    asset_criticality_weight: config.asset_criticality_weight,
    internet_exposure_weight: config.internet_exposure_weight,
    sla_critical_days: config.sla_critical_days,
    sla_high_days: config.sla_high_days,
    sla_medium_days: config.sla_medium_days,
    sla_low_days: config.sla_low_days,
    kev_sla_override: config.kev_sla_override,
  };
}

export {
  DEFAULT_RISK_WEIGHTS,
  DEFAULT_SLA_POLICY,
  createDefaultScoringConfig,
  formatEpssPercent,
  isSafeHttpUrl,
  normalizeVendorScoreClient,
  riskTierForScore,
  type ClientRiskScoreInputs,
  type RiskScoringWeightsInput,
  type SlaPolicyInput,
  type VendorScoreRawInput,
};

const CLOSED_SLA_STATUSES = new Set([
  'fixed',
  'verified',
  'false_positive',
  'risk_accepted',
  'accepted_risk',
]);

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
      return `${field.label} must be a whole number between 1 and ${String(field.max)} days.`;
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

  let cvssNorm = 0;
  let cvssRaw = 'CVSS pending';
  let cvssAvail = false;
  let cvssExcluded = true;
  let cvssExpl =
    'CVSS pending — excluded from risk scoring and remaining weights are re-normalized to 100%.';
  if (inputs.cvss_score !== null && Number.isFinite(inputs.cvss_score)) {
    const clamped = Math.max(0, Math.min(10, inputs.cvss_score));
    cvssNorm = roundTo(clamped * 10, 2);
    cvssRaw = `${clamped.toFixed(1)} / 10.0`;
    cvssAvail = true;
    cvssExcluded = false;
    cvssExpl = `CVSS base score ${clamped.toFixed(1)} scales to ${String(Math.round(cvssNorm))}/100 technical severity.`;
  }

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

  const kevDueSuffix = inputs.kev_due_date ? ` (due ${inputs.kev_due_date})` : '';
  const kevNorm = inputs.is_kev ? 100 : 0;
  const kevRaw = inputs.is_kev ? `Yes — Active KEV${kevDueSuffix}` : 'Not in CISA KEV';
  const kevExpl = inputs.is_kev
    ? `Listed in CISA Known Exploited Vulnerabilities catalog${kevDueSuffix}; full KEV risk weight applied.`
    : 'Not listed in the CISA KEV catalog.';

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
    vendorExpl = `Highest vendor threat rating is ${bestLabel} (${String(Math.round(vendorNorm))}/100 normalized).`;
  }

  const clampedCrit = Math.max(1, Math.min(5, Math.round(inputs.asset_criticality)));
  const critNorm = clampedCrit * 20;
  const critRaw = `Tier ${String(clampedCrit)} / 5`;
  const critExpl = `Asset business criticality tier ${String(clampedCrit)}/5 maps to ${String(critNorm)}/100 impact.`;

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
    excluded: boolean;
    explanation: string;
  }> = [
    {
      factor: 'cvss',
      label: 'CVSS Base Score',
      raw_value: cvssRaw,
      normalized_score: cvssNorm,
      weight: activeWeights.cvss_weight,
      available: cvssAvail,
      excluded: cvssExcluded,
      explanation: cvssExpl,
    },
    {
      factor: 'epss',
      label: 'EPSS Exploit Probability',
      raw_value: epssRaw,
      normalized_score: epssNorm,
      weight: activeWeights.epss_weight,
      available: epssAvail,
      excluded: false,
      explanation: epssExpl,
    },
    {
      factor: 'kev',
      label: 'CISA KEV Exploitation',
      raw_value: kevRaw,
      normalized_score: kevNorm,
      weight: activeWeights.kev_weight,
      available: true,
      excluded: false,
      explanation: kevExpl,
    },
    {
      factor: 'vendor_score',
      label: 'Vendor Threat Score',
      raw_value: vendorRaw,
      normalized_score: vendorNorm,
      weight: activeWeights.vendor_score_weight,
      available: vendorAvail,
      excluded: false,
      explanation: vendorExpl,
    },
    {
      factor: 'asset_criticality',
      label: 'Asset Criticality',
      raw_value: critRaw,
      normalized_score: critNorm,
      weight: activeWeights.asset_criticality_weight,
      available: true,
      excluded: false,
      explanation: critExpl,
    },
    {
      factor: 'internet_exposure',
      label: 'Internet Exposure',
      raw_value: expRaw,
      normalized_score: expNorm,
      weight: activeWeights.internet_exposure_weight,
      available: true,
      excluded: false,
      explanation: expExpl,
    },
  ];

  const activeWeightSum =
    specs.reduce((acc, spec) => acc + (spec.excluded ? 0 : spec.weight), 0) || denom;
  let totalScore = 0;
  const factors: RiskFactorBreakdown[] = specs.map((spec) => {
    const ratio = spec.excluded ? 0 : spec.weight / activeWeightSum;
    const contribution = spec.excluded ? 0 : roundTo(spec.normalized_score * ratio, 2);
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
      excluded: spec.excluded,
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
