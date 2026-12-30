import type {
  RatingConfig,
  RatingContribution,
  RatingGrade,
  RatingTrendPoint,
} from '../types/ratings';

export const OPEN_RATING_STATUSES = new Set<string>([
  'open',
  'assigned',
  'in_progress',
  'reopened',
  'possibly_fixed',
]);

export const GRADE_ORDER: readonly RatingGrade[] = ['A', 'B', 'C', 'D', 'F'];

export const DEFAULT_RATING_CONFIG: RatingConfig = {
  risk_score_weight: 1.0,
  kev_extra_weight: 30.0,
  exposure_extra_weight: 15.0,
  low_diminishing_cap: 12.0,
  medium_diminishing_cap: 25.0,
  high_diminishing_cap: 45.0,
  critical_diminishing_cap: 70.0,
  grade_a_min: 90.0,
  grade_b_min: 80.0,
  grade_c_min: 70.0,
  grade_d_min: 60.0,
};

export interface RatingFindingInput {
  risk_score: number;
  status: string;
  is_kev?: boolean;
  internet_exposed?: boolean;
}

export interface ComputedAssetRating {
  score: number;
  grade: RatingGrade;
  open_findings_count: number;
  kev_count: number;
  internet_exposed_count: number;
  total_penalty: number;
  raw_penalty: number;
  contributions: RatingContribution[];
}

export interface ScopeAssetRatingInput {
  score: number;
  grade: RatingGrade;
  criticality?: number;
  open_findings_count?: number;
  kev_count?: number;
  internet_exposed_count?: number;
}

export interface ComputedScopeRating {
  score: number;
  grade: RatingGrade;
  asset_count: number;
  open_findings_count: number;
  kev_count: number;
  internet_exposed_count: number;
  worst_asset_score: number | null;
  grade_distribution: Record<RatingGrade, number>;
}

const GRADE_STYLE_MAP: Record<
  RatingGrade,
  { text: string; bg: string; border: string; bar: string }
> = {
  A: {
    text: 'text-emerald-800',
    bg: 'bg-emerald-50',
    border: 'border-emerald-200',
    bar: 'bg-emerald-600',
  },
  B: {
    text: 'text-teal-800',
    bg: 'bg-teal-50',
    border: 'border-teal-200',
    bar: 'bg-teal-600',
  },
  C: {
    text: 'text-amber-800',
    bg: 'bg-amber-50',
    border: 'border-amber-200',
    bar: 'bg-amber-500',
  },
  D: {
    text: 'text-orange-800',
    bg: 'bg-orange-50',
    border: 'border-orange-200',
    bar: 'bg-orange-500',
  },
  F: {
    text: 'text-red-800',
    bg: 'bg-red-50',
    border: 'border-red-200',
    bar: 'bg-red-600',
  },
};

export function getGradeStyles(grade: string | null | undefined) {
  if (grade === 'A' || grade === 'B' || grade === 'C' || grade === 'D' || grade === 'F') {
    return GRADE_STYLE_MAP[grade];
  }
  return {
    text: 'text-slate-700',
    bg: 'bg-slate-50',
    border: 'border-slate-200',
    bar: 'bg-slate-400',
  };
}

function round1(value: number): number {
  return Math.round(value * 10) / 10;
}

function round2(value: number): number {
  return Math.round(value * 100) / 100;
}

function round3(value: number): number {
  return Math.round(value * 1000) / 1000;
}

function clamp(value: number, min: number, max: number): number {
  return Math.max(min, Math.min(max, value));
}

export function validateRatingConfig(cfg: RatingConfig): string | null {
  const ranges: Array<[string, number, number, number]> = [
    ['risk_score_weight', cfg.risk_score_weight, 0, 5],
    ['kev_extra_weight', cfg.kev_extra_weight, 0, 60],
    ['exposure_extra_weight', cfg.exposure_extra_weight, 0, 40],
    ['low_diminishing_cap', cfg.low_diminishing_cap, 1, 40],
    ['medium_diminishing_cap', cfg.medium_diminishing_cap, 1, 60],
    ['high_diminishing_cap', cfg.high_diminishing_cap, 1, 80],
    ['critical_diminishing_cap', cfg.critical_diminishing_cap, 1, 100],
    ['grade_a_min', cfg.grade_a_min, 1, 100],
    ['grade_b_min', cfg.grade_b_min, 1, 99],
    ['grade_c_min', cfg.grade_c_min, 1, 98],
    ['grade_d_min', cfg.grade_d_min, 1, 97],
  ];
  for (const [name, value, lo, hi] of ranges) {
    if (!Number.isFinite(value)) return `${name} must be a finite number.`;
    if (value < lo || value > hi) return `${name} must be between ${String(lo)} and ${String(hi)}.`;
  }
  if (cfg.risk_score_weight <= 0 && cfg.kev_extra_weight <= 0 && cfg.exposure_extra_weight <= 0) {
    return 'At least one rating weight must be strictly positive.';
  }
  if (
    !(
      cfg.low_diminishing_cap <= cfg.medium_diminishing_cap &&
      cfg.medium_diminishing_cap <= cfg.high_diminishing_cap &&
      cfg.high_diminishing_cap <= cfg.critical_diminishing_cap
    )
  ) {
    return 'Diminishing caps must be non-decreasing: low <= medium <= high <= critical.';
  }
  if (
    !(
      cfg.grade_a_min > cfg.grade_b_min &&
      cfg.grade_b_min > cfg.grade_c_min &&
      cfg.grade_c_min > cfg.grade_d_min &&
      cfg.grade_d_min > 0
    )
  ) {
    return 'Grade thresholds must strictly decrease: A > B > C > D > 0.';
  }
  return null;
}

export function gradeForScore(
  score: number,
  config: RatingConfig = DEFAULT_RATING_CONFIG,
): RatingGrade {
  const clamped = clamp(score, 0, 100);
  if (clamped >= config.grade_a_min) return 'A';
  if (clamped >= config.grade_b_min) return 'B';
  if (clamped >= config.grade_c_min) return 'C';
  if (clamped >= config.grade_d_min) return 'D';
  return 'F';
}

function saturatingPenalty(rawStrength: number, cap: number, scale: number): number {
  if (rawStrength <= 0 || cap <= 0) return 0;
  return cap * (1 - Math.exp(-rawStrength / scale));
}

export function computeAssetRating(
  findings: readonly RatingFindingInput[],
  options?: { config?: RatingConfig; internetExposed?: boolean },
): ComputedAssetRating {
  const cfg = options?.config ?? DEFAULT_RATING_CONFIG;
  const assetExposed = Boolean(options?.internetExposed);
  const openItems = findings.filter((f) => OPEN_RATING_STATUSES.has(f.status.trim().toLowerCase()));

  if (openItems.length === 0) {
    return {
      score: 100,
      grade: gradeForScore(100, cfg),
      open_findings_count: 0,
      kev_count: 0,
      internet_exposed_count: 0,
      total_penalty: 0,
      raw_penalty: 0,
      contributions: [
        {
          component: 'critical_risk',
          label: 'Critical Findings (80–100)',
          finding_count: 0,
          raw_strength: 0,
          cap: cfg.critical_diminishing_cap,
          penalty_points: 0,
          explanation: 'No open critical findings.',
        },
        {
          component: 'high_risk',
          label: 'High Findings (60–79)',
          finding_count: 0,
          raw_strength: 0,
          cap: cfg.high_diminishing_cap,
          penalty_points: 0,
          explanation: 'No open high findings.',
        },
        {
          component: 'medium_risk',
          label: 'Medium Findings (40–59)',
          finding_count: 0,
          raw_strength: 0,
          cap: cfg.medium_diminishing_cap,
          penalty_points: 0,
          explanation: 'No open medium findings.',
        },
        {
          component: 'low_risk',
          label: 'Low Findings (0–39)',
          finding_count: 0,
          raw_strength: 0,
          cap: cfg.low_diminishing_cap,
          penalty_points: 0,
          explanation: 'No open low findings.',
        },
        {
          component: 'kev_surcharge',
          label: 'Known-Exploited (KEV)',
          finding_count: 0,
          raw_strength: 0,
          cap: cfg.kev_extra_weight,
          penalty_points: 0,
          explanation: 'No open CISA KEV findings.',
        },
        {
          component: 'exposure_surcharge',
          label: 'Internet-Exposed Risk',
          finding_count: 0,
          raw_strength: 0,
          cap: cfg.exposure_extra_weight,
          penalty_points: 0,
          explanation: 'No internet-exposed open findings.',
        },
      ],
    };
  }

  const buckets: Record<'critical' | 'high' | 'medium' | 'low', number[]> = {
    critical: [],
    high: [],
    medium: [],
    low: [],
  };
  let kevCount = 0;
  let kevStrength = 0;
  let expCount = 0;
  let expStrength = 0;

  for (const item of openItems) {
    const risk = clamp(Number(item.risk_score) || 0, 0, 100);
    const ratio = risk / 100;
    if (risk >= 80) buckets.critical.push(ratio);
    else if (risk >= 60) buckets.high.push(ratio);
    else if (risk >= 40) buckets.medium.push(ratio);
    else buckets.low.push(ratio);

    if (item.is_kev) {
      kevCount += 1;
      kevStrength += 0.6 + 0.4 * ratio;
    }
    if (item.internet_exposed || assetExposed) {
      expCount += 1;
      expStrength += ratio * ratio;
    }
  }

  const tierSpecs: Array<{
    key: 'critical' | 'high' | 'medium' | 'low';
    component: string;
    label: string;
    cap: number;
    scale: number;
  }> = [
    {
      key: 'critical',
      component: 'critical_risk',
      label: 'Critical Findings (80–100)',
      cap: cfg.critical_diminishing_cap,
      scale: 1.1,
    },
    {
      key: 'high',
      component: 'high_risk',
      label: 'High Findings (60–79)',
      cap: cfg.high_diminishing_cap,
      scale: 2.2,
    },
    {
      key: 'medium',
      component: 'medium_risk',
      label: 'Medium Findings (40–59)',
      cap: cfg.medium_diminishing_cap,
      scale: 4.0,
    },
    {
      key: 'low',
      component: 'low_risk',
      label: 'Low Findings (0–39)',
      cap: cfg.low_diminishing_cap,
      scale: 10.0,
    },
  ];

  const contributions: RatingContribution[] = [];
  let rawPenalty = 0;

  for (const spec of tierSpecs) {
    const vals = buckets[spec.key];
    const rawSum = vals.reduce((acc, v) => acc + v, 0);
    const scaledCap = round2(spec.cap * cfg.risk_score_weight);
    const pen = round2(saturatingPenalty(rawSum, spec.cap * cfg.risk_score_weight, spec.scale));
    rawPenalty += pen;
    const explanation =
      vals.length === 0
        ? `No open ${spec.key} findings.`
        : spec.key === 'low'
          ? `${String(vals.length)} open low finding(s); diminishing returns cap total low penalty at ${scaledCap.toFixed(1)} pts so volume cannot outweigh a critical finding.`
          : `${String(vals.length)} open ${spec.key} finding(s) contributing ${pen.toFixed(1)} pts (saturating cap ${scaledCap.toFixed(1)} pts).`;
    contributions.push({
      component: spec.component,
      label: spec.label,
      finding_count: vals.length,
      raw_strength: round3(rawSum),
      cap: scaledCap,
      penalty_points: pen,
      explanation,
    });
  }

  const kevPen = round2(saturatingPenalty(kevStrength, cfg.kev_extra_weight, 1.0));
  rawPenalty += kevPen;
  contributions.push({
    component: 'kev_surcharge',
    label: 'Known-Exploited (KEV)',
    finding_count: kevCount,
    raw_strength: round3(kevStrength),
    cap: round2(cfg.kev_extra_weight),
    penalty_points: kevPen,
    explanation:
      kevCount > 0
        ? `${String(kevCount)} actively exploited CISA KEV finding(s) add ${kevPen.toFixed(1)} pts extra penalty.`
        : 'No open CISA KEV findings.',
  });

  const expPen = round2(saturatingPenalty(expStrength, cfg.exposure_extra_weight, 1.0));
  rawPenalty += expPen;
  contributions.push({
    component: 'exposure_surcharge',
    label: 'Internet-Exposed Risk',
    finding_count: expCount,
    raw_strength: round3(expStrength),
    cap: round2(cfg.exposure_extra_weight),
    penalty_points: expPen,
    explanation:
      expCount > 0
        ? `${String(expCount)} internet-exposed open finding(s) add ${expPen.toFixed(1)} pts extra penalty (severity-weighted).`
        : 'No internet-exposed open findings.',
  });

  const roundedRaw = round2(rawPenalty);
  const totalPenalty = round2(clamp(roundedRaw, 0, 100));
  const score = round1(clamp(100 - totalPenalty, 0, 100));
  return {
    score,
    grade: gradeForScore(score, cfg),
    open_findings_count: openItems.length,
    kev_count: kevCount,
    internet_exposed_count: expCount,
    total_penalty: totalPenalty,
    raw_penalty: roundedRaw,
    contributions,
  };
}

export function computeScopeRating(
  assetRatings: readonly ScopeAssetRatingInput[],
  config: RatingConfig = DEFAULT_RATING_CONFIG,
): ComputedScopeRating {
  const dist: Record<RatingGrade, number> = { A: 0, B: 0, C: 0, D: 0, F: 0 };
  if (assetRatings.length === 0) {
    return {
      score: 100,
      grade: gradeForScore(100, config),
      asset_count: 0,
      open_findings_count: 0,
      kev_count: 0,
      internet_exposed_count: 0,
      worst_asset_score: null,
      grade_distribution: dist,
    };
  }
  let weightedSum = 0;
  let totalWeight = 0;
  let openTotal = 0;
  let kevTotal = 0;
  let expTotal = 0;
  let worst = 100;

  for (const item of assetRatings) {
    const w = clamp(Math.round(item.criticality ?? 3), 1, 5);
    const s = clamp(item.score, 0, 100);
    weightedSum += s * w;
    totalWeight += w;
    openTotal += Math.max(0, item.open_findings_count ?? 0);
    kevTotal += Math.max(0, item.kev_count ?? 0);
    expTotal += Math.max(0, item.internet_exposed_count ?? 0);
    worst = Math.min(worst, s);
    dist[item.grade] += 1;
  }
  const score = totalWeight > 0 ? round1(weightedSum / totalWeight) : 100;
  return {
    score,
    grade: gradeForScore(score, config),
    asset_count: assetRatings.length,
    open_findings_count: openTotal,
    kev_count: kevTotal,
    internet_exposed_count: expTotal,
    worst_asset_score: round1(worst),
    grade_distribution: dist,
  };
}

export function buildRatingTrend90dClient(
  snapshots: readonly RatingTrendPoint[],
  options: {
    now?: Date;
    days?: number;
    fallbackScore?: number;
    fallbackAssetCount?: number;
    fallbackOpenCount?: number;
    fallbackKevCount?: number;
    config?: RatingConfig;
  } = {},
): RatingTrendPoint[] {
  const cfg = options.config ?? DEFAULT_RATING_CONFIG;
  const days = Math.max(1, Math.min(365, Math.round(options.days ?? 90)));
  const now = options.now ?? new Date();
  const todayUtc = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate()));
  const byDate = new Map<string, RatingTrendPoint>(snapshots.map((s) => [s.date, s]));
  const startKey = new Date(todayUtc.getTime() - (days - 1) * 86_400_000)
    .toISOString()
    .slice(0, 10);
  const prior = snapshots
    .filter((s) => s.date < startKey)
    .sort((a, b) => a.date.localeCompare(b.date));
  let lastSeen: RatingTrendPoint | null =
    prior.length > 0 ? (prior[prior.length - 1] ?? null) : null;
  const fallbackScore = round1(clamp(options.fallbackScore ?? 100, 0, 100));
  const fallbackGrade = gradeForScore(fallbackScore, cfg);

  const out: RatingTrendPoint[] = [];
  for (let i = days - 1; i >= 0; i -= 1) {
    const key = new Date(todayUtc.getTime() - i * 86_400_000).toISOString().slice(0, 10);
    const hit = byDate.get(key);
    if (hit) {
      lastSeen = hit;
      out.push(hit);
    } else if (lastSeen) {
      out.push({ ...lastSeen, date: key, observed: false });
    } else {
      out.push({
        date: key,
        score: fallbackScore,
        grade: fallbackGrade,
        asset_count: options.fallbackAssetCount ?? 0,
        open_findings_count: options.fallbackOpenCount ?? 0,
        kev_count: options.fallbackKevCount ?? 0,
        observed: false,
      });
    }
  }
  return out;
}
