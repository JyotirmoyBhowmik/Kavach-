export type RatingGrade = 'A' | 'B' | 'C' | 'D' | 'F';

export type RatingScopeType = 'tenant' | 'domain' | 'group';

export interface RatingConfig {
  risk_score_weight: number;
  kev_extra_weight: number;
  exposure_extra_weight: number;
  low_diminishing_cap: number;
  medium_diminishing_cap: number;
  high_diminishing_cap: number;
  critical_diminishing_cap: number;
  grade_a_min: number;
  grade_b_min: number;
  grade_c_min: number;
  grade_d_min: number;
}

export interface TenantRatingConfigResponse extends RatingConfig {
  tenant_id: string;
  is_custom: boolean;
  updated_at: string | null;
  recomputed_assets_count: number;
}

export interface RatingContribution {
  component: string;
  label: string;
  finding_count: number;
  raw_strength: number;
  cap: number;
  penalty_points: number;
  explanation: string;
}

export interface AssetRatingDetail {
  asset_id: string;
  asset_name: string;
  owner_group_id: string;
  owner_group_name: string;
  domain_id: string | null;
  domain_name: string | null;
  score: number;
  grade: RatingGrade;
  open_findings_count: number;
  kev_count: number;
  internet_exposed_count: number;
  total_penalty: number;
  raw_penalty: number;
  contributions: RatingContribution[];
  computed_at: string;
}

export interface ScopeRatingItem {
  scope_type: RatingScopeType;
  scope_id: string | null;
  scope_name: string;
  score: number;
  grade: RatingGrade;
  asset_count: number;
  open_findings_count: number;
  kev_count: number;
  internet_exposed_count: number;
  worst_asset_score: number | null;
  grade_distribution: Record<RatingGrade, number>;
}

export interface RatingTrendPoint {
  date: string;
  score: number;
  grade: RatingGrade;
  asset_count: number;
  open_findings_count: number;
  kev_count: number;
  observed: boolean;
}

export interface RatingSummaryResponse {
  tenant: ScopeRatingItem;
  domains: ScopeRatingItem[];
  groups: ScopeRatingItem[];
  trend_90d: RatingTrendPoint[];
  generated_at: string;
}
