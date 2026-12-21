import type { FindingStatus, Severity } from './common';

export type EnrichmentFeed = 'nvd' | 'cisa_kev' | 'epss';

export type EnrichmentSyncStatus = 'idle' | 'running' | 'completed' | 'failed';

export type RiskTier = 'critical' | 'high' | 'medium' | 'low';

export interface VendorScoreRawInput {
  source: string;
  label: string;
  raw_value: number | string;
}

export interface RiskFactorBreakdown {
  factor: string;
  label: string;
  raw_value: string;
  normalized_score: number;
  weight: number;
  effective_weight_pct: number;
  contribution: number;
  available: boolean;
  excluded?: boolean;
  explanation: string;
}

export interface CvssMetricBreakdownItem {
  metric: string;
  label: string;
  code: string;
  value: string;
}

export interface VendorScoreBadge {
  source: string;
  label: string;
  raw_value: string;
  normalized_score: number;
}

export interface RiskScoreBreakdown {
  score: number;
  tier: RiskTier | (string & {});
  factors: RiskFactorBreakdown[];
  vendor_scores: VendorScoreBadge[];
}

export interface TenantRiskScoringConfig {
  tenant_id: string;
  cvss_weight: number;
  epss_weight: number;
  kev_weight: number;
  vendor_score_weight: number;
  asset_criticality_weight: number;
  internet_exposure_weight: number;
  sla_critical_days: number;
  sla_high_days: number;
  sla_medium_days: number;
  sla_low_days: number;
  kev_sla_override: boolean;
  is_custom: boolean;
  updated_at: string | null;
  recomputed_findings_count: number;
}

export interface TenantRiskScoringConfigUpdate {
  cvss_weight: number;
  epss_weight: number;
  kev_weight: number;
  vendor_score_weight: number;
  asset_criticality_weight: number;
  internet_exposure_weight: number;
  sla_critical_days: number;
  sla_high_days: number;
  sla_medium_days: number;
  sla_low_days: number;
  kev_sla_override: boolean;
}

export interface VulnerabilityAffectedFinding {
  finding_id: string;
  asset_id: string;
  asset_name: string;
  asset_environment: string;
  asset_criticality: number;
  internet_exposed: boolean;
  owner_group_id: string;
  status: FindingStatus;
  severity: Severity;
  risk_score: number;
  risk_tier: RiskTier | (string & {});
  risk_breakdown: RiskScoreBreakdown;
  sla_due: string | null;
  sla_overdue: boolean;
  seen_sources: string[];
  seen_by_label: string;
  has_source_conflict: boolean;
  conflict_summary: string | null;
  first_seen_at: string;
  last_seen_at: string;
}

export interface VulnerabilityCatalogItem {
  id: string;
  tenant_id: string;
  external_id: string;
  cve_id: string | null;
  title: string;
  severity: Severity;
  cvss_score: number | null;
  cvss_vector: string | null;
  cvss_version?: string | null;
  cvss_source?: string | null;
  cvss_retrieved_at?: string | null;
  cvss_status?: string;
  cvss_display?: string;
  cvss_mismatch?: boolean;
  cvss_calculated_score?: number | null;
  cvss_v4_score?: number | null;
  cvss_v4_vector?: string | null;
  distro_severity?: string | null;
  distro_severity_source?: string | null;
  cwe: string | null;
  epss_score: number | null;
  epss_percentile: number | null;
  is_kev: boolean;
  kev_due_date: string | null;
  affected_findings_count: number;
  open_findings_count: number;
  max_risk_score: number;
  max_risk_tier: RiskTier | (string & {});
  earliest_sla_due: string | null;
  enriched_at: string | null;
  updated_at: string;
}

export interface VulnerabilityDetail {
  id: string;
  tenant_id: string;
  external_id: string;
  cve_id: string | null;
  title: string;
  description: string | null;
  severity: Severity;
  cvss_score: number | null;
  cvss_vector: string | null;
  cvss_version?: string | null;
  cvss_source?: string | null;
  cvss_retrieved_at?: string | null;
  cvss_status?: string;
  cvss_display?: string;
  cvss_mismatch?: boolean;
  cvss_calculated_score?: number | null;
  cvss_v4_score?: number | null;
  cvss_v4_vector?: string | null;
  cvss_breakdown?: CvssMetricBreakdownItem[];
  distro_severity?: string | null;
  distro_severity_source?: string | null;
  cwe: string | null;
  epss_score: number | null;
  epss_percentile: number | null;
  is_kev: boolean;
  kev_due_date: string | null;
  kev_date_added: string | null;
  kev_ransomware_use: string | null;
  nvd_published_at: string | null;
  nvd_last_modified_at: string | null;
  enriched_at: string | null;
  remediation: string | null;
  references: string[];
  max_risk_score: number;
  max_risk_tier: RiskTier | (string & {});
  affected_findings: VulnerabilityAffectedFinding[];
  scoring_config: TenantRiskScoringConfig;
}

export interface EnrichmentFeedState {
  feed_name: EnrichmentFeed;
  status: EnrichmentSyncStatus;
  last_sync_at: string | null;
  last_success_at: string | null;
  items_synced: number;
  findings_recomputed: number;
  consecutive_failures: number;
  next_retry_at: string | null;
  last_error: string | null;
  cursor: Record<string, unknown> | null;
}

export interface EnrichmentSyncStepResult {
  feed_name: EnrichmentFeed;
  status: string;
  skipped_locked: boolean;
  not_modified: boolean;
  cves_enriched: number;
  vulnerabilities_updated: number;
  findings_recomputed: number;
  error_summary: string | null;
  last_sync_at: string | null;
}

export interface DemoVulnerabilityFindingSeed {
  finding_id: string;
  asset_id: string;
  status: FindingStatus;
  severity: Severity;
  seen_sources: string[];
  seen_by_label: string;
  has_source_conflict: boolean;
  conflict_summary: string | null;
  vendor_scores: VendorScoreRawInput[];
  first_seen_at: string;
  last_seen_at: string;
}

export interface DemoVulnerabilitySeed {
  id: string;
  tenant_id: string;
  external_id: string;
  cve_id: string | null;
  title: string;
  description: string;
  severity: Severity;
  cvss_score: number | null;
  cvss_vector: string | null;
  cwe: string | null;
  epss_score: number | null;
  epss_percentile: number | null;
  is_kev: boolean;
  kev_due_date: string | null;
  kev_date_added: string | null;
  kev_ransomware_use: string | null;
  nvd_published_at: string | null;
  nvd_last_modified_at: string | null;
  enriched_at: string;
  remediation: string;
  references: string[];
  updated_at: string;
  findings: DemoVulnerabilityFindingSeed[];
}
