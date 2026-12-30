import type { AssetEnvironment, Severity } from './common';

export type AssessmentScopeType = 'tenant' | 'domain' | 'group' | 'assets';
export type AssessmentStatus = 'completed' | 'failed';
export type AssessmentReportType = 'executive_summary' | 'technical_asset' | 'compliance_config';
export type AssessmentReportFormat = 'pdf' | 'csv' | 'json' | 'sarif';

export interface RemediationGuidance {
  os_family: string;
  distro: string | null;
  ecosystem: string | null;
  package_name: string | null;
  installed_version: string | null;
  fixed_version: string | null;
  kb_ids: string[];
  command: string | null;
  notes: string;
  requires_testing: boolean;
  test_required_notice: string;
}

export interface AssessmentFindingEvidence {
  package_name?: string | null;
  ecosystem?: string | null;
  distro?: string | null;
  installed_version?: string | null;
  fixed_version?: string | null;
  advisory_id?: string | null;
  data_source?: string | null;
  kb_article_ids?: string[];
  vex?: Record<string, unknown> | null;
  raw_evidence?: string | null;
  location?: string | null;
  port?: number | null;
  protocol?: string | null;
}

export interface AssessmentFindingItem {
  finding_id: string;
  asset_id: string;
  asset_name: string;
  asset_environment: AssetEnvironment | (string & {});
  owner_group_id: string;
  owner_group_name: string;
  os_family: string | null;
  os_name: string | null;
  os_version: string | null;
  vulnerability_id: string;
  external_id: string;
  cve_id: string | null;
  canonical_vuln_key: string;
  title: string;
  severity: Severity | (string & {});
  status: string;
  is_open: boolean;
  risk_score: number;
  cvss_score: number | null;
  epss_score: number | null;
  is_kev: boolean;
  sla_due: string | null;
  sla_status: 'overdue' | 'approaching' | 'compliant' | 'closed' | 'unscheduled' | (string & {});
  scanner: string;
  match_confidence: 'high' | 'medium' | 'low' | (string & {}) | null;
  match_explanation: string | null;
  evidence: AssessmentFindingEvidence;
  remediation: RemediationGuidance;
  first_seen_at: string | null;
  last_seen_at: string | null;
}

export interface AssessmentConfigCheckItem {
  asset_id: string;
  asset_name: string;
  owner_group_id: string;
  check_id: string;
  benchmark: string;
  title: string;
  status: 'pass' | 'fail' | 'warn' | 'not_applicable' | 'error' | (string & {});
  expected: string | null;
  observed_summary: string | null;
  checked_at: string | null;
}

export interface AssessmentInventoryVersionRecord {
  asset_id: string;
  asset_name: string;
  agent_id: string;
  snapshot_id: string;
  sequence: number;
  state_hash: string;
  taken_at: string | null;
  package_count: number;
  port_count: number;
  config_check_count: number;
}

export interface AssessmentKbFeedVersionRecord {
  feed_key: string;
  source: string;
  status: string;
  etag: string | null;
  last_modified: string | null;
  last_success_at: string | null;
  items_upserted: number;
}

export interface AssessmentInputsSnapshot {
  captured_at: string;
  scope_type: AssessmentScopeType;
  scope_id: string | null;
  asset_count: number;
  asset_ids: string[];
  inventory_snapshot_count: number;
  inventory_digest_sha256: string;
  inventory_snapshots: AssessmentInventoryVersionRecord[];
  kb_data_version: {
    feed_count: number;
    kb_watermark_at: string | null;
    kb_digest_sha256: string;
    feeds: AssessmentKbFeedVersionRecord[];
  };
  inputs_sha256: string;
}

export interface AssessmentRiskSummary {
  total_assets: number;
  covered_assets_with_inventory: number;
  total_findings: number;
  open_findings: number;
  resolved_findings: number;
  suppressed_findings: number;
  open_by_severity: Record<string, number>;
  kev_open_count: number;
  kev_overdue_count: number;
  sla_summary: {
    total_evaluated: number;
    compliant_count: number;
    overdue_count: number;
    approaching_count: number;
    compliance_pct: number;
  };
  max_risk_score: number;
  avg_open_risk_score: number;
  posture_grade: string;
  top_risky_assets: Array<{
    asset_id: string;
    asset_name: string;
    environment: string;
    os_name: string;
    owner_group_name: string;
    open_count: number;
    critical_high_count: number;
    kev_count: number;
    max_risk_score: number;
    aggregate_risk_score: number;
  }>;
}

export interface AssessmentConfigSummary {
  total_checks: number;
  evaluated_checks: number;
  pass_count: number;
  fail_count: number;
  warn_count: number;
  error_count: number;
  not_applicable_count: number;
  compliance_pct: number;
  by_check: Array<{
    check_id: string;
    benchmark: string;
    title: string;
    pass_count: number;
    fail_count: number;
    warn_count: number;
    error_count: number;
    not_applicable_count: number;
    failing_assets: string[];
  }>;
  by_asset: Array<{
    asset_id: string;
    asset_name: string;
    pass_count: number;
    fail_count: number;
    warn_count: number;
    error_count: number;
    not_applicable_count: number;
    compliance_pct: number;
  }>;
}

export interface AssessmentDiffSummary {
  has_baseline: boolean;
  previous_assessment_id: string | null;
  previous_open_count: number;
  current_open_count: number;
  net_open_delta: number;
  new_count: number;
  fixed_count: number;
  unchanged_count: number;
}

export interface AssessmentDiffItem {
  change_type: 'new' | 'fixed' | 'unchanged';
  asset_id: string;
  asset_name: string;
  cve_id: string | null;
  canonical_vuln_key: string;
  title: string;
  severity: string;
  previous_severity: string | null;
  current_severity: string | null;
  previous_status: string | null;
  current_status: string | null;
  risk_score: number;
  is_kev: boolean;
  remediation?: RemediationGuidance | null;
}

export interface AssessmentDiffResponse extends AssessmentDiffSummary {
  assessment_id: string;
  against_assessment_id: string | null;
  items: AssessmentDiffItem[];
}

export interface AssessmentSummary {
  id: string;
  tenant_id: string;
  title: string;
  scope_type: AssessmentScopeType;
  scope_id: string | null;
  asset_ids: string[];
  scope_group_ids: string[];
  status: AssessmentStatus;
  created_by_user_id: string | null;
  created_by_email: string | null;
  previous_assessment_id: string | null;
  risk_summary: AssessmentRiskSummary;
  config_summary: AssessmentConfigSummary;
  diff_summary: AssessmentDiffSummary;
  snapshot_sha256: string;
  captured_at: string;
  created_at: string;
}

export interface AssessmentDetail extends AssessmentSummary {
  inputs_snapshot: AssessmentInputsSnapshot;
  findings_snapshot: AssessmentFindingItem[];
  config_results_snapshot: AssessmentConfigCheckItem[];
}

export interface AssessmentListResponse {
  items: AssessmentSummary[];
  total: number;
}

export interface AssessmentCreatePayload {
  title: string;
  scope_type: AssessmentScopeType;
  scope_id?: string | null;
  asset_ids?: string[];
  previous_assessment_id?: string | null;
}

export interface AssessmentReportSummary {
  id: string;
  assessment_id: string;
  requested_by_user_id: string | null;
  requested_by_email: string;
  report_type: AssessmentReportType;
  format: AssessmentReportFormat;
  title: string;
  filename: string;
  content_type: string;
  size_bytes: number;
  content_sha256: string;
  generation_metadata: Record<string, unknown>;
  expires_at: string;
  created_at: string;
}

export interface AssessmentReportListResponse {
  items: AssessmentReportSummary[];
  total: number;
}

export interface AssessmentReportCreatePayload {
  report_type: AssessmentReportType;
  format: AssessmentReportFormat;
  title?: string | null;
}
