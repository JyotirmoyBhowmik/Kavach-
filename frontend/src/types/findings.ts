import type { FindingStatus, Severity } from './common';
import type { RiskScoreBreakdown } from './vulnerabilities';

export type ExceptionType = 'risk_accepted' | 'false_positive';

export type ExceptionStatus = 'pending' | 'approved' | 'rejected' | 'expired' | 'revoked';

export type SlaStatus = 'ok' | 'approaching' | 'overdue' | 'closed' | 'none';

export type VerificationStatus =
  | 'none'
  | 'scheduled'
  | 'verifying'
  | 'verified'
  | 'regressed'
  | 'not_verified';

export type VerificationMethod = 'agent_inventory' | 'agentless_rescan' | 'next_scan' | 'manual';

export interface FindingVerification {
  id: string;
  tenant_id: string;
  finding_id: string;
  asset_id: string;
  method: VerificationMethod;
  status: VerificationStatus;
  target_summary: string | null;
  scan_job_id: string | null;
  agent_id: string | null;
  triggered_by_user_id: string | null;
  triggered_by_email: string | null;
  scheduled_at: string;
  completed_at: string | null;
  evidence: Record<string, unknown>;
  created_at: string;
  updated_at: string;
}

export interface FindingSourceEvidence {
  id: string;
  source: string;
  source_finding_id: string;
  state: string;
  severity: string;
  scanner_status: string | null;
  source_score: number | null;
  first_seen_at: string;
  last_seen_at: string;
  verified_fix_at: string | null;
}

export interface FindingComment {
  id: string;
  tenant_id: string;
  finding_id: string;
  author_user_id: string | null;
  author_email: string;
  body: string;
  created_at: string;
  updated_at: string;
}

export interface FindingAttachment {
  id: string;
  tenant_id: string;
  finding_id: string;
  uploaded_by_user_id: string | null;
  uploaded_by_email: string;
  filename: string;
  content_type: string;
  size_bytes: number;
  sha256: string;
  download_url: string;
  created_at: string;
}

export interface FindingActivity {
  id: string;
  tenant_id: string;
  finding_id: string;
  actor_user_id: string | null;
  actor_email: string | null;
  event_type: string;
  from_status: string | null;
  to_status: string | null;
  summary: string;
  details: Record<string, unknown>;
  created_at: string;
}

export interface FindingException {
  id: string;
  tenant_id: string;
  finding_id: string;
  exception_type: ExceptionType;
  status: ExceptionStatus;
  reason: string;
  requested_by_user_id: string;
  requested_by_email: string;
  approved_by_user_id: string | null;
  approved_by_email: string | null;
  decision_note: string | null;
  decided_at: string | null;
  expires_at: string;
  expired_reopened_at: string | null;
  created_at: string;
  updated_at: string;
}

export type MatchConfidence = 'high' | 'medium' | 'low';

export type VexState = 'not_affected' | 'fixed' | 'affected' | 'under_investigation';

export type VexJustification =
  | 'component_not_present'
  | 'vulnerable_code_not_present'
  | 'vulnerable_code_not_in_execute_path'
  | 'vulnerable_code_cannot_be_controlled_by_adversary'
  | 'inline_mitigations_already_exist'
  | 'wont_fix';

export type MatchJobStatusValue =
  | 'idle'
  | 'pending'
  | 'running'
  | 'partial'
  | 'completed'
  | 'failed';

export type MatchTriggerType =
  | 'kb_update'
  | 'inventory_change'
  | 'vex_change'
  | 'manual'
  | 'scheduler';

export interface MatchAffectedPackageEvidence {
  advisory_id: string;
  advisory_source: string;
  package_name: string;
  ecosystem: string;
  installed_version: string;
  introduced_version: string | null;
  fixed_version: string | null;
  last_affected_version: string | null;
  comparison_result?: string | null;
  range_type: string;
  status_from_source: string;
  matched_on: string;
  kb_article_ids: string[];
  is_kernel_package: boolean;
  is_running_kernel: boolean | null;
}

export interface MatchVexEvidence {
  suppression_id: string;
  state: VexState;
  justification: string | null;
  impact_statement: string | null;
}

export interface MatchEvidence {
  canonical_id?: string | null;
  advisory_id?: string | null;
  cve_id?: string | null;
  data_source?: string | null;
  distro?: string | null;
  installed_version?: string | null;
  fixed_version?: string | null;
  last_affected_version?: string | null;
  comparison_result?: string | null;
  package_name?: string | null;
  source_package?: string | null;
  ecosystem?: string | null;
  range_type?: string | null;
  matched_on?: string | null;
  distro_authoritative?: boolean | null;
  status_from_source?: string | null;
  wont_fix?: boolean | null;
  is_kernel_package?: boolean | null;
  is_running_kernel?: boolean | null;
  running_kernel?: string | null;
  kb_article_ids?: string[];
  installed_kbs?: string[];
  missing_kbs?: string[];
  affected_packages?: MatchAffectedPackageEvidence[];
  vex?: MatchVexEvidence | null;
}

export interface MatchRunRequest {
  asset_ids?: string[] | null;
  full_rescan?: boolean;
  max_assets?: number | null;
  time_budget_seconds?: number | null;
}

export interface MatchRunSummary {
  tenant_id: string;
  status: MatchJobStatusValue;
  trigger_type: MatchTriggerType;
  assets_evaluated: number;
  findings_created: number;
  findings_updated: number;
  findings_closed: number;
  findings_suppressed: number;
  has_more_work: boolean;
  elapsed_seconds: number;
}

export interface MatchJobStatus {
  tenant_id: string;
  status: MatchJobStatusValue;
  trigger_type: MatchTriggerType;
  pending_rematch: boolean;
  pending_assets_count: number;
  cursor_asset_id: string | null;
  last_kb_watermark_at: string | null;
  last_started_at: string | null;
  last_completed_at: string | null;
  last_duration_seconds: number | null;
  assets_evaluated: number;
  findings_created: number;
  findings_updated: number;
  findings_closed: number;
  findings_suppressed: number;
  last_error: string | null;
  summary: Record<string, unknown>;
}

export interface VexSuppressionCreatePayload {
  cve_or_advisory_id: string;
  state: VexState;
  justification?: VexJustification | null;
  impact_statement?: string | null;
  asset_id?: string | null;
  package_name?: string | null;
  ecosystem?: string | null;
  expires_at?: string | null;
}

export interface VexSuppression {
  id: string;
  tenant_id: string;
  cve_or_advisory_id: string;
  state: VexState;
  justification: string | null;
  impact_statement: string | null;
  asset_id: string | null;
  package_name: string | null;
  ecosystem: string | null;
  active: boolean;
  expires_at: string | null;
  created_by_user_id: string | null;
  created_by_email: string | null;
  created_at: string;
  updated_at: string;
}

export interface VexSuppressionListResponse {
  items: VexSuppression[];
  total: number;
}

export interface FindingListItem {
  id: string;
  tenant_id: string;
  asset_id: string;
  asset_name: string;
  asset_environment: string;
  asset_criticality: number;
  internet_exposed: boolean;
  owner_group_id: string;
  vulnerability_id: string;
  external_id: string;
  cve_id: string | null;
  title: string;
  severity: Severity;
  status: FindingStatus;
  scanner: string;
  seen_sources: string[];
  seen_by_label: string;
  has_source_conflict: boolean;
  conflict_summary: string | null;
  risk_score: number;
  risk_tier: string;
  sla_due: string | null;
  sla_status: SlaStatus;
  is_overdue: boolean;
  hours_remaining: number | null;
  assigned_to_user_id: string | null;
  assigned_to_email: string | null;
  assigned_to_group_id: string | null;
  assigned_to_group_name: string | null;
  assigned_at: string | null;
  fixed_at: string | null;
  verified_at: string | null;
  first_seen_at: string;
  last_seen_at: string;
  last_inventory_at?: string | null;
  reopened_count: number;
  verification_status?: VerificationStatus;
  verification_method?: VerificationMethod | null;
  verification_scheduled_at?: string | null;
  verification_completed_at?: string | null;
  verification_scan_job_id?: string | null;
  verification_evidence?: Record<string, unknown> | null;
  port: number | null;
  protocol: string | null;
  location: string | null;
  is_kev: boolean;
  epss_score: number | null;
  cvss_score: number | null;
  cvss_source?: string | null;
  cvss_status?: string;
  cvss_display?: string;
  distro_severity?: string | null;
  distro_severity_source?: string | null;
  match_confidence: MatchConfidence | null;
  fix_status?: 'fix_available' | 'no_fix_available' | 'wont_fix';
  mitigation_guidance?: string | null;
  match_evidence?: MatchEvidence | null;
  vex_suppression_id: string | null;
  comments_count: number;
  attachments_count: number;
  pending_exceptions_count: number;
  allowed_transitions: FindingStatus[];
  created_at: string;
  updated_at: string;
}

export interface FindingListResponse {
  items: FindingListItem[];
  total: number;
  overdue_count: number;
  approaching_count: number;
  by_status: Record<string, number>;
}

export interface FindingDetail extends FindingListItem {
  vulnerability_description: string | null;
  cvss_vector: string | null;
  cvss_version?: string | null;
  cvss_retrieved_at?: string | null;
  cvss_mismatch?: boolean;
  cvss_calculated_score?: number | null;
  cvss_v4_score?: number | null;
  cvss_v4_vector?: string | null;
  cvss_breakdown?: Array<{ metric: string; label: string; code: string; value: string }>;
  cwe: string | null;
  references: string[];
  kev_due_date: string | null;
  evidence: string | null;
  match_explanation: string | null;
  match_evidence: MatchEvidence | null;
  risk_breakdown: RiskScoreBreakdown | null;
  sources: FindingSourceEvidence[];
  comments: FindingComment[];
  attachments: FindingAttachment[];
  exceptions: FindingException[];
  activities: FindingActivity[];
  verifications?: FindingVerification[];
  can_comment: boolean;
  can_assign: boolean;
  can_request_exception: boolean;
  can_decide_exception: boolean;
}

export interface TenantSlaPolicy {
  tenant_id: string;
  critical_days: number;
  high_days: number;
  medium_days: number;
  low_days: number;
  info_days: number;
  approaching_threshold_hours: number;
  kev_sla_override: boolean;
  is_custom: boolean;
  updated_at: string | null;
}

export interface TenantSlaPolicyUpdate {
  critical_days: number;
  high_days: number;
  medium_days: number;
  low_days: number;
  info_days: number;
  approaching_threshold_hours: number;
  kev_sla_override: boolean;
}

export interface FindingFilterCriteria {
  search?: string;
  statuses?: FindingStatus[];
  severities?: Severity[];
  assigned_to_user_id?: string;
  assigned_to_group_id?: string;
  unassigned_only?: boolean;
  overdue_only?: boolean;
  is_kev?: boolean | null;
  scanner?: string;
}

export interface FindingSavedFilter {
  id: string;
  tenant_id: string;
  owner_user_id: string;
  name: string;
  is_shared: boolean;
  filters: FindingFilterCriteria;
  created_at: string;
  updated_at: string;
}

export interface FindingBulkActionInput {
  finding_ids: string[];
  action: 'transition' | 'assign';
  status?: FindingStatus;
  assigned_to_user_id?: string | null;
  assigned_to_group_id?: string | null;
  note?: string | null;
}

export interface FindingBulkActionItemResult {
  finding_id: string;
  success: boolean;
  status: string | null;
  error: string | null;
}

export interface FindingBulkActionResponse {
  action: string;
  requested_count: number;
  succeeded_count: number;
  failed_count: number;
  results: FindingBulkActionItemResult[];
}

export interface DemoFindingWorkflowStateSeed {
  finding_id: string;
  status: FindingStatus;
  assigned_to_user_id: string | null;
  assigned_to_group_id: string | null;
  assigned_at: string | null;
  fixed_at: string | null;
  verified_at: string | null;
  reopened_count: number;
  reopened_at?: string | null;
  verification_status?: VerificationStatus;
  verification_method?: VerificationMethod | null;
  verification_scheduled_at?: string | null;
  verification_completed_at?: string | null;
  verification_scan_job_id?: string | null;
  verification_evidence?: Record<string, unknown> | null;
}

export type AccuracyFeedbackStatus = 'pending_review' | 'confirmed_error' | 'rejected';

export interface FalsePositiveReportPayload {
  reason: string;
  justification: VexJustification;
  scope_asset_only: boolean;
  expires_at?: string | null;
}

export interface AccuracyFeedbackItem {
  id: string;
  tenant_id: string;
  finding_id: string;
  asset_id: string | null;
  vex_suppression_id: string | null;
  cve_or_advisory_id: string;
  package_name: string | null;
  installed_version: string | null;
  fixed_version: string | null;
  distro: string | null;
  ecosystem: string | null;
  reason: string;
  status: AccuracyFeedbackStatus;
  reported_by_user_id: string | null;
  reported_by_email: string | null;
  reviewed_by_user_id: string | null;
  reviewed_by_email: string | null;
  review_note: string | null;
  reviewed_at: string | null;
  corpus_case: Record<string, unknown> | null;
  created_at: string;
  updated_at: string;
}

export interface AccuracyFeedbackListResponse {
  items: AccuracyFeedbackItem[];
  total: number;
}

export interface AccuracyMetricsBucket {
  cases: number;
  true_positives: number;
  false_positives: number;
  false_negatives: number;
  true_negatives: number;
  precision: number;
  recall: number;
  false_positive_rate: number;
}

export interface AccuracyMismatchItem {
  case_id: string;
  distro: string;
  package_class: string;
  kind: 'false_positive' | 'false_negative';
  cve_id: string;
  expected: string[];
  predicted: string[];
  source_url?: string | null;
  accepted_reason?: string | null;
}

export interface AccuracyScorecard {
  schema_version: number;
  status: string;
  generated_at: string | null;
  corpus_date: string | null;
  feed_versions: Record<string, string>;
  thresholds: {
    overall?: {
      min_precision?: number;
      min_recall?: number;
      max_false_positive_rate?: number;
    };
    per_distro?: Record<string, { min_precision?: number; min_recall?: number }>;
  };
  overall: AccuracyMetricsBucket;
  per_distro: Record<string, AccuracyMetricsBucket>;
  per_package_class: Record<string, AccuracyMetricsBucket>;
  mismatches: AccuracyMismatchItem[];
  accepted_mismatches: AccuracyMismatchItem[];
  gate_passed: boolean | null;
  gate_failures: string[];
}
