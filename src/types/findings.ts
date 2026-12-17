import type { FindingStatus, Severity } from './common';
import type { RiskScoreBreakdown } from './vulnerabilities';

export type ExceptionType = 'risk_accepted' | 'false_positive';

export type ExceptionStatus = 'pending' | 'approved' | 'rejected' | 'expired' | 'revoked';

export type SlaStatus = 'ok' | 'approaching' | 'overdue' | 'closed' | 'none';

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
  reopened_count: number;
  port: number | null;
  protocol: string | null;
  location: string | null;
  is_kev: boolean;
  epss_score: number | null;
  cvss_score: number | null;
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
  cwe: string | null;
  references: string[];
  kev_due_date: string | null;
  evidence: string | null;
  risk_breakdown: RiskScoreBreakdown | null;
  sources: FindingSourceEvidence[];
  comments: FindingComment[];
  attachments: FindingAttachment[];
  exceptions: FindingException[];
  activities: FindingActivity[];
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
}
