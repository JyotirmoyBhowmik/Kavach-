export type Role = 'admin' | 'analyst' | 'remediator' | 'auditor' | 'executive';

export type AppRouteId =
  | 'overview'
  | 'executive'
  | 'analyst-dashboard'
  | 'assets'
  | 'scans'
  | 'findings'
  | 'vulnerabilities'
  | 'connectors'
  | 'collectors'
  | 'integrations'
  | 'users-teams'
  | 'audit-logs'
  | 'access-control'
  | 'mfa-security'
  | 'architecture';

export type AssetType = 'host' | 'application' | 'container' | 'cloud_resource';

export type AssetEnvironment = 'prod' | 'staging' | 'dev';

export type AssetSortField =
  | 'name'
  | 'type'
  | 'environment'
  | 'criticality'
  | 'internet_exposed'
  | 'created_at'
  | 'updated_at';

export type SortDirection = 'asc' | 'desc';

export interface HealthResponse {
  status: 'ok';
  service: string;
  version: string;
  environment: string;
  timestamp: string;
}

export interface DependencyCheck {
  status: 'ok' | 'error';
  latency_ms: number;
  detail: string | null;
}

export interface ReadinessResponse {
  status: 'ready' | 'degraded';
  checks: Record<string, DependencyCheck>;
  timestamp: string;
}

export interface ErrorDetail {
  loc?: string[];
  message?: string;
  type?: string;
  dependency?: string;
  detail?: string | null;
}

export interface ErrorEnvelope {
  error: {
    code: string;
    message: string;
    request_id: string | null;
    details: ErrorDetail[];
  };
}

export interface ProbeSnapshot {
  mode: 'live' | 'preview';
  targetBaseUrl: string;
  requestId: string;
  health: HealthResponse | null;
  readiness: ReadinessResponse | null;
  errorMessage: string | null;
  checkedAt: string;
}

export interface PrincipalContext {
  role: Role;
  organizationId: string;
  teamIds: readonly string[];
}

export interface ScopedResourceContext {
  organizationId: string;
  ownerTeamId: string | null;
}

export interface UserSummary {
  id: string;
  tenant_id?: string;
  organization_id: string;
  email: string;
  full_name: string;
  role: Role;
  team_ids: string[];
  domain_ids?: string[];
  group_ids?: string[];
  mfa_enabled: boolean;
  mfa_enrollment_required?: boolean;
  must_change_password?: boolean;
  is_active: boolean;
  auth_provider: 'local' | 'oidc';
  last_login_at: string | null;
}

export interface SessionTenantSummary {
  id: string;
  name: string;
  slug: string;
  is_active: boolean;
}

export interface AuthSessionResponse {
  authenticated: true;
  user: UserSummary;
  tenant: SessionTenantSummary;
  role: Role;
  roles: Role[];
  domain_roles: Record<string, Role>;
  group_roles: Record<string, Role>;
  mfa_enabled: boolean;
  mfa_enrollment_required: boolean;
  must_change_password: boolean;
}

export interface TokenResponse {
  access_token: string;
  refresh_token?: string | null;
  session_id?: string | null;
  token_type: 'bearer';
  expires_in: number;
  user: UserSummary;
}

export interface LoginResponse {
  mfa_required: boolean;
  mfa_enrollment_required?: boolean;
  must_change_password?: boolean;
  mfa_challenge_token: string | null;
  access_token: string | null;
  token_type: 'bearer';
  expires_in: number;
  user: UserSummary | null;
}

export interface MfaEnrollResponse {
  secret: string;
  provisioning_uri: string;
  recovery_codes: string[];
}

export interface TeamRecord {
  id: string;
  organization_id: string;
  name: string;
  slug: string;
  description: string | null;
  member_ids: string[];
  created_at: string;
}

export interface AuditLogEntry {
  id: string;
  organization_id: string | null;
  actor_user_id: string | null;
  actor_email: string | null;
  action: string;
  target_type: string;
  target_id: string | null;
  request_id: string | null;
  ip_address: string | null;
  outcome: 'success' | 'failure' | 'denied';
  details: Record<string, unknown>;
  created_at: string;
}

export interface AssetRecord {
  id: string;
  organization_id: string;
  owner_team_id: string;
  name: string;
  type: AssetType;
  hostname: string | null;
  ip: string | null;
  environment: AssetEnvironment;
  criticality: number;
  internet_exposed: boolean;
  tags: Record<string, string>;
  created_at: string;
  updated_at: string;
  deleted_at?: string | null;
}

export interface AssetFormValues {
  name: string;
  type: AssetType;
  hostname: string;
  ip: string;
  environment: AssetEnvironment;
  criticality: number;
  internet_exposed: boolean;
  owner_team_id: string;
  tags: Record<string, string>;
}

export interface CsvImportRowError {
  row_number: number;
  field: string;
  message: string;
  raw_name: string | null;
}

export interface CsvImportResult {
  total_rows: number;
  created_count: number;
  failed_count: number;
  created_ids: string[];
  errors: CsvImportRowError[];
}

export type ScannerType = 'csv' | 'nessus' | 'trivy' | 'nuclei' | 'sarif';

export type ScanType = 'full' | 'incremental';

export type ScanStatus =
  | 'queued'
  | 'processing'
  | 'completed'
  | 'completed_with_errors'
  | 'failed';

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export type FindingStatus =
  | 'open'
  | 'assigned'
  | 'in_progress'
  | 'fixed'
  | 'verified'
  | 'reopened'
  | 'possibly_fixed'
  | 'stale'
  | 'risk_accepted'
  | 'accepted_risk'
  | 'false_positive';

export interface ScanErrorEntry {
  record_index: number;
  message: string;
  context: string | null;
}

export interface ScanRecord {
  id: string;
  organization_id: string;
  owner_team_id: string;
  uploaded_by_user_id: string | null;
  scanner: ScannerType;
  scan_type: ScanType;
  default_environment: AssetEnvironment;
  status: ScanStatus;
  original_filename: string;
  file_sha256: string;
  file_size_bytes: number;
  total_records: number;
  new_count: number;
  updated_count: number;
  reopened_count: number;
  possibly_fixed_count: number;
  failed_count: number;
  assets_created_count: number;
  error_log: ScanErrorEntry[];
  celery_task_id: string | null;
  started_at: string | null;
  completed_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface IngestedFindingSummary {
  id: string;
  organization_id: string;
  asset_id: string;
  asset_name: string;
  vulnerability_external_id: string;
  title: string;
  scanner: ScannerType | string;
  winning_source?: string | null;
  seen_sources?: string[];
  seen_by_label?: string | null;
  has_source_conflict?: boolean;
  conflict_summary?: string | null;
  status: FindingStatus;
  severity: Severity;
  port: number | null;
  protocol: string | null;
  location: string | null;
  evidence: string | null;
  first_seen_at: string;
  last_seen_at: string;
  last_scan_id: string | null;
  reopened_count: number;
}

export type ConnectorStatus = 'active' | 'disabled' | 'error';

export type SyncRunStatus = 'queued' | 'running' | 'partial' | 'completed' | 'failed';

export type ConnectorSchedule =
  | 'manual'
  | 'every_15m'
  | 'hourly'
  | 'every_6h'
  | 'every_12h'
  | 'daily'
  | 'weekly';

export type ConnectorAlertType = 'repeated_failure' | 'stuck_run';

export type ConnectorAlertStatus = 'open' | 'acknowledged' | 'resolved';

export interface ConnectorAlertRecord {
  id: string;
  tenant_id: string;
  connector_id: string;
  connector_name: string | null;
  alert_type: ConnectorAlertType;
  status: ConnectorAlertStatus;
  consecutive_failures: number;
  message: string;
  notified_emails: string[];
  first_triggered_at: string;
  last_triggered_at: string;
  acknowledged_at: string | null;
  acknowledged_by_user_id: string | null;
  resolved_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface ConnectorDescriptor {
  type: string;
  display_name: string;
  description: string;
  allowed_hosts: string[];
  required_credential_fields: string[];
  optional_config_fields: string[];
  read_only_guidance: string;
  implemented: boolean;
}

export interface ConnectorRecord {
  id: string;
  tenant_id: string;
  owner_group_id: string;
  type: string;
  name: string;
  config: Record<string, unknown>;
  has_credentials: boolean;
  credentials_key_id: string;
  status: ConnectorStatus;
  schedule: ConnectorSchedule;
  last_success_at: string | null;
  last_error: string | null;
  consecutive_failures?: number;
  next_retry_at?: string | null;
  failure_alerted_at?: string | null;
  created_by_user_id: string | null;
  created_at: string;
  updated_at: string;
}

export type GenericConnectorMode = 'rest_pull' | 'webhook' | 'file_fetch';

export type GenericAuthType =
  | 'none'
  | 'api_key_header'
  | 'bearer'
  | 'basic'
  | 'oauth_client_credentials';

export type GenericPaginationStyle =
  | 'none'
  | 'cursor'
  | 'page_number'
  | 'offset'
  | 'next_url'
  | 'link_header';

export interface GenericMappingPreviewFinding {
  source: string;
  source_finding_id: string;
  title: string;
  severity: Severity;
  state: string;
  cve_id: string | null;
  cvss_score: number | null;
  asset_name: string;
  hostname: string | null;
  ip: string | null;
  fqdn: string | null;
  asset_type: AssetType;
  environment: AssetEnvironment;
  identifiers: { kind: string; value: string }[];
  remediation: string | null;
}

export interface GenericMappingPreviewResponse {
  total_extracted: number;
  preview_count: number;
  failed_count: number;
  findings: GenericMappingPreviewFinding[];
  errors: string[];
  payload_sha256: string;
}

export interface MappingTemplateRecord {
  id: string;
  tenant_id: string;
  name: string;
  description: string | null;
  mode: GenericConnectorMode;
  vendor_hint: string | null;
  schema_version: string;
  definition: Record<string, unknown>;
  created_by_user_id: string | null;
  created_at: string;
  updated_at: string;
}

export interface MappingTemplateExportPayload {
  schema_version: string;
  exported_at: string;
  name: string;
  description: string | null;
  mode: GenericConnectorMode;
  vendor_hint: string | null;
  definition: Record<string, unknown>;
}

export interface ConnectorFormValues {
  type: string;
  name: string;
  owner_group_id: string;
  schedule: ConnectorSchedule;
  api_token: string;
  access_key: string;
  secret_key: string;
  external_id: string;
  webhook_secret: string;
  entra_tenant_id: string;
  entra_client_id: string;
  entra_client_secret: string;
  falcon_cloud: string;
  falcon_client_id: string;
  falcon_client_secret: string;
  generic_api_key: string;
  generic_bearer_token: string;
  generic_basic_username: string;
  generic_basic_password: string;
  generic_oauth_client_id: string;
  generic_oauth_client_secret: string;
  generic_webhook_secret: string;
  configJson: string;
}

export interface ConnectorTestResult {
  connector_id: string;
  ok: boolean;
  message: string;
  checked_host: string | null;
  latency_ms: number;
  tested_at: string;
}

export interface SyncRunRecord {
  id: string;
  tenant_id: string;
  connector_id: string;
  triggered_by_user_id: string | null;
  status: SyncRunStatus;
  started_at: string | null;
  finished_at: string | null;
  cursor: Record<string, unknown> | null;
  new_count: number;
  updated_count: number;
  closed_count: number;
  failed_count: number;
  error_summary: string | null;
  last_payload_sha256: string | null;
  created_at: string;
  updated_at: string;
}

export type CollectorStatus = 'pending_enrollment' | 'active' | 'offline' | 'revoked';

export interface CollectorWatchConfig {
  enabled: boolean;
  poll_interval_seconds: number;
  default_scan_type: ScanType;
  default_environment: AssetEnvironment;
  allowed_scanners: ScannerType[];
}

export interface CollectorLocalConnectorJob {
  job_id: string;
  name: string;
  kind: 'generic_rest' | 'file_fetch';
  base_url: string;
  endpoint_path: string;
  interval_seconds: number;
  auth_env_var?: string | null;
  auth_header?: string;
  mapping: Record<string, unknown>;
  enabled: boolean;
}

export interface CollectorConfig {
  heartbeat_interval_seconds: number;
  max_batch_size: number;
  watch_folder: CollectorWatchConfig;
  local_connectors: CollectorLocalConnectorJob[];
}

export interface CollectorRecord {
  id: string;
  tenant_id: string;
  owner_group_id: string;
  name: string;
  status: CollectorStatus;
  version: string | null;
  last_heartbeat: string | null;
  host_info: Record<string, string>;
  queue_depth: number;
  config: CollectorConfig;
  config_version: number;
  credential_id: string | null;
  credential_expires_at: string | null;
  enrollment_token_expires_at: string | null;
  mtls_required: boolean;
  mtls_cert_sha256: string | null;
  rate_limit_per_minute: number;
  is_offline: boolean;
  offline_since: string | null;
  offline_alerted_at: string | null;
  revoked_at: string | null;
  created_by_user_id: string | null;
  created_at: string;
  updated_at: string;
}

export interface CollectorCreateResponse {
  collector: CollectorRecord;
  enrollment_token: string;
  enrollment_token_expires_at: string;
  notice: string;
}

export interface CollectorOfflineAlert {
  collector_id: string;
  tenant_id: string;
  name: string;
  version: string | null;
  last_heartbeat: string | null;
  offline_seconds: number;
  offline_alerted_at: string | null;
  queue_depth: number;
  message: string;
}

export interface CollectorFormValues {
  name: string;
  owner_group_id: string;
  rate_limit_per_minute: number;
  mtls_cert_sha256: string;
  watch_enabled: boolean;
  watch_poll_interval_seconds: number;
  allowed_scanners: ScannerType[];
  local_connectors_json: string;
}

export type MatchConfidenceTier =
  | 'cloud_id'
  | 'agent_id'
  | 'fqdn'
  | 'hostname_ip'
  | 'hostname_only'
  | 'ip_only';

export type AssetMatchCandidateStatus = 'pending' | 'merged' | 'dismissed';

export interface AssetIdentifierItem {
  id: string;
  asset_id: string;
  kind: string;
  value: string;
  source: string;
  created_at: string;
  updated_at: string;
}

export interface AssetBriefRecord {
  id: string;
  name: string;
  type: string;
  hostname: string | null;
  ip: string | null;
  environment: string;
  owner_group_id: string;
  identifiers: AssetIdentifierItem[];
}

export interface AssetMatchCandidateRecord {
  id: string;
  tenant_id: string;
  source_asset: AssetBriefRecord;
  target_asset: AssetBriefRecord;
  confidence_tier: MatchConfidenceTier;
  confidence_score: number;
  match_reason: string;
  matched_identifiers: Record<string, string>[];
  status: AssetMatchCandidateStatus;
  resolution_note: string | null;
  resolved_by_user_id: string | null;
  resolved_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface AssetMergeEventRecord {
  id: string;
  tenant_id: string;
  action: 'merge' | 'split';
  source_asset_id: string;
  target_asset_id: string;
  performed_by_user_id: string | null;
  performed_by_email: string | null;
  reason: string | null;
  details: Record<string, unknown>;
  created_at: string;
}

export interface FindingSourceDetail {
  id: string;
  finding_id: string;
  connector_id: string | null;
  source_asset_id: string | null;
  source: string;
  source_display_name: string;
  source_finding_id: string;
  source_severity: string;
  source_score: number | null;
  state: 'open' | 'reopened' | 'fixed' | 'closed' | 'suppressed' | 'stale';
  first_seen: string;
  last_seen: string;
  verified_fix_at: string | null;
}

export interface DeduplicatedFindingRecord {
  id: string;
  tenant_id: string;
  asset_id: string;
  asset_name: string;
  vulnerability_id: string;
  vulnerability_external_id: string;
  title: string;
  status: FindingStatus;
  severity: Severity;
  winning_source: string | null;
  seen_sources: string[];
  seen_by_label: string;
  has_source_conflict: boolean;
  conflict_summary: string | null;
  port: number | null;
  protocol: string | null;
  location: string | null;
  first_seen_at: string;
  last_seen_at: string;
  reopened_count: number;
  sources: FindingSourceDetail[];
}

export interface TenantSourcePriorityRecord {
  tenant_id: string;
  source_order: string[];
  updated_by_user_id: string | null;
  updated_at: string | null;
}

export type EnrichmentFeed = 'nvd' | 'cisa_kev' | 'epss';

export type EnrichmentSyncStatus = 'idle' | 'running' | 'completed' | 'failed';

export type RiskTier = 'critical' | 'high' | 'medium' | 'low';

export interface RiskFactorBreakdown {
  factor: string;
  label: string;
  raw_value: string;
  normalized_score: number;
  weight: number;
  effective_weight_pct: number;
  contribution: number;
  available: boolean;
  explanation: string;
}

export interface VendorScoreBadge {
  source: string;
  label: string;
  raw_value: string;
  normalized_score: number;
}

export interface RiskScoreBreakdown {
  score: number;
  tier: RiskTier | string;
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
  risk_tier: RiskTier | string;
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
  cwe: string | null;
  epss_score: number | null;
  epss_percentile: number | null;
  is_kev: boolean;
  kev_due_date: string | null;
  affected_findings_count: number;
  open_findings_count: number;
  max_risk_score: number;
  max_risk_tier: RiskTier | string;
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
  max_risk_tier: RiskTier | string;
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
  risk_tier: RiskTier | string;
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

export interface InAppNotification {
  id: string;
  tenant_id: string;
  user_id: string | null;
  finding_id: string | null;
  event_type: string;
  title: string;
  body: string;
  severity: string;
  read_at: string | null;
  details: Record<string, unknown>;
  created_at: string;
}

export interface InAppNotificationListResponse {
  items: InAppNotification[];
  total: number;
  unread_count: number;
}

export interface TenantNotificationChannel {
  tenant_id: string;
  in_app_enabled: boolean;
  email_enabled: boolean;
  slack_enabled: boolean;
  slack_webhook_configured: boolean;
  slack_webhook_masked: string | null;
  slack_channel_label: string | null;
  notify_on_assignment: boolean;
  notify_on_sla_approaching: boolean;
  notify_on_sla_breach: boolean;
  notify_on_exception_expiry: boolean;
  updated_at: string | null;
}

export interface TenantNotificationChannelUpdate {
  in_app_enabled: boolean;
  email_enabled: boolean;
  slack_enabled: boolean;
  slack_webhook_url?: string | null;
  clear_slack_webhook?: boolean;
  slack_channel_label?: string | null;
  notify_on_assignment: boolean;
  notify_on_sla_approaching: boolean;
  notify_on_sla_breach: boolean;
  notify_on_exception_expiry: boolean;
}

export interface RemediationSweepSummary {
  tenants_swept: number;
  expired_exceptions_reopened: number;
  sla_approaching_notified: number;
  sla_breached_notified: number;
}

export type DigestFrequency = 'realtime' | 'daily' | 'weekly' | 'off';

export interface NotificationPreferences {
  id: string;
  tenant_id: string;
  user_id: string;
  push_enabled: boolean;
  email_enabled: boolean;
  slack_enabled: boolean;
  slack_handle: string | null;
  slack_dm_enabled: boolean;
  critical_findings_enabled: boolean;
  high_findings_enabled: boolean;
  scan_completed_enabled: boolean;
  remediation_assigned_enabled: boolean;
  digest_frequency: DigestFrequency;
  quiet_hours_start: string | null;
  quiet_hours_end: string | null;
  timezone: string;
  updated_at: string;
}

export interface NotificationPreferencesUpdate {
  push_enabled?: boolean;
  email_enabled?: boolean;
  slack_enabled?: boolean;
  slack_handle?: string | null;
  slack_dm_enabled?: boolean;
  critical_findings_enabled?: boolean;
  high_findings_enabled?: boolean;
  scan_completed_enabled?: boolean;
  remediation_assigned_enabled?: boolean;
  digest_frequency?: DigestFrequency;
  quiet_hours_start?: string | null;
  quiet_hours_end?: string | null;
  timezone?: string;
}

export type TicketingProvider = 'jira' | 'servicenow';

export interface TicketingIntegration {
  id: string;
  tenant_id: string;
  provider: TicketingProvider;
  name: string;
  base_url: string;
  project_or_table: string;
  default_issue_type: string;
  is_enabled: boolean;
  two_way_sync_enabled: boolean;
  auth_email_or_username: string | null;
  credentials_configured: boolean;
  webhook_secret_configured: boolean;
  webhook_secret_prefix: string | null;
  inbound_webhook_url: string;
  inbound_status_map: Record<string, string>;
  outbound_status_map: Record<string, string>;
  last_sync_at: string | null;
  last_error: string | null;
  created_at: string;
  updated_at: string;
  generated_webhook_secret_once?: string | null;
}

export interface TicketingIntegrationUpsert {
  name: string;
  base_url: string;
  project_or_table: string;
  default_issue_type: string;
  is_enabled: boolean;
  two_way_sync_enabled: boolean;
  auth_email_or_username?: string | null;
  api_token_or_password?: string | null;
  clear_api_token?: boolean;
  webhook_secret?: string | null;
  rotate_webhook_secret?: boolean;
  inbound_status_map: Record<string, string>;
  outbound_status_map: Record<string, string>;
}

export interface FindingTicket {
  id: string;
  tenant_id: string;
  finding_id: string;
  integration_id: string;
  provider: TicketingProvider;
  external_ticket_id: string;
  external_ticket_key: string;
  external_url: string | null;
  external_status: string;
  kavach_status: string;
  sync_direction: string;
  last_synced_at: string;
  last_error: string | null;
  created_at: string;
  updated_at: string;
}

export interface FindingTicketCreate {
  provider: TicketingProvider;
  summary_override?: string | null;
  issue_type_override?: string | null;
  priority?: string | null;
}

export type ApiKeyRole = 'tenant_admin' | 'analyst' | 'remediator' | 'auditor';

export interface ApiKeyRecord {
  id: string;
  tenant_id: string;
  name: string;
  description: string | null;
  key_prefix: string;
  role: ApiKeyRole | string;
  scopes: string[];
  created_by_user_id: string | null;
  expires_at: string | null;
  revoked_at: string | null;
  is_active: boolean;
  last_used_at: string | null;
  last_used_ip: string | null;
  created_at: string;
  updated_at: string;
}

export interface ApiKeyCreateInput {
  name: string;
  description?: string | null;
  role: ApiKeyRole;
  scopes: string[];
  expires_in_days: number | null;
}

export interface ApiKeyCreatedResult {
  api_key: ApiKeyRecord;
  plaintext_key: string;
  notice: string;
}

export type WebhookDeliveryStatus = 'pending' | 'retrying' | 'delivered' | 'dead_letter';

export interface OutboundWebhook {
  id: string;
  tenant_id: string;
  name: string;
  target_url: string;
  events: string[];
  secret_prefix: string;
  secret_configured: boolean;
  is_active: boolean;
  max_retries: number;
  timeout_seconds: number;
  last_delivered_at: string | null;
  last_status_code: number | null;
  last_error: string | null;
  created_at: string;
  updated_at: string;
}

export interface OutboundWebhookCreateInput {
  name: string;
  target_url: string;
  events: string[];
  signing_secret?: string | null;
  is_active: boolean;
  max_retries: number;
  timeout_seconds: number;
}

export interface OutboundWebhookUpdateInput {
  name?: string;
  target_url?: string;
  events?: string[];
  is_active?: boolean;
  max_retries?: number;
  timeout_seconds?: number;
  rotate_secret?: boolean;
}

export interface OutboundWebhookCreatedResult {
  webhook: OutboundWebhook;
  signing_secret_once: string;
  notice: string;
}

export interface OutboundWebhookDelivery {
  id: string;
  tenant_id: string;
  webhook_id: string;
  event_type: string;
  event_id: string;
  payload: Record<string, unknown>;
  status: WebhookDeliveryStatus;
  attempt_count: number;
  max_attempts: number;
  next_attempt_at: string;
  last_http_status: number | null;
  last_error: string | null;
  delivered_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface SeverityCountItem {
  severity: string;
  count: number;
}

export interface OpenFindingsBySeverityResponse {
  total_open: number;
  items: SeverityCountItem[];
  cache_hit: boolean;
  generated_at: string;
}

export interface MttrSeverityItem {
  severity: string;
  resolved_count: number;
  avg_mttr_hours: number | null;
  avg_mttr_days: number | null;
}

export interface MttrBySeverityResponse {
  overall_resolved_count: number;
  overall_avg_mttr_hours: number | null;
  overall_avg_mttr_days: number | null;
  items: MttrSeverityItem[];
  cache_hit: boolean;
  generated_at: string;
}

export interface SlaComplianceResponse {
  total_evaluated: number;
  compliant_count: number;
  overdue_count: number;
  approaching_count: number;
  compliance_pct: number;
  cache_hit: boolean;
  generated_at: string;
}

export interface RiskyAssetItem {
  asset_id: string;
  asset_name: string;
  environment: string;
  criticality: number;
  internet_exposed: boolean;
  owner_group_id: string;
  owner_group_name: string;
  open_count: number;
  critical_high_count: number;
  kev_count: number;
  max_risk_score: number;
  avg_risk_score: number;
  aggregate_risk_score: number;
}

export interface TrendPoint {
  date: string;
  new_count: number;
  closed_count: number;
}

export interface Trend90dResponse {
  days: number;
  total_new: number;
  total_closed: number;
  items: TrendPoint[];
  cache_hit: boolean;
  generated_at: string;
}

export interface OpenKevItem {
  finding_id: string;
  asset_id: string;
  asset_name: string;
  cve_id: string | null;
  title: string;
  severity: string;
  status: string;
  risk_score: number;
  sla_due: string | null;
  is_overdue: boolean;
  kev_due_date: string | null;
}

export interface OpenKevResponse {
  total_open_kev: number;
  overdue_kev_count: number;
  items: OpenKevItem[];
  cache_hit: boolean;
  generated_at: string;
}

export interface GroupFindingsItem {
  group_id: string;
  group_name: string;
  open_count: number;
  critical_high_count: number;
  overdue_count: number;
  kev_count: number;
  avg_risk_score: number;
}

export interface SourceCoverageItem {
  source: string;
  findings_count: number;
  open_count: number;
  assets_count: number;
}

export interface SourceCoverageResponse {
  total_assets: number;
  covered_assets: number;
  items: SourceCoverageItem[];
  cache_hit: boolean;
  generated_at: string;
}

export interface ConnectorHealthItem {
  connector_id: string;
  name: string;
  type: string;
  status: string;
  schedule: string;
  consecutive_failures: number;
  last_success_at: string | null;
  last_error: string | null;
  open_alerts_count: number;
}

export interface CollectorHealthItem {
  collector_id: string;
  name: string;
  status: string;
  last_heartbeat: string | null;
  queue_depth: number;
}

export interface ConnectorHealthResponse {
  connectors_total: number;
  healthy_count: number;
  error_count: number;
  disabled_count: number;
  open_alerts_count: number;
  collectors_total: number;
  collectors_online: number;
  collectors_offline: number;
  connectors: ConnectorHealthItem[];
  collectors: CollectorHealthItem[];
  cache_hit: boolean;
  generated_at: string;
}

export interface DashboardMetricsResponse {
  tenant_id: string;
  scope_key: string;
  generated_at: string;
  cache_hit: boolean;
  open_findings_by_severity: OpenFindingsBySeverityResponse;
  mttr_by_severity: MttrBySeverityResponse;
  sla_compliance: SlaComplianceResponse;
  top_risky_assets: RiskyAssetItem[];
  trend_90d: Trend90dResponse;
  open_kev_findings: OpenKevResponse;
  findings_by_group: GroupFindingsItem[];
  coverage_by_source: SourceCoverageResponse;
  connector_health: ConnectorHealthResponse;
}

export type ReportFormat = 'csv' | 'pdf';
export type ReportType = 'executive' | 'analyst';

export interface ReportExportCreateInput {
  report_type: ReportType;
  format: ReportFormat;
  title?: string | null;
}

export interface ReportExportRecord {
  id: string;
  tenant_id: string;
  requested_by_user_id: string;
  report_type: ReportType | string;
  format: ReportFormat | string;
  title: string;
  filename: string;
  content_type: string;
  size_bytes: number;
  sha256: string;
  scope_key: string;
  download_url: string;
  expires_at: string;
  created_at: string;
  demo_blob_text?: string;
}
