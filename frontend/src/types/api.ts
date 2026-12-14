export type Role = 'admin' | 'analyst' | 'remediator' | 'auditor' | 'executive';

export type AppRouteId =
  | 'overview'
  | 'executive'
  | 'assets'
  | 'scans'
  | 'vulnerabilities'
  | 'connectors'
  | 'collectors'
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
  | 'in_progress'
  | 'fixed'
  | 'reopened'
  | 'possibly_fixed'
  | 'stale'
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





