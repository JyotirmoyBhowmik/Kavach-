export type Role = 'admin' | 'analyst' | 'remediator' | 'auditor' | 'executive';

export type AppRouteId =
  | 'overview'
  | 'executive'
  | 'assets'
  | 'scans'
  | 'connectors'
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
  scanner: ScannerType;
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

export type ConnectorSchedule = 'manual' | 'hourly' | 'every_6h' | 'every_12h' | 'daily' | 'weekly';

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
  created_by_user_id: string | null;
  created_at: string;
  updated_at: string;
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

