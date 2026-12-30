import type { AssetEnvironment, AssetType, ScannerType, ScanType, Severity } from './common';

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

export interface ConnectorRotateCredentialsInput {
  credentials: Record<string, string>;
  clear_last_error?: boolean;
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
