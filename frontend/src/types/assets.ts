import type {
  AssetEnvironment,
  AssetType,
  FindingStatus,
  ScannerType,
  ScanStatus,
  ScanType,
  Severity,
} from './common';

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
  last_inventory_at?: string | null;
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
  scanner: ScannerType | (string & {});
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
