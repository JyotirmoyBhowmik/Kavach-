export type KbSource =
  | 'osv'
  | 'nvd'
  | 'cisa_kev'
  | 'epss'
  | 'debian'
  | 'ubuntu'
  | 'redhat'
  | 'rocky'
  | 'alpine'
  | 'msrc';

export type KbSyncStatus =
  | 'idle'
  | 'running'
  | 'completed'
  | 'not_modified'
  | 'skipped_inactive'
  | 'failed';

export type KbAlertStatus = 'open' | 'acknowledged' | 'resolved';

export interface KbEffectiveScope {
  enabled_sources: string[];
  osv_ecosystems: string[];
  normalized_ecosystems: string[];
  active_distros: string[];
  debian_codenames: string[];
  ubuntu_codenames: string[];
  redhat_majors: string[];
  rocky_majors: string[];
  alpine_branches: string[];
  windows_enabled: boolean;
}

export interface KbIngestionConfig {
  auto_discover_from_inventory: boolean;
  enabled_sources: string[];
  configured_ecosystems: string[];
  configured_distros: string[];
  prune_unused_ranges: boolean;
  epss_store_all: boolean;
  source_intervals_hours: Record<string, number>;
  effective_scope: KbEffectiveScope;
}

export interface KbSyncState {
  feed_key: string;
  source: string;
  scope: string;
  status: KbSyncStatus;
  etag?: string | null;
  last_modified?: string | null;
  cursor: Record<string, unknown>;
  last_sync_at?: string | null;
  last_success_at?: string | null;
  items_processed: number;
  items_upserted: number;
  records_malformed: number;
  records_duplicate: number;
  consecutive_failures: number;
  next_retry_at?: string | null;
  last_error?: string | null;
}

export interface KbSyncAlert {
  id: string;
  feed_key: string;
  source: string;
  status: KbAlertStatus;
  consecutive_failures: number;
  message: string;
  details: Record<string, unknown>;
  first_triggered_at: string;
  last_triggered_at: string;
  acknowledged_at?: string | null;
  acknowledged_by_user_id?: string | null;
  resolved_at?: string | null;
}

export interface KbSyncAlertListResponse {
  items: KbSyncAlert[];
  total: number;
  open_count: number;
}

export interface KbSyncStepResult {
  feed_key: string;
  source: string;
  scope: string;
  status: KbSyncStatus;
  not_modified: boolean;
  items_processed: number;
  items_upserted: number;
  records_malformed: number;
  records_duplicate: number;
  ranges_pruned: number;
  alert_raised: boolean;
  next_retry_at?: string | null;
  error_message?: string | null;
}

export interface KbIngestionConfigUpdateRequest {
  auto_discover_from_inventory: boolean;
  enabled_sources: KbSource[];
  configured_ecosystems: string[];
  configured_distros: string[];
  prune_unused_ranges: boolean;
  epss_store_all: boolean;
  source_intervals_hours: Record<string, number>;
}

export type KbDbGuardStatus = 'ok' | 'warning' | 'blocked';

export type KbFeedFreshnessStatus = 'fresh' | 'stale' | 'failing' | 'never_synced';

export interface KbDbSizeGuard {
  used_bytes: number;
  limit_bytes: number;
  used_mb: number;
  limit_mb: number;
  usage_pct: number;
  warn_pct: number;
  block_pct: number;
  status: KbDbGuardStatus;
  ingestion_blocked: boolean;
  warning_message?: string | null;
}

export interface KbFeedFreshnessItem {
  feed_key: string;
  source: string;
  scope: string;
  status: string;
  freshness_status: KbFeedFreshnessStatus;
  last_sync_at?: string | null;
  last_success_at?: string | null;
  expected_interval_hours: number;
  lag_hours?: number | null;
  record_count: number;
  stored_bytes: number;
  consecutive_failures: number;
  is_stale: boolean;
  alert_message?: string | null;
}

export interface KbFreshnessResponse {
  generated_at: string;
  db_guard: KbDbSizeGuard;
  auto_discover_from_inventory: boolean;
  drop_raw_payloads: boolean;
  total_advisories: number;
  total_package_ranges: number;
  total_kb_bytes: number;
  stale_feed_count: number;
  feeds: KbFeedFreshnessItem[];
  effective_scope: KbEffectiveScope;
}

export interface KbPruneResponse {
  unused_ranges_pruned: number;
  rejected_pruned: number;
  superseded_pruned: number;
  orphaned_pruned: number;
  db_guard: KbDbSizeGuard;
}

