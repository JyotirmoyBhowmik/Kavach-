export interface AgentCollectorErrorItem {
  collector: string;
  error_code: string;
}

export interface AgentGroupSchedule {
  owner_group_id: string;
  group_name: string | null;
  inventory_interval_seconds: number;
  snapshot_interval_hours: number;
  heartbeat_interval_seconds: number;
  jitter_percent: number;
  offline_threshold_seconds: number;
  bulk_offline_min_count: number;
  bulk_offline_percent: number;
  enabled: boolean;
  config_version: number;
  is_custom: boolean;
  updated_at: string | null;
}

export interface AgentGroupScheduleUpdate {
  inventory_interval_seconds: number;
  snapshot_interval_hours: number;
  heartbeat_interval_seconds: number;
  jitter_percent: number;
  offline_threshold_seconds: number;
  bulk_offline_min_count: number;
  bulk_offline_percent: number;
  enabled: boolean;
}

export interface AgentGroupScheduleListResponse {
  items: AgentGroupSchedule[];
  total: number;
}

export interface SignedScanNowDirective {
  schema_version: string;
  action: 'scan_now';
  collector_profile: 'readonly_default';
  agent_id: string;
  tenant_id: string;
  owner_group_id: string;
  nonce: string;
  issued_at: string;
  expires_at: string;
  algorithm: 'ed25519';
  key_id: string;
  signature: string;
}

export type ScanNowStatus = 'pending' | 'delivered' | 'consumed' | 'expired';

export interface AgentScanNowResponse {
  id: string;
  agent_id: string;
  owner_group_id: string;
  status: ScanNowStatus;
  collector_profile: 'readonly_default';
  nonce: string;
  issued_at: string;
  expires_at: string;
  delivered_at: string | null;
  consumed_at: string | null;
  directive: SignedScanNowDirective;
}

export interface BulkOfflineAlertItem {
  scope: 'tenant' | 'group';
  group_id: string | null;
  group_name: string | null;
  offline_count: number;
  total_count: number;
  offline_pct: number;
  threshold_count: number;
  threshold_pct: number;
  severity: 'high' | 'critical';
  message: string;
  affected_agent_ids: string[];
}

export interface UncoveredAssetItem {
  asset_id: string;
  name: string;
  owner_group_id: string;
  environment: string;
  criticality: number;
  source: string;
  last_inventory_at: string | null;
}

export interface OfflineAgentSummaryItem {
  agent_id: string;
  asset_id: string;
  owner_group_id: string;
  hostname: string;
  version: string;
  last_seen: string | null;
  offline_seconds: number;
  threshold_seconds: number;
}

export interface OutdatedAgentItem {
  agent_id: string;
  asset_id: string;
  owner_group_id: string;
  hostname: string;
  current_version: string;
  latest_version: string;
  last_seen: string | null;
}

export interface FailedCollectorItem {
  agent_id: string;
  asset_id: string;
  owner_group_id: string;
  hostname: string;
  collector: string;
  error_code: string;
  last_seen: string | null;
}

export interface AgentOperationsCoverageResponse {
  total_assets: number;
  assets_with_agent: number;
  assets_without_agent: number;
  coverage_pct: number;
  active_agents: number;
  offline_agents_count: number;
  offline_threshold_seconds: number;
  latest_agent_version: string | null;
  outdated_agents_count: number;
  failed_collectors_count: number;
  uncovered_by_source: Record<string, number>;
  uncovered_assets: UncoveredAssetItem[];
  offline_agents: OfflineAgentSummaryItem[];
  outdated_agents: OutdatedAgentItem[];
  failed_collectors: FailedCollectorItem[];
  bulk_offline_alerts: BulkOfflineAlertItem[];
  generated_at: string;
}
