import type { components } from '../api/schema';
import type { AgentCollectorErrorItem, BulkOfflineAlertItem } from './agentOperations';

export type AgentStatus = components['schemas']['AgentStatus'];
export type AgentSummary = components['schemas']['AgentSummaryResponse'] & {
  last_inventory_at?: string | null;
  collector_errors?: AgentCollectorErrorItem[];
};
export type AgentListResponse = Omit<components['schemas']['AgentListResponse'], 'items'> & {
  items: AgentSummary[];
};
export type AgentOfflineAlert = components['schemas']['AgentOfflineAlert'];
export type AgentOfflineAlertListResponse =
  components['schemas']['AgentOfflineAlertListResponse'] & {
    bulk_offline_alerts?: BulkOfflineAlertItem[];
  };
export type EnrollmentToken = components['schemas']['EnrollmentTokenResponse'];
export type EnrollmentTokenCreateRequest = components['schemas']['EnrollmentTokenCreateRequest'];
export type EnrollmentTokenCreateResponse = components['schemas']['EnrollmentTokenCreateResponse'];
export type EnrollmentTokenListResponse = components['schemas']['EnrollmentTokenListResponse'];
export type AssetPackageRecord = components['schemas']['AssetPackageResponse'];
export type AssetListeningPortRecord = components['schemas']['AssetListeningPortResponse'];
export type AssetConfigResultRecord = components['schemas']['AssetConfigResultResponse'];
export type AssetInventorySnapshotSummary =
  components['schemas']['AssetInventorySnapshotSummary'];
export type AssetAgentInventory = components['schemas']['AssetAgentInventoryResponse'];

export interface EnrollmentTokenFormValues {
  owner_group_id: string;
  label: string;
  expires_in_minutes: number;
  max_uses: number;
  allowed_cidr: string;
}

export interface EnrollmentTokenUpdateInput {
  owner_group_id?: string;
  label?: string;
  expires_in_minutes?: number;
  max_uses?: number;
  allowed_cidr?: string | null;
}

export type AgentInstallPlatform = 'linux' | 'windows';

export interface AgentInstallCommands {
  linux: string;
  windows: string;
}

export type AgentDownloadAssetId =
  | 'windows-msi'
  | 'linux-deb'
  | 'linux-rpm'
  | 'linux-tar-amd64'
  | 'linux-tar-arm64'
  | 'checksums'
  | 'install-ps1'
  | 'install-sh';

export interface AgentDownloadAssetAvailability {
  asset: string;
  path: string;
  available: boolean;
}

export interface AgentReleaseMetadata {
  release_available: boolean;
  repo: string;
  tag_name: string | null;
  version: string | null;
  published_at: string | null;
  release_url: string | null;
  has_cosign_bundles: boolean;
  checksums_cosign_bundle_url: string | null;
  assets: AgentDownloadAssetAvailability[];
  message: string | null;
}

export interface AgentUpdateInput {
  hostname?: string;
  owner_group_id?: string;
  status?: 'active' | 'decommissioned';
}

export type AgentBulkActionType = 'move_group' | 'decommission' | 'revoke' | 'scan_now';

export interface AgentBulkActionInput {
  agent_ids: string[];
  action: AgentBulkActionType;
  owner_group_id?: string;
  reason?: string;
}

export interface AgentBulkFailureItem {
  agent_id: string;
  code: string;
  message: string;
}

export interface AgentBulkActionResult {
  action: AgentBulkActionType;
  succeeded_ids: string[];
  skipped_ids: string[];
  failed: AgentBulkFailureItem[];
  processed_count: number;
}
