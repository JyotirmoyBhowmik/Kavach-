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

export type AgentInstallPlatform = 'linux' | 'macos' | 'windows';

export interface AgentInstallCommands {
  linux: string;
  macos: string;
  windows: string;
}
