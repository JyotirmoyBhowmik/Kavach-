import type { KavachApiClient } from './client';

export interface RetentionPolicy {
  tenant_id: string;
  audit_logs_days: number;
  agent_snapshots_days: number;
  scan_raw_artifacts_days: number;
  report_exports_days: number;
  sync_runs_days: number;
  revoked_sessions_days: number;
  notifications_days: number;
  legal_hold_enabled: boolean;
  auto_purge_enabled: boolean;
  pseudonymize_erased_users: boolean;
  is_default: boolean;
  last_purge_at: string | null;
  last_purge_summary: Record<string, unknown> | null;
  updated_at: string | null;
}

export interface RetentionPolicyUpdateInput {
  audit_logs_days?: number;
  agent_snapshots_days?: number;
  scan_raw_artifacts_days?: number;
  report_exports_days?: number;
  sync_runs_days?: number;
  revoked_sessions_days?: number;
  notifications_days?: number;
  legal_hold_enabled?: boolean;
  auto_purge_enabled?: boolean;
  pseudonymize_erased_users?: boolean;
}

export interface RetentionPurgeCategoryResult {
  category: string;
  retention_days: number;
  cutoff_at: string;
  eligible_count: number;
  deleted_count: number;
  action: string;
}

export interface RetentionPurgeResult {
  tenant_id: string;
  dry_run: boolean;
  skipped: boolean;
  skip_reason: string | null;
  executed_at: string;
  categories: RetentionPurgeCategoryResult[];
  total_eligible: number;
  total_deleted: number;
}

export async function getRetentionPolicyApi(
  apiClient: KavachApiClient,
): Promise<RetentionPolicy> {
  return apiClient.requestJson<RetentionPolicy>('/api/v1/settings/retention');
}

export async function updateRetentionPolicyApi(
  apiClient: KavachApiClient,
  payload: RetentionPolicyUpdateInput,
): Promise<RetentionPolicy> {
  return apiClient.requestJson<RetentionPolicy>('/api/v1/settings/retention', {
    method: 'PUT',
    json: payload,
  });
}

export async function runRetentionPurgeApi(
  apiClient: KavachApiClient,
  dryRun: boolean,
  batchLimit = 500,
): Promise<RetentionPurgeResult> {
  return apiClient.requestJson<RetentionPurgeResult>('/api/v1/settings/retention/run', {
    method: 'POST',
    json: { dry_run: dryRun, batch_limit: batchLimit },
  });
}
