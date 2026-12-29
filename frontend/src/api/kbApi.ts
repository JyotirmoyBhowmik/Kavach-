import { KavachProblemError, type KavachApiClient, type ProblemDetails } from './client';
import type {
  KbFreshnessResponse,
  KbIngestionConfig,
  KbIngestionConfigUpdateRequest,
  KbPruneResponse,
  KbSource,
  KbSyncAlert,
  KbSyncAlertListResponse,
  KbSyncState,
  KbSyncStepResult,
} from '../types/kb';

function throwIfError(
  error: unknown,
  response: Response,
  fallbackMessage: string,
): never {
  const reqId = response.headers.get('X-Request-ID');
  if (
    typeof error === 'object' &&
    error !== null &&
    'code' in error &&
    'detail' in error &&
    'status' in error
  ) {
    throw new KavachProblemError(
      error as ProblemDetails,
      fallbackMessage,
      response.status,
      reqId,
    );
  }
  throw new Error(`${fallbackMessage} (HTTP ${String(response.status)})`);
}

export async function getKbConfigApi(client: KavachApiClient): Promise<KbIngestionConfig> {
  const { data, error, response } = await client.GET('/api/v1/kb/config');
  if (!data) {
    throwIfError(error, response, 'Unable to load knowledge base configuration');
  }
  return data as unknown as KbIngestionConfig;
}

export async function updateKbConfigApi(
  client: KavachApiClient,
  payload: KbIngestionConfigUpdateRequest,
): Promise<KbIngestionConfig> {
  const { data, error, response } = await client.PUT('/api/v1/kb/config', {
    body: payload,
  });
  if (!data) {
    throwIfError(error, response, 'Unable to update knowledge base configuration');
  }
  return data as unknown as KbIngestionConfig;
}

export async function getKbSyncStatusApi(client: KavachApiClient): Promise<KbSyncState[]> {
  const { data, error, response } = await client.GET('/api/v1/kb/status');
  if (!data) {
    throwIfError(error, response, 'Unable to load knowledge base sync status');
  }
  return data as unknown as KbSyncState[];
}

export async function triggerKbSyncApi(
  client: KavachApiClient,
  options: { sources?: KbSource[]; force?: boolean; prune_unused?: boolean } = {},
): Promise<KbSyncStepResult[]> {
  const { data, error, response } = await client.POST('/api/v1/kb/sync', {
    body: {
      sources: options.sources ?? null,
      force: options.force ?? true,
      prune_unused: options.prune_unused ?? true,
    },
  });
  if (!data) {
    throwIfError(error, response, 'Unable to sync vulnerability knowledge base feeds');
  }
  return data as unknown as KbSyncStepResult[];
}

export async function listKbAlertsApi(client: KavachApiClient): Promise<KbSyncAlertListResponse> {
  const { data, error, response } = await client.GET('/api/v1/kb/alerts');
  if (!data) {
    throwIfError(error, response, 'Unable to load knowledge base sync alerts');
  }
  return data as unknown as KbSyncAlertListResponse;
}

export async function acknowledgeKbAlertApi(
  client: KavachApiClient,
  alertId: string,
): Promise<KbSyncAlert> {
  const { data, error, response } = await client.POST('/api/v1/kb/alerts/{alert_id}/acknowledge', {
    params: { path: { alert_id: alertId } },
  });
  if (!data) {
    throwIfError(error, response, 'Unable to acknowledge knowledge base alert');
  }
  return data as unknown as KbSyncAlert;
}

export async function getKbFreshnessApi(
  client: KavachApiClient,
): Promise<KbFreshnessResponse> {
  return client.requestJson<KbFreshnessResponse>('/api/v1/kb/freshness');
}

export async function pruneKbApi(client: KavachApiClient): Promise<KbPruneResponse> {
  return client.requestJson<KbPruneResponse>('/api/v1/kb/prune', { method: 'POST' });
}

export interface KbSeedBundleResponse {
  bundle_version: string;
  advisories_parsed: number;
  advisories_upserted: number;
  epss_scores_applied: number;
  malformed_count: number;
  cvss_mismatch_count: number;
}

export async function importKbSeedBundleApi(
  client: KavachApiClient,
): Promise<KbSeedBundleResponse> {
  return client.requestJson<KbSeedBundleResponse>('/api/v1/kb/seed-bundle', { method: 'POST' });
}

