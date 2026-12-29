import { KavachProblemError, type KavachApiClient, type ProblemDetails } from './client';
import { AGENT_DOWNLOAD_METADATA_PATH, resolveAgentApiOrigin } from '../lib/agentDomain';
import type {
  AgentBulkActionInput,
  AgentBulkActionResult,
  AgentListResponse,
  AgentOfflineAlertListResponse,
  AgentReleaseMetadata,
  AgentStatus,
  AgentSummary,
  AgentUpdateInput,
  AssetAgentInventory,
  EnrollmentToken,
  EnrollmentTokenCreateRequest,
  EnrollmentTokenCreateResponse,
  EnrollmentTokenListResponse,
  EnrollmentTokenUpdateInput,
} from '../types/agents';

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

export async function listAgentsApi(
  client: KavachApiClient,
  options: { status?: AgentStatus; limit?: number; cursor?: string | null } = {},
): Promise<AgentListResponse> {
  const { data, error, response } = await client.GET('/api/v1/agents', {
    params: {
      query: {
        status: options.status,
        limit: options.limit ?? 100,
        cursor: options.cursor ?? undefined,
      },
    },
  });
  if (!data) {
    throwIfError(error, response, 'Unable to load endpoint agents');
  }
  return data;
}

export async function listAgentOfflineAlertsApi(
  client: KavachApiClient,
): Promise<AgentOfflineAlertListResponse> {
  const { data, error, response } = await client.GET('/api/v1/agents/alerts');
  if (!data) {
    throwIfError(error, response, 'Unable to load offline agent alerts');
  }
  return data;
}

export async function listEnrollmentTokensApi(
  client: KavachApiClient,
): Promise<EnrollmentTokenListResponse> {
  const { data, error, response } = await client.GET('/api/v1/agents/enrollment-tokens');
  if (!data) {
    throwIfError(error, response, 'Unable to load enrollment tokens');
  }
  return data;
}

export async function createEnrollmentTokenApi(
  client: KavachApiClient,
  payload: EnrollmentTokenCreateRequest,
): Promise<EnrollmentTokenCreateResponse> {
  const { data, error, response } = await client.POST('/api/v1/agents/enrollment-tokens', {
    body: payload,
  });
  if (!data) {
    throwIfError(error, response, 'Unable to create enrollment token');
  }
  return data;
}

export async function revokeEnrollmentTokenApi(
  client: KavachApiClient,
  tokenId: string,
): Promise<EnrollmentToken> {
  const { data, error, response } = await client.POST(
    '/api/v1/agents/enrollment-tokens/{token_id}/revoke',
    {
      params: { path: { token_id: tokenId } },
    },
  );
  if (!data) {
    throwIfError(error, response, 'Unable to revoke enrollment token');
  }
  return data;
}

export async function updateEnrollmentTokenApi(
  client: KavachApiClient,
  tokenId: string,
  payload: EnrollmentTokenUpdateInput,
): Promise<EnrollmentToken> {
  return client.requestJson<EnrollmentToken>(
    `/api/v1/agents/enrollment-tokens/${encodeURIComponent(tokenId)}`,
    {
      method: 'PATCH',
      json: payload,
    },
  );
}

export async function deleteEnrollmentTokenApi(
  client: KavachApiClient,
  tokenId: string,
): Promise<void> {
  const response = await client.request(
    `/api/v1/agents/enrollment-tokens/${encodeURIComponent(tokenId)}`,
    {
      method: 'DELETE',
    },
  );
  if (!response.ok) {
    let errBody: unknown = null;
    try {
      errBody = await response.json();
    } catch {
      errBody = null;
    }
    throwIfError(errBody, response, 'Unable to delete enrollment token');
  }
}

export async function revokeAgentApi(
  client: KavachApiClient,
  agentId: string,
  reason?: string,
): Promise<AgentSummary> {
  const { data, error, response } = await client.POST('/api/v1/agents/{agent_id}/revoke', {
    params: { path: { agent_id: agentId } },
    body: reason ? { reason } : {},
  });
  if (!data) {
    throwIfError(error, response, 'Unable to revoke agent');
  }
  return data;
}

export async function getAssetAgentInventoryApi(
  client: KavachApiClient,
  assetId: string,
  options: { search?: string; ecosystem?: string; package_limit?: number } = {},
): Promise<AssetAgentInventory> {
  const { data, error, response } = await client.GET('/api/v1/assets/{asset_id}/inventory', {
    params: {
      path: { asset_id: assetId },
      query: {
        search: options.search || undefined,
        ecosystem: options.ecosystem && options.ecosystem !== 'all' ? options.ecosystem : undefined,
        package_limit: options.package_limit ?? 200,
      },
    },
  });
  if (!data) {
    throwIfError(error, response, 'Unable to load endpoint inventory for asset');
  }
  return data;
}

export async function getAgentReleaseMetadataApi(
  apiOrigin?: string | null,
): Promise<AgentReleaseMetadata> {
  const origin = resolveAgentApiOrigin(apiOrigin);
  const response = await fetch(`${origin}${AGENT_DOWNLOAD_METADATA_PATH}`, {
    method: 'GET',
    headers: { Accept: 'application/json' },
  });
  if (!response.ok) {
    let payload: unknown = null;
    try {
      payload = await response.json();
    } catch {
      payload = null;
    }
    throwIfError(payload, response, 'Unable to load agent release metadata');
  }
  return (await response.json()) as AgentReleaseMetadata;
}

export async function updateAgentApi(
  client: KavachApiClient,
  agentId: string,
  payload: AgentUpdateInput,
): Promise<AgentSummary> {
  return client.requestJson<AgentSummary>(`/api/v1/agents/${encodeURIComponent(agentId)}`, {
    method: 'PATCH',
    json: payload,
  });
}

export async function decommissionAgentApi(
  client: KavachApiClient,
  agentId: string,
  reason?: string,
): Promise<AgentSummary> {
  return client.requestJson<AgentSummary>(
    `/api/v1/agents/${encodeURIComponent(agentId)}/decommission`,
    {
      method: 'POST',
      json: reason?.trim() ? { reason: reason.trim() } : {},
    },
  );
}

export async function bulkAgentActionApi(
  client: KavachApiClient,
  payload: AgentBulkActionInput,
): Promise<AgentBulkActionResult> {
  return client.requestJson<AgentBulkActionResult>('/api/v1/agents/bulk', {
    method: 'POST',
    json: payload,
  });
}
