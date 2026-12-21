import type { KavachApiClient } from './client';
import type {
  AgentGroupSchedule,
  AgentGroupScheduleListResponse,
  AgentGroupScheduleUpdate,
  AgentOperationsCoverageResponse,
  AgentScanNowResponse,
} from '../types/agentOperations';

export async function listAgentSchedulesApi(
  client: KavachApiClient,
): Promise<AgentGroupScheduleListResponse> {
  return client.requestJson<AgentGroupScheduleListResponse>('/api/v1/agents/schedules');
}

export async function updateAgentScheduleApi(
  client: KavachApiClient,
  ownerGroupId: string,
  payload: AgentGroupScheduleUpdate,
): Promise<AgentGroupSchedule> {
  return client.requestJson<AgentGroupSchedule>(
    `/api/v1/agents/schedules/${encodeURIComponent(ownerGroupId)}`,
    {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    },
  );
}

export async function triggerAgentScanNowApi(
  client: KavachApiClient,
  agentId: string,
  ttlSeconds = 600,
): Promise<AgentScanNowResponse> {
  return client.requestJson<AgentScanNowResponse>(
    `/api/v1/agents/${encodeURIComponent(agentId)}/scan-now`,
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ttl_seconds: ttlSeconds }),
    },
  );
}

export async function getAgentOperationsCoverageApi(
  client: KavachApiClient,
): Promise<AgentOperationsCoverageResponse> {
  return client.requestJson<AgentOperationsCoverageResponse>('/api/v1/agents/coverage');
}
