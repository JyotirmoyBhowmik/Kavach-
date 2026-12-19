import { KavachProblemError, type KavachApiClient, type ProblemDetails } from './client';
import type {
  MatchJobStatus,
  MatchRunRequest,
  MatchRunSummary,
  VexSuppression,
  VexSuppressionCreatePayload,
  VexSuppressionListResponse,
} from '../types/findings';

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

export async function getMatchingStatusApi(client: KavachApiClient): Promise<MatchJobStatus> {
  const { data, error, response } = await client.GET('/api/v1/findings/match/status');
  if (error || !data) {
    throwIfError(error, response, 'Unable to load vulnerability matching status');
  }
  return data as unknown as MatchJobStatus;
}

export async function triggerVulnerabilityMatchingApi(
  client: KavachApiClient,
  payload: MatchRunRequest = {},
): Promise<MatchRunSummary> {
  const { data, error, response } = await client.POST('/api/v1/findings/match', {
    body: {
      asset_ids: payload.asset_ids ?? null,
      full_rescan: payload.full_rescan ?? false,
      max_assets: payload.max_assets ?? null,
      time_budget_seconds: payload.time_budget_seconds ?? null,
    },
  });
  if (error || !data) {
    throwIfError(error, response, 'Unable to run vulnerability matching');
  }
  return data as unknown as MatchRunSummary;
}

export async function listVexSuppressionsApi(
  client: KavachApiClient,
  params: {
    cve_or_advisory_id?: string | null;
    asset_id?: string | null;
    active_only?: boolean;
  } = {},
): Promise<VexSuppressionListResponse> {
  const { data, error, response } = await client.GET('/api/v1/vex-suppressions', {
    params: {
      query: {
        cve_or_advisory_id: params.cve_or_advisory_id ?? undefined,
        asset_id: params.asset_id ?? undefined,
        active_only: params.active_only ?? false,
      },
    },
  });
  if (error || !data) {
    throwIfError(error, response, 'Unable to load VEX statements');
  }
  return data as unknown as VexSuppressionListResponse;
}

export async function createVexSuppressionApi(
  client: KavachApiClient,
  payload: VexSuppressionCreatePayload,
): Promise<VexSuppression> {
  const { data, error, response } = await client.POST('/api/v1/vex-suppressions', {
    body: {
      cve_or_advisory_id: payload.cve_or_advisory_id,
      state: payload.state,
      justification: payload.justification ?? null,
      impact_statement: payload.impact_statement ?? null,
      asset_id: payload.asset_id ?? null,
      package_name: payload.package_name ?? null,
      ecosystem: payload.ecosystem ?? null,
      expires_at: payload.expires_at ?? null,
    },
  });
  if (error || !data) {
    throwIfError(error, response, 'Unable to save VEX statement');
  }
  return data as unknown as VexSuppression;
}

export async function revokeVexSuppressionApi(
  client: KavachApiClient,
  vexId: string,
): Promise<VexSuppression> {
  const { data, error, response } = await client.DELETE('/api/v1/vex-suppressions/{vex_id}', {
    params: {
      path: { vex_id: vexId },
    },
  });
  if (error || !data) {
    throwIfError(error, response, 'Unable to revoke VEX statement');
  }
  return data as unknown as VexSuppression;
}
